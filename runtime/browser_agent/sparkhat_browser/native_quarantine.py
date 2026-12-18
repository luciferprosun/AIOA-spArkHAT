"""One private native staging file, post-transfer only. No browser, network or grant issuer."""
from dataclasses import dataclass, asdict
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
from threading import Lock
from time import monotonic

from runtime.browser_agent.sparkhat_browser import download_sink as ds
from runtime.browser_agent.sparkhat_browser._private_fs import absolute_path, open_directory, read_file, stamp
from runtime.browser_agent.sparkhat_browser.egress import PublicHttpsScope
from runtime.host_authority_platform.wire import digest, hex_id, uint
from runtime.secret_redaction import contains_sensitive_material


def check(ok,reason):
    if not ok:
        raise ds.DownloadRejected("E4_"+reason)


def _pin(path):
    with open_directory(path) as d:
        return ds.DownloadSink._private_identity(d)


def _stamp(path,fd,parent,identity):
    row=os.fstat(fd)
    check(stat.S_ISREG(row.st_mode) and stat.S_IMODE(row.st_mode)==0o600 and row.st_nlink==1
          and row.st_uid==os.getuid() and row.st_dev==identity[0]
          and stamp(row)==stamp(os.stat(path.name,dir_fd=parent,follow_symlinks=False))
          and ds.DownloadSink._private_identity(parent)==identity==_pin(path.parent),"FILE_CHANGED")
    return stamp(row)


@dataclass(frozen=True,slots=True)
class Plan:
    name: str
    mime: str
    size: int
    sha256: str
    wire_limit: int
    operation_sha256: str

    def __post_init__(self):
        suffix=ds._safe_suffix(self.name,detailed=True)
        check(self.mime==ds._MIME[suffix] and uint(self.size,1,ds.DEFAULT_MAX_BYTES-1)
              and uint(self.wire_limit,self.size,ds.DEFAULT_MAX_BYTES-1)
              and all(hex_id(v) and v!="0"*64 for v in (self.sha256,self.operation_sha256)),
              "PLAN")


@dataclass(frozen=True,slots=True)
class Quarantined(ds.DownloadReceipt):
    scope_sha256: str
    source_sha256: str
    operation_sha256: str
    plan_sha256: str
    origin: str = "native-staging"
    status: str = "QUARANTINED"


class NativeQuarantine:
    """Additional veto inside an already authorized operation. No release from quarantine.

    The manager owns source custody, Chromium staging cap, independent transport proof
    and teardown. Paths are pinned before use. The grant remains with the existing Core.
    """
    def __init__(self,plan,scope,stage,quarantine,stop):
        check(type(plan) is Plan and type(scope) is PublicHttpsScope and len(scope.urls)==1
              and scope.grant!="0"*32 and scope.owner_session!="0"*64 and os.getuid()!=0
              and os.getresuid()==(os.getuid(),)*3 and not stop.is_set() and
              monotonic()<scope.expires<=monotonic()+60,"SCOPE")
        self.plan,self.scope,self.stop=plan,scope,stop
        self.stage,self.quarantine=absolute_path(stage),absolute_path(quarantine)
        self.stage_id,self.out_id=_pin(self.stage),_pin(self.quarantine)
        check(self.stage_id!=self.out_id and not self.stage.is_relative_to(self.quarantine)
              and not self.quarantine.is_relative_to(self.stage),"DIRECTORIES")
        self.sink=ds.DownloadSink(self.quarantine,max_bytes=plan.size)
        check(self.sink._identity==self.out_id,"DIRECTORIES")
        self.sink.preflight(plan.name)
        self.lock=Lock()
        self.spent=False
        self._pair=None
        self.expected=Quarantined(plan.name,plan.sha256,plan.size,plan.mime,scope.digest,
                                  digest(scope.urls[0]),plan.operation_sha256,digest(asdict(plan)))

    def _active(self):
        check(not self.stop.is_set() and monotonic()<self.scope.expires,"STOP_OR_TIMEOUT")
        check(self.stage_id==_pin(self.stage) and self.out_id==_pin(self.quarantine),"DIRECTORY_DRIFT")

    def capture(self,stage_name,*,method,source,filename,mime,redirects,body_wire_bytes,
                operation_sha256,guard,protected):
        with self.lock:
            check(not self.spent,"NO_RETRY")
            self.spent=True
        self._active()
        plan,scope=self.plan,self.scope
        check(type(stage_name) is str and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,119}",stage_name)
              and type(source) is str and source==scope.urls[0] and type(redirects) is tuple
              and not redirects and method=="GET" and filename==plan.name and mime==plan.mime
              and uint(body_wire_bytes,plan.size,plan.wire_limit)
              and operation_sha256==plan.operation_sha256,"TRANSFER_MISMATCH")
        def current():
            self._active()
            check(guard() is True,"REVOKED")
            self._active()
            return True
        scope.admit_request(method,source,allowed=current)
        path=self.stage/stage_name
        with read_file(path) as (stream,parent):
            initial=_stamp(path,stream.fileno(),parent,self.stage_id)
            check(os.fstat(stream.fileno()).st_size==plan.size,"SIZE")
            def verify():
                current()
                check(_stamp(path,stream.fileno(),parent,self.stage_id)==initial,"STAGE_DRIFT")
                return True
            class Bounded:
                def read(self,limit):
                    verify()
                    data=stream.read(limit)
                    verify()
                    return data
            def measured(size):
                verify()
                check(size==plan.size,"SIZE")
            def receipt(row,data):
                verify()
                check(row==ds.DownloadReceipt(plan.name,plan.sha256,plan.size,plan.mime),"CONTENT")
                text=data.decode("utf-8","replace")
                check(not contains_sensitive_material(text) and protected(text,detect_common=(
                      plan.mime.startswith("text/") or plan.mime=="application/json")) is False,
                      "PROTECTED")
                verify()
                return self.expected
            result=self.sink._capture(plan.name,Bounded(),verify_source=measured,allowed=verify,
                                      verify_receipt=receipt)
            verify()
        check(result==self.expected,"RECEIPT")
        observation,pair=self._observe(current)
        self._pair=pair
        return observation

    def readback(self,guard):
        check(self._pair is not None,"NOT_RETAINED")
        observed,pair=self._observe(guard)
        check(pair==self._pair,"PAIR_DRIFT")
        return observed

    def _observe(self,guard):
        """Reopen both entries and verify bytes. No file data returned and no live status asserted."""
        self._active()
        check(self.spent and guard() is True,"REVOKED")
        name=self.plan.name
        payload=self.quarantine/name
        record=self.quarantine/("."+name+".receipt.json")
        with read_file(payload) as (src,p),read_file(record) as (meta,q):
            a=_stamp(payload,src.fileno(),p,self.out_id)
            b=_stamp(record,meta.fileno(),q,self.out_id)
            expected=ds._receipt_bytes(self.expected)
            actual=meta.read(len(expected)+1)
            check(actual==expected,"RECEIPT")
            total=0
            sha=sha256()
            while True:
                self._active()
                check(guard() is True,"REVOKED")
                chunk=src.read(min(65536,self.plan.size+1-total))
                if not chunk:
                    break
                total+=len(chunk)
                check(total<=self.plan.size,"SIZE")
                sha.update(chunk)
            check(total==self.plan.size and sha.hexdigest()==self.plan.sha256,"CONTENT")
            check(a==_stamp(payload,src.fileno(),p,self.out_id)
                  and b==_stamp(record,meta.fileno(),q,self.out_id),"PAIR_DRIFT")
            check(guard() is True,"REVOKED")
            self._active()
        return dict(state="QUARANTINED",origin=self.expected.origin,
                    receipt_sha256=sha256(actual).hexdigest(),content_sha256=sha.hexdigest(),
                    size=total,mime=self.plan.mime,authority="NONE",live_verified=False),(a,b)
