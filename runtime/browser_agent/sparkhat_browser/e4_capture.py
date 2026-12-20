"""E4 qualification over the original broker and native sinks. No launch, network client or authority.

The host binds a single attempt before Core dispatch. The wrapper can only veto an existing reservation.
The native input comes from a separately confined stage. Neither lane can release a file to an agent.
"""
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from hashlib import sha256
from threading import Lock
from time import monotonic

from runtime.host_authority_platform.wire import digest, fields, hex_id, uint
from runtime.secret_redaction import contains_sensitive_material
from runtime.tools.public_web import page_url
from . import download_sink as ds
from .download_stream import DownloadWireBudget, _response_length
from .egress import PublicHttpsScope, manual_only
from .native_quarantine import NativeQuarantine, Plan, Quarantined, check, _stamp, read_file


def _seal(value):
    return hex_id(value) and value != '0'*64


def _headers(plan, status, rows):
    check(uint(status,200,200) and type(rows) is tuple and len(rows) == 2
          and all(type(row) is tuple and len(row) == 2
                  and all(type(x) is str and x.isascii() for x in row) for row in rows)
          and {k.lower():v for k,v in rows} == {'content-type':plan.mime,'content-length':str(plan.size)}
          and _response_length(status,rows) == plan.size, 'EXACT_HEADERS')


def _target(plan, source, operation):
    check(type(plan) is Plan and plan.wire_limit == plan.size and hex_id(operation,32)
          and operation != '0'*32 and digest(operation) == plan.operation_sha256
          and type(source) is str and not manual_only(source) and not contains_sensitive_material(source)
          and not contains_sensitive_material(plan.name), 'EXACT_TARGET')
    page_url(source)


@dataclass(frozen=True, slots=True, repr=False)
class FrozenExport:
    """Private, pre-STOP bytes. public() exposes commitments only."""
    plan: Plan
    lane: str
    operation: str
    source: str
    scope: str
    binding: str
    headers: tuple
    status: int
    wire_bytes: int
    receipt: ds.BrokerDownloadReceipt | Quarantined
    record: bytes = field(repr=False)
    payload: bytes = field(repr=False)

    def verify(self):
        plan = self.plan
        _target(plan,self.source,self.operation)
        _headers(plan,self.status,self.headers)
        check(_seal(self.scope) and _seal(self.binding) and self.scope != self.binding and type(self.lane) is str
              and uint(self.wire_bytes,plan.size,plan.size) and type(self.payload) is bytes
              and len(self.payload) == plan.size and sha256(self.payload).hexdigest() == plan.sha256
              and ds._verified_mime(self.payload,ds._safe_suffix(plan.name)) == plan.mime
              and type(self.record) is bytes and 0 < len(self.record) <= 16384, 'EXPORT_CONTENT')
        common = (plan.name,plan.sha256,plan.size,plan.mime)
        if self.lane == 'broker':
            expected = ds.BrokerDownloadReceipt(*common,self.operation,self.source,self.source,())
        else:
            check(self.lane == 'native-staging','EXPORT_LANE')
            expected = Quarantined(*common,self.scope,digest(self.source),plan.operation_sha256,digest(asdict(plan)))
        check(type(self.receipt) is type(expected) and self.receipt == expected
              and ds._receipt_bytes(expected) == self.record == ds._receipt_bytes(self.receipt),'EXPORT_RECEIPT')
        return dict(schema='aioa.live44.e4.private-capture.v2',lane=self.lane,operation=plan.operation_sha256,
                    binding=self.binding,scope=self.scope,source=digest(self.source),method='GET',redirects=0,
                    plan=digest(asdict(plan)),status=200,headers=digest(self.headers),body_wire_bytes=self.wire_bytes,
                    mime=plan.mime,content_sha256=plan.sha256,receipt_sha256=sha256(self.record).hexdigest(),
                    automatic_retry=False,authority='NONE',may_release=False,live_verified=False)

    def public(self):
        return dict(state='MEASURED_HELD',**self.verify())


def after_stop(frozen, *, expected, stop_readback):
    """No new open, callback or check on a stopped live channel. A caller must independently verify the witness."""
    check(type(frozen) is FrozenExport and _seal(expected) and _seal(stop_readback)
          and stop_readback != expected,'SEALED_EXPORT')
    result = frozen.verify()
    check(digest(result) == expected, 'EXPORT_CHANGED')
    return dict(state='INDEPENDENT_REVIEW_REQUIRED',capture_sha256=expected,stop_sha256=stop_readback,
                authority='NONE',may_release=False,live_verified=False,lane=result['lane'])


class Capture:
    """One existing grant, one lane, one slot. Does not construct a transport or repeat an attempt."""
    def __init__(self, *, lane, plan, scope, operation, binding, guard, stop):
        check(type(scope) is PublicHttpsScope and len(scope.urls) == 1 and _seal(scope.owner_session)
              and scope.grant == operation and monotonic() < scope.expires <= monotonic()+60
              and type(lane) is str and lane in ('broker','native-staging')
              and _seal(binding) and binding != scope.digest and callable(guard),'CAPTURE_SCOPE')
        _target(plan,scope.urls[0],operation)
        self.lane,self.plan,self.scope,self.operation = lane,plan,scope,operation
        self.binding,self.stop,self.guard = binding,stop,guard
        self._lock,self._used,self._export = Lock(),False,None
        self.fence = None
        self._aborted = self._acknowledged = self._closed = False
        self._identity = self._pin()
        self.current()

    def _pin(self):
        return (self.lane,digest(asdict(self.plan)),self.scope.digest,self.operation,self.binding,
                id(self.guard),id(self.stop))

    def abort(self):
        """Keep the original sink evidence. Permanently exclude the pending export."""
        with self._lock:
            self._aborted = True
            self._export = None

    def current(self):
        try:
            check(not self._aborted and self._pin() == self._identity and monotonic() < self.scope.expires
                  and not self.stop.is_set() and self.guard() is True and not self.stop.is_set()
                  and monotonic() < self.scope.expires and not self._aborted
                  and self._pin() == self._identity,'STOP_OR_DRIFT')
            return True
        except BaseException:
            self.abort()
            raise

    def acknowledge(self, receipt):
        """Called only at the successful, journaled chat response, under the turn fence."""
        view = self.held(receipt)
        with self._lock:
            check(self.fence is not None and not self._aborted and not self._acknowledged and not self._closed
                  and type(self._export) is FrozenExport and self._export.receipt == receipt,'UNSETTLED')
            self._acknowledged = True
        return view

    def finish_turn(self):
        with self._lock:
            if not self._acknowledged or self._closed or self.stop.is_set():
                self._aborted = True
                self._export = None
            self._closed = True

    def _claim(self, lane):
        with self._lock:
            check(not self._used and self.lane == lane, 'NO_RETRY')
            self._used = True
        self.current()

    def _retain(self, receipt, record, payload, headers, status, measured):
        self.current()
        frozen = FrozenExport(self.plan,self.lane,self.operation,self.scope.urls[0],self.scope.digest,
                              self.binding,headers,status,measured,receipt,record,payload)
        frozen.verify()
        with self._lock:
            check(self._used and not self._aborted and not self._closed and self._export is None,'NO_RETRY')
            self._export = frozen
        self.current()

    def export(self):
        """For the custodian only. Consume this reference once, before STOP."""
        self.current()
        with self._lock:
            check(not self._aborted and (self.fence is None or self._closed and self._acknowledged),'UNSETTLED')
            result,self._export = self._export,None
        check(type(result) is FrozenExport,'NOT_RETAINED')
        result.verify()
        self.current()
        return result

    def held(self, receipt):
        self.current()
        with self._lock:
            check(type(self._export) is FrozenExport and self._export.receipt == receipt,'RECEIPT')
            return self._export.public()

    def ports(self, session, operation, url, name, ports):
        """Bind WebAgentTurn._retain_download to its actual session budget and existing sink."""
        self._claim('broker')
        check(self.scope.owner_session == session and self.operation == operation
              and self.plan.name == name and self.scope.urls == (url,),'ATTEMPT_DRIFT')
        self.scope.admit_request('GET',url,allowed=self.current)
        sink,budget = ports()
        check(type(sink) is ds.DownloadSink and type(budget) is DownloadWireBudget
              and sink.max_bytes >= self.plan.size,'PORTS')
        sink.preflight(name)
        self.current()
        return sink, _BoundBudget(self,sink,budget)

    def native(self, quarantine, stage_name, *, status, headers, method, source, filename, redirects,
               body_wire_bytes, protected):
        """Use only the already pinned native quarantine. No browser path or download permission is created."""
        self._claim('native-staging')
        check(type(quarantine) is NativeQuarantine and quarantine.plan == self.plan
              and quarantine.scope is self.scope and quarantine.stop is self.stop
              and uint(body_wire_bytes,self.plan.size,self.plan.size),'CAPTURE_SCOPE')
        _headers(self.plan,status,headers)
        first = quarantine.capture(stage_name,method=method,source=source,filename=filename,mime=self.plan.mime,
            redirects=redirects,body_wire_bytes=body_wire_bytes,operation_sha256=self.plan.operation_sha256,
            guard=self.current,protected=protected)
        destination = quarantine.quarantine
        paths = (destination/self.plan.name, destination/('.'+self.plan.name+'.receipt.json'))
        chunks = []
        for path,limit in zip(paths,(self.plan.size,16384),strict=True):
            self.current()
            with read_file(path) as (src, parent):
                before = _stamp(path,src.fileno(),parent,quarantine.out_id)
                data = src.read(limit+1)
                check(len(data) <= limit and before == _stamp(path,src.fileno(),parent,quarantine.out_id),
                      'NATIVE_DRIFT')
                chunks.append(data)
        self.current()
        check(first == quarantine.readback(self.current),'NATIVE_DRIFT')
        self._retain(quarantine.expected,chunks[1],chunks[0],headers,status,body_wire_bytes)
        return first


class _BoundBudget:
    """Narrow a session reservation in place. The normal session quota is still debited."""
    def __init__(self, owner, sink, budget):
        self.owner,self.sink,self.budget = owner,sink,budget
        self.deadline = min(owner.scope.expires,budget.deadline)
        self.lock,self.used = Lock(),False

    def admit(self, operation, method, url):
        check(operation == self.owner.operation and self.used and self.owner.current(),'SCOPE')
        self.owner.scope.admit_request(method,url,allowed=self.owner.current)

    @contextmanager
    def reserve(self, allowed):
        with self.lock:
            check(not self.used, 'NO_RETRY')
            self.used = True
        owner,plan = self.owner,self.owner.plan
        def current():
            return owner.current() and allowed() is True and owner.current()

        with self.budget.reserve(current) as dispatch:
            called,staged = False,None
            def capture(sink, name, *, status, headers, read, broker_receipt):
                nonlocal called,staged
                check(not called and current() and sink is self.sink and name == plan.name,'NO_RETRY')
                called = True
                _headers(plan,status,headers)
                fields(broker_receipt,('operation_id','requested_url','source_url','redirects','content_type','protected'))
                url = owner.scope.urls[0]
                check(broker_receipt['operation_id'] == owner.operation and broker_receipt['requested_url']
                      == broker_receipt['source_url'] == url and broker_receipt['redirects'] == ()
                      and broker_receipt['content_type'] == plan.mime,'TRANSFER_MISMATCH')
                amount, checksum = 0, sha256()
                def counted(size, remaining):
                    nonlocal amount
                    check(current() and uint(size,1,plan.size-amount),'BODY_OVERFLOW')
                    block = read(size,min(remaining,max(0,self.deadline-monotonic())))
                    check(type(block) is bytes and 0 < len(block) <= size and current(),'WIRE')
                    amount += len(block)
                    checksum.update(block)
                    if amount == plan.size:
                        # Veto before the staged file or its receipt can be linked.
                        check(checksum.hexdigest() == plan.sha256,'CONTENT')
                    return block

                def protected(value, *, detect_common):
                    return (not current() or amount != plan.size or checksum.hexdigest() != plan.sha256
                            or contains_sensitive_material(value)
                            or broker_receipt['protected'](value,detect_common=detect_common) is not False)
                receipt = dispatch(sink,name,status=status,headers=headers,read=counted,
                                   broker_receipt=dict(broker_receipt,protected=protected))
                try:
                    check(current() and amount == plan.size,'WIRE')
                    payload = sink.read_broker(receipt)
                    # read_broker compares the retained record byte-for-byte, including its inode and mode.
                    staged = (receipt,ds._receipt_bytes(receipt),payload,headers,status,amount)
                    check(current(),'STOPPED')
                    return receipt
                except BaseException:
                    sink.quarantine_broker(receipt)
                    raise
            try:
                yield capture
                # _get must have finished the independent sink readback and closed its transport.
                check(staged is not None and current(),'WIRE')
            except BaseException:
                owner.abort()
                raise
        owner._retain(*staged)
