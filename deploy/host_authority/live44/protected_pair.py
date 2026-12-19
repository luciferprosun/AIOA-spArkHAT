"""Observer-side adapter for a protected pre-worker handoff. No installation or release.

Only the supervisor can provision the groups, the pre-existing trace and capture
and the assigned role channel. This adapter cannot request these privileges.
"""
from contextlib import ExitStack
from dataclasses import asdict
from hashlib import sha256
import os
from pathlib import Path
import re
import socket
import struct
import time

from runtime.browser_agent.sparkhat_browser import _h2_authority as a
from runtime.browser_agent.sparkhat_browser import _h2_host as h
from runtime.browser_agent.sparkhat_browser import _h2_launch as launch
from runtime.browser_agent.sparkhat_browser._h2_broker import _Grant
from runtime.browser_agent.sparkhat_browser._h2_kernel import (
    _Group, _KernelWitness, _ReceiverPackets, _TraceTree, _CGROUPS, _SO_COOKIE, _SO_NETNS_COOKIE,
)
from runtime.browser_agent.sparkhat_browser._h2_observation import _ObserverEndpoint
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _verify_claim
from runtime.host_authority_platform.launch_channel import ControlLink
from runtime.host_authority_platform.wire import require, digest, uint
from runtime.browser_agent.sparkhat_browser._h2_barrier import _distinct, pin_pair, receive_pair

from release_target import require_target


def _measured_site(path,owner):
    """Match the operator's P1 manifest without importing code or guessing the witness home."""
    import stat
    from email.parser import BytesHeaderParser
    from runtime.browser_agent.sparkhat_browser import p1_launch as p1
    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK
    records=[]
    versions={}
    total=0

    def stamp(info):
        return (info.st_dev,info.st_ino,info.st_uid,info.st_mode,info.st_nlink,
                info.st_size,info.st_mtime_ns,info.st_ctime_ns)

    def visit(directory,prefix,depth):
        nonlocal total
        require(depth<=64,"WITNESS_SITE_DEPTH")
        before=os.fstat(directory)
        require(before.st_uid==owner and not before.st_mode & 0o022
                and (depth or stat.S_IMODE(before.st_mode)==0o700),"WITNESS_SITE_OWNER")
        names=sorted(os.listdir(directory))
        require(len(names)+len(records)<=p1.PRIVATE_SITE_MAX_ENTRIES,"WITNESS_SITE_ENTRIES")
        for name in names:
            relative=prefix+name
            info=os.stat(name,dir_fd=directory,follow_symlinks=False)
            is_dir=stat.S_ISDIR(info.st_mode)
            require(len(records)<p1.PRIVATE_SITE_MAX_ENTRIES and info.st_uid==owner
                    and not info.st_mode & 0o022 and (is_dir or stat.S_ISREG(info.st_mode)
                    and info.st_nlink==1 and not name.endswith(".pth")),"WITNESS_SITE_UNSAFE")
            fd=os.open(name,flags|(os.O_DIRECTORY if is_dir else 0),dir_fd=directory)
            try:
                require(stamp(info)==stamp(os.fstat(fd)),"WITNESS_SITE_RACE")
                if is_dir:
                    records.append((relative,"directory"))
                    visit(fd,relative+"/",depth+1)
                else:
                    total+=info.st_size
                    require(total<=p1.PRIVATE_SITE_MAX_BYTES,"WITNESS_SITE_SIZE")
                    measure=sha256()
                    meta=bool(re.fullmatch(r"[^/]+\.dist-info/METADATA",relative))
                    content=bytearray()
                    left=info.st_size
                    while left:
                        chunk=os.read(fd,min(left,131072))
                        require(chunk,"WITNESS_SITE_TRUNCATED")
                        measure.update(chunk)
                        if meta:
                            require(len(content)+len(chunk)<=1048576,"WITNESS_SITE_METADATA")
                            content.extend(chunk)
                        left-=len(chunk)
                    require(not os.read(fd,1),"WITNESS_SITE_GROWTH")
                    records.append((relative,stat.S_IMODE(info.st_mode),measure.hexdigest()))
                    if meta:
                        headers=BytesHeaderParser().parsebytes(bytes(content))
                        package=headers["Name"].lower().replace("_","-")
                        require(package not in versions and len(headers.get_all("Version"))==1
                                and len(headers.get_all("Name"))==1,"WITNESS_SITE_METADATA")
                        versions[package]=headers["Version"]
                require(stamp(info)==stamp(os.fstat(fd))==stamp(os.stat(name,dir_fd=directory,
                        follow_symlinks=False)),"WITNESS_SITE_RACE")
            finally:
                os.close(fd)
        require(stamp(before)==stamp(os.fstat(directory)) and names==sorted(os.listdir(directory)),
                "WITNESS_SITE_RACE")

    require(path.is_absolute() and path.resolve(strict=True)==path,"WITNESS_SITE_PATH")
    root=os.open("/",flags|os.O_DIRECTORY)
    try:
        for part in path.parts[1:]:
            old=root
            root=os.open(part,flags|os.O_DIRECTORY,dir_fd=old)
            os.close(old)
        visit(root,"",0)
        require(versions==p1.PRIVATE_PACKAGE_VERSIONS and stamp(path.lstat())==stamp(os.fstat(root))
                and path.resolve(strict=True)==path,"WITNESS_SITE_VERSIONS")
    finally:
        os.close(root)
    return p1.canonical_sha256(sorted(records))


def _witness_site(readback,enrollment):
    import pwd
    import sys
    from runtime.browser_agent.sparkhat_browser import p1_launch as p1
    owner=enrollment["operator_uid"]
    require(os.getresuid()==(enrollment["observer_uid"],)*3 and owner!=os.getuid()
            and owner==readback.execution.host.uid and sys.version_info[:2]==(3,12)
            and Path(sys.executable).resolve()==Path("/usr/bin/python3.12").resolve(),"WITNESS_SITE_ROLE")
    site=Path(pwd.getpwuid(owner).pw_dir)/p1.PRIVATE_SITE
    command=readback.execution.invocation.browser.argv
    require(command.count(p1.PRIVATE_SITE_MOUNT)==1,"WITNESS_SITE_MOUNT")
    index=command.index(p1.PRIVATE_SITE_MOUNT)
    require(index>=2 and command[index-2:index]==("--ro-bind",str(site))
            and _measured_site(site,owner)==readback.layout.private_site_sha256,"WITNESS_SITE_CHANGED")
    return site


def _groups(rows, rights, attempt):
    _distinct(rows)
    require(type(attempt) is str and re.fullmatch("[a-f0-9]{32}",attempt) is not None
            and attempt != "0"*32 and len(rights)==len(set(rights))==4
            and all(uint(fd,3) for fd in rights),"H2_HANDOFF_CHANGED")
    return tuple(_Group(_CGROUPS/("aioa-h2-"+attempt)/row.role,row.leader,rights[2*i+1],
                        f"net:[{row.net}]",f"mnt:[{row.mount}]") for i,row in enumerate(rows))


def _plan(endpoint, grant, rows, capture, enrollment, link):
    require(type(endpoint) is _ObserverEndpoint and endpoint.stage=="ready" and endpoint.witness is None
            and type(link) is ControlLink and link is not endpoint.link and link.peer[1:]==(0,0)
            and link.peer[0]==os.getppid() and link.peer[0]>1 and type(grant) is _Grant,
            "H2_PROTECTED_PARENT_REQUIRED")
    offer=endpoint.offer
    a._observer_ready(endpoint.signer,offer,endpoint.setup)
    keys=a._check_enrollment(enrollment)
    require(keys==endpoint.signer.keys and os.getresuid()==(enrollment["observer_uid"],)*3
            and enrollment["operator_uid"]==endpoint.link.peer[1]
            and enrollment["operator_gid"]==endpoint.link.peer[2],"H2_ENROLLED_PEERS_REQUIRED")
    grant.check()
    auth=grant.authorization
    spec=a._readback(a._root_json(a._LAUNCH)["readback"])
    ex=spec.execution
    require(require_target(ex,enrollment)
            and (offer.head,offer.tree)==(ex.release.head,ex.release.tree)==(auth.source_head,auth.source_tree)
            and auth.source_seal_sha256==ex.component_sha256 and auth.attempt_id==offer.attempt
            and auth.host_context_sha256==offer.execution_sha256 and auth.write_close_mode==offer.write_close_mode
            and auth.expires_ns<=offer.expires_ns,"H2_OFFER_CHANGED")
    _distinct(rows)
    for row in rows:
        require((row.uid,row.gid)==(enrollment["operator_uid"],enrollment["operator_gid"]),"H2_WORKER_ACCOUNT_CHANGED")
    require(type(capture) is socket.socket and capture.family==socket.AF_PACKET,"H2_BOUND_CAPTURE_REQUIRED")
    # The protected supervisor commits to the socket it opened inside the
    # pinned receiver namespace. Cookie and descriptor substitution are denied.
    net_cookie=struct.unpack("=Q",capture.getsockopt(socket.SOL_SOCKET,_SO_NETNS_COOKIE,8))[0]
    sock_cookie=struct.unpack("=Q",capture.getsockopt(socket.SOL_SOCKET,_SO_COOKIE,8))[0]
    require(net_cookie and sock_cookie,"H2_CAPTURE_IDENTITY")
    binding=digest({"schema":"aioa.h2.leader-handoff.v1","offer":offer.digest(),"grant":grant.digest,
                    "observer":endpoint.setup,"leaders":[asdict(r) for r in rows],
                    "receiver_net":rows[0].net,"net_cookie":str(net_cookie),"capture_cookie":str(sock_cookie)})
    return binding,net_cookie


def _blocked_command(command,template,row):
    """Exact future FD plan. Never permit a missing barrier or arbitrary options."""
    h._check_command(command)
    info=h._role_fds(command,"bwrap-info")
    hold=h._role_fds(command,"bwrap-block")
    require(len(info)==1 and hold==(row.hold_fd,) and info[0]>2 and row.hold_fd>2
            and info!=hold and tuple(n for n,_,_ in command.fds if n>2)==(*info,*hold),
            "H2_BARRIER_FD_PLAN")
    argv=command.argv
    require(template[0]=="/usr/bin/bwrap" and argv==(template[0],"--info-fd",str(info[0]),
            "--block-fd",str(row.hold_fd),*template[1:]) and argv.count("--block-fd")==1
            and argv.count("--info-fd")==1 and launch._LAB_ENTRY in argv
            and sha256(b"".join(os.fsencode(v)+b"\0" for v in argv)).hexdigest()==row.argv_sha256,
            "H2_BLOCKED_COMMAND_UNREVIEWED")
    h._file_bytes(Path(argv[0]),command.executable_sha256)


def bind_claim(stack, endpoint, grant, supervisor, claim, warrant, owner):
    """Supply the protected claim before any operator bootstrap request is serviced."""
    require(type(endpoint) is _ObserverEndpoint and type(grant) is _Grant
            and type(supervisor) is ControlLink and supervisor is not endpoint.link
            and supervisor.peer == (os.getppid(), 0, 0) and supervisor.peer[0] > 1,
            "H2_PROTECTED_PARENT_REQUIRED")
    try:
        supervisor._check(a._live_deadline(grant.active_ns))
        ex=a._readback(a._root_json(a._LAUNCH)["readback"]).execution
        require(require_target(ex,a._root_json(a._ENROLL))
                and (grant.authorization.source_head,grant.authorization.source_tree)==(ex.release.head,ex.release.tree)
                and grant.authorization.source_seal_sha256==ex.component_sha256, "H2_OFFER_CHANGED")
        stack.callback(endpoint.boot_stack.close)
        endpoint.bind_claim(grant,claim,warrant,owner)
        supervisor._check(a._live_deadline(grant.active_ns))
    except BaseException:
        grant.cancel()
        endpoint.fail()
        raise


def attach(stack, endpoint, grant, supervisor, rows, capture, claim, warrant, owner, transport_link):
    """Attach measured objects to the existing endpoint before its signed ARM.

    A receipt, local pin or successful return alone never opens either pipe.
    The existing operator must verify the live ARM response before any release.
    """
    with ExitStack() as pending:
        try:
            enrollment=a._root_json(a._ENROLL)
            binding,cookie=_plan(endpoint,grant,rows,capture,enrollment,supervisor)
            offer=endpoint.offer
            _verify_claim(endpoint.signer.verifier,endpoint.signer.keys,offer,warrant,owner,claim,time.monotonic_ns())
            pair,rights=receive_pair(pending,supervisor,rows,binding,a._live_deadline(grant.active_ns))
            groups=_groups(rows,rights,offer.attempt)
            readback=a._readback(a._root_json(a._LAUNCH)["readback"])
            invocation=readback.execution.invocation
            require(h._binding_hash(readback.execution)==offer.execution_sha256
                    and h._binding_hash(readback.layout)==offer.layout_sha256,"H2_INVOCATION_CHANGED")
            site=_witness_site(readback,enrollment)
            root=Path(invocation.cwd)
            for row in rows:
                name="relay.sock" if row.role=="browser" else "receiver.sock"
                template=launch._namespace_argv(row.role,root,readback.layout.ipc_root/name,site)
                _blocked_command(getattr(invocation,row.role),template,row)
            images=("/usr/bin/python3.12",invocation.driver.argv[0],invocation.chromium.argv[0])
            require(all(Path(p).is_absolute() and ".." not in Path(p).parts for p in images),"H2_IMAGE_CHANGED")
            trace=_TraceTree(pending,offer.attempt,groups,images)
            packets=_ReceiverPackets(capture,cookie)
            witness=_KernelWitness(endpoint.signer,trace,packets,grant,endpoint.setup,
                                   transport_link=transport_link,offer=offer)
            require(_plan(endpoint,grant,rows,capture,a._root_json(a._ENROLL),supervisor)==(binding,cookie)
                    and pin_pair(rows,rights)==pair,"H2_HANDOFF_DRIFT")
            endpoint.attach(witness,claim,warrant,owner,rows=rows,rights=rights)
            grant.check()
            stack.enter_context(pending.pop_all())
        except BaseException:
            if type(grant) is _Grant:
                grant.cancel()
            if type(endpoint) is _ObserverEndpoint:
                endpoint.fail()
            raise
