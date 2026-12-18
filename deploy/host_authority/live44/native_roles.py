"""Private role constructors for the enrolled host. No shell, external RPC or live CLI."""
from contextlib import ExitStack
import os

from native_dispatch import (a, linux, require, fields, digest, ControlLink, WitnessDriver,
                             core_once, witness_once, TRANSPORT)
from runtime.host_authority_platform.launch_channel import new_pair
from runtime.host_authority_platform.wire import uint
from runtime.browser_agent.sparkhat_browser._h2_issuer import _RoleSigner, _GuardianH2Issuer
from runtime.browser_agent.sparkhat_browser._h2_observation import _ObserverEndpoint
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _ISSUER, _KERNEL
from h2_pending import _PromptState

# Each edge is a dedicated anonymous seqpacket pair. Direction indicates the first named end.
BASE=(("supervisor","core"),("supervisor","observer"),("supervisor","agent"),
      ("supervisor","platform"),("supervisor","collector"),("agent","seat"),
      ("operator","core"),("operator","observer"),("observer","core"))


def topology(mode):
    from runtime.browser_agent.sparkhat_browser._h2_broker import ENGINE
    require(mode in (ENGINE,TRANSPORT),"ROLE_TRANSPORT_MODE")
    return BASE+((("transport","core"),) if mode==TRANSPORT else ())


def channels(stack,mode):
    """Call before descriptor assignment. Transport is the observer's second edge to Core."""
    require(os.getresuid()==os.getresgid()==(0,0,0),"ROLE_SUPERVISOR_ONLY")
    ends={}
    with ExitStack() as opened:
        for edge in topology(mode):
            left,right=new_pair()
            opened.callback(left.close)
            opened.callback(right.close)
            ends[edge]=(left,right)
        require(len({os.fstat(s.fileno()).st_ino for pair in ends.values() for s in pair})==2*len(ends),
                "ROLE_CHANNEL_ALIAS")
        stack.enter_context(opened.pop_all())
    return ends


def role_link(stack,spec,pin):
    """A fixed inherited role spec, from the protected parent only."""
    fields(spec,("pid","uid","gid","pidfd","socket_fd","device","inode"))
    require(type(pin) is linux.ProcessPin and pin.peer==linux.PeerCredentials(
            spec["pid"],spec["uid"],spec["gid"]) and pin.boot==linux.boot_id(),
            "ROLE_PROCESS_DRIFT")
    handle=linux.pin_process(pin,spec["pidfd"])
    link=a._Link(spec,pin.peer.uid,stack)
    handle.check()
    return link,handle


def _signer(stack,offer,role,fd):
    row=a._root_json(a._ENROLL)
    keys=a._check_enrollment(row)
    require(role in (_ISSUER,_KERNEL) and uint(fd,3) and os.getuid()>0
            and os.getresuid()==(row["core_uid" if role==_ISSUER else "observer_uid"],)*3
            and offer.boot==linux.boot_id() and offer.enrollment_sha256==keys.enrollment_sha256,
            "ROLE_SIGNER_BINDING")
    signer=_RoleSigner(a.SignatureVerifier(row),keys,role,fd)
    stack.callback(signer.close)
    return signer


def run_core(*,governor,ledger,reader,approver,committer,credential,offer,warrant,
             parent,operator,observer,transport,stop):
    """Reuse the existing gate and account. This entry never constructs a second ledger."""
    with ExitStack() as stack:
        signer=_signer(stack,offer,_ISSUER,credential)
        service=_GuardianH2Issuer(governor,ledger,signer)
        prompt=_PromptState(service,reader,offer,warrant)
        core_once(prompt,parent,operator,observer,transport,approver,committer,stop)


def run_witness(*,credential,offer,parent,operator,core,transport,stop):
    with ExitStack() as stack:
        signer=_signer(stack,offer,_KERNEL,credential)
        proof=a._root_json(a._QUALIFICATION)
        require(digest(proof)==offer.qualification_sha256 and type(operator) is ControlLink,
                "ROLE_WITNESS_QUALIFICATION")
        endpoint=_ObserverEndpoint(signer,operator,offer,proof["body"]["evidence"]["observer"])
        stack.callback(endpoint.boot_stack.close)
        driver=WitnessDriver(endpoint,parent,core,transport,stack)
        witness_once(driver,stop)
