"""Protected manager adapters. Invoked separately by the provisioned manager, never as a CLI.

Only already assigned links and descriptors are borrowed. No service is spawned, no key is
accepted, no account is selected and no completed probe is dispatched by this module.
"""
from contextlib import closing
from dataclasses import asdict
import json
import os
from pathlib import Path
import time

import cross_uid
import live44_registry as registry
import live44_review as adoption
import native_platform
import release_target as image
from h2_pending import _session
from h2_subject import _idle
from live44_prompt import NativeSeat
from native_dispatch import a, h, linux, readable, ControlLink
from native_receipts import _receive
from role_manager import ManagedRoles, _manager
from runtime.host_authority_platform.wire import (
    canonical_bytes, digest, fields, reject_number, require, uint, unique_object,
)
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _nonzero
from runtime.browser_agent.sparkhat_browser._h2_launch import _component_seal
from runtime.browser_agent.sparkhat_browser import _h2_xfce as xf

_PROBE = ('operator', 'observer')


def _installed():
    require(Path(__file__) == image.IMAGE/'live44_manager.py'
            and os.statvfs(image.IMAGE).f_flag & os.ST_RDONLY, 'LIVE44_MANAGER_IMAGE')
    return registry.installed_current()


def _supervisor():
    _manager()
    _idle()
    return _installed()


def _bounded(stop, deadline):
    require(not stop.is_set() and uint(deadline, time.monotonic_ns()+1), 'LIVE44_MANAGER_STOP')


def _packet(raw):
    require(type(raw) is bytes and 0 < len(raw) <= 16384, 'LIVE44_MANAGER_PACKET')
    item = json.loads(raw.decode('ascii'), object_pairs_hook=unique_object, parse_float=reject_number,
                      parse_constant=reject_number)
    require(type(item) is dict and canonical_bytes(item) == raw, 'LIVE44_MANAGER_ENCODING')
    return item


def _target(record, actor, observer, target, boot):
    require(type(actor) is type(observer) is linux.ProcessPin
            and actor.peer.pid != observer.peer.pid and actor.peer.uid != observer.peer.uid
            and actor.security_label != observer.security_label and actor.boot == observer.boot == boot
            and actor.launch_generation == observer.launch_generation
            and (actor.peer.uid, actor.peer.gid) == (record['operator_uid'], record['operator_gid'])
            and observer.peer.uid == record['observer_uid'] and _nonzero(target)
            and all(p.security_label.endswith(' (enforce)') for p in (actor,observer)),
            'LIVE44_CROSS_ROLE_DRIFT')
    return digest([cross_uid.DOMAIN, target, digest(record), actor.instance_sha256, observer.instance_sha256])


def reconcile_cross(rows, binding):
    """Match both independent endpoint reports. Neither endpoint can authorize H1 or Chromium."""
    fields(rows, _PROBE)
    require(_nonzero(binding), 'LIVE44_CROSS_BINDING')
    for role, row in rows.items():
        fields(row, ('schema','state','role','binding','observation','authorized'))
        require(row['schema'] == cross_uid.DOMAIN and row['role'] == role
                and row['state'] == 'EVIDENCE_PENDING_REVIEW' and row['authorized'] is False
                and row['binding'] == binding and _nonzero(row['observation'])
                and row['observation'] != binding, 'LIVE44_CROSS_ROW')
    require(rows['operator']['observation'] == rows['observer']['observation'], 'LIVE44_CROSS_MISMATCH')
    return dict(schema='aioa.live44.cross-uid.match.v1', binding=binding,
                reports={role:digest(rows[role]) for role in _PROBE}, observation=rows['operator']['observation'],
                state='EVIDENCE_PENDING_REVIEW', authorized=False, automatic_retry=False)


def cross_child(*, parent, link, execution, layout, actor, observer, stop, until):
    """Called in each already confined child. No launch, account transition or browser."""
    _bounded(stop, until)
    require(type(parent) is type(link) is ControlLink and parent.identity != link.identity
            and parent.peer[1:] == (0,0) and parent.peer[0] > 1, 'LIVE44_CROSS_MANAGER')
    live = _installed()
    pending = _receive(parent, 'cross-measure', until, lambda: (_bounded(stop, until), live.check()))
    fields(pending, ('binding','until','registry'))
    require(pending['until'] == until and pending['registry'] == live.stamp
            and _nonzero(pending['binding']), 'LIVE44_CROSS_SESSION')
    record = a._root_json(a._ENROLL)
    binding = _target(record, actor, observer, image.require_target(execution,record), live.boot)
    require(binding == pending['binding'], 'LIVE44_CROSS_SESSION')
    stop_link = a._SessionStop(stop)
    live.check()
    row = cross_uid.measure(link=link,execution=execution,layout=layout,actor=actor,observer=observer,
                            stop=stop_link,until=until)
    _bounded(stop_link,until)
    live.check()
    parent.send('cross-report',row,a._live_deadline(until))
    ack = _receive(parent, 'cross-readback', until, lambda: (_bounded(stop_link,until),live.check()))
    registry.same(ack, dict(binding=binding, report=digest(row)), 'LIVE44_CROSS_ACK')
    parent.send('cross-parked',ack,a._live_deadline(until))
    return row


def cross_once(*, controls, execution, layout, actor, observer, stop, until):
    """The supervisor never receives the four qualification FDs. Its grant is separate from adoption."""
    live = _supervisor()
    stop = a._SessionStop(stop)
    _bounded(stop,until)
    fields(controls,_PROBE)
    require(type(execution) is h._Execution and type(layout) is h._Layout
            and until <= time.monotonic_ns() + 5_000_000_000
            and all(type(ch) is ControlLink for ch in controls.values())
            and controls['operator'].identity != controls['observer'].identity, 'LIVE44_CROSS_CONTEXT')
    record = a._root_json(a._ENROLL)
    keys = a._check_enrollment(record)
    target = image.require_target(execution,record)
    binding = _target(record,actor,observer,target,live.boot)
    require(execution.pid == actor.peer.pid and execution.start_ticks == actor.start_ticks
            and execution.host.boot_id == live.boot and digest(record) == keys.enrollment_sha256,
            'LIVE44_CROSS_OPERATOR')
    handles = []
    for role,pin in zip(_PROBE,(actor,observer),strict=True):
        link = controls[role]
        require(pin.peer == linux.PeerCredentials(*link.peer), 'LIVE44_CROSS_CONTROL')
        link.watch_stop(stop)
        handles.append(linux.pin_process(pin,link.pidfd))

    def guard():
        _bounded(stop,until)
        live.check()
        _idle()
        for handle in handles:
            handle.check()
        _bounded(stop,until)

    def send(kind, values):
        for role in _PROBE:
            guard()
            controls[role].send(kind,values[role],a._live_deadline(until))

    def receive(kind):
        result = {}
        for _ in _PROBE:
            guard()
            name = readable(controls,until,stop)
            require(name not in result, 'LIVE44_CROSS_DUPLICATE')
            _, result[name], _ = controls[name].receive(a._live_deadline(until),kind=kind)
            guard()
        return result

    h._check_layout(layout)
    image.check_ci(layout,execution.release)
    guard()
    send('cross-measure', {r:dict(binding=binding,until=until,registry=live.stamp) for r in _PROBE})
    rows = receive('cross-report')
    result = reconcile_cross(rows,binding)
    parked = {r:dict(binding=binding,report=digest(rows[r])) for r in _PROBE}
    send('cross-readback',parked)
    registry.same(receive('cross-parked'), parked, 'LIVE44_CROSS_PARK')
    image.check_ci(layout,execution.release)
    require(image.require_target(execution,record) == target and execution.component_sha256 ==
            _component_seal(image.IMAGE), 'LIVE44_CROSS_CHANGED')
    guard()
    return dict(result=result, endpoints=rows, process_pins=[digest(asdict(p)) for p in (actor,observer)],
                target=target, boot=live.boot, stop_deadline_ns=until)


def _burn_request(raw, frame, boot):
    question = _packet(raw)
    fields(question, ('request','reservation'))
    request, reservation = question['request'], question['reservation']
    require(request['action'] == xf.ACTION and request['scope'] == xf.SCOPE
            and request['boot'] == boot and request['subject_sha256'] == frame
            and _nonzero(request['challenge_sha256']) and type(reservation) is dict
            and _nonzero(reservation['history_sha256']), 'LIVE44_BURN_DRIFT')
    fields(reservation,('schema','request_sha256','challenge_sha256','reserved_ns','history_sha256','reusable'))
    expected = dict(schema=xf.PREFIX+'spent.v2', request_sha256=digest(request),
                    challenge_sha256=request['challenge_sha256'], boot=boot, reusable=False)
    require(reservation['reusable'] is False and reservation['schema'] == xf.BURN
            and reservation['request_sha256'] == expected['request_sha256']
            and reservation['challenge_sha256'] == request['challenge_sha256']
            and reservation['history_sha256'] == digest(expected)
            and uint(reservation['reserved_ns'],request['opened_ns'],request['deadline_ns']-1),
            'LIVE44_BURN_RECEIPT')
    return question


def _resume(checkpoint, answer):
    """The operator signal asks for a real seat recheck, never an approval."""
    require(type(checkpoint) is tuple and len(checkpoint) == 2 and checkpoint[0] == 'return-to-xfce'
            and _nonzero(checkpoint[1]) and answer is None, 'LIVE44_RESUME_ONLY')


def adopt_local(*, link, peer, operator_pidfd, execution, raw, adoption_expires_ns, stop, deadline,
                native_seat, assessor, assessor_pin):
    """Drive the local v2 ceremony once. Return only the original signed proof, never a new probe."""
    live = _supervisor()
    stop = a._SessionStop(stop)
    _bounded(stop,deadline)
    require(type(native_seat) is NativeSeat and type(peer) is type(assessor_pin) is linux.ProcessPin
            and type(link) is type(assessor) is ControlLink and type(execution) is h._Execution
            and type(native_seat.pam) is type(native_seat.seat) is linux.ProcessPin
            and type(native_seat.link) is ControlLink, 'LIVE44_ADOPTION_CHANNEL')
    require(assessor_pin.peer == linux.PeerCredentials(*assessor.peer) and
            assessor_pin.security_label == 'aioa-h2-collector (enforce)'
            and len({peer.peer.uid, assessor_pin.peer.uid, execution.host.uid, native_seat.pam.peer.uid}) == 4
            and len({peer.peer.pid, assessor_pin.peer.pid, execution.pid,
                     native_seat.pam.peer.pid, native_seat.seat.peer.pid}) == 5
            and len({link.identity, assessor.identity, native_seat.link.identity}) == 3
            and assessor_pin.launch_generation == peer.launch_generation
            and assessor_pin.boot == peer.boot == live.boot, 'LIVE44_ADOPTION_ALIAS')
    held = linux.pin_process(assessor_pin, assessor.pidfd)
    assessor.watch_stop(stop)
    reviewed = adoption.inspect_pair(raw)
    require(reviewed['boot'] == live.boot and reviewed['subject_sha256'] ==
            digest(xf.subject(execution.release,execution.component_sha256)), 'LIVE44_ADOPTION_RELEASE')

    def guard():
        _bounded(stop, deadline)
        live.check()
        held.check()
        assessor._check(a._live_deadline(deadline))

    guard()
    flow = adoption.manager_adoption(link=link,peer=peer,operator_pidfd=operator_pidfd,execution=execution,
                                     raw=raw,adoption_expires_ns=adoption_expires_ns,stop=stop,
                                     deadline=deadline,native_seat=native_seat)
    with closing(flow):
        ready = next(flow)
        _resume(ready,None)
        answer = yield ready
        _resume(ready,answer)
        guard()
        _session(execution,operator_pidfd)
        guard()
        # The next step irreversibly spends the reservation. There is deliberately no retry.
        step, material = flow.send(None)
        require(step == 'assessor-reservation', 'LIVE44_ADOPTION_ORDER')
        burn = _burn_request(material,reviewed['subject_sha256'],live.boot)
        request = burn['request']
        until = min(deadline, request['deadline_ns'])
        require(request['reviews_sha256'] == reviewed['reviews_sha256']
                and request['session_sha256'] == execution.session_sha256, 'LIVE44_ADOPTION_SESSION')
        guard()
        assessor.send('h-one-reservation', burn, a._live_deadline(until))
        signed = _receive(assessor, 'h-one-burn', until, guard)
        fields(signed, ('body','signature'))
        registry.same(signed['body'],burn['reservation'],'LIVE44_BURN_CHANGED')
        # manager_adoption performs the native signature, history, Polkit and PAM checks.
        try:
            flow.send(canonical_bytes(signed))
        except StopIteration as finished:
            proof = _packet(finished.value)
            require(proof['kind'] == xf.KIND and digest(proof['request']) == digest(request)
                    and digest(proof['reservation']) == digest(signed)
                    and digest(proof['reviews']) == reviewed['reviews_sha256'], 'LIVE44_ADOPTION_RESULT')
            guard()
            return finished.value
        raise RuntimeError('LIVE44_UNSOLICITED_SIGNING_STEP')


def h2_local(*, manager, offer, warrant, history):
    """One local officer review and a fresh XFCE readback before the existing guarded H2 dispatch."""
    require(type(manager) is ManagedRoles and not manager.spent and type(offer) is a._Offer
            and type(history) is h._AdoptedH1 and type(history.transfer) is h._H1Transfer,
            'LIVE44_H2_PRIVATE_MANAGER')
    try:
        live = _supervisor()
        _bounded(manager.stop, manager.deadline)
        ex = manager.execution
        require(history.transfer.target == ex.release and
                (offer.head,offer.tree) == (ex.release.head, ex.release.tree)
                and live.boot == offer.boot == ex.host.boot_id
                and offer.h1_adoption_sha256 == h._binding_hash(history)
                and offer.execution_sha256 == h._binding_hash(ex)
                and offer.layout_sha256 == h._binding_hash(manager.layout), 'LIVE44_H2_SCOPE')
        image.check_ci(manager.layout,ex.release)
        live.check()
        native_platform.review_before_xfce(manager,offer=offer,warrant=warrant,history=history)
        ready = ('return-to-xfce',offer.digest())
        answer = yield ready
        _resume(ready,answer)
        live.check()
        _bounded(manager.stop,offer.expires_ns)
        _session(ex,manager.operator)
        live.check()
        _bounded(manager.stop,offer.expires_ns)
        require(manager.execution is ex and manager.pins.supervisor_pid == os.getpid()
                and manager._local_review_started is True and not manager.spent, 'LIVE44_H2_REPLAY')
        return manager.dispatch(offer=offer,warrant=warrant,history=history)
    finally:
        if not manager.spent:
            manager.close()
