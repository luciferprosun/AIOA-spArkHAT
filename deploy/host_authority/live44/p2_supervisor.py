"""P2 exact-operation handoff for the installed supervisor. No signer, RPC, CLI or reusable grant."""
from contextlib import contextmanager, ExitStack
from dataclasses import fields as attributes
import fcntl
import os
import stat
import time

from h2_recovery import _durable, _file, _lease, _read, _require_supported_mount, _snapshot, _write
import live44_custody as custody
import live44_registry as registry
from runtime.browser_agent import public_navigation as nav
from runtime.browser_agent.sparkhat_browser import p2_route as route, c5_tabs
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _nonzero
from runtime.host_authority_platform import linux
from runtime.host_authority_platform.host_state import Publication, _noreplace
from runtime.host_authority_platform.launch_channel import ControlLink
from runtime.host_authority_platform.launch_contract import STATE, RUN, IMAGE
from runtime.host_authority_platform.supervisor import _root_directory, _root_json, _stamp
from runtime.host_authority_platform.wire import canonical_bytes, digest, fields, hex_id, require, uint
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.meta_hackathon.runtime_adapter import current_source
from runtime.mission import spark_tool_contract as spark
from runtime.tools.public_web import origin_page_url

_HISTORY = STATE / 'p2-history'
_NAME = route._RECORD.name
_CONFLICT = ('h2-active.json', 'h2-pending.json', 'h2-launch.json', 'h2-attempt.json')


def _binding(raw, source, pid):
    fields(raw, (f.name for f in attributes(route.EgressBinding)))
    require(type(raw['source']) is list and tuple(raw['source']) == source
            and hex_id(source[0], 40) and source[0] != '0'*40 and _nonzero(source[1])
            and uint(raw['process_id'], 1) and raw['process_id'] == pid
            and _nonzero(*(v for k, v in raw.items() if k not in ('source', 'process_id'))),
            'P2_MEASUREMENT')
    return route.EgressBinding(**{**raw, 'source': source})


def _effect(command, req, material, binding):
    """Reconstruct the operation and its exact preimage without touching a browser or DNS."""
    require(command['service'] == 'browser_document' and command['id'] == req.request_id, 'P2_REQUEST_ID')
    common = ('service', 'id', 'action', 'operation', 'arguments')
    op = command['operation']
    if 'core_read' in command:
        link = command['core_read']
        fields(link, ('outcome', 'task', 'frame', 'review'))
        require(uint(link['outcome'], 1, 2) and _nonzero(link['task'], link['frame'], link['review'])
                and ((link['outcome'] == 1 and op == nav.CHROMIUM_OPERATION
                      and command['navigation'] == 'spark_p2_pair')
                     or (link['outcome'] == 2 and op == spark.CLICK and type(material) is dict
                         and material.get('schema') == 'aioa.live44.p2.link-read.v2')), 'P2_CORE_READ')
        common += ('core_read',)
    if op == spark.CLICK:
        fields(command, (*common, 'scope'))
        require(command['action'] == 'approve' and command['scope'] == dict(method='GET', url=req.url)
                and type(command['arguments']) is dict, 'P2_CLICK_SCOPE')
        call = spark.SparkToolCall(op, tuple(command['arguments'].items()))
        require(call.valid(), 'P2_CLICK_CALL')
        parent = command['arguments']['observation_sha256']
        base = ('request', 'call', 'document', 'dns_sha256', 'parent', 'mission', 'tab', 'generation')
        require(type(material) is dict, 'P2_LINK_SOURCE')
        if 'schema' in material:
            fields(material, (*base, 'schema', 'target_tab', 'source_snapshot', 'reads', 'redirects', 'retries'))
            require(material['schema'] == 'aioa.live44.p2.link-read.v2' and material['target_tab'] == req.request_id
                    and material['source_snapshot'] == parent and uint(material['reads'], 1, 1)
                    and uint(material['redirects'], 0, 0) and uint(material['retries'], 0, 0), 'P2_CLICK_PAIR')
        else:
            fields(material, base)
        require(material['request'] == req.digest and hex_id(material['tab'], 32) and material['tab'] != '0'*32
                and material['tab'] == material['mission'] != req.request_id and uint(material['generation'], 1, 1)
                and _nonzero(material['document'], material['parent'], material['dns_sha256'], parent)
                and canonical_bytes(material['call']) == canonical_bytes(call.evidence()), 'P2_CLICK_BINDING')
        return op, parent, canonical_sha256(material)
    require(command['arguments'] == {'origin': req.origin, 'url': req.url}, 'P2_TARGET')
    if op == nav.CHROMIUM_OPERATION:
        fields(command, (*common, 'navigation'))
        require(command['action'] == 'read' and command['navigation'] in ('spark_p2', 'spark_p2_pair')
                and material is None, 'P2_READ_SCOPE')
        return spark.READ, None, req.digest
    if 'retained' in command:
        link = command['retained']
        from runtime.browser_agent.sparkhat_browser.c5_return import check_commitments
        require(op == route.PAIR, 'P2_RETAINED_TASK')
        check_commitments(link,command['binding']['task'])
        common += ('retained',)
    fields(command, (*common, 'binding'))
    require(command['action'] == 'approve' and op == route.PAIR, 'P2_PAIR_SCOPE')
    fields(material, ('rows', 'receipts'))
    rows, proofs, pins = material['rows'], material['receipts'], command['binding']
    fields(pins, c5_tabs.BIND)
    require(type(rows) is list and type(proofs) is list and len(rows) == len(proofs) == 2, 'P2_PAIR_PROOFS')
    for row, proof in zip(rows, proofs, strict=True):
        fields(row, ('url', 'mime', 'digest', 'binding'))
        origin_page_url(row['url'], req.origin)
        require(type(proof) is list and len(proof) == 2 and row['mime'] == 'text/html'
                and _nonzero(row['digest'], row['binding'], *proof), 'P2_PAIR_ROW')
    require(rows[0]['url'] != rows[1]['url'] == req.url and len({*proofs[0], *proofs[1]}) == 4
            and _nonzero(*pins.values()) and pins['plan'] == digest(proofs)
            and pins['core'] == canonical_sha256(binding) and pins['release'] == digest(binding.source),
            'P2_PAIR_BINDING')
    return op, proofs[1][1], digest([req.digest, pins, rows, proofs])


def project(packet, record, source, stamp, boot, pid, ticks, now):
    """Each service must reproduce the subject with its own local public anchors and process pin."""
    fields(packet, ('request', 'egress', 'command', 'subject', 'material'))
    request, command, claimed = packet['request'], packet['command'], packet['subject']
    fields(request, ('owner_session_sha256', 'request_id', 'origin', 'url'))
    require(type(command) is dict and type(claimed) is dict and request['request_id'] != '0'*32
            and uint(claimed['issued_ns'], 1, now)
            and uint(claimed['expires_ns'], now+1, claimed['issued_ns'] + route._WINDOW), 'P2_EXPIRED')
    binding = _binding(packet['egress'], source, pid)
    req = nav.NavigationRequest(**request)
    require(hex_id(req.request_id, 32) and req.owner_session_sha256 == binding.owner_session, 'P2_SESSION_CHANGED')
    origin_page_url(req.url, req.origin)
    op, parent, effect = _effect(command, req, packet['material'], binding)
    expected = route.projected(req, binding, op, parent, effect, record, claimed,
                               digest(command), boot, pid, ticks, stamp)
    registry.same(expected, claimed, 'P2_SUBJECT_CHANGED')
    return expected


def role_question(role, packet, prior, *, anchors, live, source, core):
    """Return a presentation, never a signature. In particular P1, H1 and H2 do not grant P2."""
    require(role in route._ROLES and type(prior) is list and len(prior) == route._ROLES.index(role)
            and type(live) is registry.Current and type(core) is linux.ProcessPin, 'P2_ROLE_ORDER')
    record = anchors[0]
    keys = route.authority._check_enrollment(record)
    require(core.peer.uid == record['core_uid'] and core.boot == live.boot, 'P2_WRONG_CORE')
    live.check(digest(packet))
    subject = project(packet, record, source, live.stamp, core.boot, core.peer.pid,
                      core.start_ticks, time.monotonic_ns())
    for item in prior:
        live.check(digest(item))
    body = route.review_prefix(route.SignatureVerifier(record), keys, record, subject, tuple(prior))
    live.check(digest(body))
    return body


def _reserve(history, packet):
    """A crash is ambiguous. A reservation is permanent even on refusal or loss of the peer."""
    req = packet['request']['request_id']
    require(hex_id(req, 32) and req != '0'*32, 'P2_REQUEST_ID')
    name = req + '.json'
    row = dict(schema='aioa.live44.p2.reservation.v1', packet_sha256=digest(packet),
               request_sha256=packet['subject']['request_sha256'], reusable=False)
    stamp = _durable(history, name, row)

    def verify():
        value, info = _read(history, name, 0o400, 0)
        require(_stamp(info) == stamp and canonical_bytes(value) == canonical_bytes(row), 'P2_HISTORY_CHANGED')

    verify()
    return verify


@contextmanager
def _publication(pub, record, guard):
    """Fixed name only. The caller has already checked the complete approval chain."""
    require(type(pub) is Publication and not pub.revoked and len(canonical_bytes(record)) <= 16384,
            'P2_PUBLICATION')
    directory = pub.directory
    temp = '.p2-' + digest(record)
    guard()
    fd = _file(directory, temp)
    name = temp
    try:
        _lease(fd, fcntl.F_WRLCK)
        _write(fd, record, 0o444)
        guard()
        _noreplace(directory, temp, _NAME)
        name = _NAME
        os.fsync(directory)
        stamp = _stamp(os.fstat(fd))

        def current():
            guard()
            row, info = _snapshot(directory, name, fd, 0o444, 0)
            require(_stamp(info) == stamp and digest(row) == digest(record)
                    and digest(_root_json(route._RECORD, 16384)) == digest(record), 'P2_PUBLICATION_CHANGED')

        current()
        yield current
        current()
    finally:
        try:
            # No path-based recursive cleanup. Do not remove any other supervisor's publication.
            actual = os.stat(name, dir_fd=directory, follow_symlinks=False)
            require(os.path.samestat(actual, os.fstat(fd)) and actual.st_nlink == 1
                    and (name == temp or ('stamp' in locals() and _stamp(actual) == stamp)), 'P2_CLEANUP_DRIFT')
            os.unlink(name, dir_fd=directory)
            os.fsync(directory)
        finally:
            os.close(fd)


def _peers(links, pins, anchors):
    names = ('core', *route._ROLES)
    fields(links, names)
    fields(pins, names)
    record, _, profile, _ = anchors
    core = pins['core']
    owner = profile['accounts']['owner_platform']
    handles = []
    for name in names:
        link, pin = links[name], pins[name]
        require(type(link) is ControlLink and link._stop is not None and type(pin) is linux.ProcessPin
                and pin.boot == linux.boot_id() and pin.launch_generation == core.launch_generation
                and link.peer == (pin.peer.pid, pin.peer.uid, pin.peer.gid), 'P2_ROLE_PROCESS')
        handles.append(linux.pin_process(pin, link.pidfd))
    require(len({p.peer.pid for p in pins.values()}) == len(names)
            and len({l.identity for l in links.values()}) == len(names)
            and len({pins[r].peer.uid for r in route._ROLES}) == len(route._ROLES)
            and (pins['owner_platform'].peer.uid, pins['owner_platform'].peer.gid) ==
                (owner['service_uid'], owner['service_gid'])
            and core.peer.uid == record['core_uid'] == pins['guardian_issuer'].peer.uid
            and pins['assessor'].peer.uid not in (record['operator_uid'], record['observer_uid']),
            'P2_ROLE_ALIAS')
    return handles


def _exchange(*, pub, history, links, pins, anchors, live, source, limit, focus=None, prior_steps=None):
    core = pins['core']
    handles = _peers(links, pins, anchors)
    record = anchors[0]
    keys = route.authority._check_enrollment(record)
    verifier = route.SignatureVerifier(record)
    observed = []
    until = limit
    reserved = None

    def current():
        pub.check()
        live.check()
        require(linux.boottime_ns() < until, 'P2_DEADLINE')
        for conflict in _CONFLICT:
            route._absent(RUN / conflict)
        for obj in handles:
            obj.check()
        for link in links.values():
            link._check(until)
        for sha in observed:
            require(sha not in live.body['revoked']['decisions'], 'P2_REVOKED')
        if reserved is not None:
            reserved()

    route._absent(route._RECORD)
    packet = route.wait_private(links['core'], until, 'p-two-review', current)
    expected = project(packet, record, source, live.stamp, core.boot, core.peer.pid,
                       core.start_ticks, time.monotonic_ns())
    if prior_steps is not None:
        _continue_program(prior_steps, packet, core.instance_sha256)
    retained = 'retained' in packet['command']
    require((type(focus) is ControlLink and focus._stop is not None and focus.peer == links['core'].peer
             and all(focus.identity != other.identity for other in links.values())) if retained else focus is None,
            'C5_PRIVATE_CHANNEL')
    until = min(limit, linux.boottime_ns() + expected['expires_ns'] - time.monotonic_ns())
    observed.extend((digest(packet), digest(expected)))
    current()
    reserved = _reserve(history, packet)
    prior = []
    for role in route._ROLES:
        current()
        body = role_question(role, packet, prior, anchors=anchors, live=live, source=source, core=core)
        observed.append(digest(body))
        link = links[role]
        # Fixed typed channels. Splitting the public preimage and prior chain bounds both frames.
        link.send('p-two-inspect', packet, until)
        link.send('p-two-prefix', dict(role=role, prior=prior, body_sha256=digest(body)), until)
        answer = route.wait_private(link, until, 'p-two-envelope', current)
        fields(answer, ('body_sha256', 'envelope'))
        require(answer['body_sha256'] == digest(body), 'P2_DECISION_CHANGED')
        prior.append(answer['envelope'])
        route.review_prefix(verifier, keys, record, expected, tuple(prior))
        observed.append(digest(answer['envelope']))
    approval = dict(issued_ns=expected['issued_ns'], expires_ns=expected['expires_ns'],
                    **dict(zip(route._ROLES, prior, strict=True)))
    route._verify(verifier, keys, record, approval, expected)
    ready = dict(packet_sha256=digest(packet), record_sha256=digest(approval))
    observed.append(digest(approval))
    with _publication(pub, approval, current) as verify:
        links['core'].send('p-two-issued', ready, until)
        if retained:
            from live44_observation import supervise
            supervise(link=focus, p2=packet, approval=approval, links=links, pins=pins,
                      enrollment=record, keys=keys, verifier=verifier, deadline=until, verify=verify,
                      observed=observed)
        reply = route.wait_private(links['core'], until, 'p-two-release', verify)
        registry.same(reply, ready, 'P2_RECONCILE_REQUIRED')
    current()
    route._absent(route._RECORD)
    links['core'].send('p-two-released', ready, until)
    if prior_steps is not None:
        prior_steps.append(packet)
    # This proves only retirement. The Core's claim journal is the source of the effect outcome.
    return dict(**ready, state='RETIRED', effect_verified=False, automatic_retry=False)


def _continue_program(prior, packet, core_process):
    """Compare projected, already validated packets. A prefix never authorizes its successor."""
    command, req = packet['command'], packet['request']
    op = packet['subject']['operation']
    read = command.get('core_read')
    require(len(prior) < 3 and op == (spark.READ, spark.CLICK, route.PAIR)[len(prior)]
            and req['request_id'] not in {p['request']['request_id'] for p in prior}, 'P2_PROGRAM_ORDER')
    if not prior:
        require(read is not None and read['outcome'] == 1, 'P2_PROGRAM_FIRST')
        return
    first = prior[0]
    start = first['command']['core_read']
    require(first['egress'] == packet['egress'] and first['request']['origin'] == req['origin']
            and first['request']['owner_session_sha256'] == req['owner_session_sha256']
            and first['request']['url'] != req['url'], 'P2_PROGRAM_SCOPE')
    if len(prior) == 1:
        require(read is not None and read['outcome'] == 2 and read['review'] != start['review']
                and (read['task'], read['frame']) == (start['task'], start['frame'])
                and packet['material']['tab'] == first['request']['request_id'], 'P2_PROGRAM_LINK')
        return
    second = prior[1]
    result = command.get('retained')
    require(result is not None and result['task'] == start['task'] and result['frame'] == start['frame']
            and command['binding']['process'] == core_process and req['url'] == second['request']['url']
            and [r['url'] for r in packet['material']['rows']] == [p['request']['url'] for p in prior]
            and [r['tab'] for r in result['records']] == [p['request']['request_id'] for p in prior]
            and result['records'][0]['dom'] == second['material']['document']
            and packet['material']['receipts'][0][1] == second['material']['source_snapshot'],
            'P2_PROGRAM_RENDER')


def supervise_program(*, pub, stages, pins, deadline, focus):
    """Three synchronous exchanges in one exclusive scope. Never reissue a lost decision."""
    from pathlib import Path
    require(os.getresuid() == os.getresgid() == (0, 0, 0) and Path(__file__) == IMAGE / 'p2_supervisor.py'
            and type(pub) is Publication and uint(deadline, linux.boottime_ns()+1), 'P2_INSTALLED_SUPERVISOR')
    pub.check()
    require(type(stages) is tuple and len(stages) == 3 and type(focus) is ControlLink
            and focus._stop is not None, 'P2_PROGRAM_CHANNELS')
    anchors, _ = custody.installed()
    live = registry.installed_current(anchors)
    source = current_source()
    require(source[0] == live.body['binding']['release']['head'], 'P2_WRONG_RELEASE')
    for links in stages:
        _peers(links, pins, anchors)
    require(focus.peer == stages[0]['core'].peer
            and len({focus.identity, *(s['core'].identity for s in stages)}) == 4, 'C5_PRIVATE_CHANNEL')
    with ExitStack() as stack:
        history = _root_directory(_HISTORY)
        stack.callback(os.close, history)
        _require_supported_mount(history)
        require(stat.S_IMODE(os.fstat(history).st_mode) == 0o700, 'P2_HISTORY_PERMISSIONS')
        prior, retired = [], []
        for index, links in enumerate(stages):
            receipt = _exchange(pub=pub, history=history, links=links, pins=pins, anchors=anchors, live=live,
                                source=source, limit=deadline, focus=focus if index == 2 else None, prior_steps=prior)
            require(len(prior) == index+1 and receipt['state'] == 'RETIRED'
                    and receipt['packet_sha256'] == digest(prior[-1]), 'P2_RECONCILE_REQUIRED')
            retired.append(receipt)
        return dict(state='RETIRED', effect_verified=False, automatic_retry=False, exchanges=retired)


def supervise_once(*, pub, links, pins, deadline, focus=None):
    """Only for the existing protected supervisor, in its exclusive publication scope."""
    from pathlib import Path
    require(os.getresuid() == os.getresgid() == (0, 0, 0) and Path(__file__) == IMAGE / 'p2_supervisor.py'
            and type(pub) is Publication and uint(deadline, linux.boottime_ns()+1), 'P2_INSTALLED_SUPERVISOR')
    pub.check()
    anchors, _ = custody.installed()
    live = registry.installed_current(anchors)
    source = current_source()
    require(source[0] == live.body['binding']['release']['head'], 'P2_WRONG_RELEASE')
    with ExitStack() as stack:
        history = _root_directory(_HISTORY)
        stack.callback(os.close, history)
        _require_supported_mount(history)
        require(stat.S_IMODE(os.fstat(history).st_mode) == 0o700, 'P2_HISTORY_PERMISSIONS')
        return _exchange(pub=pub, history=history, links=links, pins=pins, anchors=anchors,
                         live=live, source=source, limit=deadline, focus=focus)


def receive_question(*, link, role, core, deadline):
    """The protected service re-projects the question before any separate human or Guardian decision."""
    from pathlib import Path
    require(Path(__file__) == IMAGE / 'p2_supervisor.py' and type(link) is ControlLink
            and link.peer[1:] == (0, 0) and link._stop is not None and role in route._ROLES
            and type(core) is linux.ProcessPin and uint(deadline, linux.boottime_ns()+1), 'P2_ROLE_LINK')
    anchors, _ = custody.installed()
    live = registry.installed_current(anchors)
    packet = route.wait_private(link, deadline, 'p-two-inspect', live.check)
    prefix = route.wait_private(link, deadline, 'p-two-prefix', live.check)
    fields(prefix, ('role', 'prior', 'body_sha256'))
    require(prefix['role'] == role, 'P2_WRONG_ROLE')
    body = role_question(role, packet, prefix['prior'], anchors=anchors, live=live, source=current_source(), core=core)
    require(digest(body) == prefix['body_sha256'], 'P2_ROLE_DRIFT')
    return packet, body


class CoreWatch:
    """An additional veto in the installed READ process. No authorization is issued here."""
    def __init__(self, *, core, core_pidfd, observer, links, deadline):
        from pathlib import Path
        from runtime.browser_agent.sparkhat_browser.c5_return import _peer

        require(Path(__file__) == IMAGE / 'p2_supervisor.py' and os.statvfs(IMAGE).f_flag & os.ST_RDONLY,
                'P2_INSTALLED_CORE')
        record, _ = route._enrolled()
        route._absent(route._RECORD)
        anchors, _ = custody.installed()
        registry.same(record, anchors[0], 'P2_WRONG_CORE')
        self.live = registry.installed_current(anchors)
        self.source = current_source()
        self.deadline = deadline
        require(self.source[0] == self.live.body['binding']['release']['head']
                and self.live.stamp == route._authority_pin(), 'P2_WRONG_RELEASE')
        require(type(core) is type(observer) is linux.ProcessPin and core.boot == self.live.boot
                and core.peer == linux.PeerCredentials(os.getpid(), record['core_uid'], os.getgid())
                and core.security_label.endswith(' (enforce)') and core.security_label != observer.security_label
                and core.launch_generation == observer.launch_generation
                and uint(deadline, linux.boottime_ns()+1), 'P2_CORE_REQUIRED')
        self.core = linux.pin_process(core, core_pidfd)
        self.observer = _peer(links['witness'], observer, record['observer_uid'], self.live.boot)
        self.links = tuple(links[k] for k in ('read', 'click', 'render', 'witness', 'focus'))
        root = links['focus'].peer
        require(root[1:] == (0, 0) and root[0] > 1 and root[0] not in (core.peer.pid, observer.peer.pid)
                and all(links[k].peer == root for k in ('read', 'click', 'render'))
                and all(link._stop is not None for link in self.links)
                and len({link.identity for link in self.links}) == 5, 'P2_ROLE_ALIAS')
        self.check()
        for link in self.links:
            link._check(deadline)

    def check(self):
        require(linux.boottime_ns() < self.deadline and not any(l._stop.is_set() for l in self.links),
                'P2_DEADLINE_OR_STOP')
        for conflict in _CONFLICT:
            route._absent(RUN / conflict)
        self.live.check()
        self.core.check()
        self.observer.check()
        # The issuing links close individually after retirement. Their borrowed pidfds stay live.
        for link in self.links:
            linux._check_pidfd(link.pidfd, link.peer[0])


def serve_program(*, question, core, core_pidfd, observer, links, prompt_sha256, model,
                  profile, lease, deadline):
    """Wait for exactly one ordinary owner POST in the already admitted and serving READ process.

    Consume the five inherited links. The caller retains the pidfds. Boottime deadline, profile
    and lease are supplied by the protected host. No private session token crosses this boundary.
    """
    from runtime.mission.question import QuestionMission
    from runtime.mission.spark_journey import Program

    fields(links, ('read', 'click', 'render', 'witness', 'focus'))
    links = dict(links)
    with ExitStack() as stack:
        for link in links.values():
            if type(link) is ControlLink:
                stack.callback(link.close)
        require(all(type(l) is ControlLink for l in links.values()) and type(question) is QuestionMission
                and question.modular is not None and question.modular.read_only, 'P2_CORE_REQUIRED')
        watch = CoreWatch(core=core, core_pidfd=core_pidfd, observer=observer, links=links, deadline=deadline)
        chat = question.modular
        with chat.lock:
            p1 = chat.spark_p1
            require(p1 is not None and p1.has_current_binding() and p1.verified_source == watch.source,
                    'P2_CURRENT_P1_REQUIRED')
            session = p1.egress_binding.owner_session
        until = time.monotonic_ns() + deadline - linux.boottime_ns()
        program = Program(session=session, prompt_sha256=prompt_sha256, model=model,
                          channels=tuple(route.ReviewChannel(links[k]) for k in ('read', 'click', 'render')),
                          witness=links['witness'], observer_pin=observer, decisions=links['focus'],
                          process=core.instance_sha256, profile=profile, lease=lease, until_ns=until)
        with question.runtime.bind_spark_program(question, program, watch=watch):
            while not program.finished.wait(.1):
                with chat.lock:
                    if program.finished.is_set():
                        break
                    question.runtime._spark_turn.current()
            require(program.measured and program.consumed and not program.running, 'P2_TURN_UNSETTLED')
        return dict(state='HELD', live_verified=False, automatic_retry=False, cleanup='VERIFIED')
