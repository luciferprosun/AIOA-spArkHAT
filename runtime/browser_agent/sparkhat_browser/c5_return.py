"""One C5 return. Inherited links only, independent process pins, no signer or default confirmation."""
from dataclasses import asdict, replace
from hashlib import sha256
import time
from threading import Event

from runtime.host_authority_platform import linux
from runtime.host_authority_platform.launch_channel import ControlLink
from runtime.host_authority_platform.wire import canonical_bytes, digest, fields, hex_id, require, uint
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.mission.modular_hsce import TaskFrame, TaskProposal, Relation
from runtime.mission.spark_journey import Observed
from . import c5_e2e, c5_session, p2_route
from .c5_tabs import PagePin, ZERO, _seal
from ._h2_linux import _live_channel

WITNESS = 'aioa.live44.c5.observed.v2'
FOCUS = 'aioa.live44.c5.focus-once.v2'
_WORDS = ('Wróć do pierwszej karty', 'Return to the first tab')


def _settled(observed, settled):
    """Match the actual latest task in Core. A proposed turn never counts as a settled read."""
    frame = observed.frame
    ids = [a['receipt_sha256'] for a, _ in observed.reads]
    require(type(settled) is TaskFrame and settled.status == 'PAGE_READ_VERIFIED'
            and len(ids) == len(set(ids)) == 2 and settled.relation is Relation.NEW_TASK
            and canonical_sha256(replace(settled, status=frame.status, pages=frame.pages).journal()) ==
                canonical_sha256(frame.journal())
            and len(settled.pages) == 2 and [p['receipt_sha256'] for p in settled.pages] == ids,
            'C5_UNSETTLED_TASK')
    for page, (attempt, data) in zip(settled.pages, observed.reads, strict=True):
        require(frame.accepts(page) and page['outcome'] == attempt['outcome'] and page['url'] == data['url']
                and page['readback_status'] == 'PAGE_READ_VERIFIED' and page['http_status'] == 200
                and page['spark_snapshot_sha256'] == data['snapshot_sha256'], 'C5_SESSION_RECEIPT')
    return ids


def commitments(observed, settled, task):
    """Only these commitments, the already approved URLs and the P2 record can reach the reviewers."""
    ids = _settled(observed, settled)
    frame = observed.frame
    require(task == c5_e2e.task_anchor(frame) and observed.seal == digest(observed.reads)
            and frame.task_id == observed.reads[0][1]['tab'], 'C5_PAIR_CHANGED')
    records = [dict(receipt=receipt, tab=r[1]['tab'], dom=r[1]['dom_sha256'],
                    visible=digest(source[1].dom.visible_sha256))
               for receipt,r,source in zip(ids,observed.reads,observed.page.responses,strict=True)]
    return dict(task=task, read_set=observed.seal, journal=canonical_sha256(settled.journal()),
                frame=canonical_sha256(frame.journal()), turn=frame.turn_id, records=records)


def check_commitments(item, task):
    fields(item, ('task','read_set','journal','frame','turn','records'))
    seals = (item['task'],item['read_set'],item['journal'],item['frame'])
    records = item['records']
    require(item['task'] == task and all(_seal(h) for h in seals) and len(set(seals)) == 4
            and hex_id(item['turn'],32) and item['turn'] != '0'*32
            and type(records) is list and len(records) == 2, 'C5_PAIR_CHANGED')
    for record in records:
        fields(record, ('receipt','tab','dom','visible'))
        require(hex_id(record['tab'],32) and record['tab'] != '0'*32
                and all(_seal(record[k]) for k in ('receipt','dom','visible')), 'C5_PAIR_CHANGED')
    require(all(records[0][k] != records[1][k] for k in ('receipt','dom','tab')), 'C5_PAIR_REPLAY')


def owner_question(base, index, prior, tip, previous, view, action):
    """The supervisor can reconstruct the exact displayed state without receiving document text."""
    return digest(dict(schema='aioa.live44.c5.owner-step.v2', base=base, phase=index, prior=prior,
                       tip=tip, previous=previous, view=view, action=action))


def followup(observed, settled, owner_session, turn, text):
    """A closed UI action, strictly limited to a no-read same-task continuation."""
    ids = _settled(observed, settled)
    require(sha256(owner_session.encode()).hexdigest() == settled.session_id
            and type(text) is str and text in _WORDS and hex_id(turn, 32)
            and turn not in ('0'*32, settled.turn_id, settled.task_id, *(r[1]['tab'] for r in observed.reads)),
            'C5_OWNER_CONTINUATION')
    unbound = TaskFrame.start(settled.session_id, turn, text, settled.authorization_constraints)
    proposal = TaskProposal(Relation.CONTINUE_TASK, 'NONE', '', settled.task_id, '', (), 'auto', {}, 1)
    frame = unbound.bind(proposal, (settled,), allowed=False, default_language=None)
    require(frame.selected_outcome == 1 and frame.authority == 'NONE', 'C5_RETURN_SCOPE')
    return frame, canonical_sha256([frame.journal(), ids, text])


def join(observed, dialogue):
    """Bind the physical page and semantic observation. Neither digest stands in for the other."""
    require(type(observed) is Observed and type(dialogue) is c5_session.Dialogue and not dialogue.failed
            and len(dialogue.notes) == 5 and dialogue.pending is None
            and len(dialogue.pins) == len(observed.page.responses) == len(observed.reads) == 2,
            'C5_RETURN_PHASE')
    semantic, evidence = [], []
    for pin, row, read in zip(dialogue.pins, observed.page.responses, observed.reads, strict=True):
        scope, rb, refs, raw = row
        attempt, data = read
        identity = canonical_sha256(rb.dom)
        target = PagePin(pin.context, pin.target, pin.loader, pin.url, refs.snapshot_sha256)
        receipt = c5_e2e.checked_read(observed.frame, attempt, data, target)
        visible = digest(rb.dom.visible_sha256)
        require(pin.url == digest(scope.url) and scope.url == data['url'] == rb.document.final_url
                and pin.snapshot != refs.snapshot_sha256 and scope.request_id == refs.tab == data['tab']
                and identity == refs.dom_sha256 == data['dom_sha256']
                and visible == dialogue.visible[len(semantic)]
                and sha256(raw).hexdigest() == data['document_sha256'] == refs.document_sha256
                    == rb.dom.document_sha256 == rb.document.document_sha256, 'C5_PAIR_CORRESPONDENCE')
        semantic.append(target)
        evidence.append(dict(physical=asdict(pin), semantic=asdict(target), body=data['document_sha256'],
                             visible=visible, dom=identity, receipt=receipt, document=rb.receipt['receipt_sha256']))
    return tuple(semantic), evidence


def _peer(link, pin, uid, boot):
    require(type(link) is ControlLink and link._stop is not None and type(pin) is linux.ProcessPin
            and pin.boot == boot and pin.peer.uid == uid and link.peer == (pin.peer.pid, uid, pin.peer.gid)
            and pin.security_label.endswith(' (enforce)'), 'C5_INDEPENDENT_PEER_REQUIRED')
    return linux.pin_process(pin, link.pidfd)


def _signed(verifier, key, domain, packet, expected):
    require(type(verifier) is p2_route.SignatureVerifier, 'C5_NATIVE_VERIFIER')
    body = verifier.open(domain, packet, key)
    require(canonical_bytes(body) == canonical_bytes(expected), 'C5_ANSWER_DRIFT')
    return digest(packet)


def focus_prefix(verifier, keys, enrollment, subject, prefix):
    """Verify the prior roles again at each boundary, including the final consumer."""
    require(type(verifier) is p2_route.SignatureVerifier and type(prefix) is tuple
            and len(prefix) <= len(p2_route._ROLES), 'C5_NATIVE_VERIFIER')
    public = (enrollment['assessor_public_key'], keys.owner_platform, keys.guardian_issuer)
    require(len({*public,keys.kernel_witness}) == 4 and all(_seal(k) for k in (*public,keys.kernel_witness)),
            'C5_ROLE_ALIAS')
    prior = None
    for i, (role, key) in enumerate(zip(p2_route._ROLES, public, strict=True)):
        domain = FOCUS + '.' + role
        body = dict(schema=domain, decision='FOCUS_FIRST_ONCE_THEN_STOP', subject=subject, prior_sha256=prior)
        if i == len(prefix):
            return body
        prior = _signed(verifier, key, domain, prefix[i], body)
    return None


def _decisions(verifier, keys, enrollment, subject, answers):
    fields(answers, p2_route._ROLES)
    focus_prefix(verifier, keys, enrollment, subject, tuple(answers[r] for r in p2_route._ROLES))
    return digest(answers)


def _sealed_heading(raw, original, protected):
    """Independent extraction from the admitted public response. No title substitution or form access."""
    from html.parser import HTMLParser
    from runtime.browser_agent.public_navigation import _clean

    class Header(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.opened = self.closed = False
            self.parts = []

        def handle_starttag(self, tag, attrs):
            if tag == 'h1':
                require(not self.opened, 'C5_AMBIGUOUS_HEADING')
                self.opened = True
            if self.opened and not self.closed:
                require(tag not in ('form','input','button','textarea','select','style','script','template')
                        and all(name not in ('hidden','inert','contenteditable','aria-hidden')
                                for name, value in attrs), 'C5_UNSAFE_HEADING')

        def handle_endtag(self, tag):
            if tag == 'h1':
                require(self.opened and not self.closed, 'C5_AMBIGUOUS_HEADING')
                self.closed = True

        def handle_data(self, data):
            if self.opened and not self.closed:
                self.parts.append(data)

    require(type(raw) is bytes and 0 < len(raw) <= 524288 and type(original) is str and callable(protected),
            'C5_HEADING_BODY')
    parser = Header()
    parser.feed(raw.decode('utf-8-sig', 'strict'))
    parser.close()
    value = ' '.join(''.join(parser.parts).split())
    require(parser.closed and 0 < len(value.encode()) <= 256 and value.isprintable()
            and value in original and _clean(value, protected) == value, 'C5_UNVERIFIED_HEADING')
    return value


class OwnerSteps:
    """All accesses serialized by the existing chat lock. No command, decision or link survives its phase."""
    STEPS = (
        (2, 'AWAITING_LINK', 'show_second'),
        (5, 'AWAITING_RETURN', 'return_first'),
        (6, 'AWAITING_STOP', 'owner_stop'),
    )

    def __init__(self, observed, settled, owner_session, protected):
        _settled(observed, settled)
        require(sha256(owner_session.encode()).hexdigest() == settled.session_id and callable(protected),
                'C5_SESSION_REQUIRED')
        self.pair, self.settled, self.session, self.protected = observed, settled, owner_session, protected
        self.pending = self.heading = self.follow = None
        self.entries = []
        self.ready = Event()
        self.closed = False

    def begin(self, dialogue, base, prior):
        require(not self.closed and len(self.entries) < len(self.STEPS) and not self.pending
                and not self.ready.is_set() and _seal(prior) and _seal(dialogue.tip)
                and dialogue.binding == base['binding'] and self.pair.seal == base['read_set']
                and not dialogue.pending and not dialogue.failed, 'C5_PHASE_DRIFT')
        index, state, action = self.STEPS[len(self.entries)]
        require(len(dialogue.notes) == index and len(dialogue.pins) == (1 if index == 2 else 2),
                'C5_PHASE_DRIFT')
        first, second = self.pair.page.responses
        source, target = first[0].url, second[0].url
        require(source != target and first[1].dom.includes(target)
                and target in dict(first[2].links).values() and digest(source) == dialogue.pins[0].url
                and digest(target) == dialogue.wanted[1]
                and dialogue.visible[0] == digest(first[1].dom.visible_sha256)
                and not self.protected(source) and not self.protected(target), 'C5_LINK_HELD')
        if index == 5:
            require(sha256(second[3]).hexdigest() == second[2].document_sha256, 'C5_CHANGED_BODY')
            heading = _sealed_heading(second[3], second[1].document.text, self.protected)
            require(digest(heading) == dialogue.notes[2]['detail']['heading'], 'C5_HEADING_DRIFT')
            self.heading = heading
        if index == 6:
            require(self.follow is not None and dialogue.notes[-1]['sample']['active'] == dialogue.pins[0].target,
                    'C5_FOCUS_REQUIRED')
        view = dict(state=state, turn=self.settled.turn_id, task=self.settled.task_id, first=source,
                    second=target, heading=self.heading, network_requests=0, automatic_retry=False)
        previous = digest(self.entries[-1]) if self.entries else ZERO
        projection = dict(view, heading=digest(self.heading) if self.heading is not None else None)
        challenge = owner_question(base, index, prior, dialogue.tip, previous, projection, action)
        self.pending = dict(view, review_digest=challenge)

    def view(self, session, deadline):
        require(self.session == session and not self.closed, 'C5_SESSION_REQUIRED')
        ms = int((deadline - time.monotonic()) * 1000)
        if self.pending and 0 < ms <= 20000:
            return dict(self.pending, remaining_ms=ms)
        return None

    def take(self, session, body, deadline):
        view = self.view(session, deadline)
        require(view and len(self.entries) < len(self.STEPS) and not self.ready.is_set(), 'C5_NOT_WAITING')
        index, _, action = self.STEPS[len(self.entries)]
        names = ('service','id','action','review_digest')
        fields(body, (*names,'text') if index == 5 else names)
        turn = body['id']
        require(body['service'] == 'browser_document' and body['action'] == action and hex_id(turn,32)
                and turn not in ('0'*32,self.settled.turn_id,self.settled.task_id,
                                 *(r[1]['tab'] for r in self.pair.reads), *(v['id'] for v in self.entries))
                and _seal(body['review_digest']) and body['review_digest'] == view['review_digest'],
                'C5_OWNER_SCOPE')
        if index == 5:
            self.follow = followup(self.pair,self.settled,session,turn,body['text'])
        row = dict(id=turn, action=action, question=view['review_digest'],
                   command=digest(body), followup=self.follow[1] if index == 5 else None)
        self.entries.append(row)
        self.pending = None
        self.ready.set()
        return dict(state='REVIEW_REQUIRED' if index == 5 else 'STOP_REQUESTED' if index == 6 else 'REQUESTED',
                    command_sha256=digest(row), automatic_retry=False)

    def consume(self, dialogue):
        require(self.ready.is_set() and not self.closed and not self.pending and self.entries,
                'C5_REQUIRED_OWNER')
        entry = self.entries[-1]
        index, _, action = self.STEPS[len(self.entries)-1]
        require(entry['action'] == action and index == len(dialogue.notes), 'C5_PHASE_DRIFT')
        self.ready.clear()
        if index == 5:
            return self.follow
        return dict(step='SHOW_SECOND' if index == 2 else 'OWNER_STOP', owner=digest(entry),
                    target=dialogue.wanted[1] if index == 2 else dialogue.pins[0].target)

    def close(self):
        self.pending = None
        self.closed = True
        self.ready.set()


class Retained:
    """Owned by one Core. All follow-up commands, observer receipts and native decisions expire with it."""
    def __init__(self, *, observed, binding, owner_session, settled, witness, observer_pin, decisions, lock, protected):
        require(type(observed) is Observed and type(decisions) is ControlLink
                and decisions.peer[1:] == (0,0) and decisions._stop is not None, 'C5_PRIVATE_CHANNEL')
        self.record, self.keys = p2_route._enrolled()
        self.verifier = p2_route.SignatureVerifier(self.record)
        self.boot = linux.boot_id()
        self.pin = _peer(witness, observer_pin, self.record['observer_uid'], self.boot)
        require(witness.identity != decisions.identity and decisions.peer[0] != observer_pin.peer.pid
                and binding['observer'] == digest(asdict(observer_pin))
                and len({binding[k] for k in ('process','core','observer')}) == 3,
                'C5_WITNESS_BINDING')
        self.binding = dict(binding)
        self.observed, self.settled, self.session = observed, settled, owner_session
        self.ids = _settled(observed, settled)
        self.lock, self.witness, self.decisions = lock, witness, decisions
        self.running = self.done = False
        self.steps = OwnerSteps(observed, settled, owner_session, protected)
        self.prior, self.recorded = ZERO, []
        self.proof = self.joint = self.subject = self.approvals = self.physical = None
        self.authority = p2_route._authority_pin()

    def view(self, session):
        with self.lock:
            if self.done or not self.running:
                return None
            return self.steps.view(session,self.deadline)

    def offer(self, session, body):
        with self.lock:
            self.current()
            return self.steps.take(session, body, self.deadline)

    def _wait(self):
        self.current()
        with self.lock:
            self.steps.begin(self.dialogue,self.base,self.prior)
        while not self.steps.ready.wait(.025):
            self.current()
        self.current()
        with self.lock:
            return self.steps.consume(self.dialogue)

    def start(self, route, rows, cancel, deadline):
        require(not self.running and not self.done and type(route) is p2_route.NativeRoute
                and route.operation == p2_route.PAIR and route.expected['authority_sha256'] == self.authority
                and self.binding['task'] == self.observed.current(self.session, route.broker), 'C5_NOT_BOUND')
        self.running, self.route, self.cancel, self.deadline = True, route, cancel, deadline
        self.limit = linux.boottime_ns() + int(deadline*10**9) - time.monotonic_ns()
        self.dialogue = c5_session.Dialogue(self.binding, rows,
                                         [r[1].dom.visible_sha256 for r in self.observed.page.responses])
        self.base = dict(route=route.seal, binding=digest(self.binding), boot=self.boot,
                         authority=self.authority, read_set=self.observed.seal,
                         expires_ns=min(int(deadline*10**9),route.expected['expires_ns']))
        self.current()

    def current(self):
        require(self.running and not self.done, 'C5_CLOSED')
        self.cancel.check(self.deadline)
        self.route.check()
        self.pin.check()
        for link in (self.witness, self.decisions):
            link._check(self.limit)
            _live_channel(link.sock)

    def _mark(self, tag, **data):
        self.current()
        body = dict(schema=WITNESS, base=self.base, previous=self.prior, event=tag,
                    sequence=len(self.recorded), **data)
        self.witness.send('c-five-mark', body, self.limit)
        packet = p2_route.wait_private(self.witness, self.limit, 'c-five-witness', self.current)
        self.prior = _signed(self.verifier, self.keys.kernel_witness, WITNESS, packet, body)
        # The supervisor checks all witness signatures again, on a separate inherited link.
        self.decisions.send('c-five-copy', packet, self.limit)
        self.recorded.append(packet)
        self.current()

    def converse(self, exchange, lifecycle):
        """Hold actual handles in the same worker. Never send a URL, script, role key or document over the gate."""
        ids = ('launcher_pid','init_pid','net_namespace','pid_namespace')
        process = {k:lifecycle.proof[k] for k in ids}
        require(all(uint(n,2) for n in process.values()) and process['init_pid'] != process['launcher_pid']
                and lifecycle.proof['command_released'] is True, 'C5_PROCESS_REQUIRED')
        self._mark('armed', process=process)
        dialogue = self.dialogue
        for n, tag in enumerate(c5_session.MARKS):
            self.current()
            proof = self._wait() if n in (2,6) else self._focus() if n == 5 else None
            self.current()
            reply = exchange(dialogue.request(proof))
            dialogue.accept(reply)
            extra = dict(owner=self.steps.entries[-1]) if n in (2,5,6) else {}
            if n == 5:
                extra['focus'] = self.proof
            self._mark(tag, observation=dialogue.notes[-1], **extra)

    def _focus(self):
        pins, self.physical = join(self.observed, self.dialogue)
        follow, reference = self._wait()
        self.joint = dict(binding=self.binding, frame=self.observed.frame, followup=follow,
                          reads=self.observed.reads, pins=pins, followup_digest=reference)
        self.subject = c5_e2e.return_subject(**self.joint)
        question = dict(**self.base, subject=digest(self.subject), witness=self.prior,
                        join=digest(self.physical), worker=self.dialogue.tip,
                        owner_steps=digest(self.steps.entries), heading=digest(self.steps.heading),
                        after='OWNER_STOP_ONLY', uses=1, automatic_retry=False)
        self.decisions.send('c-five-focus', dict(question=question, detail=self.subject,
                                                 physical=self.physical,
                                                 entry=self.steps.entries[-1]), self.limit)
        self.approvals = p2_route.wait_private(self.decisions, self.limit, 'c-five-decisions', self.current)
        seal = _decisions(self.verifier, self.keys, self.record, question, self.approvals)
        self.proof = dict(subject=digest(self.subject), decision=seal, from_target=pins[1].target,
                          to_target=pins[0].target)
        self.current()
        return self.proof

    def finish(self, result):
        require(self.running and not self.done and self.proof and result['worker_cleanup'] == 'VERIFIED'
                and len(self.steps.entries) == 3 and self.steps.entries[-1]['action'] == 'owner_stop'
                and not self.steps.pending and not self.steps.ready.is_set(),
                'C5_RELEASE_UNVERIFIED')
        self._mark('closed', result=digest(result), events=result['event_hash'],
                   owner_steps=digest(self.steps.entries))
        self.witness.send('c-five-final', dict(base=self.base, prior=self.prior), self.limit)
        packet = p2_route.wait_private(self.witness, self.limit, 'c-five-trace', self.current)
        fields(packet, ('rows', 'seal'))
        rows = packet['rows']
        require(type(rows) is list and len(rows) == 8, 'C5_INCOMPLETE_WITNESS')
        tip = digest(rows[-1])
        final = dict(schema=WITNESS+'.end', base=self.base, previous=self.prior, tip=tip,
                     rows=digest(rows), worker=self.dialogue.tip, decisions=self.proof['decision'],
                     owner_steps=digest(self.steps.entries), heading=digest(self.steps.heading))
        _signed(self.verifier, self.keys.kernel_witness, final['schema'], packet['seal'], final)
        joined = c5_e2e.reconcile_return(**self.joint, rows=rows, witness_tip=tip,
                                         subject_sha256=self.proof['subject'], decision_sha256=self.proof['decision'])
        self.current()
        self.decisions.send('c-five-end', packet, self.limit)
        receipt = p2_route.wait_private(self.decisions, self.limit, 'c-five-checked', self.current)
        require(receipt == dict(previous=self.prior, trace=digest(packet), subject=self.proof['subject'],
                                decision=self.proof['decision']), 'C5_HOST_TRACE_CHANGED')
        self.current()
        self.done = True
        return dict(**result, review=joined, external=packet, witness=self.recorded, joins=self.physical,
                    focus=self.subject, approvals=self.approvals, owner_steps=self.steps.entries,
                    heading_sha256=digest(self.steps.heading), stop='OWNER_STOP', automatic_retry=False)

    def close(self):
        self.done = True
        self.steps.close()
        try:
            self.witness.close()
        finally:
            self.decisions.close()
