"""Supervised C5 continuation inside the existing P2 publication.

All inputs come from inherited links. The Core cannot stand in for the independent target
observer. The supervisor never signs, opens a listener, fabricates an event or grants a GET.
"""
from dataclasses import asdict, replace
from pathlib import Path
import time

from runtime.browser_agent.sparkhat_browser import c5_return as ui, c5_session as worker
from runtime.browser_agent.sparkhat_browser import c5_review, p2_route as route
from runtime.browser_agent.sparkhat_browser.c5_tabs import ZERO, _seal
from runtime.host_authority_platform import linux
from runtime.host_authority_platform.launch_channel import ControlLink
from runtime.host_authority_platform.launch_contract import IMAGE
from runtime.host_authority_platform.wire import canonical_bytes, digest, fields, hex_id, require, uint

import live44_custody as custody
import live44_registry as registry


def _owner(log, n, entry):
    """Rebuild the digest from the retained documents, signed witness tip and actual UI choice."""
    fields(entry, ('id','action','question','command','followup'))
    idx, state, action = ui.OwnerSteps.STEPS[len(log.steps)]
    records = log.commit['records']
    blocked = ('0'*32,log.commit['turn'],*(r['tab'] for r in records),*(e['id'] for e in log.steps))
    require(n == idx == len(log.worker.notes) and entry['action'] == action and hex_id(entry['id'],32)
            and entry['id'] not in blocked and (_seal(entry['followup']) if n == 5 else entry['followup'] is None),
            'C5_OWNER_ORDER')
    view = dict(state=state, turn=log.commit['turn'], task=records[0]['tab'],
                first=log.docs[0]['url'], second=log.docs[1]['url'],
                heading=log.heading if n != 2 else None, network_requests=0, automatic_retry=False)
    previous = digest(log.steps[-1]) if log.steps else ZERO
    question = ui.owner_question(log.base,n,log.previous,log.worker.tip,previous,view,action)
    command = dict(service='browser_document', id=entry['id'], action=action, review_digest=question)
    choices = [dict(command,text=text) for text in ui._WORDS] if n == 5 else [command]
    require(entry['question'] == question and entry['command'] in {digest(c) for c in choices},
            'C5_OWNER_CHANGED')
    log.steps.append(entry)


class Transcript:
    """Structural projection only. Neither this object nor its outputs carry authority."""
    def __init__(self, packet, approval):
        cmd = packet['command']
        self.subject, self.binding, self.commit = packet['subject'], cmd['binding'], cmd['retained']
        self.docs, self.receipts = packet['material']['rows'], packet['material']['receipts']
        ui.check_commitments(self.commit,self.binding['task'])
        require(self.subject['command_sha256'] == digest(cmd) and self.subject['operation'] == route.PAIR
                and self.subject['method'] == 'RENDER_ONLY' and self.binding['plan'] == digest(self.receipts)
                and len(self.docs) == len(self.receipts) == 2, 'C5_RELEASE_CHANGED')
        self.worker = worker.Dialogue.from_commitments(self.binding,self.docs,
            [r['visible'] for r in self.commit['records']])
        self.route = digest(approval)
        self.steps, self.events = [], []
        self.previous = ZERO
        self.base = self.question = self.proof = self.heading = self.intent = self.closed = None
        self.failed = False

    def _armed(self, body):
        base, process = body['base'], body['process']
        fields(base, ('boot','authority','route','read_set','binding','expires_ns'))
        fields(process, ('launcher_pid','init_pid','net_namespace','pid_namespace'))
        require(all(uint(n,2) for n in process.values()) and process['init_pid'] != process['launcher_pid']
                and self.subject['pid'] not in (process['init_pid'],process['launcher_pid'])
                and base['route'] == self.route and base['binding'] == digest(self.binding)
                and base['boot'] == self.subject['boot'] and base['authority'] == self.subject['authority_sha256']
                and base['read_set'] == self.commit['read_set']
                and uint(base['expires_ns'],self.subject['issued_ns']+1,self.subject['expires_ns']),
                'C5_HISTORY_CHANGED')
        self.base = base

    def mark(self, body, seal):
        index = len(self.events)
        require(not self.failed and index < 9 and _seal(seal) and seal not in self.events,'C5_WITNESS_REPLAY')
        self.failed = True
        tag = ('armed', *worker.MARKS, 'closed')[index]
        addition = ('process',) if index == 0 else ('result','events','owner_steps') if index == 8 else ('observation',)
        if index in (3,6,7):
            addition += ('owner',)
        if index == 6:
            addition += ('focus',)
        fields(body, ('schema','base','previous','event','sequence',*addition))
        require(body['schema'] == ui.WITNESS and body['previous'] == self.previous and body['event'] == tag
                and uint(body['sequence'],index,index), 'C5_HISTORY_ORDER')
        if not index:
            self._armed(body)
        registry.same(body['base'],self.base,'C5_HISTORY_CHANGED')
        if index == 8:
            require(self.proof and len(self.steps)==3 and body['owner_steps'] == digest(self.steps)
                    and _seal(body['result']) and _seal(body['events'])
                    and len({body['result'],body['events'],self.worker.notes[-1]['sample']['event_hash']}) == 3,
                    'C5_CLEANUP_UNKNOWN')
            self.closed = body
        elif index:
            proof = None
            if index in (3,7):
                _owner(self,index-1,body['owner'])
                proof = dict(step='SHOW_SECOND' if index == 3 else 'OWNER_STOP', owner=digest(body['owner']),
                             target=self.worker.wanted[1] if index == 3 else self.worker.pins[0].target)
            if index == 6:
                require(self.proof is not None and len(self.steps) == 2 and body['owner'] == self.steps[1]
                        and self.proof == body['focus'], 'C5_FOCUS_CHANGED')
                proof = self.proof
            self.worker.request(proof)
            self.worker.accept(canonical_bytes(body['observation']))
            if index == 3:
                self.heading = self.worker.notes[2]['detail']['heading']
        self.previous = seal
        self.events.append(seal)
        self.failed = False

    def focus(self, request):
        require(not self.failed and len(self.events)==6 and len(self.steps)==1
                and self.question is None and _seal(self.heading),'C5_FOCUS_ORDER')
        self.failed = True
        fields(request, ('question','physical','detail','entry'))
        _owner(self,5,request['entry'])
        detail, records = request['detail'], self.commit['records']
        fields(detail, ('schema','binding','task','first_turn','next_turn','task_frame_sha256',
                        'next_frame_sha256','receipt_ids','pages','tabs','continuation','from_target',
                        'to_target','switches','network_requests','renders','new_targets','retries'))
        pages, joins = [], []
        for i, pin in enumerate(self.worker.pins):
            row, record, (document,snapshot) = self.docs[i],records[i],self.receipts[i]
            require(pin.snapshot != snapshot and pin.url == digest(row['url']),'C5_SOURCE_CHANGED')
            pages.append(asdict(replace(pin,snapshot=snapshot)))
            joins.append(dict(physical=asdict(pin), semantic=pages[-1], body=row['digest'],
                              visible=record['visible'], dom=record['dom'], receipt=record['receipt'],
                              document=document))
        registry.same(request['physical'],joins,'C5_CORRESPONDENCE')
        require(_seal(detail['next_frame_sha256']) and detail['next_frame_sha256'] not in
                (self.commit['frame'],self.commit['journal']), 'C5_CONTINUATION_CHANGED')
        expected = dict(schema='aioa.live44.c5.focus.v2', binding=self.base['binding'], task=self.binding['task'],
                        first_turn=self.commit['turn'], next_turn=self.steps[1]['id'],
                        task_frame_sha256=self.commit['frame'], next_frame_sha256=detail['next_frame_sha256'],
                        receipt_ids=[r['receipt'] for r in records], pages=pages, tabs=[r['tab'] for r in records],
                        continuation=self.steps[1]['followup'], from_target=pages[1]['target'],
                        to_target=pages[0]['target'], switches=1, network_requests=0, renders=0, new_targets=0, retries=0)
        registry.same(detail,expected,'C5_FOCUS_CHANGED')
        q = dict(**self.base, subject=digest(expected), witness=self.previous, join=digest(joins),
                 worker=self.worker.tip, owner_steps=digest(self.steps), heading=self.heading,
                 after='OWNER_STOP_ONLY', uses=1, automatic_retry=False)
        registry.same(request['question'],q,'C5_QUESTION_CHANGED')
        self.intent, self.question, self.failed = expected,q,False
        return q

    def bind_decision(self, decision):
        require(not self.failed and self.question and not self.proof and len(self.events)==6
                and _seal(decision) and decision != self.question['subject'], 'C5_DECISION_REQUIRED')
        self.proof = dict(subject=self.question['subject'], decision=decision,
                          from_target=self.intent['from_target'], to_target=self.intent['to_target'])

    def ending(self, rows):
        require(not self.failed and self.closed and len(self.events) == 9, 'C5_NO_CLEANUP')
        self.failed = True
        result = c5_review.inspect_return(rows,self.binding,subject_sha256=self.proof['subject'],
                                          decision_sha256=self.proof['decision'])
        for n,note in enumerate(self.worker.notes):
            row = rows[n]
            require(row['targets'] == note['sample']['targets'] and row['active'] == note['sample']['active']
                    and uint(row['time_ns'],self.subject['issued_ns'],self.base['expires_ns']), 'C5_EXTERNAL_OBSERVATION_DRIFT')
        require([rows[n]['proof']['reference'] for n in (1,2)] == self.intent['receipt_ids']
                and rows[5]['proof']['reference'] == self.intent['continuation']
                and uint(rows[7]['time_ns'],self.subject['issued_ns'],self.base['expires_ns']), 'C5_EXTERNAL_RECEIPT_DRIFT')
        return dict(schema=ui.WITNESS+'.end',base=self.base,previous=self.previous,tip=result['last_sha256'],
                    rows=digest(rows),worker=self.worker.tip,decisions=self.proof['decision'],
                    owner_steps=digest(self.steps),heading=self.heading)

def _observed(log, envelope, verifier, keys, check):
    require(type(verifier) is route.SignatureVerifier, 'C5_NATIVE_VERIFIER')
    check(digest(envelope))
    body = verifier.open(ui.WITNESS,envelope,keys.kernel_witness)
    log.mark(body,digest(envelope))
    require(time.monotonic_ns() < log.base['expires_ns'], 'C5_EXPIRED')


def supervise(*, link, p2, approval, links, pins, enrollment, keys, verifier, deadline, verify, observed):
    """Called under the original exclusive publication, with the original peers and reservation held."""
    require(Path(__file__) == IMAGE/'live44_observation.py' and type(link) is ControlLink
            and type(verifier) is route.SignatureVerifier and link._stop is not None
            and link.peer == links['core'].peer and all(link.identity != x.identity for x in links.values()),
            'C5_PRIVATE_CHANNEL')
    pin = linux.pin_process(pins['core'],link.pidfd)
    log = Transcript(p2,approval)
    history = []

    def current(seal=None):
        if seal is not None:
            observed.append(seal)
        verify()
        pin.check()
        link._check(deadline)
        if log.base is not None:
            require(time.monotonic_ns() < log.base['expires_ns'], 'C5_EXPIRED')

    def receive_mark():
        signed = route.wait_private(link,deadline,'c-five-copy',current)
        _observed(log,signed,verifier,keys,current)
        history.append(signed)

    for _ in range(6):
        receive_mark()
    request = route.wait_private(link,deadline,'c-five-focus',current)
    question = log.focus(request)
    current(digest(question))
    prior = []
    for role in route._ROLES:
        current()
        body = ui.focus_prefix(verifier,keys,enrollment,question,tuple(prior))
        current(digest(body))
        target = links[role]
        # Never fit a chain into one large message or pass unreviewed content to another session.
        for signed in history:
            target.send('c-five-history',signed,deadline)
        target.send('c-five-inspect',request,deadline)
        target.send('c-five-prefix',dict(role=role,prior=prior,body_sha256=digest(body)),deadline)
        response = route.wait_private(target,deadline,'c-five-envelope',current)
        fields(response, ('body_sha256','envelope'))
        require(response['body_sha256'] == digest(body),'C5_ROLE_CHANGED')
        prior.append(response['envelope'])
        ui.focus_prefix(verifier,keys,enrollment,question,tuple(prior))
        current(digest(prior[-1]))
    answers = dict(zip(route._ROLES,prior,strict=True))
    log.bind_decision(ui._decisions(verifier,keys,enrollment,question,answers))
    current(digest(answers))
    link.send('c-five-decisions',answers,deadline)
    for _ in range(3):
        receive_mark()
    end = route.wait_private(link,deadline,'c-five-end',current)
    fields(end, ('rows','seal'))
    expected = log.ending(end['rows'])
    current(ui._signed(verifier,keys.kernel_witness,expected['schema'],end['seal'],expected))
    message = dict(previous=log.previous,trace=digest(end),subject=log.proof['subject'],decision=log.proof['decision'])
    current(digest(end))
    link.send('c-five-checked',message,deadline)
    return message


def receive_focus(*, link, role, p2, core, deadline):
    """A role independently recomputes its question from its original P2 input. No approval is implied."""
    from p2_supervisor import current_source, project
    from runtime.host_authority_platform.supervisor import _root_json

    require(Path(__file__) == IMAGE/'live44_observation.py' and type(link) is ControlLink
            and link.peer[1:] == (0,0) and link._stop is not None and role in route._ROLES
            and type(core) is linux.ProcessPin and uint(deadline,linux.boottime_ns()+1), 'C5_ROLE_LINK')
    anchors,_ = custody.installed()
    record = anchors[0]
    keys = route.authority._check_enrollment(record)
    live = registry.installed_current(anchors)
    require(core.peer.uid == record['core_uid'] and core.boot == live.boot, 'C5_WRONG_CORE')
    verifier = route.SignatureVerifier(record)
    subject = project(p2,record,current_source(),live.stamp,live.boot,core.peer.pid,
                      core.start_ticks,time.monotonic_ns())
    approval = _root_json(route._RECORD,16384)
    fields(approval,('issued_ns','expires_ns',*route._ROLES))
    require(all(subject[k] == approval[k] for k in ('issued_ns','expires_ns')), 'C5_P2_DRIFT')
    route._verify(verifier,keys,record,approval,subject)
    log = Transcript(p2,approval)
    checked = [digest(p2),digest(subject),digest(approval),*(digest(approval[r]) for r in route._ROLES)]

    def current(seal=None):
        if seal is not None:
            checked.append(seal)
        live.check()
        require(all(s not in live.body['revoked']['decisions'] for s in checked)
                and digest(_root_json(route._RECORD,16384)) == log.route
                and time.monotonic_ns() < (log.base or subject)['expires_ns'],'C5_SCOPE_CHANGED')

    for _ in range(6):
        _observed(log,route.wait_private(link,deadline,'c-five-history',current),verifier,keys,current)
    detail = route.wait_private(link,deadline,'c-five-inspect',current)
    question = log.focus(detail)
    current(digest(question))
    prefix = route.wait_private(link,deadline,'c-five-prefix',current)
    fields(prefix, ('role','prior','body_sha256'))
    prior = prefix['prior']
    require(prefix['role'] == role and type(prior) is list and len(prior) == route._ROLES.index(role),
            'C5_ROLE_ORDER')
    checked.extend(map(digest,prior))
    body = ui.focus_prefix(verifier,keys,record,question,tuple(prior))
    require(digest(body) == prefix['body_sha256'],'C5_ROLE_CHANGED')
    current(digest(body))
    return detail,body
