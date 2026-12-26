"""E1/E3. Freeze one protected Core before an external, manual-only interval.

No URL, page, screenshot, browser token, account, form, cookie or authentication outcome crosses the boundary.
This module can stop tool dispatch. It never authenticates the Owner or opens a browser.
"""
from contextlib import contextmanager
from hashlib import sha256
import os
from pathlib import Path
import stat
from threading import Event
import time

from providers.exact import ExactCallError
from runtime.host_authority_platform.wire import canonical_bytes, digest, fields, hex_id, require, uint
from .manual_return import PauseResult


GOOGLE = 'E3_GOOGLE_MANUAL_ONLY'
CONTROLLED = 'E1_CONTROLLED_HANDOVER'
STAGES = ('PAUSE_AND_REVOKE','MANUAL_DONE','CLEAN_EXIT','RESUME_EMPTY')
LIMITS = dict(agent_actions=0, login_probes=0, screenshots=0, secrets=0, agent_connections=0,
              authentication_verified=False, automatic_retry=False, cost_usd=0)


def _hash(value):
    return hex_id(value) and value != '0'*64


def _writer(chat):
    row = os.fstat(chat.writer)
    actual = os.stat(chat.state/'writer.lock',follow_symlinks=False)
    require(stat.S_ISREG(row.st_mode) and row.st_nlink == 1 and row.st_uid == os.getuid()
            and (row.st_dev,row.st_ino) == (actual.st_dev,actual.st_ino),'OWNER_WRITER')
    return digest([row.st_dev,row.st_ino,row.st_uid])


class Interlock:
    """Count in-flight work, not just chat turns. A lost handoff stays held until protected recovery."""
    def __init__(self, registry):
        self.registry = registry
        self.busy = 0
        self.active = None
        self.generation = 0
        self.spent = set()

    def guard(self):
        if self.active is not None:
            raise ExactCallError('OWNER_MANUAL_ONLY')

    @contextmanager
    def traffic(self, method, path):
        # The existing HTTP layer still validates method, capability, session, CSRF and body.
        if (method,path) in (('POST','/api/mod/stop'),('GET','/api/mod/progress')):
            yield
            return
        chat = self.registry.chat
        with chat.lock:
            self.guard()
            self.busy += 1
        try:
            yield
        finally:
            with chat.lock:
                self.busy -= 1

    def idle(self, session):
        reg = self.registry
        chat = reg.chat
        require(not self.busy and not chat.closed and not chat.pending and not reg._pair_turns
                and reg._capture is None and reg.program is None and chat.coding_thread is None and not (chat.swarm and chat.swarm.busy)
                and not (chat.spark_p1 and chat.spark_p1.active) and not (chat.read_host and chat.read_host.pending)
                and not chat.projects and not chat.documents
                and all(other == session for other in reg.sessions)
                and all(not c.review and not c.controller and not c.cancel for c in reg.sessions.get(session,{}).values()),
                'OWNER_CORE_BUSY')
        return _writer(chat)

    def stop(self):
        self.generation += 1
        if self.active is not None:
            self.active.stop.set()

    def status(self, session):
        item = self.active
        if not item:
            return None
        return dict(state='STOPPED_HELD' if item.stop.is_set() else item.state,
                    tools='HELD',authentication_verified=False,automatic_retry=False,
                    **({'lane':item.lane} if item.session == session else {}))

    def enter(self, interval):
        reg = self.registry
        with reg.chat.lock:
            self.guard()
            require(type(interval) is Interval and interval.gate is self and not interval.stop.is_set()
                    and interval.nonce not in self.spent and interval.writer == self.idle(interval.session)
                    and interval.generation == self.generation,'OWNER_REPLAY')
            self.spent.add(interval.nonce)
            self.active = interval
            self.generation += 1
            try:
                # Forget only this isolated mission's transient grants. Nothing is restored by DONE.
                reg.search_clarifications.pop(interval.session,None)
                for connection in reg.sessions.get(interval.session,{}).values():
                    connection.disconnect(private=True)
                interval.state = 'TOOLS_REVOKED'
                self.check(interval)
            except BaseException:
                interval.stop.set()
                raise

    def check(self, interval):
        with self.registry.chat.lock:
            require(self.active is interval and interval.generation + 1 == self.generation
                    and not interval.stop.is_set() and time.monotonic_ns() < interval.until
                    and interval.writer == self.idle(interval.session),'OWNER_PAUSE_LOST')
            for c in self.registry.sessions.get(interval.session,{}).values():
                require(not any((c.grant,c.proposal,c.verified,c.enrollment,c.page,c.review,c.observed,c.controller)),
                        'OWNER_TOOLS_ACTIVE')

    def leave(self, interval, release):
        with self.registry.chat.lock:
            self.check(interval)
            require(type(release) is ProtectedInterval and release.interval is interval and release.completed
                    and len(interval.events) == len(STAGES) and interval.state == 'RESUME_EMPTY'
                    and interval.clean is not None and interval.result == PauseResult(),'OWNER_RESUME_REQUIRED')
            release.check()
            self.check(interval)
            self.active = None
            self.generation += 1


class Interval:
    """The transition checks below narrow already verified decisions. They cannot release the interlock."""
    def __init__(self, gate, session, lane, profile, nonce, until):
        require(type(gate) is Interlock and _hash(session) and type(lane) is str and lane in (GOOGLE,CONTROLLED)
                and _hash(profile) and _hash(nonce) and len({session,profile,nonce}) == 3
                and uint(until,time.monotonic_ns()+1),'OWNER_INTERVAL_SCOPE')
        self.gate,self.session,self.lane,self.profile = gate,session,lane,profile
        self.until,self.nonce,self.stop = until,nonce,Event()
        self.events,self.state,self.clean,self.result = [],'NEW',None,None
        with gate.registry.chat.lock:
            gate.guard()
            self.writer = gate.idle(session)
            self.generation = gate.generation

    def question(self):
        self.gate.check(self)
        i = len(self.events)
        require(i < len(STAGES),'OWNER_NO_RETRY')
        return dict(lane=self.lane,action=STAGES[i],session_sha256=sha256(self.session.encode()).hexdigest(),
                    nonce=self.nonce,deadline_ns=self.until,generation=self.generation,writer=self.writer,
                    manual_profile_sha256=self.profile,clean_profile_sha256=self.clean,prior=digest(self.events),
                    limits=dict(LIMITS))

    def record(self, question, receipt, detail):
        require(self.question() == question and _hash(receipt) and receipt not in self.events,'OWNER_STEP')
        step = question['action']
        if step == 'PAUSE_AND_REVOKE':
            require(detail == {'authority':'NONE','agent_detached':True}
                    and detail['agent_detached'] is True,'OWNER_TOOLS_ACTIVE')
            self.state = 'MANUAL_ONLY'
        elif step == 'MANUAL_DONE':
            require(detail == {'signal':'DONE'},'OWNER_DONE_ONLY')
            self.result = PauseResult()
            self.state = self.result.state
        elif step == 'CLEAN_EXIT':
            fields(detail,('manual_profile_closed','new_profile_sha256','empty','independent_measurement_sha256'))
            clean = detail['new_profile_sha256']
            require(detail['manual_profile_closed'] is detail['empty'] is True and _hash(clean)
                    and _hash(detail['independent_measurement_sha256'])
                    and len({self.profile,clean,detail['independent_measurement_sha256'],self.nonce}) == 4,
                    'OWNER_CLEAN_EXIT')
            self.clean,self.state = clean,'RESUME_REQUIRED'
        else:
            require(step == 'RESUME_EMPTY' and self.clean is not None
                    and detail == {'new_profile_sha256':self.clean, 'authority':'NONE','grants_restored':0}
                    and uint(detail['grants_restored'],0,0),'OWNER_NO_GRANT')
            self.state = step
        self.events.append(receipt)
        self.gate.check(self)


def _roles(stage):
    return {
        'PAUSE_AND_REVOKE':('assessor','owner_platform','guardian_issuer','kernel_witness'),
        'MANUAL_DONE':('owner_platform',),
        'CLEAN_EXIT':('kernel_witness','assessor'),
        'RESUME_EMPTY':('assessor','owner_platform','guardian_issuer'),
    }[stage]


def verify_order(enrollment, base, question, detail, approvals):
    """For the protected presenter and the consumer. No key material or approval is provided by an HTTP client."""
    from . import p2_route
    keys = p2_route.authority._check_enrollment(enrollment)
    verifier = p2_route.SignatureVerifier(enrollment)
    roles = _roles(question['action'])
    require(type(approvals) is list and len(approvals) <= len(roles),'OWNER_APPROVAL_ORDER')
    previous = None
    for i,role in enumerate(roles):
        domain = 'aioa.live44.manual.'+role+'.v2'
        expected = dict(schema=domain,base=base,question=question,detail=detail,prior=previous)
        if i == len(approvals):
            return expected
        public = enrollment['assessor_public_key'] if role == 'assessor' else getattr(keys,role)
        actual = verifier.open(domain,approvals[i],public)
        require(canonical_bytes(actual) == canonical_bytes(expected),'OWNER_DECISION_CHANGED')
        previous = digest(approvals[i])
    return None


class ProtectedInterval:
    """One local supervisor peer, four separately signed steps. No browser control is delegated by this class."""
    def __init__(self, *, gate, session, lane, profile, until, channel, guard):
        from runtime.host_authority_platform import linux
        from runtime.host_authority_platform.launch_channel import ControlLink
        from runtime.meta_hackathon.runtime_adapter import current_source
        from . import p2_route
        require(type(channel) is ControlLink and channel.peer[0] > 1 and channel.peer[1:] == (0,0)
                and channel._stop is not None and callable(guard),'OWNER_PROTECTED_LINK')
        guard()
        self.enrollment,self.keys = p2_route._enrolled()
        self.limit = linux.boottime_ns() + until - time.monotonic_ns()
        self.link,self.guard,self.completed = channel,guard,False
        self.interval = Interval(gate,session,lane,profile,os.urandom(32).hex(),until)
        pid = os.getpid()
        self.base = dict(schema='aioa.live44.manual.interval.v2',source=list(current_source()),
                         authority=p2_route._authority_pin(),enrollment=digest(self.enrollment),
                         boot=linux.boot_id(),pid=pid,ticks=linux._start_ticks(Path('/proc/self/stat').read_bytes(),pid),
                         supervisor=channel.peer[0],epoch=self.enrollment['policy_sha256'])
        self.receipts = []
        self.check()

    def check(self):
        from . import p2_route
        from ._h2_linux import _live_channel
        self.guard()
        self.link._check(self.limit)
        _live_channel(self.link.sock)
        require(not self.interval.stop.is_set() and time.monotonic_ns() < self.interval.until
                and p2_route._enrolled() == (self.enrollment,self.keys)
                and p2_route._authority_pin() == self.base['authority'],'OWNER_REVOKED')

    def run(self):
        from runtime.meta_hackathon.runtime_adapter import current_source
        from . import p2_route
        item = self.interval
        self.check()
        item.gate.enter(item)
        try:
            def active():
                self.check()
                item.gate.check(item)
            for phase in STAGES:
                active()
                require(list(current_source()) == self.base['source'],'OWNER_RELEASE_DRIFT')
                q = item.question()
                require(q['action'] == phase,'OWNER_ORDER')
                subject = dict(base=self.base,question=q)
                self.link.send('manual-review',subject,self.limit)
                packet = p2_route.wait_private(self.link,self.limit,'manual-receipt',active)
                fields(packet,('detail','approvals','question_sha256'))
                require(packet['question_sha256'] == digest(subject)
                        and verify_order(self.enrollment,self.base,q,packet['detail'],packet['approvals']) is None,
                        'OWNER_SIGNATURES')
                active()
                with item.gate.registry.chat.lock:
                    item.record(q,digest(packet),packet['detail'])
                    self.receipts.append(dict(subject=subject,packet=packet))
            active()
            require(list(current_source()) == self.base['source'],'OWNER_RELEASE_DRIFT')
            self.completed = True
            item.gate.leave(item,self)
            return dict(state='INDEPENDENT_REVIEW_REQUIRED',lane=item.lane,approval_history=self.receipts,
                        session_access='NEW_GRANT_REQUIRED',live_verified=False,**LIMITS)
        except BaseException:
            item.stop.set()
            raise
