"""Owner-reviewed public reads on a borrowed local Core journal.

The request thread keeps its stack while a second authenticated HTTP request
reviews the proposal. Only hashes survive in the transaction store. There is
no queue, worker, recovery dispatch or credential in a review.
"""
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, replace
from datetime import timedelta
from decimal import Decimal
import hashlib
import json
import threading
import time

from lab.archaioa.authority import AuthorityScope, Money, RiskLevel
from lab.archaioa.decision_root import DecisionDependencyRoot
from lab.archaioa.evidence import EvidenceRef
from lab.archaioa.outcome import Applied
from lab.archaioa.warrant import EffectWarrant, RevisionPolicy
from providers.exact import ExactCallError
from runtime.core_admission import Capability
from runtime.memory_patch.contracts.serialization import canonical_json_bytes, canonical_sha256 as digest
from runtime.memory_patch.persistence.ports import LocalCoreRecordFactory, RecordKind, StoredRecord
from runtime.mission.governor import ReservationRequest
from runtime.mission.governor_contracts import GovernorError
from runtime.mission.intent import CoreIntentJournal
from runtime.mission.liability import Reconciliation
from runtime.mission.modular_chat import READ_APPROVAL as PATH
from runtime.mission.warrant import WarrantError, approval_digest
from runtime.mission.spark_tool_contract import READ as SPARK_READ
from runtime.red_hat.native_stop_gate import NativeStopCasGate
from runtime.tools import public_web

SCHEMA = 'aioa.question.read.v1'


def check(ok, code='READ_BINDING_CHANGED'):
    if not ok:
        raise ExactCallError(code)


def source():
    from runtime.meta_hackathon.runtime_adapter import current_source
    head, seal = current_source()
    return {'head': head, 'seal': seal}


@dataclass(frozen=True, repr=False)
class Review:
    view: bytes
    operation: bytes
    warrant: EffectWarrant
    reservation: ReservationRequest
    base: EffectWarrant | None

    @property
    def key(self):
        return digest([SCHEMA, self.warrant.nonce])

    def binding(self):
        return {'schema': SCHEMA, 'view': hashlib.sha256(self.view).hexdigest(),
                'operation': self.warrant.operation_hash, 'warrant': self.warrant.digest(),
                'reservation': digest(self.reservation)}


class ReadHost:
    """One local producer. Deployment stores and managed coding remain separate."""
    def __init__(self, journal):
        check(type(journal) is CoreIntentJournal, 'READ_HOST_REQUIRED')
        self.journal = journal
        self.ledger = journal.ledger
        self.core = self.ledger.core
        self.gate = getattr(self.core, 'execution_gate', None)
        runner = self.ledger.runner
        check(not self.core.has_deployment_store and type(runner._factory) is LocalCoreRecordFactory
              and runner._factory.core is self.core and runner._admission is self.core
              and type(self.gate) is NativeStopCasGate and runner.execution_gate is self.gate
              and getattr(journal, '_read_producer', None) is None, 'READ_HOST_REQUIRED')
        self.source = source()
        self._releasing = None
        self.pending = {}
        self.lock = threading.Lock()
        journal._read_producer = self

    def current(self):
        check(self.journal._read_producer is self and self.journal.ledger is self.ledger
              and self.core.execution_gate is self.gate and self.ledger.runner.execution_gate is self.gate
              and self.source == source(), 'READ_SOURCE_CHANGED')

    def _verify(self, tx, review):
        view = json.loads(review.view)
        operation = json.loads(review.operation)
        expected = view.pop('review_digest')
        check(expected == review.warrant.approval_digest and operation['payload']['review'] == digest(view)
              and view['base'] == (review.base.digest() if review.base else None)
              and view['source'] == self.source and view['model'] == review.reservation.model_id
              and view['route'] == operation['payload'].get('model_route', 'openrouter')
              and view['provider'] == review.reservation.provider_id
              and view['task'] == review.warrant.task_id and view['revision'] == review.warrant.expected_target_revision
              and operation['payload']['principal_session_id'] == tx.context.principal.actor_session_id
              and operation['payload']['assignment'] == tx.context.principal.assignment_revision
              and 'sha256:' + digest(operation) == review.warrant.operation_hash)
        row = tx.get(RecordKind.OPERATION, review.key)
        check(row is not None and row.payload == review.binding(), 'READ_REVIEW_MISSING')
        if review.base is not None and 'owner_session_read_v2' in operation['payload']:
            state, (prior,) = self.journal._read_snapshot(tx, (review.base,))
        else:
            state = self.journal.governor._load(tx)
            if review.base is not None:
                self.ledger.require_active_in_transaction(tx, review.base, consumed=True)
                _, prior = self.journal._load(tx, review.base)
        check(not state['kill'] and state['epoch'] == review.warrant.lease_epoch > 0, 'READ_EPOCH_CHANGED')
        if review.base is not None:
            # Previously consumed READ is a constraint only, never reusable permission.
            check(prior and prior['resolution'] and prior['outcome']['contract_type'] == 'Applied',
                  'READ_BASE_INACTIVE')
        return state

    def request(self, session, principal, method, body):
        with self.lock:
            self.core.require(principal, Capability.READ if method == 'GET' else Capability.OWNER_APPROVAL,
                              scope=self.ledger.scope)
            pending = self.pending.get(session)
            if method == 'GET':
                return 200, json.loads(pending[0].view) if pending else {'state': 'IDLE'}
            check(method == 'POST' and pending and type(body) is dict and set(body) == {'action', 'review_digest'}
                  and body['action'] in ('approve', 'deny'), 'READ_REVIEW_REQUIRED')
            review, event, decision = pending
            check(not event.is_set() and body['review_digest'] == review.warrant.approval_digest,
                  'READ_REVIEW_MISMATCH')
            try:
                if body['action'] == 'approve':
                    self.current()
                    def approve(tx):
                        self._verify(tx, review)
                        self.ledger.approve_in_transaction(tx, review.warrant)
                    # Include journal and lock latency in the LIVE read window.
                    approved_at = time.monotonic()
                    self.journal._run(principal, Capability.OWNER_APPROVAL, approve)
                    decision.append(approved_at)
            except Exception:
                raise ExactCallError('READ_APPROVAL_HELD') from None
            finally:
                event.set()
            return 200, {'state': 'APPROVED' if decision else 'DENIED'}

    def wait(self, session, review, cancel, deadline):
        event, decision = threading.Event(), []
        def retain(tx):
            check(tx.get(RecordKind.OPERATION, review.key) is None, 'READ_REPLAY_DENIED')
            tx.insert(StoredRecord(RecordKind.OPERATION, review.key, self.ledger.scope, 1, review.binding()))
            self._verify(tx, review)
        with self.lock:
            check(session not in self.pending, 'READ_BUSY')
            self.journal._run(self.core.local_operator(Capability.PROPOSE), Capability.PROPOSE, retain)
            self.pending[session] = review, event, decision
        try:
            while not event.wait(.025):
                cancel.check(deadline)
            check(decision, 'READ_OWNER_DENIED')
            return decision[0]
        finally:
            with self.lock:
                del self.pending[session]

    def start(self, review, *, session_search=None):
        operation = json.loads(review.operation)
        def start(tx):
            return self.journal._start_in_transaction(
                tx, review.warrant, operation, review.reservation, local_zero=True, read_producer=self,
                read_review=review, session_search=session_search)
        try:
            ack = self.journal._run(self.core.local_operator(Capability.COMMIT), Capability.COMMIT, start)
        except GovernorError as error:
            raise ExactCallError('READ_' + error.reason.value) from None
        except WarrantError as error:
            if str(error) == 'MOD_AGENT_SEARCH_QUOTA':
                raise ExactCallError('MOD_AGENT_SEARCH_QUOTA') from None
            raise ExactCallError('READ_WARRANT_DENIED') from None
        check(ack.get('local_step_now') is True, 'READ_START_UNKNOWN')

        def confirm(tx):
            snapshot = self._verify(tx, review)
            self.ledger.require_active_in_transaction(tx, review.warrant, consumed=True)
            if session_search is not None:
                _, state = self.journal._verify_intent(tx, review.warrant, snapshot)
            else:
                _, state = self.journal._load(tx, review.warrant)
            check(state and state['operation'] == operation and state['resolution'] is None,
                  'READ_START_UNKNOWN')
        self.journal._run(self.core.local_operator(Capability.READ), Capability.READ, confirm)

    def settle(self, review, receipt, readback):
        check(self._releasing == (review.key, threading.get_ident()), 'READ_START_REQUIRED')
        warrant = review.warrant
        resolution = Reconciliation(
            warrant.operation_hash, Applied('read-effect'),
            EvidenceRef('read-effect', 'receipt', 'sha256:' + receipt, 'v1'),
            EvidenceRef('read-proof', 'independent-readback', 'sha256:' + readback, 'v1'))
        def resolve(tx):
            if 'owner_session_read_v2' in json.loads(review.operation)['payload']:
                return self.journal.apply_resolution_in_transaction(
                    tx, warrant, warrant.lease_epoch, resolution, read_review=review)
            self._verify(tx, review)
            return self.journal.apply_resolution_in_transaction(tx, warrant, warrant.lease_epoch, resolution)
        self.journal._run(self.core.local_operator(Capability.COMMIT), Capability.COMMIT, resolve)


class ReadTurn:
    def __init__(self, host, session, turn, goal, model, guard):
        check(type(host) is ReadHost and guard is not None, 'READ_HOST_REQUIRED')
        self.host, self.guard = host, guard
        self.session, self.turn, self.goal, self.model = session, turn, goal, model
        self.base = None
        self.ordinal = 0
        self.managed = self.route_guard = self.sealed_receipt = self.verified_result = None
        self.spark_path = None
        self.owner_search = None
        self._terminal = False
        self._active = None

    def _guard(self):
        self.guard()
        if self.route_guard is not None:
            self.route_guard()
        else:
            check(self.managed is None)

    def verify_continuation(self, agent, observation, call):
        from providers.tool_calling import ExecutionReceipt
        from runtime.mission.modular_hsce import binding_observation

        self._guard()
        check(self.managed and self.base and not self._terminal and len(agent.execution['attempts']) == 1,
              'READ_SETTLEMENT_REQUIRED')
        attempt, = agent.execution['attempts']
        result = dict(observation.data)
        check(result.pop('receipt_sha256', None) == self.sealed_receipt == attempt.get('receipt_sha256')
              == ExecutionReceipt.seal(attempt) and self.sealed_receipt is not None
              and attempt['conversation_sha256'] == digest(self.managed)
              and attempt['native_call_sha256'] == digest(call.to_wire()) and attempt['tool'] == call.name
              and attempt['operation_sha256'] == self.base.operation_hash
              and attempt['warrant_sha256'] == self.base.digest()
              and attempt['session_id'] == agent.task.session_id and attempt['task_id'] == agent.task.task_id
              and attempt['evidence_scope_id'] == agent.task.evidence_scope_id
              and result.pop('outcome', None) == attempt['outcome']
              and result.pop('task_binding', None) == binding_observation(agent.task)
              and digest(result) == attempt['result_sha256'] == self.verified_result, 'READ_OBSERVATION_MISMATCH')
        reader = self.host.core.local_operator(Capability.READ)
        status = self.host.journal.inspect(reader, self.base)
        check(status['outcome']['contract_type'] == 'Applied' and status['grants_replay'] is False,
              'READ_SETTLEMENT_REQUIRED')

    def begin_io(self, name, args):
        check(self._active is not None, 'READ_START_REQUIRED')
        review, thread, state = self._active
        view = json.loads(review.view)
        check(thread == threading.get_ident() and not state and name == view['tool']
              and args == view['arguments'], 'READ_START_REQUIRED')
        check(self.host._releasing == (review.key, thread)
              and self.host.ledger.clock() < review.warrant.expires_at, 'READ_START_REQUIRED')
        self._guard()
        state['started'] = True

    def verify_started(self, review):
        """Revalidate the exact consumed READ on its issuing thread at the send fence."""
        host, active = self.host, self._active
        check(active and active[0] is review and active[1] == threading.get_ident()
              and active[2] == {'started': True} and host._releasing == (review.key, active[1])
              and host.ledger.clock() < review.warrant.expires_at, 'OWNER_READ_SCOPE_DENIED')

        def verify(tx):
            host._verify(tx, review)
            host.ledger.require_active_in_transaction(tx, review.warrant, consumed=True)

        host.journal._run(host.core.local_operator(Capability.READ), Capability.READ, verify)
    def observe(self, result, proof):
        review, thread, state = self._active
        check(thread == threading.get_ident() and state == {'started': True} and proof,
              'READ_PROOF_REQUIRED')
        state.update(result=digest(result), proof=digest([review.binding(), proof]))

    def settle(self, result):
        review, thread, state = self._active
        check(thread == threading.get_ident() and state.get('result') == digest(result)
              and not state.get('settled'), 'READ_OBSERVATION_MISMATCH')
        receipt = digest([review.binding(), state['result']])
        self.host.settle(review, receipt, state['proof'])
        state['settled'] = True
        self.verified_result = state['result']
        return dict(operation_sha256=review.warrant.operation_hash, readback_sha256=state['proof'],
                    warrant_sha256=review.warrant.digest(), target_revision=review.warrant.expected_target_revision)


    def _prepare(self, frame, tool, args, outcome, backend, deadline, budget, *, pair_preview=None):
        host = self.host
        host.current()
        self._guard()
        check(frame.session_id == hashlib.sha256(self.session.encode()).hexdigest()
              and frame.turn_id == self.turn and (frame.original_input or frame.goal) == self.goal)
        commander = tool == 'mcp_public_license'
        owner_read = tool == public_web.OWNER_READ
        check(commander or owner_read or tool in ('web_search', 'web_fetch', 'zenodo_search', SPARK_READ),
              'READ_TARGET_HELD')
        if owner_read:
            check(not self.managed and self.spark_path is None and not self.ordinal
                  and set(args) == {'url'} and args['url'] == self.goal, 'READ_TARGET_HELD')
            target, provider = args['url'], 'owner-public-read'
            parsed = public_web.owner_page_url(target)
        elif commander:
            check(args == {})
            target, provider = 'LICENSE', 'mcp-public-file'
        elif tool == SPARK_READ:
            check(not self.managed and set(args) == {'url'}, 'READ_TARGET_HELD')
            target, provider = args['url'], 'spark-brokered-dom'
            public_web.page_url(target)
        elif tool == 'web_fetch':
            target = args['url']
            provider = public_web.ZENODO.host if public_web.zenodo_record_id(target) else 'public-navigation'
        elif tool == 'zenodo_search':
            target = provider = public_web.ZENODO.host
        else:
            check(backend in (public_web.BRAVE, public_web.WIBY) and backend is public_web.search_provider(),
                  'SEARCH_PROVIDER_CHANGED')
            target = provider = backend.host
        brave = tool == 'web_search' and backend is public_web.BRAVE
        adapter = 'modular_commander' if commander else 'modular_web_agent'
        if owner_read:
            adapter = 'PublicNavigationBroker.render_owner'
        search = self.owner_search
        if search is not None:
            from runtime.mission.owner_public_search import SearchMission
            check(type(search) is SearchMission and search.turn is self and not self.managed
                  and self.spark_path is None and not pair_preview, 'OWNER_SEARCH_SCOPE_DENIED')
            adapter, provider, target = search.admit(tool, args, self.ordinal)
        revision = digest([host.source, adapter, tool, target])
        scope = host.ledger.scope
        owner = digest(scope)
        reader = host.core.local_operator(Capability.READ)
        check(self.model in reader.model_binding_ids, 'READ_MODEL_DENIED')
        epoch = host.journal.governor.inspect(reader)['epoch']
        now = host.ledger.clock()
        expiry = now + timedelta(seconds=min(90, deadline - time.monotonic()))
        if self.base:
            expiry = min(expiry, self.base.expires_at)
        check(expiry > now, 'READ_REVIEW_EXPIRED')
        self.ordinal += 1
        nonce = digest([SCHEMA, owner, self.turn, self.ordinal])
        view = dict(state='REVIEW_REQUIRED', lane='commander' if commander else 'native_auto',
                    goal=self.goal, arguments=args, target=target, tool=tool, outcome=outcome,
                    scope=frame.evidence_scope_id, task=frame.task_id, turn=self.turn,
                    session=frame.session_id, model=self.model, route='openrouter',
                    adapter=adapter, provider=provider, revision=revision, source=host.source, epoch=epoch,
                    constraints=sorted(frame.authorization_constraints), binding=digest(frame.journal()),
                    base=self.base.digest() if self.base else None, expires=expiry.isoformat(),
                    month=budget.month if brave else None, brave_requests=int(brave), brave_limit=budget.brave_cap if brave else None,
                    nominal_usd='0.005' if brave else '0', risk_units=1)
        if owner_read:
            view.update(lane=public_web.OWNER_PROFILE, route='networkless-chromium',
                        method='GET', redirects=0, model_calls=0, formal_live44=False,
                        transport='HTTPS' if parsed.scheme == 'https' else 'HTTP_PLAINTEXT')
        if search is not None:
            view.update(search.review_fields(tool))
        if pair_preview is not None:
            check(not self.managed and tool == SPARK_READ and pair_preview['target'] == target
                  and pair_preview['read'] == outcome, 'SPARK_PREVIEW_LOST')
            view['spark_pair'] = pair_preview
        if self.managed:
            from providers.tool_calling import NATIVE_FIXTURE_FAMILIES
            endpoint, capability_revision, proposal = self.managed
            check(not commander and endpoint in {'fixture://' + family for family in NATIVE_FIXTURE_FAMILIES})
            view.update(route=endpoint, capability_revision=capability_revision, native_proposal_sha256=proposal)
        fingerprint = 'sha256:' + digest([tool, target, adapter])
        payload = dict(schema='aioa.local-operation.v2', producer=SCHEMA, policy_epoch=epoch,
                       principal_session_id=reader.actor_session_id, assignment=reader.assignment_revision,
                       brave_month=view['month'], brave_limit=view['brave_limit'],
                       review=digest(view), arguments=digest(args), nonce=nonce, task=frame.task_id)
        if self.managed or owner_read or search is not None:
            payload['model_route'] = view['route']
        if search is not None and search.profile.session_search:
            from runtime.mission.owner_session_risk import WINDOW, binding
            payload[WINDOW] = binding(view)
        operation = dict(operation_class='READ', target_fingerprint=fingerprint,
                         expected_target_revision=revision, payload=payload)
        ddr = DecisionDependencyRoot((EvidenceRef('owner-read','task','sha256:'+digest(view),'v1'),
                                      EvidenceRef('adapter','context','sha256:'+revision,'v1')))
        warrant = EffectWarrant(warrant_id=nonce, task_id=frame.task_id, owner_scope=owner,
            operation_class='READ', operation_hash='sha256:'+digest(operation),
            target_fingerprint=fingerprint, expected_target_revision=revision,
            revision_policy=RevisionPolicy.REQUIRE, decision_dependency_root=ddr, lease_epoch=epoch,
            authority_scope=AuthorityScope(('READ',), fingerprint, RiskLevel.MODERATE, Money(Decimal(0),'USD'),
                                           now, expiry, owner, frame.task_id),
            approval_digest='sha256:'+'0'*64, money_reservation_id='NONE', risk_reservation_id=nonce,
            nonce=nonce, issued_at=now, expires_at=expiry)
        warrant = replace(warrant, approval_digest=approval_digest(warrant))
        reservation = ReservationRequest(nonce, frame.task_id, provider, self.model, digest(operation), 0, 1)
        return Review(canonical_json_bytes(dict(view, review_digest=warrant.approval_digest)),
                      canonical_json_bytes(operation), warrant, reservation, self.base)

    @contextmanager
    def release(self, frame, tool, args, outcome, backend, cancel, deadline, budget=None):
        host = self.host
        started = False
        try:
            check(not self._terminal and self._active is None, 'READ_TURN_HELD')
            cancel.check(deadline)
            journey = self.spark_path
            preview = None
            if journey is not None:
                from runtime.mission.spark_journey import Journey
                check(type(journey) is Journey and journey.turn is self, 'SPARK_PRIVATE_LINK_REQUIRED')
                preview = journey.preview(frame, tool, args, outcome, cancel, deadline)
            review = self._prepare(frame, tool, args, outcome, backend, deadline, budget, pair_preview=preview)
            approved_at = host.wait(self.session, review, cancel, deadline)
            view = json.loads(review.view)
            if self.owner_search is not None and self.owner_search.live is not None:
                from runtime.mission.owner_public_read import READ_SECONDS
                check(view['route'] == 'owner-public-search-live' and type(approved_at) is float
                      and 0 < approved_at <= time.monotonic(), 'READ_REVIEW_EXPIRED')
                remaining = (review.warrant.expires_at - host.ledger.clock()).total_seconds()
                deadline = min(deadline, approved_at + READ_SECONDS, time.monotonic() + remaining)
                self.owner_search.deadline = deadline
                cancel.check(deadline)
            check(self.spark_path is journey and view.get('spark_pair') == preview, 'SPARK_PREVIEW_LOST')
            question = nullcontext()
            if journey is not None:
                question = journey.prepare(frame, tool, args, outcome, review, cancel, deadline)
            with question, host.gate.hold():
                host.current()
                check(host._releasing is None, 'READ_BUSY')
                check(self.spark_path is journey, 'SPARK_PREVIEW_LOST')
                self._guard()
                cancel.check(deadline)
                check(view['arguments'] == args and view['binding'] == digest(frame.journal())
                      and view['session'] == frame.session_id == hashlib.sha256(self.session.encode()).hexdigest() and view['turn'] == self.turn
                      and view['model'] == self.model and view['goal'] == self.goal
                      and self.base == review.base and self.host is host)
                if tool == 'web_search':
                    check(backend is public_web.search_provider(), 'SEARCH_PROVIDER_CHANGED')
                brave = bool(view['brave_requests'])
                with budget.lock if brave else nullcontext():
                    if brave:
                        budget.check_brave()
                        check(budget.brave_cap == view['brave_limit'])
                    cancel.check(deadline)
                    started = True
                    if self.owner_search is not None and self.owner_search.profile.session_search:
                        host.start(review, session_search=self.owner_search)
                    else:
                        host.start(review)
                    if brave:
                        budget.brave += 1
                        budget.persist()
                self._guard()
                cancel.check(deadline)
                state = {}
                check(host._releasing is None, 'READ_BUSY')
                host._releasing = review.key, threading.get_ident()
                self._active = review, threading.get_ident(), state
                try:
                    yield review
                    check(state.get('settled'), 'READ_SETTLEMENT_UNKNOWN')
                finally:
                    self._active = None
                    host._releasing = None
                self.base = self.base or review.warrant
        except ExactCallError:
            self._terminal = True
            raise
        except Exception:
            self._terminal = True
            raise ExactCallError('READ_START_UNKNOWN' if started else 'READ_APPROVAL_HELD') from None
