"""Authenticated in-process owner for synthetic HTTP fixtures only."""
import threading

from runtime.core_admission import Capability, CoreAdmission, LocalOwnerAssignment, OwnerScope
from runtime.memory_patch.persistence.ports import TransactionRunner, LocalCoreRecordFactory
from runtime.mission.governor import CoreDualGovernor, GovernorPolicy, Limits
from runtime.mission.intent import CoreIntentJournal
from runtime.mission.modular_read import PATH, ReadTurn
from runtime.mission.warrant import CoreWarrantLedger
from runtime.red_hat.native_stop_gate import NativeStopCasGate, bind_transaction_runner
from test_spark_browser_pdf import MODEL, request


def journal(root, resources):
    scope = OwnerScope('local', 'operator', 'question', 'assistant')
    purposes = {Capability.READ, Capability.PROPOSE, Capability.OWNER_APPROVAL,
                Capability.COMMIT, Capability.MANAGE}
    core = CoreAdmission(LocalOwnerAssignment(scope, purposes, {'research'}, {MODEL}, operator_approved=True))
    gate = NativeStopCasGate(str(root))
    resources.callback(gate.close)
    runner = TransactionRunner(core, LocalCoreRecordFactory(root / 'read.sqlite3', core))
    resources.callback(runner.close)
    bind_transaction_runner(runner, gate)
    limit = Limits(0, 120)
    governor = CoreDualGovernor(core, runner, GovernorPolicy(scope, 'question-read', limit, limit, limit))
    governor.start_epoch(core.local_operator(Capability.MANAGE))
    return CoreIntentJournal(CoreWarrantLedger(core, runner, scope), governor)


def commander_turn(hub, turn='0' * 32):
    from runtime.mission.modular_commander import CommanderTurn, LICENSE
    q, token = hub.question, hub.tokens[-1]
    session = q._sessions[token].identity_sha256
    read = ReadTurn(q.modular.read_host, session, turn, 'Read LICENSE', MODEL,
                    lambda: q.request(token, 'GET', PATH))
    return CommanderTurn([LICENSE], 'Read LICENSE', turn, read_turn=read)


def owner(hub, resources):
    hub.reviews = []
    hub.decide = lambda review: 'approve'
    stop = threading.Event()
    errors = []

    def respond():
        try:
            while not stop.wait(.005):
                q = hub.question
                host = q.modular.read_host
                if host is None:
                    continue
                for session, (review, event, _) in tuple(host.pending.items()):
                    if event.is_set():
                        continue
                    token = next(t for t in hub.tokens if t in q._sessions and q._sessions[t].identity_sha256 == session)
                    status, view = request(q, PATH, token=token)
                    assert status == 200 and view['review_digest'] == review.warrant.approval_digest
                    hub.reviews.append((review, view, len(hub.posts)))
                    action = hub.decide(view)
                    code, response = request(q, PATH, token=token, body={
                        'action': action, 'review_digest': view['review_digest']})
                    assert code == 200 and response['state'] == ('APPROVED' if action == 'approve' else 'DENIED')
        except Exception as error:
            errors.append(error)
            event.set()

    thread = threading.Thread(target=respond)
    thread.start()

    def close():
        stop.set()
        thread.join(3)
        assert not thread.is_alive()
        if errors:
            raise errors[0]
    resources.callback(close)
