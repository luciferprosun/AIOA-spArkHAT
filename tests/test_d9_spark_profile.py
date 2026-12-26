"""OFFLINE_FIXTURE acceptance for the paired ReadHost and Spark entrypoint."""

from contextlib import ExitStack, contextmanager
from functools import partial
import json
import os
from pathlib import Path
import socket
import sys
import time
from types import SimpleNamespace

import pytest

from d9_support import offline_dom, owner
from providers import modular_openrouter
from providers.exact import ExactCallError
from runtime import webapp
from runtime.browser_agent.public_navigation import PublicNavigationBroker
from runtime.browser_agent.sparkhat_browser import document
from runtime.browser_agent.sparkhat_browser.p1_bridge import P1QualificationBridge
from runtime.browser_agent.sparkhat_browser.p1_launch import ATTEMPT_PLAN, TARGET
from runtime.core_admission import AdmissionError, Capability
from runtime.meta_hackathon import runtime_adapter
from runtime.mission import spark_p1_qualification as p1, spark_tool_contract as spark
from runtime.mission.model_entrypoint import ToolGrant
from runtime.mission.modular_chat import CODING, CONNECTIONS, DOCUMENTS, MEMORY, MISSION
from runtime.mission.question import QuestionMission
from test_live40_native_auto import Fixture, PAGE, task, tool
from test_spark_browser_pdf import MODEL, SECRET, request

SITE = 'e' * 64
COMPOSITION = 'c' * 64
MARKER = 'OFFLINE_FIXTURE'
GOAL = f'Read {PAGE} with Spark Browser and report the evidence'


def forbidden(*args, **kwargs):
    pytest.fail('Unexpected socket, provider, browser or live activation in OFFLINE_FIXTURE')


@pytest.fixture
def profile_args(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    for name, body in (
        ('operator.env', f'AIOA_QUESTION_TOKEN={SECRET}\n'),
        ('read-host.env', f'MODEL_ID={MODEL}\nTASK_RISK_UNITS=5\nPROVIDER_RISK_UNITS=8\nGLOBAL_RISK_UNITS=12\n'),
    ):
        path = tmp_path / name
        path.write_text(body)
        path.chmod(0o600)
    monkeypatch.setenv('AIOA_AGENT_LOOP', '1')
    monkeypatch.setenv('AIOA_MODULAR_CODING', '1')
    monkeypatch.setenv('AIOA_AGENT_TURN_USD', '0.10')
    monkeypatch.setenv('AIOA_AGENT_MONTHLY_USD', '0.20')
    monkeypatch.setattr(runtime_adapter, '_desktop_operator_uid', lambda: (os.getuid(), {'uid': os.getuid()}))
    monkeypatch.setattr(socket, 'socket', forbidden)
    monkeypatch.setattr(socket, 'getaddrinfo', forbidden)
    monkeypatch.setattr(webapp, 'make_server', forbidden)
    monkeypatch.setattr(modular_openrouter, '_complete', forbidden)
    monkeypatch.setattr(document, 'render', forbidden)
    return ['--modular-question', 'LIVE', '--modular-web-agent', '--modular-read-host',
            '--state-dir', str(tmp_path), '--host', '127.0.0.1', '--port', '40920',
            '--spark-p1-site-sha256', SITE]


def test_combined_flags_and_single_core(profile_args, monkeypatch):
    questions = []

    @contextmanager
    def server(host, port, service):
        assert (host, port) == ('127.0.0.1', 40920)
        question = service.question
        questions.append(question)
        chat = question.modular
        read = chat.read_host
        assert question.core is read.core is read.journal.governor.core is question.runtime._memory_patch_admission
        assert read.ledger.runner is read.journal.governor.runner
        assert read.gate is question.core.execution_gate is read.ledger.runner.execution_gate
        assert read.journal._read_producer is read
        assert chat.spark_p1.browser_broker is chat.connect.browser_broker
        assert chat.spark_p1.private_site_sha256 == SITE
        assert chat.connect.browser_broker._source == (read.source['head'], read.source['seal'])
        assert chat.read_only and chat.agent_loop and not chat.coding
        assert chat.connect.github_app is chat.nosana is chat.swarm is None
        yield SimpleNamespace(server_port=port, serve_forever=lambda: None)

    umask = os.umask(0o077)
    try:
        for flag, value, error in (
            ('--port', '40917', 'P1_QUALIFICATION_PROFILE_REQUIRED'),
            ('--host', '0.0.0.0', 'MOD_PRIVATE_LOOPBACK_REQUIRED'),
            ('--modular-question', 'READY', 'MOD_AGENT_LIVE_REQUIRED'),
            ('--spark-p1-site-sha256', 'not-a-digest', 'P1_QUALIFICATION_PROFILE_REQUIRED'),
        ):
            argv = profile_args.copy()
            argv[argv.index(flag) + 1] = value
            monkeypatch.setattr(sys, 'argv', ['webapp', *argv])
            with pytest.raises(SystemExit, match=error):
                webapp.main()
        monkeypatch.setattr(sys, 'argv', ['webapp', *profile_args, '--modular-host-github-app'])
        with pytest.raises(SystemExit, match='MOD_PRIVATE_LOOPBACK_REQUIRED'):
            webapp.main()
        omitted = profile_args.copy()
        del omitted[omitted.index('--host'):omitted.index('--host') + 2]
        monkeypatch.setattr(sys, 'argv', ['webapp', *omitted])
        with pytest.raises(SystemExit, match='P1_QUALIFICATION_PROFILE_REQUIRED'):
            webapp.main()
        monkeypatch.setattr(sys, 'argv', ['webapp', *profile_args])
        with monkeypatch.context() as denied:
            def no_owner():
                raise AdmissionError()

            denied.setattr(runtime_adapter, '_desktop_operator_uid', no_owner)
            with pytest.raises(SystemExit, match='READ_OWNER_ADMISSION_REQUIRED'):
                webapp.main()
        root = Path(profile_args[profile_args.index('--state-dir') + 1])
        with pytest.raises(ExactCallError, match='READ_PROFILE_DENIED'):
            QuestionMission(root, modular='LIVE', modular_web_agent=True, modular_read_only=True,
                            spark_p1_site_sha256=SITE)
        monkeypatch.setattr(webapp, 'make_server', server)
        webapp.main()
    finally:
        os.umask(umask)
    question, = questions
    assert question.modular.writer is None and not question.core.configured
    assert question.modular.read_host.gate._closed


@pytest.fixture
def combined(profile_args, tmp_path, monkeypatch):
    hub = Fixture(tmp_path)
    with webapp._modular_question(webapp._parser().parse_args(profile_args)) as question, ExitStack() as cleanup:
        hub.question = question
        hub.login()
        question.modular.live._catalog[MODEL] = {
            'id': MODEL, 'price_class': 'FREE', 'pricing_usd': {'prompt': '0', 'completion': '0', 'request': '0'},
            'supported_parameters': ['tools', 'tool_choice', 'max_tokens', 'parallel_tool_calls'],
        }
        question.modular.live._reason = None
        monkeypatch.setattr(modular_openrouter, 'read_openrouter_api_key', lambda: 'fixture-key-unused')
        monkeypatch.setattr(modular_openrouter, '_complete', hub.complete)
        owner(hub, cleanup)
        yield hub
    assert not question.modular.pending and question.modular.writer is None and not hub.wire.open_sockets


def post(hub, action, **fields):
    return request(hub.question, p1.PATH, token=hub.tokens[0], body={'action': action, **fields})


def test_combined_owner_and_read_only_fences(combined, monkeypatch):
    q, token = combined.question, combined.tokens[0]
    assert request(q, p1.PATH, token=token, auth=False)[0] == 401
    assert request(q, p1.PATH, token='foreign')[0] == 403
    for path in (CODING, CONNECTIONS, DOCUMENTS, MEMORY, MISSION, '/api/mod/modules', '/api/mod/mode'):
        assert request(q, path, token=token, body={})[1]['error'] == 'READ_PROFILE_DENIED'
    assert post(combined, 'plan', target='https://other.example.com/')[1]['error'] == 'P1_REQUEST_DENIED'

    host = q.modular.read_host
    broker = q.modular.connect.browser_broker
    for object_, field, value, code in (
        (q.modular, 'read_host', None, 'READ_HOST_REQUIRED'),
        (q.modular.connect, 'browser_broker', None, 'BROWSER_DOCUMENT_BROKER_UNBOUND'),
        (q.modular.connect, 'browser_broker', PublicNavigationBroker(), 'BROWSER_DOCUMENT_BROKER_UNBOUND'),
        (broker, '_source', ('0' * 40, '1' * 64), 'READ_SOURCE_CHANGED'),
        (q.modular.spark_p1, 'process_id', os.getpid() + 1, 'P1_QUALIFICATION_UNAVAILABLE'),
        (q._sessions[token], 'expires', 0, 'QUESTION_SESSION_REQUIRED'),
    ):
        with monkeypatch.context() as fault:
            fault.setattr(object_, field, value)
            assert post(combined, 'plan')[1]['error'] == code
            assert q.modular.spark_p1.active is None
    manager = q.core.local_operator(Capability.MANAGE)
    host.journal.governor.set_kill(manager, True)
    assert post(combined, 'plan')[1]['error'] == 'READ_EPOCH_CHANGED'
    assert q.modular.spark_p1.active is None


@pytest.fixture
def p1_fixture(combined, monkeypatch):
    state = SimpleNamespace(launches=[], closed=[], cleanup='SIMULATED', late=lambda: None)

    class ReviewedFixture:
        def __init__(self, *, scope, cancel, **kwargs):
            self.scope, self.cancel = scope, cancel

        def qualification_readback(self):
            return {'composition': {'composition_sha256': COMPOSITION, 'grant_sha256': self.scope.digest},
                    'budget': {'attempts': 0}, 'cleanup': 'NOT_LAUNCHED'}

        def dispatch_exact(self, digest):
            self.cancel.check(self.scope.expires)
            state.launches.append(digest)
            state.late()
            return {'fixture': MARKER, 'cleanup': state.cleanup,
                    'budget': {'attempt_order': ATTEMPT_PLAN, 'attempts': len(ATTEMPT_PLAN)},
                    'process_binding': {'fixture': MARKER},
                    'broker': {'scope_sha256': self.scope.digest, 'transport': 'CHROMIUM_CONNECT',
                               'final_url': TARGET}}

    def relay(bridge):
        return SimpleNamespace(close=lambda: state.closed.append(MARKER)), bridge._owner_root / 'fixture.sock'

    monkeypatch.setattr(P1QualificationBridge, '_open_relay', relay)
    monkeypatch.setattr(p1, 'P1QualificationBridge', partial(P1QualificationBridge, reviewed_factory=ReviewedFixture))
    monkeypatch.setattr(PublicNavigationBroker, 'activate_spark', forbidden)
    return state


def composition(hub):
    q, token = hub.question, hub.tokens[0]
    plan = post(hub, 'plan')[1]['plan']
    assert plan['attempt_plan'] == list(ATTEMPT_PLAN) and plan['private_site_sha256'] == SITE
    assert plan['target'] == TARGET and plan['limits']['max_tabs'] == 2 and plan['limits']['wire_bytes'] == 10 << 20
    other = hub.login()
    body = {'action': 'approve_plan', 'plan_sha256': plan['plan_sha256']}
    assert request(q, p1.PATH, token=other, body=body)[1]['error'] == 'P1_REVIEW_REQUIRED'
    assert post(hub, 'dispatch', composition_sha256=plan['plan_sha256'])[1]['error'] == 'P1_COMPOSITION_REQUIRED'
    return request(q, p1.PATH, token=token, body=body)[1]['composition_sha256']


@pytest.mark.parametrize('fault', ['expired', 'late-stop', 'late-revoke'])
def test_p1_expiry_and_late_receipt_are_fenced(combined, p1_fixture, fault):
    q = combined.question
    digest = composition(combined)
    assert not p1_fixture.launches
    review = q.modular.spark_p1.active
    if fault == 'expired':
        object.__setattr__(review.bridge._composition.scope, 'expires', time.monotonic() - 1)
        expected = 'P1_BRIDGE_GRANT_EXPIRED'
    else:
        # Exercise the settlement fence against a late verifier-shaped result.
        p1_fixture.cleanup = 'VERIFIED'
        if fault == 'late-stop':
            p1_fixture.late = lambda: request(q, '/api/mod/stop', token=combined.tokens[0], body={})
            expected = 'CANCELLED'
        else:
            p1_fixture.late = lambda: q._sessions.pop(combined.tokens[0])
            expected = 'QUESTION_SESSION_REQUIRED'
    receipt = post(combined, 'dispatch', composition_sha256=digest)[1]
    assert receipt['state'] == 'HELD' and receipt['reason'] == expected
    assert p1_fixture.launches == ([] if fault == 'expired' else [COMPOSITION])
    assert p1_fixture.closed == [MARKER]
    assert q.modular.spark_p1.verified_source is q.modular.spark_p1.active is q.modular.connect.browser_broker._spark is None
    assert not Path(review.directory.name).exists()


def test_named_spark_uses_native_warrant_after_offline_fixture(combined, p1_fixture, monkeypatch):
    q = combined.question
    broker = q.modular.connect.browser_broker
    name = spark.transport_name(spark.READ)
    assert combined.ask(GOAL)[1]['state'] == 'HELD'
    assert not combined.posts and not combined.wire.requests
    digest = composition(combined)
    receipt = post(combined, 'dispatch', composition_sha256=digest)[1]
    assert receipt['state'] == 'HELD' and receipt['cleanup'] == 'SIMULATED'
    assert receipt['result']['fixture'] == MARKER and receipt['trial_consumed']
    assert receipt['result']['broker']['scope_sha256'] == receipt['composition']['grant_sha256']
    assert broker._spark is q.modular.spark_p1.verified_source is None
    assert combined.ask(GOAL)[1]['state'] == 'HELD'  # The persisted receipt cannot enable Spark.
    assert not combined.posts and not combined.wire.requests

    # Replace only the host readiness and I/O in this test. The actual broker
    # builds and verifies the scoped readback. The journal and model wire are real paths.
    monkeypatch.setattr(broker, '_spark', q.modular.spark_p1)
    monkeypatch.setattr(broker, '_wire', combined.wire)
    monkeypatch.setattr(PublicNavigationBroker, 'spark_enabled', property(lambda instance: instance is broker))
    dom = offline_dom(combined, monkeypatch, PAGE.rsplit('/', 1)[0] + '/details')
    combined.wire.responses = [combined.wire.ok(
        f'<title>{MARKER}</title>Visible fixture evidence <a href="/details">Details</a>'.encode())]

    def fixture_render(body, mime, url, binding, source, site, *, cancel, deadline):
        cancel.check(deadline)
        assert MARKER.encode() in body and (mime, url, source, site) == ('text/html', PAGE, broker._source, SITE)
        assert combined.claim()['execution']['attempts'][-1]['state'] == 'DISPATCH_INTENT'
        return {'title': MARKER, 'text': 'Visible fixture evidence', 'full_text': 'Visible fixture evidence',
                'truncated': False, 'dom': dom}

    monkeypatch.setattr(document, 'render', fixture_render)
    proposal = tool(name, {'url': PAGE, 'task': task(GOAL, [(GOAL, spark.READ, 'READ')])})
    combined.responses = [proposal, combined.facts((1, 'main', 'excerpt', 'Visible fixture evidence'))]
    code, response = combined.ask(GOAL, ident='2')
    assert code == 200 and 'Visible fixture evidence' in response.get('reply', ''), response
    assert len(combined.wire.requests) == 1
    wire = combined.posts[0]
    grant = ToolGrant.admit(wire['tools'], wire['tool_choice'])
    assert set(grant.names) == {name, 'task_bind'}
    (review, view, _), = combined.reviews
    attempt, = response['execution']['attempts']
    assert view['tool'] == attempt['tool'] == spark.READ
    assert view['task'] == attempt['task_id'] and view['provider'] == 'spark-brokered-dom'
    assert attempt['operation_sha256'] == review.warrant.operation_hash
    host = q.modular.read_host
    principal = host.core.local_operator(Capability.READ)
    assert host.journal.inspect(principal, review.warrant)['outcome']['contract_type'] == 'Applied'
    logical = json.loads(combined.posts[1]['messages'][-1]['content'])['untrusted_web_data']
    assert logical['title'] == MARKER and logical['content_is_untrusted'] is True and logical['generation'] == 1
    element, = logical['elements']
    assert element == {'role': 'link', 'operation': 'click', 'label': 'Details', 'reference': element['reference']}
    assert len(element['reference']) == 32 and '/details' not in json.dumps(logical)
    page, = combined.claim()['page_reads']
    assert page['receipt']['transport_scope_sha256']
    assert page['spark_receipt']['readback_sha256'] == page['receipt']['receipt_sha256']
