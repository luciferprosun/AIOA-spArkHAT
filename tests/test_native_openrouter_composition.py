"""The OpenRouter contract is exercised offline with provider I/O intercepted."""

import base64
from contextlib import contextmanager
from dataclasses import asdict, replace
from datetime import UTC, datetime
import json
import re
import subprocess
from tempfile import TemporaryFile
from types import SimpleNamespace

import pytest

from critical_loop.policy import CostPolicy, INPUT_BOUND_POLICY
from critical_loop.service import CriticalPromptLoopService, SEQUENCE
from providers.exact import CancellationToken, ExactCallError
from providers.modular_openrouter import ModularOpenRouter
from runtime.core_admission import AdmissionError
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.meta_hackathon.native_authority import NativeHostCompositionConfig
from runtime.meta_hackathon.runtime_adapter import NativeMobileComposition
from runtime.mission.git_publish import AIOA_REPOSITORY_ID, GitSourceSnapshot
from runtime.mission.openrouter_cpl import OpenRouterCodingCPL, _CPLTransport
from runtime.mission.project_recipe import PythonFunctionCase, PythonRepositoryRecipe
from runtime.mission.rapid_coding import ManagedPythonEnrollment
from runtime.mission.repair import TEST_STAGES
from runtime.mission.sandbox_contracts import PYTHON_ARGV
from runtime.mission.warrant import WarrantError
from runtime.mission.worker import Task
from runtime.providers.exact import CancellationToken as NativeCancellationToken

from nz13_native_foundation_support import config_data


def _git_pdf_blob_oid(repository, raw_pdf):
    from runtime.mission.git_publish import PDF_MAX_BYTES

    assert 0 < len(raw_pdf) <= PDF_MAX_BYTES
    # Use the same system Git provisioned for the host acceptance tests.
    repository.mkdir()
    env = {"PATH": "/usr/bin:/bin", "HOME": str(repository), "LANG": "C.UTF-8",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_NO_REPLACE_OBJECTS": "1"}
    subprocess.run(["/usr/bin/git", "init", "--bare", "--template=", "--object-format=sha1"],
                   cwd=repository, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, check=True, timeout=5)
    with TemporaryFile(dir=repository) as pdf:
        pdf.write(raw_pdf)
        pdf.seek(0)
        with subprocess.Popen(["/usr/bin/git", "hash-object", "-t", "blob", "--no-filters", "--stdin"],
                              cwd=repository, env=env, stdin=pdf, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as git:
            try:
                # Git emits one short OID. The pipe and deadline bound unexpected output.
                assert git.wait(timeout=5) == 0
                output = git.stdout.read(42)
            except subprocess.TimeoutExpired:
                git.kill()
                raise
    assert re.fullmatch(rb"[0-9a-f]{40}\n", output)
    return output[:-1].decode("ascii")


def profile(tmp_path):
    data = config_data(tmp_path)
    from runtime.mission.git_publish import GitTreeSnapshot, git_object

    blobs = {name: git_object('blob', b'fixture') for name in ('LICENSE', 'README.md')}
    source = GitSourceSnapshot(str(AIOA_REPOSITORY_ID), "agent-demo", "c" * 40,
                               GitTreeSnapshot.from_regular_blobs(blobs).sha,
                               (("LICENSE", b"fixture"),), publication_projection=True)
    data["source_snapshot"] = {**asdict(source), "files": [
        [path, base64.b64encode(raw).decode()] for path, raw in source.files
    ]}
    data["project_source"].update(repository_id=source.repository_id, workspace_id=source.workspace_id,
                                  base_tree_sha256=source.export_tree_sha256)
    case = PythonFunctionCase("empty", "duration_ms", "total_ms", b"[[]]", b"0")
    recipe = PythonRepositoryRecipe(
        source.repository_id, source.source_base_sha, ("agent-demo/duration_cases.py", "agent-demo/duration_ms.py"), ("agent-demo",),
        tuple((stage, (case,)) for stage in TEST_STAGES), PYTHON_ARGV,
        execution_profile="ISOLATED_PYTHON_FUNCTIONS_V1",
    )
    from runtime.core_admission import OwnerScope
    from runtime.mission.governor import GovernorPolicy, Limits
    import os

    limits = Limits(50000000, 20)
    scope = OwnerScope('local-linux', f'uid-{os.getuid()}', 'aioa-main', 'mobile-status')
    data['bootstrap_policy_digest'] = GovernorPolicy(scope, 'native-mobile-chat-v1', limits, limits, limits).digest
    data.update(profile="OWNED_OPENROUTER_CODING_V1", portable=None, git_target_repository=None,
                recipe=json.loads(recipe.manifest_bytes()), operations=["SANDBOX_EXEC"])
    data["limits_plan"].update(local_git_effects=0, portable_effects=0)
    task = Task("fixture-task", "fixture-run", source.workspace_id, source.repository_id,
                source.source_base_sha, "Review the duration utility.", 450)
    enrollment = ManagedPythonEnrollment(task=task, source_sha256=source.digest, recipe_sha256=recipe.digest,
                                         model="openai/gpt-4.1-mini", not_before=100, expires_at=400,
                                         cpl_budget_usd="0.03")
    return data, enrollment


@pytest.mark.parametrize("final,fields,code", [
    (True, {"tool_calls": [{}]}, "CODING_TOOL_CALL_AFTER_LIMIT"),
    (False, {"function_call": {"name": "legacy"}, "tool_calls": [{}]}, "CODING_LEGACY_FUNCTION_CALL"),
    (False, {}, "CODING_TOOL_CALL_LIST_REQUIRED"),
    (False, {"tool_calls": [{}, {}]}, "CODING_MULTIPLE_TOOL_CALLS"),
])
def test_managed_serial_tool_response_is_bounded_and_never_redispatched(monkeypatch, final, fields, code):
    import time
    from unittest.mock import Mock

    model = "openai/gpt-4.1-mini"
    provider = ModularOpenRouter()
    provider._catalog[model] = {"supported_parameters": ["tools", "tool_choice", "max_tokens"],
                                "pricing_usd": {"prompt": "0.0000004", "completion": "0.0000016"}}
    from providers.exact import ExactRequest
    from providers.messages import ChatMessage
    from runtime.mission.agent_identity import InvocationRole
    from runtime.mission.model_entrypoint import ModelEntrypoint

    request = ModelEntrypoint.prepare(
        ExactRequest('openrouter', model, (ChatMessage('user', 'Review the proposed file.'),),
                     256, max_input_tokens=16384, timeout_seconds=5, max_response_bytes=8192),
        InvocationRole.CODING_WORKER)
    tools = [{'type': 'function', 'function': {'name': 'file_read', 'parameters': {'type': 'object'}}}]
    provider._catalog[model]["price_class"] = "PAID"
    monkeypatch.setattr("providers.modular_openrouter.read_openrouter_api_key", lambda: "offline-placeholder")
    response = {"id": "gen-contract-single", "model": model, "usage": {"cost": "0.001"},
                "choices": [{"message": {"role": "assistant", **fields}, "finish_reason": "tool_calls"}]}
    transport = Mock(return_value=json.dumps(response).encode())
    monkeypatch.setattr("providers.modular_openrouter._complete", transport)
    observe = Mock()
    with pytest.raises(ExactCallError, match=code):
        provider.generate_agent(request, [], tools, CancellationToken(), time.monotonic() + 5,
                                final=final, observe=observe, serial_tools=True)
    transport.assert_called_once()
    outgoing = json.loads(transport.call_args.args[0])
    assert "parallel_tool_calls" not in outgoing
    assert outgoing["provider"]["max_price"] == {"prompt": "0.4", "completion": "1.6", "request": "0"}
    observe.assert_called_once()


def test_private_enrollment_binds_preimage_recipe_cases_and_window(tmp_path):
    data, enrollment = profile(tmp_path)
    spec = NativeHostCompositionConfig.from_dict(data)
    enrollment.check_spec(spec)
    assert spec.openrouter_coding
    assert spec.recipe.execution_profile == "ISOLATED_PYTHON_FUNCTIONS_V1"
    path = tmp_path / "enrollment.json"
    path.write_text(json.dumps({**asdict(enrollment), "task": enrollment.task.to_dict()}))
    path.chmod(0o600)
    assert ManagedPythonEnrollment.load(path) == enrollment
    assert replace(enrollment, expires_at=401).digest != enrollment.digest
    data["recipe"]["stages"][0]["cases"][0]["expected"] = 1
    with pytest.raises(ExactCallError, match="CODING_MANAGED_ENROLLMENT_MISMATCH"):
        enrollment.check_spec(NativeHostCompositionConfig.from_dict(data))
    with pytest.raises(ExactCallError, match="CODING_MANAGED_ENROLLMENT_INVALID"):
        replace(enrollment, expires_at=enrollment.task.deadline_at + 1)


def test_combined_profile_rejects_missing_or_substituted_enrollment_before_admission(tmp_path, monkeypatch):
    data, enrollment = profile(tmp_path)
    spec = NativeHostCompositionConfig.from_dict(data)
    monkeypatch.setattr("runtime.meta_hackathon.runtime_adapter._desktop_operator_uid",
                        lambda: pytest.fail("untrusted configuration reached OS admission"))
    params = {"root": tmp_path / "native", "origin": "https://candidate.example.org:40920",
              "host_composition": spec, "openrouter_coding": True}
    with pytest.raises(AdmissionError):
        NativeMobileComposition(**params)
    with pytest.raises(ExactCallError, match="CODING_MANAGED_ENROLLMENT_MISMATCH"):
        NativeMobileComposition(**params, managed_python=replace(enrollment, source_sha256="e" * 64))
    with pytest.raises(AdmissionError):
        NativeMobileComposition(**params, managed_python=enrollment, offline_candidates=())


def check_managed_chat_entry(question, host, monkeypatch):
    chat = question.modular
    lifecycle = host.foundation.lifecycle
    session = question.create_session()['token']
    model = host.managed_python.model
    request = {'id': '7' * 32, 'prompt': 'Review the duration utility.', 'model': model, 'mode': 'CODING'}
    _, profile = question.request(session, 'GET', '/api/mod/status')
    assert profile['managed_coding_model'] == model
    assert profile['mode'] == 'CODING'
    assert [mode for mode, state in profile['modes'].items() if state == 'READY'] == ['CODING']
    assert 'agent_workspace' not in profile and 'commander_workspace' not in profile
    with pytest.raises(ExactCallError, match='CODING_NATIVE_PROFILE_ONLY'):
        question.request(session, 'POST', '/api/mod/chat', {**request, 'mode': 'AUTO'})
    with pytest.raises(AdmissionError, match='CORE_ADMISSION_DENIED'):
        with lifecycle.openrouter_work(host.openrouter_handoff, '8' * 32, object()):
            pytest.fail('A substitute token entered Native ownership')
    with pytest.raises(ExactCallError, match='CODING_OPENROUTER_MODEL_MISMATCH'):
        question.request(session, 'POST', '/api/mod/chat', {**request, 'model': 'example/other'})

    sends = []

    def complete(body, key, limit, cancel, deadline, *, before_send):
        progress = question.request(session, 'GET', '/api/mod/progress')[1]
        handle = lifecycle._boundary.work_handle
        assert handle.task_id == 'openrouter-' + progress['task_id']
        assert handle.kind == 'OPENROUTER_CODING' and handle.producer is host.coding_tasks
        assert type(cancel) is NativeCancellationToken and cancel is handle.cancel
        assert any(token is cancel for token in chat.pending.values())
        assert progress['events'] == [{'state': 'WAITING_FOR_MODEL', 'tool': None, 'detail': None}]
        if progress['task_id'] == '9' * 32:
            assert question.request(session, 'POST', '/api/mod/stop', {}) == (200, {'state': 'STOP_REQUESTED'})
        if progress['task_id'] == 'b' * 32:
            cancel.check(0)
        if progress['task_id'] == 'a' * 32:
            original = chat.live._catalog[model]['pricing_usd']
            with monkeypatch.context() as change:
                change.setitem(chat.live._catalog[model], 'pricing_usd', {**original, 'prompt': '0.0000002'})
                with pytest.raises(WarrantError, match='CPL_CODING_PROVIDER_CHANGED') as denial:
                    before_send()
                raise denial.value
        before_send()
        cancel.check(deadline)
        payload = json.loads(body)
        assert payload['model'] == model and payload['provider']['allow_fallbacks'] is False
        sends.append(payload['model'])
        return json.dumps({'id': 'gen-entry-fixture-00000001', 'model': model,
            'choices': [{'message': {'role': 'assistant', 'content': 'Fixture review complete.'},
                         'finish_reason': 'stop'}],
            'usage': {'prompt_tokens': 100, 'completion_tokens': 20, 'total_tokens': 120,
                      'cost': '0.00001'}}).encode()

    with monkeypatch.context() as offline:
        offline.setattr('providers.modular_openrouter._complete', complete)
        offline.setattr('providers.modular_openrouter.read_openrouter_api_key', lambda: 'offline-placeholder')
        status, response = question.request(session, 'POST', '/api/mod/chat', request)
        assert status == 200 and response['state'] == 'LIVE'
        assert response['provider_fingerprint'] == chat.coding_effects.formal_cpl.quote()['provider_fingerprint']
        assert response['generations'][0]['cost_usd'] == '0.00001'
        assert response['events'][0]['state'] == 'WAITING_FOR_MODEL'

        for character, code in [('9', 'MOD_STOPPED'), ('a', 'MOD_OUTCOME_UNKNOWN'), ('b', 'DEADLINE_EXCEEDED')]:
            denied = {**request, 'id': character * 32}
            claim = chat.state / f"turn-{denied['id']}.json"
            with pytest.raises(ExactCallError, match=code):
                question.request(session, 'POST', '/api/mod/chat', denied)
            retained = claim.read_bytes()
            record = json.loads(retained)
            assert record['state'] == 'UNKNOWN' and record['automatic_retry'] is False
            assert record['generation_sha256'] is None and record['generations'] == []
            with pytest.raises(ExactCallError, match='MOD_NO_REPLAY'):
                question.request(session, 'POST', '/api/mod/chat', denied)
            assert claim.read_bytes() == retained
    assert sends == [model]
    assert not lifecycle._handles and getattr(lifecycle._boundary, 'work_handle', None) is None


def build_protected_native_host(tmp_path, monkeypatch, *, offline_read_transport=False,
                                origin="https://candidate.example.org:40920"):
    from hashlib import sha256
    import os
    from shutil import copyfile

    from runtime.meta_hackathon.runtime_adapter import current_source
    from runtime.mission.sandbox_linux import prepare_linux_sandbox, save_host_config

    import time

    data, enrollment = profile(tmp_path)
    now = int(time.time())
    enrollment = replace(enrollment, task=replace(enrollment.task, deadline_at=now + 450),
                         not_before=now - 1, expires_at=now + 400)
    monkeypatch.setattr(GitSourceSnapshot, 'verify', lambda self, repository: self.digest)
    base = tmp_path / "openrouter-base"
    spec = NativeHostCompositionConfig.from_dict(data)
    spec.source_snapshot.export(base)
    data["base_root"] = str(base)
    data["host_source"] = dict(zip(("source_sha", "capsule_digest"), current_source(openrouter_coding=True)))
    cache = tmp_path / "sandbox-cache"
    cache.mkdir(mode=0o700)
    python = cache / "python3.12"
    copyfile("/usr/bin/python3.12", python)
    python.chmod(0o500)
    seed = prepare_linux_sandbox(cache / "seed", {"/usr/bin/python3.12": {
        "snapshot": str(python), "bytes": python.stat().st_size, "sha256": sha256(python.read_bytes()).hexdigest(),
    }}, workspace="agent-demo", recipes={"0": {"files": {"recipe.py": b"pass\n"},
                                                "expected": {"unused.txt": b"unused"}}})
    save_host_config(seed)
    descriptor = seed.root / "host-config.json"
    data["sandbox_cache_root"] = str(seed.root)
    data["sandbox_seed"] = {"descriptor_path": str(descriptor), "descriptor_sha256": sha256(descriptor.read_bytes()).hexdigest()}
    spec = NativeHostCompositionConfig.from_dict(data)
    root = tmp_path / "native"
    root.mkdir(mode=0o700)
    operator = root / "operator.env"
    operator.write_text("AIOA_QUESTION_TOKEN=" + "a" * 64 + "\n")
    operator.chmod(0o600)
    monkeypatch.setattr("runtime.meta_hackathon.runtime_adapter._desktop_operator_uid",
                        lambda: (os.getuid(), {"uid": os.getuid(), "method": "FIXTURE_OS_ADMISSION"}))
    host = NativeMobileComposition(root, origin=origin, host_composition=spec,
                                   openrouter_coding=True, managed_python=enrollment,
                                   offline_read_transport=offline_read_transport)
    return host, enrollment


def test_managed_question_https_readiness_after_capacity(tmp_path, monkeypatch):
    import ssl
    from contextlib import ExitStack
    from nz13_native_foundation_support import apply, approve, initialize, review
    from test_mobile_device_console import DeviceConsoleTests
    from runtime.mission.question import QuestionMission
    from runtime.mobile_gateway import wire
    from runtime.webapp import WebRuntimeService

    with ExitStack() as cleanup:
        host, enrollment = build_protected_native_host(tmp_path, monkeypatch, origin="https://host.example.org")
        cleanup.callback(host.close)
        question = QuestionMission(host.root, modular="LIVE", modular_web_agent=True, modular_host_github_app=True,
                                   live_coding=enrollment, modular_native_host=host)
        cleanup.callback(question.close)
        service = WebRuntimeService(question=question)
        transport = DeviceConsoleTests()
        transport.root, transport.app = tmp_path, host
        cleanup.callback(transport.doCleanups)
        request = transport.tls(service)
        create_context = ssl.create_default_context
        with monkeypatch.context() as trust:
            trust.setattr(ssl, "create_default_context", lambda: create_context(cafile=str(tmp_path / "console-test.crt")))
            host.qualify_tls(request.server.server_port)
        control = transport.console_socket(service)
        assert initialize(host)["status"] == "INITIALIZED"
        request_id = "e" * 32
        adoption = control({"op": "sandbox_target_review", "request_id": request_id})["data"]
        assert control({"op": "sandbox_target_approve", "request_id": request_id,
                        "review_digest": adoption["review_digest"]})["data"]["status"] == "ADOPTED"
        capacity = review(host)
        approve(host, capacity)
        receipt = apply(host, capacity)
        assert receipt["status"] == "APPLIED"

        assert transport.redeem(request, control({"op": "console"})["data"])[0] == 200
        status, body = request("GET", "/api/native-operator/session")
        assert status == 200
        session = json.loads(body)
        headers = {"Sec-Fetch-Site": "same-origin", "X-AIOA-Session-Token": session["csrf_token"]}
        route = "/api/native-operator/readiness"
        # The client can finish reading before a request handler returns.
        # Check the capture at the response boundary, including the denied path.
        from runtime.webapp import AOIAWebHandler

        writes = []
        write_json = AOIAWebHandler._write_json

        def observe_write(handler, code, payload, **kwargs):
            if handler.path == route:
                writes.append((int(code), len(host.foundation.access._originals)))
            return write_json(handler, code, payload, **kwargs)

        def unavailable(_host, capture):
            assert id(capture) in host.foundation.access._originals
            raise ValueError("fixture observation unavailable")

        with monkeypatch.context() as delivery:
            delivery.setattr(AOIAWebHandler, "_write_json", observe_write)
            status, body = request("GET", route, headers=headers)
            assert status == 200, json.loads(body).get("error")
            assert writes == [(200, 0)]

        packet = json.loads(body)
        observation = packet["observation"]
        wire.verify(host.identity.spki, packet["signature"], observation)
        assert observation["admission"]["phase"] == "ACTIVE"
        assert observation["governor"]["version"] == receipt["version"]
        assert observation["governor"]["epoch"] == receipt["epoch"]
        assert observation["governor"]["execution_capacity"]["review_digest"] == receipt["review_digest"]
        assert observation["composition_digest"] == host.foundation.spec.digest
        assert service.native_access is host.foundation.access
        assert not host.foundation.access._originals
        with monkeypatch.context() as failed:
            failed.setattr(AOIAWebHandler, "_write_json", observe_write)
            failed.setattr(type(host), "readiness", unavailable)
            denied_status, denied_body = request("GET", route, headers=headers)
            assert denied_status == 403
            assert json.loads(denied_body)["diagnostic"] == "READ_OBSERVATION"
            assert writes == [(200, 0), (403, 0)]
        # This managed UI uses the modular coding enrollment.
        assert not service.native_coding
        assert request("GET", "/api/agent/coding/runtime", headers=headers)[0] in (403, 404)
        for changed, expected in (
            ({"X-AIOA-Session-Token": ""}, "READ_CSRF"),
            ({"Cookie": ""}, "READ_COOKIE"),
            ({"Sec-Fetch-Site": "same-site"}, "READ_FETCH_SITE"),
            ({"Origin": "https://other.example.org"}, "READ_ORIGIN"),
            ({"Forwarded": "for=fixture"}, "READ_PROXY_HEADERS"),
            ({"Host": "other.example.org"}, "READ_HOST"),
        ):
            status, body = request("GET", route, headers={**headers, **changed})
            assert status == 403
            denied = json.loads(body)
            assert denied["diagnostic"] == expected and denied["automatic_retry"] is False
            assert set(denied) == {"ok", "error", "diagnostic", "automatic_retry"}
        with monkeypatch.context() as missing:
            missing.setattr(service, "native_access", None)
            status, body = request("GET", route, headers=headers)
            assert status == 403 and json.loads(body)["diagnostic"] == "READ_ACCESS_UNBOUND"


@pytest.mark.parametrize("report_mode", [None, "https", "chromium-fixture", "connect-response"],
                         ids=["coding", "coding-and-spark-pdf", "coding-and-chromium-pdf", "reject-connect-report"])
def test_native_listener_composition_binds_one_protected_graph(tmp_path, monkeypatch, report_mode):
    from hashlib import sha256
    from pathlib import Path
    import time
    from runtime.mission.question import QuestionMission
    from runtime.browser_agent import public_navigation as navigation
    from nz13_native_foundation_support import apply, approve, fixture_tls, initialize, review
    from runtime.core_admission import Capability
    from runtime.memory_patch.errors import MemoryPatchError
    from runtime.memory_patch.persistence.ports import RecordKind, StoredRecord, TransactionContext

    host, enrollment = build_protected_native_host(tmp_path, monkeypatch)
    spec = host.foundation.spec
    root = host.root
    try:
        browser = None
        if report_mode == "chromium-fixture":
            from test_spark_chromium_document import DOCUMENT, ProcessFixture, WireFixture

            wire_fixture = WireFixture()
            wire_fixture.responses = [wire_fixture.ok(DOCUMENT)]
            chromium_worker = ProcessFixture(wire_fixture)
            browser = navigation.PublicNavigationBroker(
                chromium=True, offline_fixture=navigation.OfflineChromiumFixture(wire_fixture, chromium_worker.run))
        elif report_mode:
            browser = navigation.PublicNavigationBroker()
        question = QuestionMission(root, modular="LIVE", modular_web_agent=True, live_coding=enrollment,
                                   modular_native_host=host, modular_browser_broker=browser)
        try:
            assert question.core is host.core is host.foundation.core
            assert question.runtime is host.runtime is host.foundation.runtime
            assert host.identity is host.coding_tasks.capsules.identity
            assert question.modular.coding_effects.ledger is host.ledger
            assert host.coding_tasks.journal is host.intent_journal is host.foundation.intent_journal
            assert host.foundation.lifecycle.phase.value == "CAPACITY_ADMIN"
            assert host.openrouter_handoff is question.modular.openrouter_handoff
            assert host.sandbox_route._guardian_managed
            enrollment.require_graph(host)
            fixture_tls(host)
            with pytest.raises(AdmissionError, match='CORE_ADMISSION_DENIED'):
                with host.foundation.lifecycle.openrouter_work(host.openrouter_handoff, '8' * 32,
                                                              NativeCancellationToken()):
                    pytest.fail('OpenRouter entered before capacity was applied')
            assert initialize(host)['status'] == 'INITIALIZED'
            target_id = 'e' * 32
            adoption = host.operator_request(host.uid, {'op': 'sandbox_target_review', 'request_id': target_id})
            with pytest.raises(AdmissionError):
                host.operator_request(host.uid, {'op': 'sandbox_target_approve', 'request_id': target_id,
                                                  'review_digest': 'f' * 64})
            exact = {'op': 'sandbox_target_approve', 'request_id': target_id, 'review_digest': adoption['review_digest']}
            assert host.operator_request(host.uid, exact)['status'] == 'ADOPTED'
            with pytest.raises(AdmissionError):
                host.operator_request(host.uid, exact)
            capacity = review(host)
            approve(host, capacity)
            assert apply(host, capacity)['status'] == 'APPLIED'
            assert host.foundation.lifecycle.phase.value == 'ACTIVE'

            principal = host.core.local_operator(Capability.MANAGE)
            with pytest.raises(MemoryPatchError):
                host.runner.run(TransactionContext(principal, Capability.MANAGE), lambda tx: tx.insert(
                    StoredRecord(RecordKind.OPERATION, 'unregistered', host.ledger.scope, 1, {'state': 'QUEUED'})))
            with pytest.raises(MemoryPatchError):
                host.coding_tasks.request(principal, 'create_task',
                    {'task': replace(enrollment.task, run_id='wrong-session').to_dict()})
            model = enrollment.model
            question.modular.live._catalog[model] = {
                'id': model, 'supported_parameters': ['max_tokens', 'response_format', 'tools', 'tool_choice'],
                'context_length': 32768, 'max_completion_tokens': 1024, 'price_class': 'PAID',
                'pricing_override_count': 0, 'pricing_usd': {'prompt': '0.0000001', 'completion': '0.0000002'},
            }
            question.modular.live._reason = None
            if report_mode is None:
                # The coding-only case covers STOP, expiry and uncertain provider turns.
                # Start each report case with its own fresh coding history.
                check_managed_chat_entry(question, host, monkeypatch)
            from runtime.mission import _guardian_sandbox, sandbox_linux

            attempts = []

            def broker_worker(broker, request, final_release, _config_path, run, inputs, *, config, binding, cancel):
                assert broker is host.broker and host.sandbox_route.executor is broker
                final_release()
                attempts.append(request.digest)
                paths = inputs['files']
                if 'context.json' in paths:
                    context = json.loads(Path(paths['context.json']).read_bytes())
                    artifact_files = {'calls-complete.txt': b'PYTHON_CALLS_FINISHED\n'}
                    stdout = json.dumps({
                        'schema': 'aioa.python-observation.v2', 'profile_digest': spec.recipe.digest,
                        'patchset_sha256': context['patchset_sha256'], 'stage': context['stage'],
                        'results': [{'case_id': 'empty', 'kind': 'returned', 'value': 0}],
                    }) + '\n'
                else:
                    from runtime.memory_patch.contracts.serialization import canonical_json_bytes

                    tree = json.loads(Path(paths['base.json']).read_bytes())
                    for change in json.loads(Path(paths['changes.json']).read_bytes()):
                        tree['files'].append({'path': change['path'], 'mode': 420, 'text': change['text']})
                    tree['files'].sort(key=lambda row: row['path'])
                    artifact_files = {'workspace.json': canonical_json_bytes(tree),
                                      'materialization.json': Path(paths['materialization.json']).read_bytes()}
                    stdout = ''
                for name, raw in artifact_files.items():
                    path = run / ('artifact-' + name)
                    path.write_bytes(raw)
                    path.chmod(0o600)
                unit = 'aioa-sandbox-' + 'a' * 32 + '.service'
                value = {
                    'status': 'READBACK_VERIFIED', 'project_code_started': True, 'request': request.to_dict(),
                    'dispatch_digest': request.digest, 'warrant_digest': request.warrant_digest,
                    'operation_digest': request.operation_digest, 'profile_digest': config.profile_digest,
                    'job_config_binding_digest': binding.digest, 'config_digest': broker.binding_for_operation(
                        json.loads(request.operation_bytes))[1].config_digest,
                    'cgroup_populated_zero_directly_observed': True, 'unit_terminal_observed': True,
                    'cgroup_absent_after_cleanup': True, 'unit': unit,
                    'observations': {'worker_populated_zero_before_readback': True,
                        'worker_populated_zero_after_readback': True, 'pinned_readback': inputs['expected'],
                        'peer': {'pid': 42, 'pidfd_pinned': True, 'cgroup': sandbox_linux.exact_cgroup(unit)},
                        'worker_terminal': {'stdout': stdout, 'stderr': '', 'child_exit_code': 0}},
                }
                (run / 'receipt.json').write_text(json.dumps(value))
                (run / 'receipt.json').chmod(0o600)
                return value

            monkeypatch.setattr(sandbox_linux.LinuxSandboxBroker, '_run', broker_worker)
            monkeypatch.setitem(_guardian_sandbox._BROKER_ORIGINALS, '_run', (broker_worker, broker_worker.__code__))
            effects = question.modular.coding_effects
            files = {'agent-demo/duration_ms.py': 'def total_ms(values):\n    return sum(values)\n',
                     'agent-demo/duration_cases.py': 'EXPECTED = ([], 0)\n'}
            observation = json.dumps({'summary': 'The candidate agrees with the tests.', 'findings': [],
                                      'uncertainty': [], 'evidence_conflicts': []})
            actions = [('create_file', {'path': path, 'text': text}) for path, text in files.items()]
            actions.append(('run_tests', {}))
            cpl_replies = iter(['The tests agree.', observation, observation, observation])
            draft_posts = []
            cpl_posts = []

            def complete(body, key, limit, cancel, deadline, *, before_send):
                before_send()
                payload = json.loads(body)
                message = {'role': 'assistant'}
                finish = 'stop'
                if 'tools' in payload:
                    # The enrolled route advertises tools without listing parallel_tool_calls.
                    assert 'parallel_tool_calls' not in payload
                    draft_posts.append(payload)
                    index = len(draft_posts) - 1
                    if index < len(actions):
                        tool, fields = actions[index]
                        assert tool in {row['function']['name'] for row in payload['tools']}
                        message['tool_calls'] = [{'id': f'call-fixture-{index}', 'type': 'function',
                                                  'function': {'name': tool, 'arguments': json.dumps(fields)}}]
                        finish = 'tool_calls'
                    else:
                        message['content'] = 'Ready for review.'
                else:
                    cpl_posts.append(payload)
                    message['content'] = (next(cpl_replies) if len(cpl_posts) < 5 else json.dumps({
                        'candidate_digest': workspace._active.patch.patchset_sha256, 'verdict': 'ACCEPT'}))
                sequence = len(draft_posts) + len(cpl_posts)
                return json.dumps({'id': f'gen-guardian-fixture-00000000{sequence}', 'model': model,
                    'choices': [{'message': message, 'finish_reason': finish}],
                    'usage': {'prompt_tokens': 100, 'completion_tokens': 20, 'total_tokens': 120,
                              'cost': '0.00001'}}).encode()

            monkeypatch.setattr('providers.modular_openrouter._complete', complete)
            monkeypatch.setattr('providers.modular_openrouter.read_openrouter_api_key', lambda: 'offline-placeholder')
            session = question.create_session()['token']
            turn = 'd' * 32
            status, response = question.request(session, 'POST', '/api/mod/chat',
                {'id': turn, 'prompt': enrollment.task.instruction, 'model': model, 'mode': 'CODING'})
            assert status == 200 and len(response['generations']) == 4
            workspace = question.modular.coding_effects.enrolled
            assert host.coding_tasks.request(host.core.local_operator(Capability.READ), 'read_status',
                {'task_id': enrollment.task.task_id})['state'] == 'QUEUED'
            review = response['coding']['effect']
            assert review['state'] == 'APPROVAL_REQUIRED' and not attempts
            assert {event['tool'] for event in response['events'] if event['state'] in ('TOOL_RESULT', 'HELD')} == {
                'create_file', 'run_tests',
            }
            project = next(project for project in question.modular.projects.values() if project.action is not None)
            prepared = project.action['prepared']
            with host.foundation.lifecycle.openrouter_work(host.openrouter_handoff, 'b' * 32, workspace.cancel):
                with pytest.raises(ExactCallError, match='CODING_EFFECT_BINDING_CHANGED'):
                    effects.dispatch(prepared, {**files, 'agent-demo/duration_ms.py': 'pass\n'}, lambda: None, lambda: None)
            with pytest.raises(ExactCallError, match='CODING_APPROVAL_MISMATCH'):
                question.request(session, 'POST', '/api/mod/coding',
                                 {'action': 'approve', 'review_digest': 'sha256:' + '0' * 64})
            status, _ = question.request(session, 'POST', '/api/mod/coding',
                                         {'action': 'approve', 'review_digest': review['review_digest']})
            assert status == 202
            worker = question.modular.coding_thread
            if worker is not None:
                worker.join(timeout=180)
                assert not worker.is_alive()
            _, readback = question.request(session, 'GET', '/api/mod/coding')
            outcome = readback['effect']
            assert outcome['state'] == 'COMPLETED', outcome
            assert outcome['result']['status'] == 'PASS'
            assert outcome['formal_cpl']['decision']['verdict'] == 'ACCEPTED'
            assert len(cpl_posts) == 5
            assert outcome['publication_source']['turn_id'] == turn
            assert len(outcome['publication_source']['artifact_sha256']) == 64
            cpl = outcome['formal_cpl']
            assert len(attempts) == 4
            assert all(job['state'] == 'DONE' for job in host._native_coding.job_observation())
            with host.foundation.lifecycle.openrouter_work(host.openrouter_handoff, 'c' * 32, workspace.cancel):
                with pytest.raises((ValueError, MemoryPatchError, ExactCallError)):
                    effects.dispatch(prepared, files, lambda: None, lambda: None)
            assert len(attempts) == 4

            from runtime.mcp_bridge import github_remote, native_read
            from runtime.meta_hackathon import github_write
            from runtime.mission.git_publish import (
                AIOA_GITHUB_APP_ID, AIOA_GITHUB_INSTALLATION_ID, REPOSITORY, GitTreeSnapshot, git_object,
            )

            blob = git_object('blob', b'fixture')
            base_tree = GitTreeSnapshot.from_regular_blobs({'LICENSE': blob, 'README.md': blob})
            read_calls = []

            def read_context(check, deadline):
                check()
                read_calls.append('context')
                return {'transport': 'LIVE_GITHUB_APP_GET', 'app_read': {
                    'app_id': AIOA_GITHUB_APP_ID, 'installation_id': AIOA_GITHUB_INSTALLATION_ID,
                    'scope_readback_sha256': '3' * 64,
                }, 'data': {'repository': REPOSITORY, 'repository_id': AIOA_REPOSITORY_ID,
                    'url': 'https://github.com/' + REPOSITORY, 'branch': 'main', 'read_source': 'GITHUB_API',
                    'commit_sha': spec.source_snapshot.source_base_sha, 'tree_sha': base_tree.sha,
                    'files': [{'path': 'README.md', 'git_blob_sha': blob, 'sha256': sha256(b'fixture').hexdigest(),
                               'bytes': 7, 'excerpt': 'fixture', 'truncated': False}]}}

            def read_base(*, check, cancel, request_budget, aioa_repository):
                check()
                assert aioa_repository and not cancel.cancelled
                request_budget.consume('GET', '/repos/' + REPOSITORY)
                read_calls.append('preimage')
                return spec.source_snapshot.source_base_sha, base_tree

            monkeypatch.setattr(native_read, 'authenticated_code_context', read_context)
            monkeypatch.setattr(github_remote, 'read_demo_base', read_base)
            monkeypatch.setattr(github_write, 'authorization', lambda *_args, **_kwargs: {'configured': True})
            read_id = '5' * 32
            host.operator_request(host.uid, {'op': 'tool_read', 'request_id': read_id,
                                              'operation': 'github.code_context'})
            request = {'op': 'tool_proposal', 'request_id': '6' * 32, 'chat_request_id': turn,
                       'read_request_id': read_id, 'title': 'Add duration utility', 'body': 'Bounded test fixture.'}
            if report_mode:
                # Intercept both external transports. Real Core, Cairo, receipt signing, and proposal are under test.
                from test_spark_browser_pdf import MODEL as fixture_model, ModelFixture
                from runtime.mission.git_publish import REPORT_PATH
                from runtime.mission.modular_chat import CHAT, CONNECTIONS
                from runtime.mobile_gateway import wire
                from runtime.tools import public_web

                with pytest.raises(ExactCallError, match='CODING_NATIVE_PROFILE_ONLY'):
                    question.request(session, 'GET', CONNECTIONS)
                question.modular.live._catalog[fixture_model] = {
                    'id': fixture_model, 'price_class': 'FREE', 'pricing_override_count': 0,
                    'supported_parameters': ['tools', 'tool_choice', 'max_tokens']}
                def report_action(action, **fields):
                    return question.request(session, 'POST', '/api/mod/coding',
                                            {'action': action, 'turn_id': turn, **fields})[1]
                assert outcome['publication_source']['spark_chromium_available'] is browser.chromium_enabled
                if browser.chromium_enabled:
                    transport = navigation.CHROMIUM_TRANSPORT
                    report_review = report_action('review_spark_report', document_transport=transport)['review']
                else:
                    transport = navigation.TRANSPORT
                    with pytest.raises(ExactCallError, match=navigation.LIVE_BLOCKER):
                        report_action('review_spark_report', document_transport=navigation.CHROMIUM_TRANSPORT)
                    report_review = report_action('review_spark_report')['review']
                assert report_review['max_cost_usd'] == '0'
                assert report_review['document_transport'] == transport
                with pytest.raises(ExactCallError, match='REPORT_REQUEST_DENIED'):
                    report_action('approve_spark_report', review_digest=report_review['review_digest'],
                                  document_transport=navigation.CHROMIUM_TRANSPORT)
                with pytest.raises(ExactCallError, match='REPORT_REVIEW_DIGEST_CHANGED'):
                    report_action('approve_spark_report', review_digest='0' * 64)
                report_model = ModelFixture()
                report_model.arguments = {'url': report_review['source_url']}
                monkeypatch.setattr('providers.modular_openrouter._complete', report_model.complete)
                from runtime.mission.spark_report_publication import RECORD_NAME
                retained = question.modular.state / RECORD_NAME
                if report_mode == 'connect-response':
                    report_service = host.openrouter_handoff.spark_report
                    account_data = {'repository': 'fixture-owner/fixture-private', 'repository_id': 19}
                    account_response = {'data': account_data, 'receipt': {
                        'service': 'github_private', 'operation': 'github_repository', 'state': 'OBSERVED',
                        'transport': 'OFFLINE_GITHUB_APP_FIXTURE',
                        'data_sha256': sha256(json.dumps(account_data, sort_keys=True).encode()).hexdigest(),
                    }}

                    def return_connect_response(_session, path, body, *, report, **_kwargs):
                        assert path == CHAT and report is report_service
                        assert body['id'] == report_review['request_id']
                        return 200, account_response

                    with monkeypatch.context() as substitute:
                        substitute.setattr(question.modular, 'request', return_connect_response)
                        with pytest.raises(ExactCallError, match='REPORT_PROVIDER_RECEIPT_REQUIRED'):
                            report_action('approve_spark_report', review_digest=report_review['review_digest'])
                    assert not report_model.calls and not retained.exists() and report_service.result is None
                    coding_receipt, _ = host.openrouter_handoff.resolve(turn)
                    with pytest.raises(ExactCallError, match='REPORT_SIGNED_RESULT_REQUIRED'):
                        report_service.resolve(coding_receipt)
                    assert read_calls == ['context']
                    with pytest.raises(ExactCallError, match='REPORT_ALREADY_ATTEMPTED'):
                        report_action('approve_spark_report', review_digest=report_review['review_digest'])
                    return
                if browser.chromium_enabled:
                    with pytest.raises(ExactCallError, match='REPORT_OFFLINE_SOURCE_DENIED'):
                        report_action('approve_spark_report', review_digest=report_review['review_digest'])
                    saved = json.loads((question.modular.state / ('turn-' + report_review['request_id'] + '.json')).read_bytes())
                    source = saved['page_reads'][0]['receipt']
                    assert saved['state'] == 'OFFLINE_FIXTURE' and source['transport'] == transport
                    assert saved['artifact_receipt']['source_receipt_sha256'] == source['receipt_sha256']
                    assert len(report_model.calls) == 2 and len(wire_fixture.requests) == len(chromium_worker.fds) == 1
                    assert not wire_fixture.open_sockets and not retained.exists()
                    chromium_worker.assert_closed()
                    with pytest.raises(ExactCallError, match='REPORT_ALREADY_ATTEMPTED'):
                        report_action('approve_spark_report', review_digest=report_review['review_digest'])
                    return
                monkeypatch.setattr(public_web, 'fetch_origin_document',
                                    lambda url, *_args, **_kw: (url, 'text/plain', b'Disposable contract document'))
                from runtime.mission import modular_pdf

                render_pdf = modular_pdf.render_pdf
                rendered = []

                def record_render(*args):
                    pdf = render_pdf(*args)
                    rendered.append(pdf)
                    return pdf

                monkeypatch.setattr(modular_pdf, 'render_pdf', record_render)
                report = report_action('approve_spark_report', review_digest=report_review['review_digest'])
                assert len(report_model.calls) == 2
                assert all(call['provider']['max_price']['prompt'] == '0' for call in report_model.calls)
                raw_pdf = base64.b64decode(report['data'], validate=True)
                assert rendered == [raw_pdf]
                assert raw_pdf.startswith(b'%PDF-') and report['report']['sha256'] == sha256(raw_pdf).hexdigest()
                expected_blob = _git_pdf_blob_oid(tmp_path / 'report-oracle.git', raw_pdf)
                assert report['report']['git_blob_sha'] == expected_blob
                wire.verify(host.identity.spki, report['receipt']['signature'], report['receipt']['statement'])
                assert report['receipt']['statement']['review'] == report_review
                assert retained.stat().st_mode & 0o777 == 0o600
                assert json.loads(retained.read_bytes()) == {'data': report['data'], 'receipt': report['receipt']}
                with pytest.raises(ExactCallError, match='REPORT_ALREADY_ATTEMPTED'):
                    report_action('approve_spark_report', review_digest=report_review['review_digest'])
                request['include_spark_report'] = True
            proposal = host.operator_request(host.uid, request)
            assert proposal['status'] == 'GITHUB_PROPOSED', proposal
            assert proposal['approval_available'] and not proposal['execution_authorized']
            assert proposal['session_requests']['repository_post_attempts'] == 0
            assert proposal['review']['formal_cpl_sha256'] == canonical_sha256(cpl)
            if report_mode:
                assert proposal['review']['spark_report'] == report['report']
                assert proposal['review']['spark_report_receipt'] == report['receipt']
                assert proposal['review']['manifest'][REPORT_PATH]['git_blob_sha'] == expected_blob
            assert host.operator_request(host.uid, request)['review_digest'] == proposal['review_digest']
            assert read_calls == ['context', 'preimage']
        finally:
            question.close()
    finally:
        assert host.close() == {"status": "CLOSED", "closed": True}


@pytest.mark.parametrize("final_digest, expected", [("a" * 64, "ACCEPTED"), ("b" * 64, "REVALIDATION_REQUIRED")])
def test_formal_cpl_reopens_exact_five_stage_trace(tmp_path, monkeypatch, final_digest, expected):
    provider = ModularOpenRouter()
    model = "openai/gpt-4.1-mini"
    provider._catalog[model] = {
        "id": model, "supported_parameters": ["max_tokens", "response_format", "tools", "tool_choice"],
        "context_length": 32768, "max_completion_tokens": 1024, "price_class": "PAID",
        "pricing_override_count": 0, "pricing_usd": {"prompt": "0.0000001", "completion": "0.0000002"},
    }
    # The test isolates the paid CPL wire protocol. The Native graph and
    # Guardian gate are exercised separately and no real generation occurs.
    owner = object.__new__(OpenRouterCodingCPL)
    owner.host = SimpleNamespace(source=("c" * 40, "d" * 64))
    owner.chat = SimpleNamespace(live=provider)
    owner.provider = provider
    owner.enrollment = SimpleNamespace(model=model, cpl_budget_usd="0.03", provider_route_sha256=None,
                                       require_graph=lambda host: None)
    quote = owner.quote()
    owner.active_quote = quote
    policy = CostPolicy(True, "0.03", json.dumps({model: {
        "quoted_utc": datetime.now(UTC).isoformat(), "input_bound_policy": INPUT_BOUND_POLICY,
        "currency": "USD", "input_usd_per_million": "0.1", "output_usd_per_million": "0.2",
    }}))
    service = CriticalPromptLoopService(_CPLTransport(owner), tmp_path / "trace", cost_policy=policy)
    owner.service = service
    service.bind_coding(owner)
    bodies, admissions = [], []
    observation = {"summary": " The candidate and its tests agree.", "findings": [],
                   "uncertainty": [], "evidence_conflicts": []}
    replies = ["The candidate and its test evidence agree.", *([json.dumps(observation)] * 3),
               json.dumps({"candidate_digest": final_digest, "verdict": "ACCEPT"})]

    def complete(body, key, limit, cancel, deadline, *, before_send):
        before_send()
        index = len(bodies)
        payload = json.loads(body)
        assert admissions == list(range(index + 1))
        assert payload["model"] == model
        # OpenRouter's routing ceiling is in USD per million tokens, unlike its catalog.
        assert payload["provider"]["max_price"] == {"prompt": "0.1", "completion": "0.2", "request": "0"}
        bodies.append(body)
        return json.dumps({"id": f"gen-native-test-000000000000{index}", "model": model,
            "choices": [{"message": {"role": "assistant", "content": replies[index]}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120,
                      "cost": "0.00001"}}).encode()

    monkeypatch.setattr("providers.modular_openrouter._complete", complete)
    monkeypatch.setattr("providers.modular_openrouter.read_openrouter_api_key", lambda: "offline-placeholder")

    @contextmanager
    def guard():
        admissions.append(len(bodies))
        yield

    identity = {"patchset_sha256": "a" * 64, "provider_fingerprint": quote["provider_fingerprint"]}
    try:
        plan = service.plan_coding(owner, {"prompt": "Review the duration utility.",
            "evidence": "Exact candidate evidence", "models": [model] * 4,
            "limits": quote["limits"], "run_budget_usd": "0.03"}, identity)
        result = service.run_coding(owner, plan["run_id"], plan["plan_hash"], plan["nonce"],
                                   token=CancellationToken(), guard=guard, preflight=lambda: None)
        assert result["execution_status"] == "COMPLETED", result.get("error")
        decision = owner._decision(result, identity, quote)
        assert decision["verdict"] == expected
        assert decision["cost_usd"] == "0.00005"
        assert [row["stage"] for row in decision["stages"]] == list(SEQUENCE)
        with pytest.raises(ValueError, match="CPL_CODING_OUTCOME_HELD"):
            owner._decision(result, {**identity, "patchset_sha256": "f" * 64}, quote)
        provider._catalog[model]["context_length"] -= 1
        with pytest.raises(ValueError, match="CPL_CODING_PROVIDER_CHANGED"):
            owner.require_quote(quote)
        with pytest.raises(ExactCallError):
            service.run_coding(owner, plan["run_id"], plan["plan_hash"], plan["nonce"],
                               token=CancellationToken(), guard=guard, preflight=lambda: None)
        assert len(bodies) == 5
    finally:
        service.close()
