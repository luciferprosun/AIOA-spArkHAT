"""Opt-in loopback acceptance with the existing NZ11 Linux broker fixture.

Run with a verified host runtime manifest. The model transport is a scripted
fixture and the only candidate is a standard-library text utility.
"""

import base64
from http.client import HTTPConnection
import json
from pathlib import Path
from threading import Thread
import time

from nz11_kernel_acceptance import SandboxPreparer
from runtime.mission.function_isolation import _kernel
from runtime.webapp import WebRuntimeService, make_server
from test_modular_python_execution import CHAT, CODE, CODING, PATH, TURN, digest, open_chat, stage

# Pin the existing qualified NZ13 runtime snapshot described by the host handoff.
RUNTIME_MANIFEST_SHA256 = 'fe68478b7ffca20fc6c510b9187e15dafd80f7f4a80e4634eb1c7d56bdfc18b5'
PORT = 40920


def test_qualified_python_over_loopback(open_chat):
    import os

    output = Path(os.environ['AIOA_AGENT10_EVIDENCE']).resolve(strict=True)
    raw = Path(os.environ['AIOA_AGENT10_RUNTIME_MANIFEST']).read_text()
    assert digest(raw) == RUNTIME_MANIFEST_SHA256
    assert _kernel().abi >= 6, 'FUNCTION_LANDLOCK_ABI_REQUIRED'
    manifest = json.loads(raw)['manifest']
    preparers = []

    def prepare(fixture, root):
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        sandbox = SandboxPreparer(fixture, manifest, root)
        preparers.append(sandbox)
        return {'prepare': sandbox.materialize, 'prepare_tests': sandbox.validation}

    question, provider = open_chat(stage(), preparer=prepare)
    token = None

    def send(path, body=None):
        auth = base64.b64encode(('operator:' + 'a' * 64).encode()).decode()
        headers = {'Authorization': 'Basic ' + auth}
        if token:
            headers['X-AIOA-Session-Token'] = token
        if body is not None:
            headers.update({'Origin': f'http://127.0.0.1:{PORT}', 'Content-Type': 'application/json'})
        connection = HTTPConnection('127.0.0.1', PORT, timeout=30)
        try:
            connection.request('GET' if body is None else 'POST', path,
                               None if body is None else json.dumps(body), headers)
            reply = connection.getresponse()
            result = json.load(reply)
            assert reply.status in (200, 202), result
            return result
        finally:
            connection.close()

    with make_server('127.0.0.1', PORT, WebRuntimeService(question=question)) as server:
        server_thread = Thread(target=server.serve_forever)
        server_thread.start()
        try:
            token = send('/api/session')['token']
            chat = send(CHAT, TURN)
            review = chat['coding']['effect']
            assert review['state'] == 'APPROVAL_REQUIRED'
            assert not preparers[0].configs
            approval = {'action': 'approve', 'review_digest': review['review_digest']}
            assert send(CODING, approval)['effect']['state'] == 'RUNNING'
            deadline = time.monotonic() + 105
            while time.monotonic() < deadline:
                view = send(CODING)['effect']
                if view['state'] != 'RUNNING':
                    break
                time.sleep(.5)
            else:
                send('/api/mod/stop', {})
                raise AssertionError('Python controller did not settle.')
        finally:
            server.shutdown()
            server_thread.join(10)
        assert not server_thread.is_alive()

    receipts = [json.loads(path.read_text()) for config in preparers[0].configs
                for path in sorted(config.root.glob('run-*/receipt.json'))]
    (output / 'kernel-receipts.json').write_text(json.dumps(receipts, indent=2) + '\n')
    (output / 'loopback-result.json').write_text(json.dumps({
        'provider_transport': 'OFFLINE_SCRIPTED', 'actual_provider_cost_usd': '0',
        'model': chat['model'], 'fixture_cost_usd': chat['cost_usd'], 'finish_reason': chat['finish_reason'],
        'effect': view,
    }, indent=2) + '\n')
    assert view['state'] == 'COMPLETED', view
    result = view['result']
    assert len(result['steps']) == 3 and result['status'] == 'PASS'
    assert all(step['status'] == 'PASS' and step['exit_code'] == 0
               and step['worker_exit_code'] == 0 and step['termination_reason'] == 'EXITED'
               and step['stdout'] for step in result['steps'])
    assert len(receipts) == 4 and all(
        receipt['project_code_started'] and receipt['unit_terminal_observed']
        and receipt['cgroup_absent_after_cleanup']
        and receipt['cgroup_populated_zero_directly_observed'] for receipt in receipts
    )
    source, = question.modular.state.glob('live-python-workspace/task/candidates/*/' + PATH)
    data = source.read_bytes()
    assert data == CODE.encode()
    assert result['readback']['files'] == [{'path': PATH, 'sha256': digest(CODE), 'bytes': len(data)}]
    (output / 'verified-textutil.py').write_bytes(data)
    assert provider.calls == 3
