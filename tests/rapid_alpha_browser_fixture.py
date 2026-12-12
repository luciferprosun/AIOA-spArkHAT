"""Disposable loopback Core and model fixtures for the guest and coding browser tests."""

import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import stat
import sys

from runtime.mission.alpha_sessions import ALPHA_POLICY_SCHEMA
from runtime.mission.question import QuestionMission
from runtime.webapp import WebRuntimeService, make_server
from tools.admission import PublicFileReads
from question_operator_fixture import operator_fixture


def digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def prepare_workspace(root, files):
    root.mkdir(mode=0o700)
    for path, content in files.items():
        (root / path).write_text(content, encoding='utf-8')
    return {path: digest(content) for path, content in files.items()}


def planner(packet):
    observations = json.loads(packet['knowledge_evidence'])['observations']
    if not observations:
        action, path = 'read_file', 'index.txt'
    elif len(observations) == 1:
        action, path = 'read_file', json.loads(observations[0]['data'])['content']
    else:
        action, path = 'complete', ''
    return json.dumps({
        'action': action, 'path': path, 'query': '',
        'answer': json.loads(observations[-1]['data'])['content'] if action == 'complete' else '',
        'receipts': [row['receipt'] for row in observations] if action == 'complete' else [],
    })


def serve(question, browser_data):
    try:
        with make_server('127.0.0.1', 0, WebRuntimeService(question=question)) as server:
            print(json.dumps({'origin': f'http://127.0.0.1:{server.server_port}', **browser_data}), flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        question.close()


def serve_coding(root, state, owner_reads, operator_password):
    from unittest.mock import patch

    import nz11_kernel_acceptance as kernel
    from rapid_coding_kernel_acceptance import _read_receipts
    import test_nz11_general_recipe as source_fixture
    from test_rapid_coding import bound_workspace

    from runtime.mission.project_recipe import snapshot_python_runtime
    from runtime.mission.repair import TEST_STAGES
    from runtime.mission.worker import Task

    runtime = snapshot_python_runtime(root / 'runtime', include_git=True, include_function_isolation=True)
    case = source_fixture.GeneralRecipeTests()
    case.setUp()
    fixture = preparer = None
    goal = 'Normalize whitespace and case in the staged Python source.'
    filename = 'src/textutil.py'
    answer = 'The signed candidate passed the enrolled tests.'

    def enroll(core, scope, _store):
        nonlocal fixture, preparer
        with patch('q09_support.core', return_value=core), patch('q09_support.SCOPE', scope):
            fixture = kernel.fixture_core()
        preparer = kernel.SandboxPreparer(fixture, runtime, root)
        snapshot = case.source()
        task = Task('browser-coding-task', 'browser-coding-run', snapshot.workspace_id, snapshot.repository_id,
                    snapshot.source_base_sha, goal, fixture.now + 200)
        return bound_workspace(case, fixture, root / 'workspace', prepare=preparer.materialize,
                               prepare_tests=preparer.validation, source_snapshot=snapshot,
                               function_profile=True, task=task)

    def coding_planner(packet):
        records = json.loads(packet['knowledge_evidence'])['observations']
        result, proof = '', []
        if not records:
            action, arguments = 'read_file', {'path': filename}
        else:
            operation = records[-1]['operation']
            data = json.loads(records[-1]['data'])
            if operation == 'read_file':
                action, arguments = 'write_file', {
                    'path': filename, 'expected_sha256': data['sha256'],
                    'text': 'def slug(text):\n    return "-".join(text.lower().split())\n',
                }
            elif operation == 'write_file':
                assert data['status'] == 'STAGED'
                action, arguments = 'run_python', {}
            elif operation == 'run_python':
                assert data['status'] == 'PASS' and data['steps'][0]['status'] == 'PASS'
                action, arguments = 'run_tests', {}
            else:
                assert operation == 'run_tests' and data['status'] == 'PASS'
                assert tuple(step['stage'] for step in data['steps']) == TEST_STAGES
                assert all(step['status'] == 'PASS' for step in data['steps'])
                action, arguments = 'complete', {}
                result, proof = answer, [records[-1]['receipt']]
        return json.dumps({'action': action, 'arguments': json.dumps(arguments), 'answer': result, 'receipts': proof})

    try:
        with operator_fixture(state, operator_password):
            question = QuestionMission(state, fixture=True, read_workspace=owner_reads, coding_factory=enroll)
        question._fixture.atomic_claim = coding_planner
        serve(question, {'operator_password': operator_password, 'goal': goal, 'answer': answer})
    finally:
        if preparer is not None:
            receipts = _read_receipts(preparer)
            print(json.dumps({'broker_receipts': len(receipts), 'verified_broker_receipts': sum(
                row['status'] == 'READBACK_VERIFIED' and row['exit_code'] == 0
                and row['project_code_started'] is True and row['cgroup_absent_after_cleanup'] is True
                for row in receipts
            )}), flush=True)
        if fixture is not None:
            fixture.doCleanups()
        case.doCleanups()


def main(root, mode='alpha', operator_fd=None):
    if mode == 'alpha' and socket.if_nameindex() != [(1, 'lo')]:
        raise SystemExit('The browser fixture requires a loopback-only network namespace.')
    if mode == 'python-test' and (sys.version.split()[0] != '3.12.3' or os.geteuid() == 0):
        raise SystemExit('The native coding fixture requires the pinned unprivileged interpreter.')
    os.umask(0o077)
    state = root / 'state'
    state.mkdir(mode=0o700)
    password = secrets.token_hex(32)
    if mode == 'live34d':
        from contextlib import ExitStack
        from test_live34d_natural_language_routing import zenodo_http_fixture

        if (operator_fd is None or not 1 <= len(operator_fd) <= 10
                or not operator_fd.isascii() or not operator_fd.isdecimal()):
            raise SystemExit('The live34d fixture requires an inherited operator pipe.')
        descriptor = int(operator_fd)
        try:
            valid = 3 <= descriptor <= 0x7fffffff and stat.S_ISFIFO(os.fstat(descriptor).st_mode)
        except OSError:
            valid = False
        if not valid:
            raise SystemExit('The live34d fixture requires an inherited operator pipe.')
        with ExitStack() as stack:
            try:
                question, _, _ = zenodo_http_fixture(stack, state, password)
                if os.write(descriptor, password.encode('ascii')) != 64:
                    raise SystemExit('The operator pipe write was incomplete.')
            finally:
                os.close(descriptor)
            serve(question, {'transport': 'FIXTURE'})
        return
    if operator_fd is not None:
        raise SystemExit('The operator pipe is reserved for the live34d fixture.')
    owner_root = root / 'owner'
    owner_files = prepare_workspace(owner_root, {'owner.txt': 'Private fixture scope.'})
    owner_reads = PublicFileReads(owner_root, owner_files)
    if mode == 'python-test':
        serve_coding(root, state, owner_reads, password)
        return
    if mode != 'alpha':
        raise SystemExit('Unknown local browser test profile.')
    enrollments = []
    browser_data = {}
    for viewport in ('mobile', 'desktop'):
        workspace = root / viewport
        claim = secrets.token_hex(32)
        name = 'label-' + secrets.token_hex(4) + '.txt'
        answer = 'Answer-' + secrets.token_hex(4)
        files = prepare_workspace(workspace, {'index.txt': name, name: answer})
        enrollments.append({
            'tenant_id': 'browser-' + viewport, 'user_id': 'guest', 'workspace_id': 'browser-workspace',
            'root': str(workspace), 'files': files, 'claim_sha256': digest(claim),
        })
        browser_data[viewport] = {'claim': claim, 'answer': answer, 'relative_path': name}
    policy = root / 'alpha-policy.json'
    policy.write_text(json.dumps({'schema': ALPHA_POLICY_SCHEMA, 'enrollments': enrollments}))

    with operator_fixture(state, password):
        question = QuestionMission(state, fixture=True, read_workspace=owner_reads, alpha_policy=policy)
    question._fixture.atomic_claim = planner
    # Two three-turn missions take 30 fixture requests. Delay the next request
    # so the browser can exercise STOP while the controller is still active.
    question._fixture.faults[31] = 'delay'
    question._fixture.delay_seconds = 6
    serve(question, {'scopes': browser_data})


if __name__ == '__main__':
    main(Path(sys.argv[1]), *sys.argv[2:])
