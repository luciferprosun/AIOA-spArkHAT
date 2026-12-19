"""CPL TEST model → canonical AgentRuntime → actual Linux sandbox receipts."""

import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import time
from unittest.mock import patch

import nz11_kernel_acceptance as kernel
import test_nz11_general_recipe as source_fixture
from rapid_coding_kernel_acceptance import Observation, _read_receipts
from test_rapid_coding import bound_workspace

from runtime.critical_loop.review import canonical_json
from runtime.mission.project_recipe import snapshot_python_runtime
from runtime.mission.question import QuestionMission
from runtime.mission.rapid_coding import RapidCodingWorkspace
from runtime.mission.read_agent import MISSIONS_PATH
from runtime.mission.repair import TEST_STAGES
from runtime.mission.repair_validation import _CoreValidationSession
from runtime.mission.worker import Task
from tools.admission import PublicFileReads


def main(root, evidence, schedule='optimized'):
    assert sys.version.split()[0] == '3.12.3' and os.geteuid() != 0 and os.umask(0o077) == 0o077
    assert schedule in {'control', 'optimized'}
    control = schedule == 'control'
    timer = Observation()
    context_sizes = []

    def timed(name, method):
        def measure(*args, **kwargs):
            return timer.measure(name, method, *args, **kwargs)
        return measure

    state, owner = root / 'state', root / 'owner'
    state.mkdir(mode=0o700)
    owner.mkdir(mode=0o700)
    (state / 'operator.env').write_text('AIOA_QUESTION_TOKEN=' + secrets.token_hex(32) + '\n')
    (owner / 'enrolled.txt').write_text('Disposable TEST profile.')
    reads = PublicFileReads(owner, {'enrolled.txt': hashlib.sha256(b'Disposable TEST profile.').hexdigest()})
    runtime = timer.measure('pinned_python_runtime', snapshot_python_runtime, root / 'runtime',
                            include_git=True, include_function_isolation=True)
    case = source_fixture.GeneralRecipeTests()
    case.setUp()
    fixture = preparer = question = None

    def enroll(core, scope, _store):
        nonlocal fixture, preparer
        # Reuse the same Core in the TEST observer, broker, ledger and HTTP mission.
        with patch('q09_support.core', return_value=core), patch('q09_support.SCOPE', scope):
            fixture = kernel.fixture_core()
        preparer = kernel.SandboxPreparer(fixture, runtime, root)
        snapshot = case.source()
        identity = secrets.token_hex(8)
        task = Task('rapid-e2e-' + identity, 'run-' + identity, snapshot.workspace_id, snapshot.repository_id,
                    snapshot.source_base_sha, 'Normalize whitespace and case in the staged Python source.',
                    fixture.now + 200)
        return timer.measure(
            'explicit_task_enrollment', bound_workspace, case, fixture, root / 'workspace',
            prepare=timed('materialization_preparation', preparer.materialize),
            prepare_tests=timed('validation_preparation', preparer.validation),
            function_profile=True, source_snapshot=snapshot, task=task,
        )

    filename = 'src/textutil.py'
    red = 'def slug(text):\n    return text.lower().strip()\n'
    green = 'def slug(text):\n    return "-".join(text.lower().split())\n'

    def apply_correction(preimage):
        return 'apply_patch', {'changes': [{'path': filename, 'text': green, 'expected_sha256': preimage}]}

    def require_failure(failure, step):
        assert failure['status'] == 'FAIL' and failure['stage'] == step['stage']
        assert failure['evidence'] == step['evidence_sha256']
        assert ['spaces', 'VALUE_MISMATCH'] in failure['failures']
        assert failure['warrant'].startswith('sha256:')

    def planner(packet):
        raw = packet['knowledge_evidence']
        context_sizes.append(len(raw.encode('utf-8')))
        context = json.loads(raw)
        seen = context['observations']
        answer, refs = '', []
        if not seen:
            assert not context['earlier_receipts']
            action, args = 'read_file', {'path': filename}
        else:
            latest = seen[-1]
            operation = latest['operation']
            last = json.loads(latest['data'])
            assert last['scope'] == 'TEST'
            if operation == 'read_file':
                assert last['path'] == filename
                if last['text'] == red:
                    assert control and seen[-2]['operation'] == 'inspect_test_failure'
                    action, args = apply_correction(last['sha256'])
                else:
                    action, args = 'write_file', {'path': filename, 'text': red, 'expected_sha256': last['sha256']}
            elif operation in {'write_file', 'apply_patch'}:
                assert last['status'] == 'STAGED'
                action, args = 'run_python', {}
            elif operation == 'run_python':
                assert len(last['steps']) == 1 and last['artifact'] is None
                if latest['outcome'] == 'TEST_FAILED':
                    require_failure(last['failure'], last['steps'][0])
                    if control:
                        action, args = 'inspect_test_failure', {}
                    else:
                        assert seen[-2]['operation'] == 'write_file'
                        written = json.loads(seen[-2]['data'])
                        staged, = written['staged_files']
                        assert staged['path'] == filename and written['revision_sha256'] == last['revision_sha256']
                        action, args = apply_correction(staged['sha256'])
                else:
                    assert latest['outcome'] == 'READBACK_VERIFIED' and last['status'] == 'PASS'
                    assert last['failure'] is None
                    action, args = 'run_tests', {}
            elif operation == 'inspect_test_failure':
                assert control and seen[-2]['operation'] == 'run_python'
                failed = json.loads(seen[-2]['data'])
                assert {key: last[key] for key in failed['failure']} == failed['failure']
                action, args = 'read_file', {'path': filename}
            else:
                if operation == 'run_tests':
                    assert last['status'] == 'PASS' and last['failure'] is None
                    assert tuple(step['stage'] for step in last['steps']) == TEST_STAGES
                    assert all(step['status'] == 'PASS' for step in last['steps'])
                    assert last['artifact']['capsule_sha256'] == last['capsule_sha256']
                    if control:
                        return json.dumps({'action': 'list_artifacts', 'arguments': '{}', 'answer': '', 'receipts': []})
                else:
                    assert control and operation == 'list_artifacts' and seen[-2]['operation'] == 'run_tests'
                    assert last['artifacts'] == [json.loads(seen[-2]['data'])['artifact']]
                action, args = 'complete', {}
                answer, refs = 'The revised candidate passed the enrolled tests.', [latest['receipt']]
        return json.dumps({'action': action, 'arguments': json.dumps(args), 'answer': answer, 'receipts': refs})

    proof = {'scope': 'TEST', 'schedule': schedule, 'status': 'INCOMPLETE', 'live_provider_calls': 0,
             'timing_samples': timer.samples}
    real_execute = RapidCodingWorkspace.execute
    real_validation = _CoreValidationSession.run

    def timed_execute(workspace, operation, arguments, *, check):
        return timer.measure(operation, real_execute, workspace, operation, arguments, check=check)

    def timed_validation(session, stage):
        return timer.measure('sandbox_validation_' + stage.lower(), real_validation, session, stage)

    try:
        question = QuestionMission(state, fixture=True, read_workspace=reads, coding_factory=enroll)
        question._fixture.atomic_claim = planner
        token = question.create_session()['token']
        assert question.request(token, 'GET', '/api/status')[1]['coding_test']['profile'] == 'PYTHON_TEST'
        status, plan = question.request(token, 'POST', MISSIONS_PATH, {
            'goal': question._coding.task.instruction, 'profile': 'PYTHON_TEST', 'request_id': secrets.token_hex(16),
        })
        assert status == 201 and question.agent.core is question._coding.core
        path = MISSIONS_PATH + '/' + plan['run_id']
        with (
            patch.object(RapidCodingWorkspace, 'execute', new=timed_execute),
            patch.object(RapidCodingWorkspace, '_readback_step', new=timed(
                'validation_readback', RapidCodingWorkspace._readback_step)),
            patch.object(_CoreValidationSession, 'run', new=timed_validation),
            patch.object(kernel.support, 'prepare_linux_sandbox', new=timed(
                'sandbox_prepare', kernel.support.prepare_linux_sandbox)),
            patch.object(question.agent, '_turn', new=timed('cpl_turn', question.agent._turn)),
            patch.object(question.agent.loop.manager, 'generate_exact', new=timed(
                'fixture_provider_request', question.agent.loop.manager.generate_exact)),
        ):
            began = time.monotonic()
            assert question.request(token, 'POST', path + '/start', {
                'review_digest': plan['review_digest'], 'nonce': plan['nonce'],
            })[0] == 202
            view = question.request(token, 'GET', path)[1]
            while view['status'] not in {'COMPLETED', 'BLOCKED', 'FAILED', 'HELD', 'STOPPED'}:
                assert time.monotonic() - began < 600
                time.sleep(.25)
                view = question.request(token, 'GET', path)[1]
        observations = view['receipts']
        proof.update(
            terminal=view['status'], error=view.get('error'), elapsed_seconds=time.monotonic() - began,
            observations=[{key: item[key] for key in ('operation', 'receipt', 'outcome')} for item in observations],
            observation_data_bytes=sum(len(item['data'].encode('utf-8')) for item in observations),
            serialized_observation_records_bytes=len(canonical_json(observations).encode('utf-8')),
            fixture_planning_context_bytes=context_sizes,
            turn_reviews=[turn['reviews'] for turn in view['turns']],
        )
        assert view['status'] == 'COMPLETED' and view['verification'] == 'SIGNED_TEST_CANDIDATE', proof
        artifact = timer.measure('mission_artifact_readback', question.request, token, 'GET', path + '/artifact')[1]
        assert artifact['type'] == 'CODING_TEST_EVIDENCE' and artifact['integrity']['ok']
        candidate = artifact['artifact']
        assert hashlib.sha256(candidate['content'].encode()).hexdigest() == candidate['content_sha256']
        expected = ['read_file', 'write_file', 'run_python']
        if control:
            expected += ['inspect_test_failure', 'read_file']
        expected += ['apply_patch', 'run_python', 'run_tests']
        if control:
            expected += ['list_artifacts']
        assert [item['operation'] for item in observations] == expected
        assert len(view['turns']) == len(expected) + 1 and all(
            turn['reviews'] == 3 and turn['provider_calls'] == 5 and turn['mode'] == 'TEST' for turn in view['turns']
        )
        assert len(question._fixture.requests) == len(question._fixture.request_sizes) == 5 * len(view['turns'])
        failed = json.loads(observations[2]['data'])
        verified = json.loads(observations[expected.index('run_tests')]['data'])
        require_failure(failed['failure'], failed['steps'][0])
        assert verified['patchset_sha256'] != failed['patchset_sha256']
        assert verified['artifact'] == {key: candidate[key] for key in verified['artifact']}
        receipts = _read_receipts(preparer)
        assert len(receipts) == 6 and all(item['status'] == 'READBACK_VERIFIED' and all(item[key] is True for key in (
            'project_code_started', 'cgroup_absent_after_cleanup', 'unit_terminal_observed',
            'cgroup_populated_zero_directly_observed',
        )) for item in receipts)
        assert {step['evidence_sha256'] for step in [*failed['steps'], *verified['steps']]} <= {
            item['sha256'] for item in receipts
        }
        proof.update(status='PASS_CPL_TEST_AND_REAL_SANDBOX', candidate_sha256=candidate['content_sha256'],
                     mission_receipt=artifact['integrity']['terminal_hash'], broker_receipts=receipts,
                     failure_readback=failed['failure'], verified_artifact=verified['artifact'])
    finally:
        if question is not None:
            proof['fixture_model_calls'] = len(question._fixture.requests)
            proof['fixture_http_request_body_bytes'] = sum(question._fixture.request_sizes)
            proof['fixture_http_request_body_bytes_per_call'] = list(question._fixture.request_sizes)
        if preparer is not None and 'broker_receipts' not in proof:
            proof['broker_receipts'] = _read_receipts(preparer)
        if question is not None and proof['status'] == 'INCOMPLETE' and question._coding._active is not None:
            active = question._coding._active
            proof['verified_test_stages'] = [{'stage': item.stage, 'status': item.status}
                                             for item in active.steps]
            proof['validation_failure_code'] = active.validation.failure_code
        with evidence.open('x') as stream:
            json.dump(proof, stream, indent=2)
            stream.write('\n')
        print(json.dumps({key: value for key, value in proof.items() if key in (
            'scope', 'schedule', 'status', 'terminal', 'error', 'elapsed_seconds', 'observation_data_bytes',
            'fixture_model_calls', 'fixture_http_request_body_bytes',
        )}), flush=True)
        if question is not None:
            question.close()
        if fixture is not None:
            fixture.doCleanups()
        case.doCleanups()


if __name__ == '__main__':
    main(Path(sys.argv[1]), Path(sys.argv[2]), *sys.argv[3:])
