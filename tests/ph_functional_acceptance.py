"""Prepare or inspect acceptance evidence without dispatching a mission."""

import argparse
import hashlib
import json
from pathlib import Path

from critical_loop.evidence import CPLTraceStore
from runtime.mission.project_recipe import PythonFunctionCase, PythonRepositoryRecipe
from runtime.mission.question import QUESTION_MODEL
from runtime.mission.repair import TEST_STAGES
from runtime.mission.sandbox_contracts import PYTHON_ARGV


def calculator_recipe(repository_id, source_sha):
    examples = (
        ('add', 'add', 8, 3, 11),
        ('subtract', 'sub', 3, 8, -5),
        ('multiply', 'mul', -4, 3, -12),
        ('divide', 'div', 5, 2, 2.5),
        ('division-by-zero', 'div', 5, 0, None),
        ('unknown-operation', 'mod', 5, 2, None),
    )
    cases = tuple(PythonFunctionCase(name, 'calculator', 'calculate',
                                    json.dumps([op, a, b], separators=(',', ':')).encode(),
                                    json.dumps(expected).encode())
                  for name, op, a, b, expected in examples)
    return PythonRepositoryRecipe(
        repository_id=repository_id, source_base_sha=source_sha,
        allowed_paths=('src/calculator.py',), import_roots=('src',),
        stages=tuple((stage, cases) for stage in TEST_STAGES), command=PYTHON_ARGV,
        execution_profile='ISOLATED_PYTHON_FUNCTIONS_V1',
    )


def question_evidence(state, run_id, prompt, expected_answer):
    root = state / 'question-live' / 'critical_loop'
    if not root.is_dir():
        raise SystemExit('LIVE_QUESTION_TRACE_REQUIRED')
    run = CPLTraceStore(root).reopen(run_id)
    results = run['provider_results']
    if (run['execution_status'] != 'COMPLETED' or not run['approval'] or not run['final_answer']
            or run['plan']['scope'] != 'LIVE' or run['plan']['prompt'] != prompt
            or run['plan']['models'] != [QUESTION_MODEL] * 4 or run['approval']['scope'] != 'LIVE'
            or run['approval']['plan_hash'] != run['plan_hash']
            or run['transport'] != 'LIVE_HTTP'
            or run['authority'] != 'ADVISORY_ONLY' or len(run['reviews']) != 3
            or not expected_answer or expected_answer.casefold() not in run['final_answer'].casefold()
            or run['generation_requests'] != 5 or len(results) != 5 or not all(
                row['provider_connection_id'] == 'nebius' and row['reported_model'] == QUESTION_MODEL
                and row['requested_model'] == QUESTION_MODEL and row['transport_scope'] == 'LIVE'
                and row['identity_status'] == 'EXACT_MATCH' and row['request_id'] and row['usage']
                for row in results)
            or len({row['request_id'] for row in results}) != 5):
        raise SystemExit('LIVE_QUESTION_ACCEPTANCE_NOT_ESTABLISHED')
    return {'mission': 'A', 'status': 'PASS_LOCAL_TRACE_READBACK', 'run_id': run_id,
            'model': QUESTION_MODEL, 'provider_responses': len(results),
            'prompt_sha256': hashlib.sha256(prompt.encode()).hexdigest(),
            'terminal_hash': run['evidence_chain']['terminal_hash']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='operation', required=True)
    question = commands.add_parser('question-evidence')
    question.add_argument('--state-dir', type=Path, required=True)
    question.add_argument('--run-id', required=True)
    question.add_argument('--prompt-file', type=Path, required=True)
    question.add_argument('--expected-answer', required=True)
    calculator = commands.add_parser('calculator-recipe')
    calculator.add_argument('--repository-id', required=True)
    calculator.add_argument('--source-sha', required=True)
    args = parser.parse_args()
    if args.operation == 'calculator-recipe':
        print(calculator_recipe(args.repository_id, args.source_sha).manifest_bytes().decode())
    else:
        prompt = args.prompt_file.read_text(encoding='utf-8').rstrip('\n')
        print(json.dumps(question_evidence(args.state_dir, args.run_id, prompt, args.expected_answer)))


if __name__ == '__main__':
    main()
