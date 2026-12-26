"""Offline tests of the exact host-enrolled Alpha TEST boundary."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import tempfile
from threading import Barrier
import unittest
from unittest.mock import patch

from critical_loop.review import canonical_sha256
from providers.exact import ExactCallError
from runtime.core_admission import (
    AdmissionError,
    Capability,
    CoreActor,
    CoreAdmission,
    LocalOwnerAssignment,
    OwnerScope,
    TEST_GUEST_MODEL,
)
from runtime.mission.alpha_sessions import (
    ALPHA_POLICY_SCHEMA,
    AlphaSessions,
    alpha_artifact,
    alpha_events_view,
    alpha_mission_view,
    load_alpha_policy,
)
from tools.admission import PublicFileReads, ReadDenied


def _digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


class AlphaSessionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.policy = self.root / 'alpha-policy.json'
        self.claim_root = self.root / 'alpha-claims'
        self.now = 0.0
        self.stamp = datetime(2026, 12, 2, tzinfo=timezone.utc)
        self.a = self._enrollment('tenant-a', 'a', 'This is tenant A.')
        self.b = self._enrollment('tenant-b', 'b', 'This is tenant B.')
        self._write_policy([self.a, self.b])

    def _enrollment(self, tenant, singular, content, parent=None):
        workspace = (parent or self.root) / f'enrolled-{singular}'
        workspace.mkdir(mode=0o700)
        name = f'{singular}.txt'
        (workspace / name).write_text(content)
        return {
            'tenant_id': tenant, 'user_id': 'same-user', 'workspace_id': 'same-workspace',
            'root': str(workspace), 'files': {name: _digest(content)}, 'claim_sha256': _digest(singular * 64),
        }

    def _write_policy(self, enrollments):
        self.policy.write_text(json.dumps({'schema': ALPHA_POLICY_SCHEMA, 'enrollments': enrollments}))
        self.policy.chmod(0o600)

    def _core(self, model=TEST_GUEST_MODEL):
        core = CoreAdmission(LocalOwnerAssignment(
            OwnerScope('local', 'operator', 'question', 'assistant'),
            frozenset({Capability.READ, Capability.PROPOSE, Capability.OWNER_APPROVAL}),
            frozenset({'research'}),
            frozenset({model}),
            operator_approved=True,
        ), clock=lambda: self.stamp)
        self.addCleanup(core.close)
        return core

    def _sessions(self, core=None, **options):
        core = self._core() if core is None else core
        claim_root = options.pop('claim_root', self.claim_root)
        sessions = AlphaSessions(
            core, core.local_operator(Capability.OWNER_APPROVAL), load_alpha_policy(self.policy),
            claim_root=claim_root, clock=lambda: self.now, **options,
        )
        self.addCleanup(sessions.close)
        return sessions

    def _prepare(self, sessions, identity, number, *, review_digest='1' * 64):
        return sessions.reserve_prepare(*identity, run_id=f'cpl-{number:032x}', review_digest=review_digest)

    def _reserve(self, sessions, identity, number, **overrides):
        return sessions.reserve_start(*identity, **{
            'run_id': f'cpl-{number:032x}', 'review_digest': '1' * 64,
            'generation_requests': 20, 'input_tokens': 327_680, 'output_tokens': 10_240,
            'execution_seconds': 180, 'upper_bound_usd': '0', **overrides,
        })

    def test_two_independent_tenants_and_exact_projections_from_one_core(self):
        sessions = self._sessions()
        token_a, token_b = sessions.open('a' * 64), sessions.open('b' * 64)
        guest_a, read_a = sessions.admit(token_a, 'read')
        guest_b, read_b = sessions.admit(token_b, 'read')
        self.assertNotEqual(token_a, token_b)
        self.assertNotEqual(guest_a.session_id, token_a)
        self.assertNotEqual(guest_a.session_id, guest_b.session_id)
        self.assertNotEqual(guest_a.scope, guest_b.scope)
        self.assertIs(read_a.actor, CoreActor.TEST_GUEST)
        self.assertEqual(read_a.actor_session_id, guest_a.session_id)
        self.assertEqual(read_b.actor_session_id, guest_b.session_id)
        self.assertEqual(guest_a.reads.read('a.txt'), 'This is tenant A.')
        self.assertEqual(guest_b.reads.read('b.txt'), 'This is tenant B.')
        self.assertEqual(sessions.core.require(read_a, Capability.READ, scope=guest_a.scope), guest_a.scope)
        with self.assertRaises(AdmissionError):
            sessions.core.require(read_a, Capability.READ, scope=guest_b.scope)
        with self.assertRaises(AdmissionError):
            sessions.core.require(read_a, Capability.READ)
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_SESSION_REQUIRED'):
            sessions.admit(guest_a.session_id, 'read')
        with self.assertRaises(ReadDenied):
            guest_a.reads.read('b.txt')
        with self.assertRaises(ReadDenied):
            guest_a.reads.read('../enrolled-b/b.txt')
        private = sessions.core.local_operator(Capability.OWNER_APPROVAL)
        self.assertIs(private.actor, CoreActor.OWNER_HUMAN)
        self.assertEqual(sessions.core.require(private, Capability.OWNER_APPROVAL).tenant_id, 'local')

    def test_guest_cannot_escalate_or_supply_a_forged_principal(self):
        sessions = self._sessions()
        guest, proposal = sessions.admit(sessions.open('a' * 64), 'prepare')
        self.assertIs(proposal.capability, Capability.PROPOSE)
        self.assertEqual(proposal.hat_ids, frozenset({'research'}))
        self.assertEqual(proposal.model_binding_ids, frozenset({TEST_GUEST_MODEL}))
        for purpose in (Capability.OWNER_APPROVAL, Capability.COMMIT, Capability.MANAGE,
                        Capability.ACTIVATE, Capability.VALIDATE, Capability.EVIDENCE_CAPTURE):
            with self.subTest(purpose=purpose), self.assertRaises(AdmissionError):
                sessions.core.test_guest(guest.session_id, purpose)
        for mutation in ({'scope': replace(guest.scope, tenant_id='other')},
                         {'capability': Capability.READ},
                         {'actor_session_id': 'f' * 64}, {'actor': CoreActor.OWNER_HUMAN},
                         {'assignment_revision': proposal.assignment_revision + 1}):
            forged = replace(proposal, **mutation)
            with self.subTest(mutation=mutation), self.assertRaises(AdmissionError):
                sessions.core.require(forged, forged.capability, scope=forged.scope)
        with self.assertRaises(AdmissionError):
            sessions.core.bind_test_guest_enrollment(proposal)
        with self.assertRaises(AdmissionError):
            sessions.core.enroll_test_guest(object(), 'e' * 64, guest.scope)
        with self.assertRaises(AdmissionError):
            self._core().require(proposal, Capability.PROPOSE, scope=guest.scope)

    def test_test_only_and_owner_workspace_overlap(self):
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_COMPOSITION_REQUIRED'):
            self._sessions(self._core('openrouter/model'))
        owner_reads = PublicFileReads(Path(self.a['root']), self.a['files'])
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_POLICY_OVERLAP'):
            self._sessions(owner_reads=owner_reads)

    def test_guest_seed_may_not_overlap_private_state_or_checkout(self):
        private_state = self.root / 'private-state'
        private_state.mkdir(mode=0o700)
        candidate = self.root / 'candidate'
        candidate.mkdir()
        for protected in (private_state, candidate):
            rejected = self._enrollment('tenant-c', 'c', 'Accepted content in protected root.', protected)
            self._write_policy([rejected])
            with self.subTest(root=protected.name), self.assertRaisesRegex(ExactCallError, 'ALPHA_POLICY_OVERLAP'):
                self._sessions(protected_roots=(private_state, candidate))
        alias = self.root / 'checkout-alias'
        alias.symlink_to(candidate)
        self._write_policy([self.a, self.b])
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_PROTECTED_ROOT_INVALID'):
            self._sessions(protected_roots=(alias,))

    def test_ticket_is_consumed_once_across_threads_and_restart(self):
        sessions = self._sessions()
        barrier = Barrier(2)

        def claim():
            barrier.wait(timeout=2)
            try:
                return sessions.open('a' * 64)
            except ExactCallError as error:
                return error.code

        with ThreadPoolExecutor(2) as executor:
            results = list(executor.map(lambda _: claim(), range(2)))
        self.assertEqual(results.count('ALPHA_CLAIM_DENIED'), 1)
        token = next(value for value in results if value != 'ALPHA_CLAIM_DENIED')
        guest, read = sessions.admit(token, 'read')
        self.assertEqual(list(self.claim_root.iterdir()), [self.claim_root / self.a['claim_sha256']])
        sessions.close()
        with self.assertRaises(AdmissionError):
            sessions.core.require(read, Capability.READ, scope=guest.scope)
        restarted = self._sessions()
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_SESSION_REQUIRED'):
            restarted.admit(token, 'read')
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_CLAIM_DENIED'):
            restarted.open('a' * 64)
        self.assertTrue(restarted.open('b' * 64))

    def test_expiry_blocks_minting_even_without_another_http_request(self):
        sessions = self._sessions()
        token = sessions.open('a' * 64)
        guest, read = sessions.admit(token, 'read')
        self.now = 1800.0
        self.stamp += timedelta(seconds=1800)
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_SESSION_REQUIRED'):
            sessions.admit(token, 'stop')
        with self.assertRaises(AdmissionError):
            sessions.core.test_guest(guest.session_id, Capability.READ)
        with self.assertRaises(AdmissionError):
            sessions.core.require(read, Capability.READ, scope=guest.scope)

    def test_rate_limits_are_separate_and_stop_is_exempt(self):
        sessions = self._sessions()
        token_a, token_b = sessions.open('a' * 64), sessions.open('b' * 64)
        for _ in range(10):
            sessions.admit(token_a, 'prepare')
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_RATE_LIMIT'):
            sessions.admit(token_a, 'start')
        for _ in range(90):
            sessions.admit(token_a, 'read')
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_RATE_LIMIT'):
            sessions.admit(token_a, 'read')
        for _ in range(20):
            self.assertIs(sessions.admit(token_a, 'stop')[1].capability, Capability.READ)
        self.assertIs(sessions.admit(token_b, 'start')[1].capability, Capability.PROPOSE)
        self.now = 60.0
        sessions.admit(token_a, 'start')
        sessions.admit(token_a, 'read')

    def test_compute_reservations_are_scoped_and_exhaustion_preserves_stop(self):
        sessions = self._sessions()
        self.assertTrue(sessions.start_budget_ready())
        token_a, token_b = sessions.open('a' * 64), sessions.open('b' * 64)
        identity_a = sessions.admit(token_a, 'start')
        identity_b = sessions.admit(token_b, 'start')
        guest_a, principal_a = identity_a
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_SESSION_REQUIRED'):
            self._reserve(sessions, (guest_a, identity_b[1]), 0)
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_SESSION_REQUIRED'):
            self._reserve(sessions, (replace(guest_a), principal_a), 0)
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_SESSION_REQUIRED'):
            self._reserve(sessions, sessions.admit(token_a, 'read'), 0)
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_SESSION_REQUIRED'):
            self._prepare(sessions, (guest_a, identity_b[1]), 0)
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_PREPARATION_REQUIRED'):
            self._reserve(sessions, identity_a, 0)
        preparation = self._prepare(sessions, identity_a, 0)
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_PREPARATION_REQUIRED'):
            self._reserve(sessions, identity_b, 0)
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_PREPARATION_REQUIRED'):
            self._reserve(sessions, identity_a, 0, review_digest='2' * 64)
        invalid_limits = ({'upper_bound_usd': '0.01'}, {'generation_requests': True},
                          {'input_tokens': 327_681}, {'output_tokens': 10_241}, {'execution_seconds': 181})
        for limits in invalid_limits:
            with self.subTest(limits=limits), self.assertRaisesRegex(ExactCallError, 'ALPHA_BUDGET_CONTRACT_INVALID'):
                self._reserve(sessions, identity_a, 0, **limits)
        for number in range(1, 5):
            self._prepare(sessions, identity_a, number)
        reservations = [self._reserve(sessions, identity_a, number) for number in range(4)]
        self.assertEqual(len(set(reservations)), 4)
        journal = self.root / 'alpha-budget' / 'reservations.jsonl'
        lines = journal.read_text().splitlines(keepends=True)
        self.assertEqual(preparation, _digest(lines[1]))
        first_record = next(line for line in lines[1:] if json.loads(line)['kind'] == 'START')
        self.assertEqual(reservations[0], _digest(first_record))
        material = json.loads(first_record)
        self.assertEqual(material['tenant_sha256'], canonical_sha256(guest_a.scope.tenant_id))
        self.assertEqual(material['session_sha256'], canonical_sha256([guest_a.scope.binding(), guest_a.session_id]))
        self.assertEqual(material['scope_sha256'], canonical_sha256(guest_a.scope.binding()))
        self.assertEqual(material['upper_bound_usd'], '0')
        for private in (token_a, guest_a.session_id, guest_a.scope.tenant_id):
            self.assertNotIn(private, first_record)
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_BUDGET_EXHAUSTED'):
            self._reserve(sessions, identity_a, 4)
        self.assertTrue(sessions.start_budget_ready())
        self._prepare(sessions, identity_b, 5)
        self.assertTrue(self._reserve(sessions, identity_b, 5))
        self.assertIs(sessions.admit(token_a, 'stop')[1].capability, Capability.READ)

    def test_tenant_and_global_compute_limits_survive_restart_and_new_claims(self):
        second = self._enrollment('tenant-a', 'c', 'Tenant A second workspace.')
        third = self._enrollment('tenant-a', 'd', 'Tenant A third workspace.')
        second['workspace_id'], third['workspace_id'] = 'second-workspace', 'third-workspace'
        outside = self._enrollment('tenant-e', 'e', 'Tenant E workspace.')
        self._write_policy([self.a, self.b, second, third, outside,
                            self._enrollment('tenant-f', 'f', 'Tenant F workspace.')])
        sessions = self._sessions()
        token = sessions.open('a' * 64)
        identity = sessions.admit(token, 'start')
        for number in range(4):
            self._prepare(sessions, identity, number)
            self._reserve(sessions, identity, number)
        sessions.close()

        restarted = self._sessions()
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_CLAIM_DENIED'):
            restarted.open('a' * 64)
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_SESSION_REQUIRED'):
            restarted.admit(token, 'start')
        second_identity = restarted.admit(restarted.open('c' * 64), 'start')
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_RESERVATION_DUPLICATE'):
            self._prepare(restarted, second_identity, 0)
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_RESERVATION_DUPLICATE'):
            self._reserve(restarted, second_identity, 0)
        for number in range(4, 8):
            self._prepare(restarted, second_identity, number)
            self._reserve(restarted, second_identity, number)
        third_identity = restarted.admit(restarted.open('d' * 64), 'start')
        self._prepare(restarted, third_identity, 8)
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_BUDGET_EXHAUSTED'):
            self._reserve(restarted, third_identity, 8)
        for claim, start in (('b', 9), ('e', 13)):
            other = restarted.admit(restarted.open(claim * 64), 'start')
            for number in range(start, start + 4):
                self._prepare(restarted, other, number)
                self._reserve(restarted, other, number)
        fresh = restarted.admit(restarted.open('f' * 64), 'start')
        self._prepare(restarted, fresh, 17)
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_BUDGET_EXHAUSTED'):
            self._reserve(restarted, fresh, 17)
        self.assertFalse(restarted.start_budget_ready())

    def test_preparation_quota_survives_restart_and_leaves_existing_starts_available(self):
        second = self._enrollment('tenant-a', 'c', 'Tenant A second workspace.')
        second['workspace_id'] = 'second-workspace'
        outside = [self._enrollment(f'tenant-{claim}', claim, f'Tenant {claim} workspace.')
                   for claim in ('d', 'e')]
        self._write_policy([self.a, self.b, second, *outside])
        sessions = self._sessions()
        first_token = sessions.open('a' * 64)
        first = sessions.admit(first_token, 'prepare')
        for number in range(8):
            self._prepare(sessions, first, number)
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_BUDGET_EXHAUSTED'):
            self._prepare(sessions, first, 8)
        self.assertIs(sessions.admit(first_token, 'stop')[1].capability, Capability.READ)
        sessions.close()

        restarted = self._sessions()
        next_scope = restarted.admit(restarted.open('c' * 64), 'prepare')
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_RESERVATION_DUPLICATE'):
            self._prepare(restarted, next_scope, 0)
        for number in range(8, 12):
            self._prepare(restarted, next_scope, number)
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_BUDGET_EXHAUSTED'):
            self._prepare(restarted, next_scope, 12)
        for claim, start, stop in (('b', 12, 20), ('d', 20, 28), ('e', 28, 32)):
            other = restarted.admit(restarted.open(claim * 64), 'prepare')
            for number in range(start, stop):
                self._prepare(restarted, other, number)
        self.assertFalse(restarted.start_budget_ready())
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_BUDGET_EXHAUSTED'):
            self._prepare(restarted, other, 32)
        self.assertTrue(self._reserve(restarted, other, 31))

    def test_budget_readiness_and_lock_contention_never_consume_a_reservation(self):
        sessions = self._sessions()
        identity = sessions.admit(sessions.open('a' * 64), 'start')
        self._prepare(sessions, identity, 0)
        journal = self.root / 'alpha-budget' / 'reservations.jsonl'
        original = journal.read_bytes()
        with journal.open('rb') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertFalse(sessions.start_budget_ready())
            with self.assertRaisesRegex(ExactCallError, 'ALPHA_BUDGET_HELD'):
                self._reserve(sessions, identity, 0)
        self.assertEqual(journal.read_bytes(), original)
        self.assertTrue(sessions.start_budget_ready())
        self.assertTrue(self._reserve(sessions, identity, 0))

    def test_missing_tampered_or_unsafe_storage_holds_new_starts(self):
        for scenario in ('missing-directory', 'missing-anchor', 'truncated', 'malformed', 'legacy', 'symlink', 'fifo'):
            with self.subTest(scenario=scenario):
                state = self.root / scenario
                state.mkdir(mode=0o700)
                claim_root = state / 'alpha-claims'
                sessions = self._sessions(claim_root=claim_root)
                token = sessions.open('a' * 64)
                identity = sessions.admit(token, 'start')
                self._prepare(sessions, identity, 0)
                self._reserve(sessions, identity, 0)
                budget = state / 'alpha-budget'
                journal = budget / 'reservations.jsonl'
                anchor = budget / 'reservations.sha256'
                if scenario == 'missing-directory':
                    budget.rename(state / 'held-evidence')
                elif scenario == 'missing-anchor':
                    anchor.unlink()
                elif scenario == 'truncated':
                    journal.write_bytes(journal.read_bytes().splitlines(keepends=True)[0])
                elif scenario == 'malformed':
                    journal.write_bytes(journal.read_bytes() + b'invalid-json\n')
                    anchor.write_text(_digest(journal.read_text()) + '\n')
                elif scenario == 'legacy':
                    journal.write_bytes(b'aioa.alpha-test.compute-budget.v1\n')
                    anchor.write_text(_digest(journal.read_text()) + '\n')
                elif scenario == 'symlink':
                    journal.rename(state / 'held-journal')
                    journal.symlink_to(state / 'held-journal')
                else:
                    journal.unlink()
                    os.mkfifo(journal, mode=0o600)
                self.assertFalse(sessions.start_budget_ready())
                with self.assertRaisesRegex(ExactCallError, 'ALPHA_BUDGET_HELD'):
                    self._reserve(sessions, identity, 1)
                self.assertIs(sessions.admit(token, 'stop')[1].capability, Capability.READ)
                sessions.close()

                restarted = self._sessions(claim_root=claim_root)
                self.assertFalse(restarted.start_budget_ready())
                fresh = restarted.admit(restarted.open('b' * 64), 'start')
                with self.assertRaisesRegex(ExactCallError, 'ALPHA_BUDGET_HELD'):
                    self._prepare(restarted, fresh, 2)

    def test_interrupted_anchor_write_preserves_the_original_reservations(self):
        for interrupted, operation in (('PREPARE', self._prepare), ('START', self._reserve)):
            state = self.root / interrupted
            state.mkdir(mode=0o700)
            claim_root = state / 'alpha-claims'
            sessions = self._sessions(claim_root=claim_root)
            identity = sessions.admit(sessions.open('a' * 64), 'start')
            self._prepare(sessions, identity, 0)
            self._reserve(sessions, identity, 0)
            if interrupted == 'START':
                self._prepare(sessions, identity, 1)
            budget = state / 'alpha-budget'
            journal = budget / 'reservations.jsonl'
            anchor = budget / 'reservations.sha256'
            original, original_anchor = journal.read_bytes(), anchor.read_bytes()
            with patch('runtime.mission.alpha_budget._write_anchor', side_effect=OSError):
                with self.assertRaisesRegex(ExactCallError, 'ALPHA_BUDGET_HELD'):
                    operation(sessions, identity, 1)
            self.assertTrue(journal.read_bytes().startswith(original))
            self.assertEqual(len(journal.read_bytes().splitlines()), len(original.splitlines()) + 1)
            self.assertEqual(anchor.read_bytes(), original_anchor)
            sessions.close()

            restarted = self._sessions(claim_root=claim_root)
            fresh = restarted.admit(restarted.open('b' * 64), 'start')
            with self.assertRaisesRegex(ExactCallError, 'ALPHA_BUDGET_HELD'):
                self._prepare(restarted, fresh, 2)

    def test_private_policy_and_distinct_workspace_required(self):
        self.policy.chmod(0o644)
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_PRIVATE_POLICY_REQUIRED'):
            load_alpha_policy(self.policy)
        self.policy.chmod(0o600)
        symlink = self.root / 'alias.json'
        symlink.symlink_to(self.policy)
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_PRIVATE_POLICY_REQUIRED'):
            load_alpha_policy(symlink)
        self._write_policy([self.a, {**self.b, 'root': self.a['root']}])
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_POLICY_OVERLAP'):
            load_alpha_policy(self.policy)
        nested = self._enrollment('tenant-c', 'c', 'This is a nested root.', Path(self.a['root']))
        self._write_policy([self.a, nested])
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_POLICY_OVERLAP'):
            load_alpha_policy(self.policy)

    def test_policy_rejects_sensitive_seed_and_changed_workspace(self):
        seed = Path(self.a['root']) / 'a.txt'
        sensitive = 'Sample credential sk-fakevalueforalphatest'
        seed.write_text(sensitive)
        self._write_policy([{**self.a, 'files': {'a.txt': _digest(sensitive)}}])
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_SEED_SENSITIVE'):
            load_alpha_policy(self.policy)
        seed.write_text('This is tenant A.')
        self._write_policy([self.a, self.b])
        sessions = self._sessions()
        workspace = Path(self.a['root'])
        workspace.rename(self.root / 'old-workspace')
        workspace.mkdir(mode=0o700)
        (workspace / 'a.txt').write_text('This is tenant A.')
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_WORKSPACE_CHANGED'):
            sessions.open('a' * 64)

    def test_enrollment_preserves_digest_and_symlink_fences(self):
        sessions = self._sessions()
        guest, _ = sessions.admit(sessions.open('a' * 64), 'read')
        target = guest.reads.root / 'a.txt'
        target.write_text('Unapproved new content.')
        with self.assertRaises(ReadDenied):
            guest.reads.read('a.txt')
        target.unlink()
        target.symlink_to(Path(self.b['root']) / 'b.txt')
        with self.assertRaises(ReadDenied):
            guest.reads.read('a.txt')


class AlphaProjectionTests(unittest.TestCase):
    def setUp(self):
        self.view = {
            'run_id': 'cpl-' + '0' * 32,
            'status': 'COMPLETED', 'review_digest': '1' * 64,
            'plan': {
                'mode': 'TEST', 'model': TEST_GUEST_MODEL, 'turn_limit': 4,
                'upper_bound_usd': '0', 'goal': 'Private goal text',
                'source_sha256': '3' * 64, 'workspace_sha256': '4' * 64,
            },
            'nonce': 'Private approval',
            'verification': 'OBSERVATIONS_VERIFIED',
            'answer': 'Public answer with token=synthetic-secret-value.',
            'turns': [{'provider_id': 'Private provider ID'}],
            'receipts': [{
                'operation': 'read_file', 'receipt': '6' * 64, 'outcome': 'READBACK_VERIFIED',
                'data': 'Private raw observation', 'path': '/host/private/path',
            }],
            'cited_receipts': ['6' * 64],
            'events': [{'sequence': 1, 'state': 'OBSERVED', 'action': 'read_file',
                        'error': None, 'data': 'Private raw event'}],
        }

    def test_projection_hides_operator_material_and_raw_observations(self):
        projected = alpha_mission_view(self.view)
        self.assertEqual(set(projected), {
            'run_id', 'status', 'outcome', 'model', 'mode', 'review_digest', 'error', 'verification',
            'answer', 'observations', 'turn_count', 'turn_limit', 'has_artifact',
        })
        self.assertEqual(projected['answer'], 'Public answer with [REDACTED]')
        self.assertEqual(projected['observations'],
                         [{'operation': 'read_file', 'outcome': 'READBACK_VERIFIED', 'receipt': '6' * 64}])
        self.assertEqual(projected['outcome'], 'VERIFIED')
        self.assertTrue(projected['has_artifact'])
        events = alpha_events_view({'events': self.view['events'], 'status': 'COMPLETED',
                                    'next_cursor': 1, 'nonce': 'Private approval'})
        self.assertEqual(events, {'events': [{'sequence': 1, 'state': 'OBSERVED', 'action': 'read_file', 'error': None}],
                                  'status': 'COMPLETED', 'next_cursor': 1})
        artifact = alpha_artifact({'type': 'READ_EVIDENCE', 'result': self.view, 'integrity': {
            'ok': True, 'run_id': self.view['run_id'], 'terminal_hash': '7' * 64, 'manifest': 'Private proof',
        }})
        self.assertTrue(artifact['verified'])
        self.assertEqual(artifact['result'], projected)
        for private in ('Private', 'synthetic-secret-value', '/host/private', 'provider_id', 'workspace_sha256'):
            self.assertNotIn(private, json.dumps([events, artifact]))

    def test_completion_and_artifact_fail_closed_on_unverified_input(self):
        edited = deepcopy(self.view)
        edited['cited_receipts'] = ['8' * 64]
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_VIEW_INVALID'):
            alpha_mission_view(edited)
        edited['status'] = 'HELD'
        edited['outcome'] = 'UNKNOWN'
        held = alpha_mission_view(edited)
        self.assertEqual(held['outcome'], 'UNKNOWN')
        self.assertFalse(held['has_artifact'])
        self.assertIsNone(held['answer'])
        for proof in ({'ok': False, 'run_id': self.view['run_id'], 'terminal_hash': '7' * 64},
                      {'ok': True, 'run_id': 'cpl-' + '8' * 32, 'terminal_hash': '7' * 64}):
            with self.subTest(proof=proof), self.assertRaisesRegex(ExactCallError, 'ALPHA_ARTIFACT_UNAVAILABLE'):
                alpha_artifact({'type': 'READ_EVIDENCE', 'result': self.view, 'integrity': proof})
