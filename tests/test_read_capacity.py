"""The offline READ inspector shares reservations. It cannot grant an operation."""
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import private_owner_acceptance as prior
from scripts.read_capacity import inspect


def private(path, data=''):
    with path.open('x') as out:
        os.fchmod(out.fileno(), 0o600)
        out.write(data)
    return path


class ReadCapacityTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.journal = self.root / 'modular-chat'
        self.decisions = self.root / 'decisions'
        for path in (self.journal, self.decisions, self.decisions / 'private-v1'):
            path.mkdir(mode=0o700)
        self.writer = private(self.journal / 'writer.lock')
        for name in ('read-host.env', 'operator.env', 'modular-read.sqlite3'):
            private(self.root / name, 'TEST_ONLY_DO_NOT_OUTPUT')
        config = patch.dict(os.environ, {'AIOA_AGENT_TURN_USD': '0.0336896',
                                         'AIOA_AGENT_MONTHLY_USD': '0.04'})
        config.start()
        self.addCleanup(config.stop)

    def capacity(self):
        result = inspect(self.root)
        self.assertEqual(result['authority'], 'NONE')
        self.assertEqual(result['recurring_read'], 'HELD')
        self.assertEqual(result['provider_balance'], 'NOT_QUERIED')
        self.assertFalse(result['automatic_retry'] or result['session_started'])
        self.assertNotIn('TEST_ONLY_DO_NOT_OUTPUT', json.dumps(result))
        return result

    def add(self, profile, amount, phase='OBSERVED'):
        key = prior.digest([profile, phase, amount])[:32]
        usage = dict(brave=0, month=datetime.now(timezone.utc).strftime('%Y-%m'),
                     model=[dict(state=phase, reserved_usd=amount, charged_usd=amount)])
        record = dict(id=key, profile=profile, offline=False, state='HELD',
                      attempts=[], agent_usage=usage)
        return private(self.journal / f'connect-{key}.json', json.dumps(record))

    def test_existing_limits_apply_to_both_profiles_without_writes_or_secret_access(self):
        self.add(prior.PRIVATE, '0.003')
        self.add(prior.PROFILE, '0.0033104')
        def files():
            return {p: p.read_bytes() for p in self.root.rglob('*') if p.is_file()}
        before = files()
        with patch.object(Path, 'open', autospec=True, side_effect=Path.open) as opened:
            result = self.capacity()
            self.assertTrue(all(call.args[0].parent == self.journal for call in opened.call_args_list))
        self.assertEqual(before, files())
        self.assertEqual(result['current_month_charged_usd'], '0.0063104')
        self.assertTrue(result['turn_limit_covers_question'] and result['month_limit_covers_question'])
        self.add(prior.PROFILE, '0.0000001')
        self.assertFalse(self.capacity()['month_limit_covers_question'])

    def test_no_register_no_creation(self):
        new = self.root / 'not-enrolled'
        self.assertEqual(inspect(new)['accounting'], 'NO_REGISTER')
        self.assertFalse(new.exists())

    def test_exclusive_writer(self):
        with self.writer.open('rb') as handle:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(self.capacity()['accounting'], 'WRITER_BUSY')

    def test_stop_and_revoke_take_precedence(self):
        for folder in (self.root, self.journal, self.decisions, self.decisions / 'private-v1'):
            for stop in ('OPR-PRIVATE-001.STOP', 'REVOKE', 'STOP_REQUESTED'):
                p = private(folder / stop)
                self.assertEqual(self.capacity()['accounting'], 'STOP_OR_REVOKE')
                p.unlink()

    def test_finalizing_and_unknown_must_be_reconciled(self):
        marker = prior.digest([prior.PROFILE, 'finalizing'])[:32]
        p = private(self.journal / f'connect-{marker}.json', '{}')
        self.assertEqual(self.capacity()['accounting'], 'UNKNOWN_HELD')
        p.unlink()
        for profile in (prior.PRIVATE, prior.PROFILE):
            for state in ('POST_INTENT', 'UNKNOWN', 'UNKNOWN_HELD'):
                p = self.add(profile, '0.01', state)
                result = self.capacity()
                self.assertEqual(result['accounting'], 'OWNER_READ_RECONCILIATION_REQUIRED')
                self.assertNotIn('month_limit_covers_question', result)
                self.assertEqual(json.loads(p.read_bytes())['agent_usage']['model'][0]['state'], state)
                p.unlink()

    def test_start_survives_and_never_licenses_a_new_search(self):
        consent = prior.decision_id({'profile': prior.PRIVATE})
        key = prior.digest(['owner-private-search-start', consent])[:32]
        p = private(self.journal / f'connect-{key}.json', '{"state":"STARTED"}')
        for _ in range(2):
            self.assertTrue(self.capacity()['private_v1_marker_present'])
            self.assertEqual(p.read_bytes(), b'{"state":"STARTED"}')

    def test_invalid_budget_is_not_free(self):
        with patch.dict(os.environ, {'AIOA_AGENT_MONTHLY_USD': 'NaN'}):
            self.assertEqual(self.capacity()['accounting'], 'MOD_AGENT_BUDGET_CONFIGURATION')
        with patch.dict(os.environ, {'AIOA_AGENT_TURN_USD': '0'}):
            self.assertFalse(self.capacity()['turn_limit_covers_question'])

    def test_reject_link_to_other_state(self):
        p = self.journal / ('connect-' + 'a' * 32 + '.json')
        p.symlink_to(self.root / 'operator.env')
        self.assertEqual(self.capacity()['accounting'], 'PRIVATE_FILE')
        p.unlink()
        os.link(self.root / 'operator.env', p)
        self.assertEqual(self.capacity()['accounting'], 'PRIVATE_FILE')

    def test_no_misleading_headroom_after_mutation(self):
        from scripts import read_capacity
        original = read_capacity._amounts

        def changed(journal):
            result = original(journal)
            self.add(prior.PRIVATE, '0.01')
            return result

        with patch.object(read_capacity, '_amounts', changed):
            self.assertEqual(self.capacity()['accounting'], 'STATE_CHANGED')

    def test_corruption_stays_private(self):
        p = self.journal / ('connect-' + 'b' * 32 + '.json')
        private(p, 'TEST_ONLY_DO_NOT_OUTPUT')
        result = self.capacity()
        self.assertNotEqual(result['accounting'], 'LOCAL_LIMITS_ONLY')
        self.assertNotIn('current_month_charged_usd', result)


if __name__ == '__main__':
    unittest.main()
