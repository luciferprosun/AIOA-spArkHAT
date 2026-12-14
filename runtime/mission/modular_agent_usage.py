"""Reserve native AUTO usage in the existing durable turn claim."""
from datetime import datetime, timezone
from decimal import Decimal
import json
import os
import re
import stat
from threading import RLock

from providers.exact import ExactCallError


def _limit(name, *, integer=False):
    raw = os.environ.get(name, '0')
    pattern = r'[0-9]{1,6}' if integer else r'[0-9]{1,6}(?:\.[0-9]{1,9})?'
    if not re.fullmatch(pattern, raw):
        raise ExactCallError('MOD_AGENT_BUDGET_CONFIGURATION')
    return int(raw) if integer else Decimal(raw)


def _month():
    return datetime.now(timezone.utc).strftime('%Y-%m')


class AgentUsage:
    """Only the state writer can reserve. Unsettled reservations remain charged."""

    def __init__(self, state, persist, *, claim=None, lock=None):
        self.month = _month()
        self.persist = persist
        self.turn_cap = _limit('AIOA_AGENT_TURN_USD')
        self.month_cap = _limit('AIOA_AGENT_MONTHLY_USD')
        self.brave_cap = _limit('AIOA_AGENT_BRAVE_MONTHLY_REQUESTS', integer=True)
        self.model = []
        self.brave = 0
        self.prior_cost = Decimal(0)
        self.prior_brave = 0
        self.state = state
        self.claim = claim
        self.lock = lock if lock is not None else RLock()
        self.proposal_sha256 = None
        self.selected_call_sha256 = None
        self.proposed_call_ids = set()

    def snapshot(self):
        return {'month': self.month, 'model': list(self.model), 'brave': self.brave}

    @staticmethod
    def _charged(rows):
        return sum((Decimal(row['charged_usd']) for row in rows), Decimal(0))

    def _read_usage(self):
        if _month() != self.month:
            raise ExactCallError('MOD_AGENT_BUDGET_PERIOD_ENDED')
        self.prior_cost = Decimal(0)
        self.prior_brave = 0
        start = datetime.fromisoformat(self.month + '-01').replace(tzinfo=timezone.utc).timestamp()
        try:
            for path in self.state.glob('turn-*.json'):
                if path == self.claim:
                    continue
                info = path.lstat()
                if info.st_mtime < start:
                    continue
                if not stat.S_ISREG(info.st_mode) or info.st_size > 512 * 1024:
                    raise ValueError
                with path.open() as handle:
                    prior = json.load(handle).get('agent_usage')
                if prior is not None and prior['month'] == self.month:
                    self.prior_cost += self._charged(prior['model'])
                    self.prior_brave += prior['brave']
            if (not self.prior_cost.is_finite() or self.prior_cost < 0
                    or type(self.prior_brave) is not int or self.prior_brave < 0):
                raise ValueError
        except (ValueError, KeyError, TypeError, ArithmeticError, OSError, AttributeError):
            raise ExactCallError('MOD_AGENT_BUDGET_UNAVAILABLE') from None

    def reserve_model(self, ceiling, receipt):
        with self.lock:
            self._read_usage()
            new_total = self._charged(self.model) + ceiling
            if new_total > self.turn_cap or self.prior_cost + new_total > self.month_cap:
                raise ExactCallError('MOD_AGENT_COST_LIMIT')
            self.model.append({**receipt, 'state': 'POST_INTENT', 'reserved_usd': str(ceiling),
                               'charged_usd': str(ceiling), 'cost_usd': None, 'automatic_retry': False})
            self.persist()

    def settle_model(self, receipt, state, *, cost=None, usage=None, reason=None):
        if not self.model or self.model[-1]['invocation_id'] != receipt['invocation_id']:
            return
        row = self.model[-1]
        if cost is not None:
            billed = Decimal(cost)
            if billed > Decimal(row['reserved_usd']):
                row.update(state='UNKNOWN', reason='MOD_AGENT_COST_UNEXPECTED',
                           charged_usd=cost, cost_usd=cost, usage=usage)
                self.persist()
                raise ExactCallError('MOD_AGENT_COST_UNEXPECTED')
        row.update(state=state, cost_usd=cost, usage=usage, reason=reason)
        if cost is not None:
            row['charged_usd'] = cost
        self.persist()

    @staticmethod
    def brave_configured():
        try:
            return _limit('AIOA_AGENT_BRAVE_MONTHLY_REQUESTS', integer=True) > 0
        except ExactCallError:
            return False

    def check_brave(self):
        self._read_usage()
        if self.prior_brave + self.brave >= self.brave_cap:
            raise ExactCallError('MOD_AGENT_SEARCH_QUOTA')

    def reserve_brave(self):
        with self.lock:
            self.check_brave()
            self.brave += 1
            self.persist()

    def model_state(self):
        return self.model[-1]['state'] if self.model else 'NOT_REQUESTED'
