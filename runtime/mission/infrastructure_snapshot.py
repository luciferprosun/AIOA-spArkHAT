"""A bounded projection of the native turn's current Core configuration."""
from dataclasses import dataclass
import time


@dataclass(frozen=True, slots=True)
class InfrastructureSnapshot:
    expires_at: float
    operations: tuple[str, ...]
    public_scope: str
    provider: str
    turn_budget: str
    monthly_budget: str
    search_budget: int
    max_dispatches: int
    max_searches: int

    @classmethod
    def capture(cls, scope, tools, usage, *, dispatches, searches, deadline):
        return cls(min(deadline, time.monotonic() + 30), tuple(sorted(tools)),
                   'PUBLIC_READ_IF_BOUND' if scope.permits_effect else 'HELD',
                   scope.backend.name if scope.backend else 'Unavailable',
                   str(usage.turn_cap), str(usage.month_cap), usage.brave_cap, dispatches, searches)

    def model_view(self, now):
        if now >= self.expires_at:
            return {'version': 1, 'state': 'STALE', 'public_scope': 'HELD'}
        return {
            'version': 1, 'state': 'CURRENT', 'available_public_operations': self.operations,
            'public_scope': self.public_scope, 'web_index': self.provider,
            'limits': {'turn_usd': self.turn_budget, 'month_usd': self.monthly_budget,
                       'monthly_brave': self.search_budget, 'dispatches': self.max_dispatches,
                       'searches': self.max_searches},
            'requirements': ['TASK_BINDING', 'CURRENT_CORE_ADMISSION'],
            'held': ['PROTECTED_EFFECTS', 'CHROMIUM', 'LATENT_BRIDGE']
                    + ([] if 'web_fetch' in self.operations else ['PUBLIC_HTTPS']),
        }
