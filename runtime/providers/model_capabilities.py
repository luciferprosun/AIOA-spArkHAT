"""Endpoint-bound declarations used by provider discovery and admission."""
from dataclasses import dataclass
from enum import StrEnum
from math import isfinite

from runtime.memory_patch.contracts.serialization import canonical_sha256


class Verification(StrEnum):
    UNKNOWN = 'UNKNOWN'
    DECLARED = 'DECLARED'
    FIXTURE_VERIFIED = 'FIXTURE_VERIFIED'
    LIVE_VERIFIED = 'LIVE_VERIFIED'
    UNSUPPORTED = 'UNSUPPORTED'
    BLOCKED = 'BLOCKED'


@dataclass(frozen=True, slots=True)
class ModelCapabilities:
    provider: str
    model: str | None
    endpoint: str | None
    revision: str
    features: frozenset[str]
    context_limit: int | None
    input_modalities: tuple[str, ...]
    output_modalities: tuple[str, ...]
    tool_choices: frozenset[str] | None

    @classmethod
    def from_catalog(cls, provider, row):
        params = set(row.get('supported_parameters', ()))
        inputs = tuple(row.get('input_modalities', ()))
        outputs = tuple(row.get('output_modalities', ()))
        modes = row.get('supports_tool_choice')
        choices = None if modes is None else frozenset(
            key for key in ('auto', 'none', 'required', 'function')
            if type(modes) is dict and modes.get(key) is True
        )
        features = frozenset(name for name, supported in {
            'native_tool_calling': {'tools', 'tool_choice'} <= params and (choices is None or 'auto' in choices),
            'structured_outputs': {'response_format', 'structured_outputs'} <= params,
            'json_response': 'response_format' in params,
            'streaming': 'stream' in params or row.get('streaming') is True,
            'tool_discovery': row.get('tool_discovery') is True,
            'multimodal': bool(set(inputs + outputs) - {'text'}),
        }.items() if supported)
        limit = row.get('context_length')
        return cls(provider, row.get('id'), row.get('upstream') or row.get('endpoint_id'),
                   canonical_sha256(row), features, limit if type(limit) is int and limit > 0 else None,
                   inputs, outputs, choices)

    def supports_choice(self, mode):
        return ('native_tool_calling' in self.features
                and (self.tool_choices is None or mode in self.tool_choices))

    def status(self, feature, *, evidence=None, now):
        if not isfinite(now):
            raise ValueError('invalid capability clock')
        if (evidence is not None and type(evidence) is CapabilityEvidence and self.model and self.endpoint
                and evidence.identity == self.identity and feature in evidence.features
                and evidence.observed_at <= now < evidence.expires_at):
            if feature in self.features or evidence.verification in (Verification.UNSUPPORTED, Verification.BLOCKED):
                return evidence.verification
        return Verification.DECLARED if feature in self.features else Verification.UNKNOWN

    @property
    def identity(self):
        return self.provider, self.model, self.endpoint, self.revision


@dataclass(frozen=True, slots=True)
class CapabilityEvidence:
    """Trusted local evidence input. Catalog or model payloads cannot create verification."""
    identity: tuple
    features: frozenset[str]
    verification: Verification
    observed_at: float
    expires_at: float
    receipt_sha256: str

    def __post_init__(self):
        if (self.verification not in (Verification.FIXTURE_VERIFIED, Verification.LIVE_VERIFIED,
                                      Verification.UNSUPPORTED, Verification.BLOCKED)
                or not isfinite(self.observed_at) or not isfinite(self.expires_at)
                or self.expires_at <= self.observed_at or len(self.receipt_sha256) != 64
                or any(c not in '0123456789abcdef' for c in self.receipt_sha256)):
            raise ValueError('invalid capability evidence')
