"""Private D3 consumer. No keys, approval inputs, fallback transport or launcher."""
import os
from pathlib import Path
import time

from providers.exact import ExactCallError
from runtime.browser_agent.public_navigation import NavigationRequest
from runtime.host_authority_platform import linux
from runtime.host_authority_platform.authentication import SignatureVerifier
from runtime.host_authority_platform.launch_contract import RUN
from runtime.host_authority_platform.supervisor import _root_json
from runtime.host_authority_platform.wire import canonical_bytes, digest, fields, hex_id, require, uint
from runtime.memory_patch.contracts.serialization import canonical_sha256

from . import _h2_authority as authority
from ._h2_host import _absent
from ._h2_http import _Held
from .p1_bridge import EgressBinding

# Reuse only protected role identities. No H1 or H2 receipt is a P2 approval.
_RECORD = RUN / 'p2-exact-get.json'
_DOMAIN = 'aioa.live44.p2.'
_ROLES = ('assessor', 'owner_platform', 'guardian_issuer')
PAIR = 'spark_browser.render_pair'
_WINDOW = 60 * 10**9


def _current():
    for name in ('stop.json', 'h2-stop.json', 'p2-stop.json', 'h2-active.json', 'h2-pending.json',
                 'STOP', 'REVOKE', 'STOP_REQUESTED'):
        _absent(RUN / name)
    enrollment = _root_json(authority._ENROLL)
    keys = authority._check_enrollment(enrollment)
    gids = os.getresgid()
    require(os.getresuid() == (enrollment['core_uid'],) * 3 and gids[0] != 0
            and len(set(gids)) == 1 and 0 not in os.getgroups(), 'P2_CORE_REQUIRED')
    record = _root_json(_RECORD, 16384)
    fields(record, ('issued_ns', 'expires_ns', 'assessor', 'owner_platform', 'guardian_issuer'))
    when = time.monotonic_ns()
    require(uint(record['issued_ns'], 1, when) and uint(record['expires_ns'], when + 1,
            record['issued_ns'] + _WINDOW), 'P2_WINDOW')
    return enrollment, keys, record


def subject(request, binding, operation, parent, effect, enrollment, record):
    """The protected presentation and the independent issuer must agree on every field."""
    require(type(request) is NavigationRequest and type(operation) is str
            and type(binding) is EgressBinding and binding.process_id == os.getpid()
            and binding.owner_session == request.owner_session_sha256 and hex_id(request.request_id, 32)
            and hex_id(effect) and effect != '0' * 64 and
            ((operation == 'spark_browser.read' and parent is None and effect == request.digest)
             or (operation in ('spark_browser.click', PAIR) and hex_id(parent) and parent != '0' * 64)),
            'P2_COMMAND_REQUIRED')
    pid = os.getpid()
    result = dict(boot=linux.boot_id(), pid=pid, start_ticks=linux._start_ticks(Path('/proc/self/stat').read_bytes(), pid),
                enrollment_sha256=digest(enrollment), owner_sha256=enrollment['owner_sha256'],
                policy_sha256=enrollment['policy_sha256'], host_sha256=enrollment['host_sha256'],
                issued_ns=record['issued_ns'], expires_ns=record['expires_ns'],
                egress_sha256=canonical_sha256(binding), request_sha256=request.digest,
                operation=operation, parent_snapshot_sha256=parent, effect_sha256=effect,
                transport='SPARK_BROKERED_DOM', method='GET', uses=1, redirects=0, subresources=0,
                retries=0, cost_usd=0, private_profile=False)
    if operation == PAIR:
        result.update(method='RENDER_ONLY', network_requests=0, chromium=1, tabs=2, popups=0)
    return result


def _verify(verifier, keys, enrollment, record, expected):
    require(type(verifier) is SignatureVerifier, 'P2_NATIVE_VERIFIER_REQUIRED')
    public = (enrollment['assessor_public_key'], keys.owner_platform, keys.guardian_issuer)
    prior = None
    for role, key in zip(_ROLES, public, strict=True):
        domain = _DOMAIN + role + '.v1'
        body = verifier.open(domain, record[role], key)
        decision = 'C5_RENDER_ONCE' if expected.get('operation') == PAIR else 'EXACT_GET_ONCE'
        require(canonical_bytes(body) == canonical_bytes(dict(
            schema=domain, decision=decision, subject=expected, prior_sha256=prior)), 'P2_DECISION_CHANGED')
        prior = digest(record[role])


class NativeRoute:
    """Check the protected grant again under Core's send fence and before settlement."""

    def __init__(self, broker, request, operation, parent, effect):
        if type(request) is not NavigationRequest:
            raise ExactCallError('SPARK_P2_AUTHORIZATION_REQUIRED')
        self.broker, self.request = broker, request
        self.binding = broker.qualified_egress(request.owner_session_sha256)
        self.operation, self.parent, self.effect = operation, parent, effect
        self.closed = False
        try:
            enrollment, keys, record = _current()
            self.expected = subject(request, self.binding, operation, parent, effect, enrollment, record)
            _verify(SignatureVerifier(enrollment), keys, enrollment, record, self.expected)
            self.seal = digest(record)
            self.check()
        except (OSError, ValueError, TypeError, KeyError, _Held, RecursionError):
            raise ExactCallError('SPARK_P2_AUTHORIZATION_REQUIRED') from None

    def check(self):
        try:
            require(not self.closed and self.broker.spark_enabled and self.broker._egress is self.binding
                    and self.binding.process_id == os.getpid(),
                    'P2_BINDING_CHANGED')
            enrollment, _, record = _current()
            fresh = subject(self.request, self.binding, self.operation, self.parent, self.effect, enrollment, record)
            require(digest(record) == self.seal and canonical_bytes(fresh) == canonical_bytes(self.expected)
                    and time.monotonic_ns() < record['expires_ns'], 'P2_CHANGED')
        except (OSError, ValueError, TypeError, KeyError, _Held, RecursionError, ExactCallError):
            self.closed = True
            raise ExactCallError('SPARK_P2_REVOKED') from None
