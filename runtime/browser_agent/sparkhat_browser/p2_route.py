"""Private D3 consumer. No keys, approval inputs, fallback transport or launcher."""
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import json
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


def _enrolled():
    for name in ('STOP.json', 'stop.json', 'h2-stop.json', 'p2-stop.json', 'h2-active.json', 'h2-pending.json',
                 'STOP', 'REVOKE', 'STOP_REQUESTED'):
        _absent(RUN / name)
    enrollment = _root_json(authority._ENROLL)
    keys = authority._check_enrollment(enrollment)
    gids = os.getresgid()
    require(os.getresuid() == (enrollment['core_uid'],) * 3 and gids[0] != 0
            and len(set(gids)) == 1 and 0 not in os.getgroups(), 'P2_CORE_REQUIRED')
    return enrollment, keys


def _current():
    enrollment, keys = _enrolled()
    record = _root_json(_RECORD, 16384)
    fields(record, ('issued_ns', 'expires_ns', 'assessor', 'owner_platform', 'guardian_issuer'))
    when = time.monotonic_ns()
    require(uint(record['issued_ns'], 1, when) and uint(record['expires_ns'], when + 1,
            record['issued_ns'] + _WINDOW), 'P2_WINDOW')
    return enrollment, keys, record


def subject(request, binding, operation, parent, effect, enrollment, record, command=None):
    """The protected presentation and the independent issuer must agree on every field."""
    pid = os.getpid()
    ticks = linux._start_ticks(Path('/proc/self/stat').read_bytes(), pid)
    stamp = _authority_pin() if command is not None else None
    return projected(request, binding, operation, parent, effect, enrollment, record, command,
                     linux.boot_id(), pid, ticks, stamp)


def _authority_pin():
    from runtime.host_authority_platform.launch_contract import ETC
    return digest([_root_json(ETC / name) for name in
                   ('live44-owner.json', 'live44-authority.json', 'h2-enrollment.json',
                    'h1-review-keys.json', 'live44-roles.json', 'h2-release.json')])


def projected(request, binding, operation, parent, effect, enrollment, record, command,
              boot, pid, ticks, stamp):
    """No effect. The issuer provides its own independently pinned Core identity and registry."""
    require(type(request) is NavigationRequest and type(operation) is str
            and type(binding) is EgressBinding and binding.process_id == pid
            and binding.owner_session == request.owner_session_sha256 and hex_id(request.request_id, 32)
            and hex_id(effect) and effect != '0' * 64 and
            ((operation == 'spark_browser.read' and parent is None and effect == request.digest)
             or (operation in ('spark_browser.click', PAIR) and hex_id(parent) and parent != '0' * 64)),
            'P2_COMMAND_REQUIRED')
    result = dict(boot=boot, pid=pid, start_ticks=ticks,
                enrollment_sha256=digest(enrollment), owner_sha256=enrollment['owner_sha256'],
                policy_sha256=enrollment['policy_sha256'], host_sha256=enrollment['host_sha256'],
                issued_ns=record['issued_ns'], expires_ns=record['expires_ns'],
                egress_sha256=canonical_sha256(binding), request_sha256=request.digest,
                operation=operation, parent_snapshot_sha256=parent, effect_sha256=effect,
                transport='SPARK_BROKERED_DOM', method='GET', uses=1, redirects=0, subresources=0,
                retries=0, cost_usd=0, private_profile=False)
    if command is not None:
        require(hex_id(command) and command != '0'*64, 'P2_COMMAND_REQUIRED')
        require(hex_id(stamp) and stamp != '0'*64, 'P2_REGISTRY_REQUIRED')
        result.update(format='aioa.live44.p2.instruction.v2', command_sha256=command, authority_sha256=stamp)
    if operation == PAIR:
        result.update(method='RENDER_ONLY', network_requests=0, chromium=1, tabs=2, popups=0)
    return result


def next_body(expected, role, prior):
    """Describe the next decision. Does not sign it or accept a proposed key."""
    require(role in _ROLES and (prior is None if role == _ROLES[0]
            else hex_id(prior) and prior != '0'*64), 'P2_PREFIX')
    domain = _DOMAIN + role + '.v1'
    decision = 'C5_RENDER_ONCE' if expected.get('operation') == PAIR else 'EXACT_GET_ONCE'
    return dict(schema=domain, decision=decision, subject=expected, prior_sha256=prior)


def review_prefix(verifier, keys, enrollment, expected, approvals):
    """Verify every earlier signature before showing one role its exact decision."""
    require(type(verifier) is SignatureVerifier and type(approvals) is tuple
            and len(approvals) <= len(_ROLES), 'P2_NATIVE_VERIFIER_REQUIRED')
    public = (enrollment['assessor_public_key'], keys.owner_platform, keys.guardian_issuer)
    require(len(set(public)) == len(public) and all(hex_id(k) and k != '0'*64 for k in public),
            'P2_ROLE_COLLISION')
    prior = None
    for i, packet in enumerate(approvals):
        body = next_body(expected, _ROLES[i], prior)
        actual = verifier.open(body['schema'], packet, public[i])
        require(canonical_bytes(actual) == canonical_bytes(body), 'P2_DECISION_CHANGED')
        prior = digest(packet)
    if len(approvals) < len(_ROLES):
        return next_body(expected, _ROLES[len(approvals)], prior)
    return None


def _verify(verifier, keys, enrollment, record, expected):
    review_prefix(verifier, keys, enrollment, expected, tuple(record[role] for role in _ROLES))


def _link_material(request, call, page):
    """Bind the original navigation receipt and address set, not just the HTTPS result."""
    from .document_tabs import _pins
    refs = page.spark_references
    require(refs.mission == refs.tab != request.request_id and refs.generation == 1
            and hex_id(refs.tab, 32) and refs.tab != '0'*32
            and refs.dom_sha256 == page.dom_sha256 and refs.egress_sha256 == page.egress_sha256,
            'P2_LINK_DRIFT')
    data = dict(request=request.digest, call=call.evidence(), document=page.dom_sha256,
                dns_sha256=_pins(page.pins),
                parent=page.receipt_sha256, mission=refs.mission, tab=refs.tab, generation=refs.generation)
    if page.responses:
        require(len(page.responses) == 1 and page.responses[0][2] is refs and
                refs.tab == page.responses[0][0].request_id != request.request_id and
                page.responses[0][0].url != request.url and page.responses[0][1].dom.includes(request.url),
                'P2_LINK_SLOT')
        data.update(schema='aioa.live44.p2.link-read.v2', target_tab=request.request_id,
                    source_snapshot=refs.snapshot_sha256, reads=1, redirects=0, retries=0)
    return data


def link_effect(request, call, page):
    return canonical_sha256(_link_material(request, call, page))


def material(request, operation, page, body):
    """Expose commitments and the reviewed URLs only. Never copy a response or private profile."""
    if operation == 'spark_browser.read':
        return None
    if operation == 'spark_browser.click':
        from runtime.mission.spark_tool_contract import SparkToolCall
        return _link_material(request, SparkToolCall(operation, tuple(body['arguments'].items())), page)
    require(operation == PAIR and len(page.responses) == 2, 'P2_PAIR_DRIFT')
    rows = [dict(url=scope.url, mime=rb.content_type, digest=refs.document_sha256,
                 binding=rb.receipt['binding_sha256']) for scope, rb, refs, _ in page.responses]
    receipts = [[rb.receipt['receipt_sha256'], refs.snapshot_sha256] for _, rb, refs, _ in page.responses]
    return dict(rows=rows, receipts=receipts)


@dataclass(frozen=True, slots=True, repr=False)
class Prepared:
    """In-process rendezvous only. No signer, grant or portable egress capability."""
    broker: object
    page: object
    binding: EgressBinding
    command: str
    subject_bytes: bytes
    deadline_ns: int
    request: NavigationRequest

    def packet(self, body):
        require(self.command == digest(body) and time.monotonic_ns() < self.deadline_ns, 'P2_REVIEW_CHANGED')
        expected = json.loads(self.subject_bytes)
        return dict(subject=expected, request=asdict(self.request),
                    material=material(self.request, expected['operation'], self.page, body),
                    command=json.loads(canonical_bytes(body)), egress=json.loads(canonical_bytes(asdict(self.binding))))

    def consume(self, body, page, broker, request, operation, parent, effect, ticket=None):
        if not (broker is self.broker and page is self.page and self.command == digest(body)
                and time.monotonic_ns() < self.deadline_ns
                and broker.qualified_egress(request.owner_session_sha256) is self.binding):
            raise ExactCallError('SPARK_P2_PREPARATION_CHANGED')
        route = NativeRoute(broker, request, operation, parent, effect, self.command)
        if (route.binding is not self.binding or canonical_bytes(route.expected) != self.subject_bytes
                or not ticket or ticket[1] != route.seal or type(ticket[2]) is not ReviewChannel):
            route.closed = True
            raise ExactCallError('SPARK_P2_PREPARATION_CHANGED')
        route.channel = ticket[2]
        route.check()
        return route


def prepare(broker, page, body, request, operation, parent, effect, expires):
    """Called under the Core fence. A later dispatcher must still verify NativeRoute."""
    binding = broker.qualified_egress(request.owner_session_sha256)
    require(request.request_id != '0'*32 and not broker.offline_chromium, 'P2_PROTECTED_PREVIEW')
    enrollment, _ = _enrolled()
    _absent(_RECORD)
    now = time.monotonic_ns()
    end = min(now + _WINDOW, int(expires * 10**9))
    require(uint(end, now + 1, now + _WINDOW), 'P2_WINDOW')
    command = digest(body)
    value = subject(request, binding, operation, parent, effect, enrollment,
                    dict(issued_ns=now, expires_ns=end), command)
    return Prepared(broker, page, binding, command, canonical_bytes(value), end, request)

def wait_private(link, deadline, kind, current):
    """Check STOP and process liveness during a human decision, even on an idle link."""
    import select
    from runtime.host_authority_platform.launch_channel import ControlLink
    require(type(link) is ControlLink, 'P2_PROTECTED_LINK')
    poll = select.poll()
    poll.register(link.sock, select.POLLIN)
    while True:
        current()
        link._check(deadline)
        ready = poll.poll(50)
        if ready:
            require(ready == [(link.sock.fileno(), select.POLLIN)], 'P2_DISCONNECTED')
            _, answer, _ = link.receive(deadline, kind=kind)
            current()
            return answer


class ReviewChannel:
    """One protected exchange per private supervisor link. Never accept decisions via HTTP."""

    def __init__(self, link):
        from runtime.host_authority_platform.launch_channel import ControlLink
        require(type(link) is ControlLink and link.peer[0] > 1 and tuple(link.peer[1:]) == (0, 0)
                and link._stop is not None, 'P2_SUPERVISOR_LINK')
        self.link = link
        self.used = False

    def check(self):
        import select
        require(self.used, 'P2_SUPERVISOR_LINK')
        self.link._check(self.limit)
        poll = select.poll()
        poll.register(self.link.sock, select.POLLIN)
        require(not poll.poll(0), 'P2_SUPERVISOR_LOST')

    @contextmanager
    def publication(self, review, body, current):
        require(type(review) is Prepared and not self.used, 'P2_ONE_EXCHANGE')
        self.used = True
        try:
            current()
            limit = self.limit = linux.boottime_ns() + review.deadline_ns - time.monotonic_ns()
            packet = review.packet(body)
            self.link.send('p-two-review', packet, limit)
            ready = wait_private(self.link, limit, 'p-two-issued', current)
            fields(ready, ('packet_sha256', 'record_sha256'))
            require(ready['packet_sha256'] == digest(packet) and hex_id(ready['record_sha256'])
                    and ready['record_sha256'] != '0'*64, 'P2_RECORD_BINDING')
            yield ready['record_sha256']
            # No success acknowledgement is sent on an unknown effect. EOF revokes the grant.
            self.link.send('p-two-release', ready, limit)
            released = wait_private(self.link, limit, 'p-two-released', lambda: None)
            require(released == ready, 'P2_RECONCILE_REQUIRED')
        finally:
            self.link.close()




class NativeRoute:
    """Check the protected grant again under Core's send fence and before settlement."""

    def __init__(self, broker, request, operation, parent, effect, command=None):
        if type(request) is not NavigationRequest:
            raise ExactCallError('SPARK_P2_AUTHORIZATION_REQUIRED')
        self.broker, self.request = broker, request
        self.binding = broker.qualified_egress(request.owner_session_sha256)
        self.operation, self.parent, self.effect = operation, parent, effect
        self.command, self.channel = command, None
        self.closed = False
        try:
            enrollment, keys, record = _current()
            self.expected = subject(request, self.binding, operation, parent, effect, enrollment, record, self.command)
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
            if self.channel is not None:
                self.channel.check()
            fresh = subject(self.request, self.binding, self.operation, self.parent, self.effect,
                            enrollment, record, self.command)
            require(digest(record) == self.seal and canonical_bytes(fresh) == canonical_bytes(self.expected)
                    and time.monotonic_ns() < record['expires_ns'], 'P2_CHANGED')
        except (OSError, ValueError, TypeError, KeyError, _Held, RecursionError, ExactCallError):
            self.closed = True
            raise ExactCallError('SPARK_P2_REVOKED') from None
