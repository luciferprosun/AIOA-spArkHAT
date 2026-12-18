"""Canonical Spark calls and the shared PEP/receipt boundary."""
from dataclasses import dataclass, field
import re
import secrets
import time
from types import MappingProxyType

from runtime.memory_patch.contracts.serialization import canonical_json_bytes, canonical_sha256


SEARCH = "spark_browser.search"
OPEN = "spark_browser.open"
READ = "spark_browser.read"
SCREENSHOT = "spark_browser.screenshot"
CLICK = "spark_browser.click"
TYPE = "spark_browser.type"
DOWNLOAD = "spark_browser.download"
STOP = "spark_browser.stop"

MAX_SOURCE_BYTES = 65536
MAX_OBSERVATION_BYTES = 2800
MAX_LABEL_BYTES = 120

_FIELDS = {
    SEARCH: {"query": 200},
    OPEN: {"url": 1024},
    READ: {"url": 1024},
    SCREENSHOT: {},
    CLICK: {"reference": 32, "observation_sha256": 64},
    TYPE: {"reference": 32, "observation_sha256": 64, "text": 280},
    DOWNLOAD: {"url": 1024, "name": 96},
    STOP: {},
}
SPARK_TOOLS = frozenset(_FIELDS)
PROTECTED_TOOLS = frozenset({DOWNLOAD, CLICK, TYPE})
TRANSPORT_NAMES = MappingProxyType({name: name.replace(".", "_") for name in SPARK_TOOLS})
CORE_NAMES = MappingProxyType({transport: core for core, transport in TRANSPORT_NAMES.items()})


def transport_name(core_name):
    return TRANSPORT_NAMES.get(core_name)


def core_name(transport):
    return CORE_NAMES.get(transport)


def short_dom_label(text):
    return ' '.join(text.split()).encode('utf-8')[:MAX_LABEL_BYTES].decode('utf-8', 'ignore')


@dataclass(frozen=True)
class SparkToolCall:
    name: str
    arguments: tuple = field(default_factory=tuple)

    def valid(self):
        if type(self.name) is not str or self.name not in SPARK_TOOLS or type(self.arguments) is not tuple:
            return False
        fields = _FIELDS[self.name]
        if len(self.arguments) != len(fields) or any(
                type(pair) is not tuple or len(pair) != 2 or type(pair[0]) is not str
                or type(pair[1]) is not str for pair in self.arguments):
            return False
        arguments = dict(self.arguments)
        return arguments.keys() == fields.keys() and all(
            0 < len(value) <= fields[key] and value.isprintable()
            and len(value.encode()) <= fields[key]
            and (key not in {"reference", "observation_sha256"}
                 or len(value) == fields[key] and re.fullmatch(r"[a-f0-9]+", value))
            for key, value in arguments.items()
        )

    def evidence(self):
        data = {"tool": self.name, "arguments_sha256": canonical_sha256(dict(self.arguments)),
                "protected": self.name in PROTECTED_TOOLS}
        return {**data, "call_sha256": canonical_sha256(data), "automatic_retry": False}


@dataclass(frozen=True)
class SparkObservation:
    """Host-projected data and the independently checked transport receipt."""

    data: dict
    mode: str
    readback_sha256: str


@dataclass(frozen=True)
class SparkDocumentReferences:
    """Private, single-generation registry for public GET link effects."""

    mission: str
    session: str
    tab: str
    origin: str
    generation: int
    snapshot_sha256: str
    document_sha256: str
    links: tuple[tuple[str, str], ...] = field(repr=False)
    dom_sha256: str | None = None
    egress_sha256: str | None = None

    def resolve_link(self, call, *, session, origin, dom_sha256=None, egress_sha256=None):
        if (type(call) is not SparkToolCall or call.name != CLICK or not call.valid()
                or (dom_sha256, egress_sha256) != (self.dom_sha256, self.egress_sha256)
                or (session, origin) != (self.session, self.origin)):
            return None
        args = dict(call.arguments)
        if args['observation_sha256'] != self.snapshot_sha256:
            return None
        return next((target for reference, target in self.links if args['reference'] == reference), None)

    def effect_digest(self, grant, call, target):
        return canonical_sha256({
            'mission': self.mission, 'session': self.session, 'tab': self.tab,
            'origin': self.origin, 'generation': self.generation, 'grant': grant,
            'snapshot_sha256': self.snapshot_sha256, 'document_sha256': self.document_sha256,
            'call_sha256': call.evidence()['call_sha256'], 'method': 'GET', 'target': target,
        })


def document_snapshot(scope, document, step, *, mission, protected, previous=None, rendered=None):
    """Project a verified render and the links from its exact broker response."""
    from providers.exact import ExactCallError
    from runtime.browser_agent.public_navigation import _clean, _chromium_receipt, ChromiumReadback, RenderedDOM
    from runtime.browser_agent.sparkhat_browser.egress import PublicHttpsScope
    from runtime.tools.public_web import DocumentLinkStep

    if (type(step) is not DocumentLinkStep or not step.used or not step.semantic or not step.pins
            or (step.url, step.origin, step.final_url, step.body_sha256) != (
                scope.url, scope.origin, document.final_url, document.document_sha256)
            or previous is not None and (previous.mission, previous.session) != (mission, scope.owner_session_sha256)):
        raise ExactCallError('SPARK_SNAPSHOT_SOURCE_UNVERIFIED')

    dom = None
    dom_sha256 = egress_sha256 = None
    if rendered is not None:
        if (type(rendered) is not ChromiumReadback or rendered.document != document or type(rendered.receipt) is not dict
                or type(rendered.dom) is not RenderedDOM or rendered.receipt.get("render_mode") != "SPARK_BROKERED_DOM"
                or rendered.dom.document_sha256 != step.body_sha256 or type(rendered.transport_scope) is not PublicHttpsScope
                or time.monotonic() >= rendered.transport_scope.expires
                or rendered.transport_scope.digest != rendered.dom.scope_sha256
                or (rendered.transport_scope.owner_session, rendered.transport_scope.grant, rendered.transport_scope.urls)
                != (scope.owner_session_sha256, scope.request_id, (scope.url,)) or scope.url != document.final_url):
            raise ExactCallError('SPARK_SNAPSHOT_SOURCE_UNVERIFIED')
        # Core already checked the installed source. Prevent mutation between broker verification
        # and either consumer of the DOM, including the model's task journal.
        source = rendered.receipt.get('source_sha'), rendered.receipt.get('capsule_digest')
        if (rendered.content_type not in ('text/html', 'text/plain') or any(
                type(value) is not str or len(value) != size or not re.fullmatch('[a-f0-9]+', value)
                for value, size in zip(source, (40, 64), strict=True))):
            raise ExactCallError('SPARK_SNAPSHOT_SOURCE_UNVERIFIED')
        expected = _chromium_receipt(scope, document, rendered.content_type, source, 'SPARK_BROKERED_DOM',
                                     transport_scope=rendered.transport_scope, dom=rendered.dom)
        try:
            matches = canonical_json_bytes(rendered.receipt) == canonical_json_bytes(expected)
        except (TypeError, ValueError, RecursionError):
            matches = False
        if not matches:
            raise ExactCallError('SPARK_SNAPSHOT_SOURCE_UNVERIFIED')
        dom = rendered.dom
        dom_sha256, egress_sha256 = canonical_sha256(dom), dom.egress_sha256
    if previous is not None and (previous.origin != scope.origin or previous.egress_sha256 != egress_sha256
                                 or dom is not None and previous.dom_sha256 == dom_sha256):
        raise ExactCallError('SPARK_SNAPSHOT_SOURCE_UNVERIFIED')
    data = {
        "schema": "aioa.spark.document-snapshot.v1", "authority": "ADVISORY_ONLY",
        "content_is_untrusted": True, "scope_sha256": scope.digest,
        "tab": previous.tab if previous else scope.request_id,
        "generation": previous.generation + 1 if previous else 1, "origin": scope.origin,
        "url": document.final_url, "title": document.title, "elements": [],
        "document_sha256": document.document_sha256, "truncated": False, "text": "",
    }
    if dom is not None:
        data.update(dom_sha256=dom_sha256, egress_sha256=egress_sha256)
    data["snapshot_sha256"] = "0" * 64
    links = []
    links_truncated = step.anchors_truncated
    for target, explicit, visible, fallback in step.anchors:
        if dom is not None and not dom.includes(target):
            continue
        try:
            label = ''
            for value in (explicit, visible, fallback):
                if value:
                    label = _clean(value, protected)
                if label:
                    break
        except ExactCallError:
            continue
        reference = secrets.token_hex(16)
        element = {"reference": reference, "operation": "click", "role": "link", "label": short_dom_label(label)}
        data["elements"].append(element)
        if len(canonical_json_bytes(data)) > MAX_OBSERVATION_BYTES:
            data["elements"].pop()
            links_truncated = True
            break
        links.append((reference, target))
    text = document.text.encode()[:1900].decode("utf-8", "ignore")
    available = MAX_OBSERVATION_BYTES - len(canonical_json_bytes(data))
    if available < 0:
        raise ExactCallError('SPARK_SNAPSHOT_LIMIT')
    # Quotation, backslash and control characters may take extra JSON bytes.
    remaining = available
    index = 0
    for character in text:
        size = len(canonical_json_bytes(character)) - 2
        if size > remaining:
            break
        remaining -= size
        index += 1
    data["text"] = text[:index]
    data["truncated"] = links_truncated or document.truncated or data["text"] != document.text
    data["snapshot_sha256"] = canonical_sha256(data, exclude_fields={'snapshot_sha256'})
    refs = SparkDocumentReferences(
        mission, scope.owner_session_sha256, data["tab"], scope.origin, data["generation"],
        data["snapshot_sha256"], document.document_sha256, tuple(links), dom_sha256, egress_sha256)
    return data, refs


def dispatch_spark_tool(call, *, pep, executor=None, stop=None):
    """Run a host-bound Spark operation after its existing admission check.

    The owning Core scope supplies PEP, transport, and STOP. An uncertain
    outcome goes back to that scope for reconciliation with replay fenced.
    """
    def result(state, reason, receipt, observation=None):
        data = {"state": state, "reason": reason, "observation": observation, "receipt": receipt}
        receipt["receipt_sha256"] = canonical_sha256({"state": state, "reason": reason, **receipt})
        return data

    if type(call) is not SparkToolCall or type(call.name) is not str or call.name not in SPARK_TOOLS:
        return result("HELD", "SPARK_TOOL_UNKNOWN", {"automatic_retry": False})
    if not call.valid():
        return result("HELD", "SPARK_ARGUMENTS_DENIED", {"tool": call.name, "automatic_retry": False})
    evidence = call.evidence()
    if not callable(pep) or pep(call) is not True:
        return result("HELD", "SPARK_TOOL_PEP_DENIED", evidence)
    if call.name == STOP:
        if stop is None:
            return result("HELD", "SPARK_STOP_UNBOUND", evidence)
        cleanup = stop()
        if cleanup in ("VERIFIED", "NOT_LAUNCHED"):
            return result("STOPPED", "OWNER_STOP", {**evidence, "cleanup": cleanup})
        if cleanup == "PENDING":
            return result("STOP_REQUESTED", "CLEANUP_PENDING", evidence)
        return result("UNKNOWN", "SPARK_CLEANUP_UNVERIFIED", evidence)
    if executor is None or call.name == SCREENSHOT:
        return result("HELD", "SPARK_BROWSER_NOT_QUALIFIED", evidence)
    observation = executor(call)
    if (type(observation) is not SparkObservation or type(observation.data) is not dict
            or type(observation.readback_sha256) is not str
            or not re.fullmatch(r"[a-f0-9]{64}", observation.readback_sha256)):
        return result("UNKNOWN", "SPARK_READBACK_UNVERIFIED", evidence)
    return result("OBSERVED", None, {**evidence, "mode": observation.mode,
                  "readback_sha256": observation.readback_sha256,
                  "observation_sha256": canonical_sha256(observation.data)}, observation.data)
