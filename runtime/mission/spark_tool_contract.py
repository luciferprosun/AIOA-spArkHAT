"""Canonical Spark calls and the shared PEP/receipt boundary."""
from dataclasses import dataclass, field
import re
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


def document_snapshot(scope, document):
    """Project a verified, closed single-document render into advisory data."""
    from runtime.mission.dom_outline import MAX_OBSERVATION_BYTES

    data = {
        "schema": "aioa.spark.document-snapshot.v1", "authority": "ADVISORY_ONLY",
        "content_is_untrusted": True, "scope_sha256": scope.digest,
        "tab": scope.request_id, "generation": 0, "origin": scope.origin,
        "url": document.final_url, "title": document.title, "elements": [],
        "document_sha256": document.document_sha256, "truncated": False, "text": "",
    }
    text = document.text.encode()[:1900].decode("utf-8", "ignore")
    available = MAX_OBSERVATION_BYTES - len(canonical_json_bytes({**data, "snapshot_sha256": "0" * 64}))
    # Quotation, backslash and control characters may take extra JSON bytes.
    remaining = max(0, available)
    index = 0
    for character in text:
        size = len(canonical_json_bytes(character)) - 2
        if size > remaining:
            break
        remaining -= size
        index += 1
    data["text"] = text[:index]
    data["truncated"] = document.truncated or data["text"] != document.text
    data["snapshot_sha256"] = canonical_sha256(data)
    return data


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
