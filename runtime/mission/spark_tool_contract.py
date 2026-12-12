"""Spark Browser tool contract for the unified agent loop (LIVE-36).

The model proposes a tool call; Guardian/PEP decides; only a qualified
executor runs it; every outcome returns as an observation with a receipt.
Without a qualified executor the result is an honest HELD observation, never
a synthetic success. No scenario parsers live here: tool names and argument
shapes are the whole contract.
"""

from dataclasses import dataclass, field

from runtime.memory_patch.contracts.serialization import canonical_sha256

SPARK_TOOLS = frozenset({
    "spark_browser.search", "spark_browser.open", "spark_browser.read",
    "spark_browser.screenshot", "spark_browser.click", "spark_browser.type",
    "spark_browser.download", "spark_browser.stop",
})
# Protected effects always need explicit owner consent at the PEP.
PROTECTED_TOOLS = frozenset({"spark_browser.download", "spark_browser.click",
                             "spark_browser.type"})
# Canonical Core IDs keep the dot; provider transport names must not
# (ToolGrant rejects dotted names), so map at the boundary only.
TRANSPORT_NAMES = {name: name.replace(".", "_") for name in SPARK_TOOLS}
CORE_NAMES = {transport: core for core, transport in TRANSPORT_NAMES.items()}


def transport_name(core_name):
    return TRANSPORT_NAMES.get(core_name)


def core_name(transport):
    return CORE_NAMES.get(transport)


@dataclass(frozen=True)
class SparkToolCall:
    name: str
    arguments: tuple = field(default_factory=tuple)  # tuple of (key, value) pairs

    def evidence(self):
        data = {"tool": self.name, "arguments": dict(self.arguments),
                "protected": self.name in PROTECTED_TOOLS}
        return {**data, "call_sha256": canonical_sha256(data)}


def dispatch_spark_tool(call, *, pep, executor=None):
    """PEP first, executor second, receipt always.

    ``pep(call)`` returns True only when Guardian grants this exact call
    (including owner consent for protected tools). ``executor(call)`` is the
    qualified Spark Browser lane; absent executor means HELD, not success.
    STOP never needs consent and never reaches the executor gate.
    """
    if type(call) is not SparkToolCall or call.name not in SPARK_TOOLS:
        return {"state": "HELD", "reason": "SPARK_TOOL_UNKNOWN",
                "observation": None, "receipt": {"tool": getattr(call, "name", None)}}
    evidence = call.evidence()
    if call.name == "spark_browser.stop":
        return {"state": "STOPPED", "reason": "OWNER_STOP", "observation": None,
                "receipt": evidence}
    if not callable(pep) or pep(call) is not True:
        return {"state": "HELD", "reason": "SPARK_TOOL_PEP_DENIED",
                "observation": None, "receipt": evidence}
    if executor is None:
        return {"state": "HELD", "reason": "SPARK_BROWSER_NOT_QUALIFIED",
                "observation": None, "receipt": evidence}
    observation = executor(call)
    return {"state": "OBSERVED", "reason": None, "observation": observation,
            "receipt": {**evidence,
                        "observation_sha256": canonical_sha256(
                            observation if isinstance(observation, (dict, list, str)) else str(observation))}}
