"""Neutral subset of the Oct 2026 AIOA/Nebius tool-message contract.

Adapted from the dirty nebius-nemotron-integration-20261028 worktree, not
authored by a live Meta call. See docs/meta/migration/IMPORT_LEDGER_20261031.md.
Transport-specific ToolExactRequest/ToolProviderResult remain deferred.
This codec decodes proposals; it grants no authority and executes no tool.
"""
from dataclasses import dataclass
import json
import math
import re

from .exact import ExactCallError, _unique_object


def strict_json(value):
    def finite_float(raw):
        result = float(raw)
        if not math.isfinite(result):
            raise ValueError('non-finite JSON')
        return result
    return json.loads(value, object_pairs_hook=_unique_object,
                      parse_float=finite_float,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('non-finite JSON')))


def checked(condition, code='INVALID_TOOL_REQUEST'):
    if not condition:
        raise ExactCallError(code)


@dataclass(frozen=True)
class ToolCall:
    call_id: str
    name: str
    arguments_json: str

    @classmethod
    def from_provider(cls, family, row):
        """Decode one proposal. Only the owning adapter may admit it."""
        checked(type(row) is dict, 'INVALID_TOOL_CALL')
        if family in ('openrouter', 'openai', 'openai-compat', 'deepseek', 'local'):
            checked(row.get('type') == 'function' and type(row.get('function')) is dict,
                    'INVALID_TOOL_CALL')
            fn = row['function']
            result = cls(row.get('id'), fn.get('name'), fn.get('arguments'))
        elif family == 'anthropic':
            checked(row.get('type') == 'tool_use', 'INVALID_TOOL_CALL')
            result = cls(row.get('id'), row.get('name'), cls._structured_arguments(row.get('input')))
        elif family == 'gemini':
            checked('thoughtSignature' not in row and 'thought_signature' not in row,
                    'MODEL_TOOL_PROVIDER_STATE_UNSUPPORTED')
            fn = row.get('functionCall')
            checked(type(fn) is dict, 'INVALID_TOOL_CALL')
            checked(bool(fn.get('id')), 'MODEL_TOOL_CORRELATION_REQUIRED')
            result = cls(fn['id'], fn.get('name'), cls._structured_arguments(fn.get('args', {})))
        else:
            raise ExactCallError('MODEL_TOOL_FORMAT_UNSUPPORTED')
        result.validate()
        return result

    @staticmethod
    def _structured_arguments(value):
        checked(type(value) is dict, 'INVALID_TOOL_CALL')
        try:
            return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(',', ':'))
        except (ValueError, TypeError, RecursionError):
            raise ExactCallError('INVALID_TOOL_CALL') from None

    def validate(self):
        checked(type(self.call_id) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,128}', self.call_id), 'INVALID_TOOL_CALL')
        checked(type(self.name) is str and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]{0,63}', self.name), 'INVALID_TOOL_CALL')
        checked(type(self.arguments_json) is str and len(self.arguments_json.encode()) <= 4096, 'INVALID_TOOL_CALL')
        try:
            checked(type(strict_json(self.arguments_json)) is dict, 'INVALID_TOOL_CALL')
        except (ValueError, TypeError, RecursionError):
            raise ExactCallError('INVALID_TOOL_CALL') from None

    def to_wire(self):
        self.validate()
        return {'id': self.call_id, 'type': 'function',
                'function': {'name': self.name, 'arguments': self.arguments_json}}


class ExecutionReceipt:
    """Canonical digest over the existing dispatch journal fields."""
    @staticmethod
    def seal(attempt):
        from runtime.memory_patch.contracts.serialization import canonical_sha256

        checked(attempt.get('state') == 'OBSERVED' and attempt.get('dispatch_state') == 'OBSERVED'
                and all(attempt.get(key) for key in ('tool', 'task_id', 'session_id',
                                                     'evidence_scope_id', 'effect_sha256', 'result_sha256')),
                'TOOL_RECEIPT_UNVERIFIED')
        return canonical_sha256({key: value for key, value in attempt.items() if key != 'receipt_sha256'})


@dataclass(frozen=True, slots=True)
class ToolObservation:
    """Single correlated result for a model turn, with data isolated from instructions."""
    namespace: str
    data: dict

    def message(self, call):
        call.validate()
        checked(self.namespace in ('untrusted_web_data', 'untrusted_workspace_data', 'untrusted_commander_data',
                                   'task_binding', 'capability_discovery'),
                'TOOL_OBSERVATION_NAMESPACE')
        encoded = json.dumps({self.namespace: self.data}, ensure_ascii=False, allow_nan=False, separators=(',', ':'))
        checked(len(encoded.encode()) <= 32768, 'TOOL_OBSERVATION_BOUNDS')
        return ToolMessage('tool', encoded, tool_call_id=call.call_id)

    def continuation(self, family, call, assistant):
        """Render the single-call continuation of the originating assistant turn."""
        from runtime.memory_patch.contracts.serialization import canonical_sha256

        message = self.message(call)
        checked(type(assistant) is dict, 'MODEL_TOOL_PROVIDER_STATE_UNSUPPORTED')
        encoded = ToolCall._structured_arguments(assistant)
        checked(len(encoded.encode()) <= 32768, 'MODEL_TOOL_PROVIDER_STATE_UNSUPPORTED')
        previous = strict_json(encoded)
        if family in ('openrouter', 'openai', 'openai-compat', 'deepseek', 'local'):
            checked(previous.get('role') == 'assistant', 'MODEL_TOOL_PROVIDER_STATE_UNSUPPORTED')
            calls = previous.get('tool_calls')
            finish = message.to_wire()
        elif family == 'anthropic':
            blocks = previous.get('content')
            checked(previous.get('role') == 'assistant' and type(blocks) is list
                    and all(type(block) is dict and block.get('type') in
                            ('text', 'thinking', 'redacted_thinking', 'tool_use') for block in blocks),
                    'MODEL_TOOL_PROVIDER_STATE_UNSUPPORTED')
            calls = [block for block in blocks if block['type'] == 'tool_use']
            finish = {'role': 'user', 'content': [{'type': 'tool_result', 'tool_use_id': call.call_id,
                                                   'content': message.content}]}
        elif family == 'gemini':
            parts = previous.get('parts')
            checked(previous.get('role') == 'model' and type(parts) is list
                    and all(type(part) is dict and ('text' in part or 'functionCall' in part) for part in parts),
                    'MODEL_TOOL_PROVIDER_STATE_UNSUPPORTED')
            calls = [{key: value for key, value in part.items() if key == 'functionCall'}
                     for part in parts if 'functionCall' in part]
            finish = {'role': 'user', 'parts': [{'functionResponse': {'id': call.call_id, 'name': call.name,
                                                                    'response': strict_json(message.content)}}]}
        else:
            raise ExactCallError('MODEL_TOOL_FORMAT_UNSUPPORTED')
        checked(type(calls) is list and len(calls) == 1, 'MODEL_TOOL_PROVIDER_STATE_UNSUPPORTED')
        proposed = ToolCall.from_provider(family, calls[0])
        checked((proposed.call_id, proposed.name) == (call.call_id, call.name)
                and canonical_sha256(strict_json(proposed.arguments_json)) ==
                canonical_sha256(strict_json(call.arguments_json)),
                'MODEL_TOOL_CORRELATION_REQUIRED')
        return previous, finish


@dataclass(frozen=True)
class ToolMessage:
    role: str
    content: str | None
    tool_call_id: str | None = None
    tool_calls: tuple[ToolCall, ...] = ()

    def to_wire(self):
        value = {'role': self.role, 'content': self.content}
        if self.tool_call_id is not None:
            value['tool_call_id'] = self.tool_call_id
        if self.tool_calls:
            value['tool_calls'] = [c.to_wire() for c in self.tool_calls]
        return value
