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


# Only one native proposal and one data-only continuation are qualified by
# this profile. The existing OpenRouter batch protocol is independent.
NATIVE_FIXTURE_FAMILIES = frozenset({'gemini', 'anthropic', 'deepseek', 'local', 'openai-compat'})


def native_payload(family, canonical, continuation):
    """Project the already admitted compiler payload, with no tool-choice fallback."""
    checked(family in NATIVE_FIXTURE_FAMILIES, 'MODEL_TOOL_FORMAT_UNSUPPORTED')
    messages = canonical['messages']
    checked(len(messages) == 2 and [m['role'] for m in messages] == ['system', 'user'],
            'MODEL_TOOL_MESSAGE_PAIR')
    tools = canonical.get('tools', [])
    checked((not continuation and tools and canonical['tool_choice'] == 'auto')
            or (continuation and not tools), 'MODEL_TOOL_CHOICE_UNSUPPORTED')
    specs = [item['function'] for item in tools]
    checked(all(set(item) == {'type', 'function'} and set(spec) == {'name', 'parameters', 'description'}
                and type(spec['description']) is str and type(spec['parameters']) is dict
                and spec['parameters'].get('type') == 'object' for item, spec in zip(tools, specs)),
            'MODEL_TOOL_GRANT_MISMATCH')
    system, prompt = (m['content'] for m in messages)
    if family == 'gemini':
        from .gemini_provider import GeminiProvider
        return GeminiProvider.native_tool_payload(canonical, continuation, specs)
    if family == 'anthropic':
        payload = dict(model=canonical['model'], max_tokens=canonical['max_tokens'],
                       system=system, messages=[messages[1], *continuation])
        if tools:
            payload.update(tool_choice={'type': 'auto'}, tools=[
                dict(name=s['name'], description=s['description'], input_schema=s['parameters']) for s in specs])
        return payload
    from .openai_compatible import OpenAICompatibleProvider
    return OpenAICompatibleProvider.native_tool_payload(canonical, continuation)


def native_response(family, model, raw, *, final):
    try:
        return _native_response(family, model, raw, final=final)
    except (TypeError, KeyError, ValueError, RecursionError):
        raise ExactCallError('INVALID_PROVIDER_RESPONSE') from None


def _native_response(family, model, raw, *, final):
    """Closed fixture subset. Unknown state never becomes a reconstructed assistant."""
    invalid = 'MODEL_TOOL_PROVIDER_STATE_UNSUPPORTED'
    checked(family in NATIVE_FIXTURE_FAMILIES and type(raw) is bytes and len(raw) <= 32768, invalid)
    data = strict_json(raw.decode('utf-8'))
    checked(type(data) is dict, invalid)
    if family == 'gemini':
        checked(set(data) == {'modelVersion', 'responseId', 'candidates'} and data['modelVersion'] == model,
                'MODEL_ROUTE_BINDING_MISMATCH')
        ack = data['responseId']
        candidate, = data['candidates']
        checked(set(candidate) == {'content', 'finishReason'} and candidate['finishReason'] == 'STOP', invalid)
        assistant = candidate['content']
        checked(set(assistant) == {'role', 'parts'} and assistant['role'] == 'model', invalid)
        parts = assistant['parts']
        checked(type(parts) is list and 1 <= len(parts) <= 8 and all(
            type(p) is dict and (set(p) == {'text'} and type(p['text']) is str or
            set(p) == {'functionCall'} and set(p['functionCall']) == {'name', 'args', 'id'}) for p in parts), invalid)
        calls = [p for p in parts if 'functionCall' in p]
        text = ''.join(p.get('text', '') for p in parts)
    elif family == 'anthropic':
        checked(set(data) == {'type', 'id', 'model', 'role', 'content', 'stop_reason'}
                and data['type'] == 'message' and data['model'] == model and data['role'] == 'assistant'
                and data['stop_reason'] == ('end_turn' if final else 'tool_use'), invalid)
        ack = data['id']
        parts = data['content']
        checked(type(parts) is list and 1 <= len(parts) <= 8 and all(
            type(p) is dict and (p.get('type') == 'text' and set(p) == {'type', 'text'} and type(p['text']) is str
            or p.get('type') == 'tool_use' and set(p) == {'type', 'id', 'name', 'input'}) for p in parts), invalid)
        assistant = {'role': data['role'], 'content': parts}
        calls = [p for p in parts if p['type'] == 'tool_use']
        text = ''.join(p.get('text', '') for p in parts)
    else:
        checked(set(data) == {'id', 'model', 'choices'} and data['model'] == model, 'MODEL_ROUTE_BINDING_MISMATCH')
        ack = data['id']
        choice, = data['choices']
        checked(set(choice) == {'message', 'finish_reason'}
                and choice['finish_reason'] == ('stop' if final else 'tool_calls'), invalid)
        assistant = choice['message']
        checked(set(assistant) == ({'role', 'content'} if final else {'role', 'content', 'tool_calls'})
                and assistant['role'] == 'assistant', invalid)
        calls = assistant.get('tool_calls', [])
        checked(type(calls) is list and all(type(c) is dict and set(c) == {'id', 'type', 'function'}
                and set(c['function']) == {'name', 'arguments'} for c in calls), invalid)
        text = assistant['content']
        checked(text is None or type(text) is str, invalid)
    checked(type(ack) is str and re.fullmatch('[a-zA-Z0-9_-]{1,128}', ack), 'MOD_AGENT_MODEL_ACK_UNKNOWN')
    checked(len(calls) == (0 if final else 1), 'MODEL_TOOL_CORRELATION_REQUIRED')
    checked(not final or type(text) is str and text.strip(), invalid)
    return ack, ToolCall._structured_arguments(assistant), None if final else calls[0], text
