"""Compile one model invocation and verify its actual provider payload."""

from dataclasses import dataclass, field, replace
from enum import StrEnum
from functools import cache
import hashlib
import json
from pathlib import Path
import re
import subprocess
from uuid import uuid4

from runtime.mission.agent_identity import IDENTITY, TOOL_ROLES, InvocationRole
from runtime.mission.modular_capabilities import CapabilitySnapshot


class InvocationPhase(StrEnum):
    INITIAL = 'INITIAL'
    AFTER_TOOL = 'AFTER_TOOL'
    FINAL = 'FINAL'
    REVIEW = 'REVIEW'


def _bytes(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def _hash(value):
    return hashlib.sha256(value).hexdigest()


def _wire_object(body, code='IDENTITY_HELD'):
    def unique(pairs):
        value = dict(pairs)
        if len(pairs) != len(value):
            raise ValueError('duplicate provider field')
        return value

    try:
        value = json.loads(body, object_pairs_hook=unique)
        if type(value) is not dict:
            raise ValueError('invalid provider object')
        return value
    except (ValueError, TypeError, RecursionError):
        _deny(code)


def _deny(code='IDENTITY_HELD'):
    from providers.exact import ExactCallError

    raise ExactCallError(code)


@cache
def release_identity():
    try:
        commit = subprocess.check_output(
            ('git', '-C', str(Path(__file__).resolve().parents[2]), 'rev-parse', 'HEAD'),
            stderr=subprocess.DEVNULL, timeout=1, text=True,
        ).strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return commit if re.fullmatch(r'[a-f0-9]{40}', commit) else None


@dataclass(frozen=True, slots=True)
class ToolGrant:
    names: tuple[str, ...]
    schema_sha256: str
    choice: str | None

    @classmethod
    def compose(cls, base, additions, *, admitted_names):
        """Project already admitted names onto a single, collision-free wire grant."""
        base_grant = cls.admit(base, 'auto' if base else None)
        added_grant = cls.admit(additions, 'auto' if additions else None)
        if (set(base_grant.names) & set(added_grant.names)
                or not set(added_grant.names) <= set(admitted_names)):
            _deny('MODEL_TOOL_GRANT_MISMATCH')
        schemas = [*base, *additions]
        cls.admit(schemas, 'auto' if schemas else None)
        return schemas

    @classmethod
    def admit(cls, schemas, choice):
        if (type(schemas) is not list
                or any(type(row) is not dict or row.get('type') != 'function'
                       or type(row.get('function')) is not dict or type(row['function'].get('name')) is not str
                       for row in schemas)):
            _deny('MODEL_TOOL_GRANT_MISMATCH')
        names = tuple(row['function']['name'] for row in schemas)
        if (len(names) != len(set(names)) or len(names) > 32
                or any(not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', name) for name in names)):
            _deny('MODEL_TOOL_GRANT_MISMATCH')
        if type(choice) is dict:
            if len(names) != 1 or choice != {'type': 'function', 'function': {'name': names[0]}}:
                _deny('MODEL_TOOL_GRANT_MISMATCH')
            choice = 'function'
        elif choice not in (('auto', 'required', 'none') if names else (None,)):
            _deny('MODEL_TOOL_GRANT_MISMATCH')
        return cls(names, _hash(_bytes(schemas)), choice)


@dataclass(frozen=True, slots=True)
class AgentInvocationContext:
    invocation_id: str
    turn_id_sha256: str | None
    session_sha256: str | None
    role: InvocationRole
    phase: InvocationPhase
    provider: str
    model: str
    transport_scope: str
    identity_sha256: str
    inventory: tuple[CapabilitySnapshot, ...]
    grant: ToolGrant
    limits: tuple[int, int, int, float]
    instructions: str = field(repr=False)
    skill: str = ''
    sink: object = field(default=None, repr=False, compare=False)


@dataclass(frozen=True, slots=True)
class PreparedJSON:
    context: AgentInvocationContext
    canonical_body: bytes = field(repr=False)
    system_role: str

    def payload(self):
        return json.loads(self.canonical_body)

    def validate(self, body):
        payload = _wire_object(body)
        expected = {'role': self.system_role, 'content': RequestCompiler.system(self.context)}
        if (self.context.identity_sha256 != IDENTITY.digest or _bytes(payload) != self.canonical_body
                or payload['messages'][0] != expected or payload['model'] != self.context.model
                or ToolGrant.admit(payload.get('tools', []), payload.get('tool_choice')) != self.context.grant):
            _deny()
        return ModelEntrypoint._receipt(self.context, expected['content'], body)


class RequestCompiler:
    @staticmethod
    def system(context):
        inventory = '; '.join(item.id + ' ' + item.readiness +
                              (' (' + item.blocker + ')' if item.blocker else '')
                              for item in context.inventory)
        return (
            f'[{IDENTITY.version}] {IDENTITY.instruction}\n'
            f'Role: {context.role.value}. Phase: {context.phase.value}. '
            + (f'Current admitted skill: {context.skill}. ' if context.skill else '')
            + 'Admitted operations this invocation: ' + (', '.join(context.grant.names) or 'none') + '. '
            + (f'Application capabilities: {inventory}. ' if inventory else '')
            + ('Advisory only. You have no action authority. ' if context.role not in TOOL_ROLES else '')
            + ('\n' + context.instructions if context.instructions else '')
        )


class ModelEntrypoint:
    @staticmethod
    def prepare_json(payload, *, provider, role, transport_scope, output_limit, input_limit, response_limit,
                     timeout, system_role='system', turn_id=None, session=None):
        messages = list(payload['messages'])
        instructions = messages.pop(0)['content'] if messages and messages[0]['role'] == system_role else ''
        if (not isinstance(role, InvocationRole) or system_role not in ('system', 'developer')
                or transport_scope not in ('TEST', 'LIVE')
                or f'[{IDENTITY.version}]' in instructions
                or any(row['role'] not in ('user', 'assistant') for row in messages)):
            _deny()
        output = [payload[key] for key in ('max_tokens', 'max_completion_tokens') if key in payload]
        grant = ToolGrant.admit(payload.get('tools', []), payload.get('tool_choice'))
        if (len(output) != 1 or type(output[0]) is not int or not 1 <= output[0] <= output_limit
                or grant.names and role not in TOOL_ROLES):
            _deny('MODEL_INVOCATION_LIMIT')
        context = AgentInvocationContext(
            uuid4().hex, _hash(turn_id.encode()) if turn_id else None,
            _hash(session.encode()) if session else None, role, InvocationPhase.INITIAL,
            provider, payload['model'], transport_scope, IDENTITY.digest, (), grant,
            (input_limit, output_limit, response_limit, timeout), instructions,
        )
        prepared = {**payload, 'messages': [
            {'role': system_role, 'content': RequestCompiler.system(context)}, *messages]}
        body = _bytes(prepared)
        if len(body) > input_limit:
            _deny('INPUT_LIMIT_EXCEEDED')
        return PreparedJSON(context, body, system_role)

    @staticmethod
    def prepare(request, role, *, phase=InvocationPhase.INITIAL, inventory=(), skill='',
                turn_id=None, session=None, sink=None):
        """Compile before quote/hash formation. Transport receives the typed request."""
        if request.invocation is not None or not isinstance(role, InvocationRole):
            _deny()
        messages = request.messages
        system = messages[0].content if messages and messages[0].role == 'system' else ''
        data = messages[1:] if messages and messages[0].role == 'system' else messages
        if any(message.role == 'system' for message in data) or f'[{IDENTITY.version}]' in system:
            _deny()
        context = AgentInvocationContext(
            uuid4().hex, _hash(turn_id.encode()) if turn_id else None,
            _hash(session.encode()) if session else None, role, phase, request.provider_connection_id,
            request.requested_model, request.transport_scope, IDENTITY.digest, tuple(inventory),
            ToolGrant.admit([], None), ModelEntrypoint._limits(request), system, skill, sink,
        )
        return ModelEntrypoint._compile(request, data, context)

    @staticmethod
    def _limits(request):
        return (request.max_input_tokens, request.max_output_tokens,
                request.max_response_bytes, request.timeout_seconds)

    @staticmethod
    def _compile(request, data, context):
        message_type = type(data[0]) if data else type(request.messages[0])
        value = replace(request, messages=(message_type('system', RequestCompiler.system(context)), *data),
                        invocation=context)
        value.validate()
        return value

    @staticmethod
    def round(request, schemas, choice, phase):
        context = ModelEntrypoint._check(request)
        if schemas and context.role not in TOOL_ROLES:
            _deny('MODEL_TOOL_GRANT_MISMATCH')
        return ModelEntrypoint._compile(
            request, request.messages[1:],
            replace(context, invocation_id=uuid4().hex, phase=phase, grant=ToolGrant.admit(schemas, choice)),
        )

    @staticmethod
    def guide(request, instruction):
        context = ModelEntrypoint._check(request)
        return ModelEntrypoint._compile(
            request, request.messages[1:],
            replace(context, instructions=context.instructions + '\n' + instruction),
        )

    @staticmethod
    def _check(request):
        context = getattr(request, 'invocation', None)
        if (type(context) is not AgentInvocationContext or context.identity_sha256 != IDENTITY.digest
                or context.provider != request.provider_connection_id or context.model != request.requested_model
                or context.transport_scope != request.transport_scope
                or context.limits != ModelEntrypoint._limits(request)):
            _deny()
        request.validate()
        if (request.messages[0].role != 'system'
                or request.messages[0].content != RequestCompiler.system(context)
                or any(message.role == 'system' for message in request.messages[1:])):
            _deny()
        return context

    @staticmethod
    def _check_pairs(rows):
        if len(rows) % 2:
            _deny('MODEL_TOOL_MESSAGE_PAIR')
        ids = set()
        for assistant, tool in zip(rows[::2], rows[1::2]):
            calls = assistant.get('tool_calls')
            if (set(assistant) != {'role', 'content', 'tool_calls'} or assistant['role'] != 'assistant'
                    or assistant['content'] is not None or type(calls) is not list or len(calls) != 1
                    or type(calls[0]) is not dict or set(tool) != {'role', 'content', 'tool_call_id'}
                    or tool['role'] != 'tool' or not isinstance(tool['content'], str)):
                _deny('MODEL_TOOL_MESSAGE_PAIR')
            call_id = calls[0].get('id')
            if type(call_id) is not str or call_id != tool['tool_call_id'] or call_id in ids:
                _deny('MODEL_TOOL_MESSAGE_PAIR')
            ids.add(call_id)

    @staticmethod
    def wire(request, body, *, observations=(), direct_execution=None):
        """Validate bytes immediately before the existing transport takes ownership."""
        context = ModelEntrypoint._check(request)
        payload = _wire_object(body)
        expected = [{'role': message.role, 'content': message.content} for message in request.messages]
        observation_rows = list(observations)
        if (payload.get('model') != context.model or payload.get('stream') is not False or payload.get('n') != 1
                or payload.get('messages') != expected + observation_rows
                or any(row.get('role') not in ('assistant', 'tool') for row in observation_rows)):
            _deny()
        ModelEntrypoint._check_pairs(observation_rows)
        routing = payload.get('provider')
        if routing is not None and (
                context.provider != 'openrouter' or type(routing) is not dict
                or routing.get('allow_fallbacks') is not False or routing.get('require_parameters') is not True
                or request.free_openrouter_route is not None and routing.get('only') != [request.free_openrouter_route]):
            _deny('MODEL_ROUTE_BINDING_MISMATCH')
        if (ToolGrant.admit(payload.get('tools', []), payload.get('tool_choice')) != context.grant
                or context.grant.names and context.role not in TOOL_ROLES):
            _deny('MODEL_TOOL_GRANT_MISMATCH')
        output_limits = [payload[key] for key in ('max_tokens', 'max_completion_tokens') if key in payload]
        extra = sum(len(_bytes(row)) + 64 for row in [*payload.get('tools', []), *observation_rows])
        if (len(output_limits) != 1 or type(output_limits[0]) is not int
                or not 1 <= output_limits[0] <= request.max_output_tokens
                or context.grant.names and not context.grant.choice == 'none' and context.phase is InvocationPhase.FINAL):
            _deny('MODEL_INVOCATION_LIMIT')
        if request.input_bound() + extra > request.max_input_tokens:
            _deny('INPUT_LIMIT_EXCEEDED')
        schema = ModelEntrypoint._response_format(request)
        if payload.get('response_format') != schema:
            _deny('MODEL_RESPONSE_CONTRACT_MISMATCH')
        # A protected handoff already carries a source pin bound to the exact
        # offer. Resolving a checkout with git here would launch an unapproved
        # child in the credential path and could report an unrelated HEAD.
        source = None
        if direct_execution is not None:
            from runtime.host_authority_platform.direct import _DirectExecution
            from runtime.host_authority_platform.review import Offer

            execution = direct_execution
            if (type(execution) is not _DirectExecution or type(execution.offer) is not Offer
                    or execution.offer.sha256 != execution.admission.offer_sha256
                    or execution.call.exact is not request or execution.call.post.body != body
                    or execution.call.authorization_sha256 != execution.admission.authorization_sha256):
                _deny('DIRECT_CHAT_HANDOFF_BINDING_CHANGED')
            source = execution.offer.plan.source_head
        receipt = ModelEntrypoint._receipt(context, request.messages[0].content, body, source=source)
        if schema is not None and context.role is InvocationRole.INTENT_PLANNER:
            if routing is None:
                _deny('MODEL_ROUTE_BINDING_MISMATCH')
            receipt['schema_sha256'] = _hash(_bytes(schema['json_schema']['schema']))
            receipt['response_schema_name'] = schema['json_schema']['name']
        # Pure wire validation. Only the structured planner transport emits
        # lifecycle events; other providers keep their existing receipt ABI.
        return receipt

    @staticmethod
    def _response_format(request):
        """Admit only the {name, strict, schema} structured-output wrapper.

        A raw schema body, a double wrapper, unknown wrapper fields or
        broken JSON are denied locally, before any byte is sent.
        """
        if request.response_schema_json is None:
            return None
        wrapper = _wire_object(request.response_schema_json, 'MODEL_RESPONSE_CONTRACT_MISMATCH')
        if request.invocation.role is not InvocationRole.INTENT_PLANNER:
            return {'type': 'json_schema', 'json_schema': wrapper}
        if (type(wrapper) is not dict or set(wrapper) != {'name', 'strict', 'schema'}
                or type(wrapper['name']) is not str
                or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', wrapper['name'])
                or wrapper['strict'] is not True
                or type(wrapper['schema']) is not dict
                or wrapper['schema'].get('type') != 'object'
                or set(wrapper['schema']) & {'name', 'strict', 'schema'} == {'name', 'strict', 'schema'}):
            _deny('MODEL_RESPONSE_CONTRACT_MISMATCH')
        return {'type': 'json_schema', 'json_schema': wrapper}

    @staticmethod
    def record(request, receipt, *, state, error=None):
        """Planner lifecycle evidence. POST_INTENT does not prove a send."""
        from providers.exact import sanitize_diagnostics

        if request.invocation.role is not InvocationRole.INTENT_PLANNER:
            _deny('MODEL_RESPONSE_CONTRACT_MISMATCH')
        if state not in ('WIRE_VALIDATED', 'POST_INTENT', 'REJECTED', 'UNKNOWN', 'STOPPED'):
            _deny('MODEL_RESPONSE_CONTRACT_MISMATCH')
        if request.invocation.sink is None:
            return
        event = {**receipt, 'state': state, 'usage': None, 'cost_usd': None,
                 'automatic_retry': False}
        if error is not None:
            code = getattr(error, 'code', 'UNKNOWN')
            event['error_code'] = code if type(code) is str and re.fullmatch(
                r'[A-Z][A-Z_0-9]{0,80}', code) else 'MOD_OUTCOME_UNKNOWN'
            metadata = sanitize_diagnostics(getattr(error, 'safe_metadata', None))
            for key in ('http_status', 'provider_error_code', 'error_param'):
                if key in metadata:
                    event[key] = metadata[key]
        request.invocation.sink(event)

    @staticmethod
    def _receipt(context, instruction, body, *, source=None):
        return {
            'invocation_id': context.invocation_id,
            'release_identity': release_identity() if source is None else source,
            'turn_id_sha256': context.turn_id_sha256,
            'session_sha256': context.session_sha256,
            'identity_version': IDENTITY.version,
            'identity_sha256': context.identity_sha256,
            'role': context.role.value,
            'phase': context.phase.value,
            'provider': context.provider,
            'model': context.model,
            'transport_scope': context.transport_scope,
            'system_sha256': _hash(instruction.encode()),
            'inventory_sha256': _hash(_bytes([(row.id, row.readiness) for row in context.inventory])),
            'grant_sha256': context.grant.schema_sha256,
            'operations': list(context.grant.names),
            'tool_choice': context.grant.choice,
            'request_sha256': _hash(body),
        }

    @staticmethod
    def observe(request, receipt, *, usage=None, cost=None, state='OBSERVED'):
        if request.invocation.sink is not None:
            request.invocation.sink({**receipt, 'state': state, 'usage': usage, 'cost_usd': cost})
