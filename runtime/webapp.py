"""Local AOIA-Core web interface and JSON API."""

from __future__ import annotations

import re
import argparse
import hmac
import json
from contextlib import contextmanager
import os
import secrets
import sys
import time
import traceback
from functools import partial
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from urllib.parse import urlparse

from evidence_review import ReviewInputError, bundled_scenario, review_candidate
from main import (
    DEBUG_RAW_RESPONSE,
    PROMPT_FILE,
    AgentRuntime,
    ProviderManager,
    create_runtime,
    load_prompt_template,
)
from providers.exact import ExactCallError, _unique_object
from providers.openrouter_catalog import CATALOG_PATH, REFRESH_INTENT, REFRESH_PATH

from runtime.bounded_core import (
    LOOPBACK as BOUNDED_LOOPBACK,
    BoundedCoreProfile,
    BoundedInspection,
    allows_request as allows_bounded_request,
    bounded_state,
)
from runtime.failure_boundary import (
    RepairBoundaryError,
    boundary_cause,
    failure_boundary,
)

# Retain the established public module attributes for local callers.
_RUNTIME_COMPATIBILITY_EXPORTS = (PROMPT_FILE, ProviderManager, load_prompt_template)

RUNTIME_DIR = Path(__file__).resolve().parent
REPOSITORY_DIR = RUNTIME_DIR.parent
WEB_DIR = REPOSITORY_DIR / "web"
if not (WEB_DIR / 'index.html').is_file():
    WEB_DIR = Path(sys.prefix) / 'share/aioa-sparkhat/web'
HOST = os.getenv("AOIA_WEB_HOST", "127.0.0.1")
PORT = int(os.getenv("AOIA_WEB_PORT", "4311"))
MAX_REQUEST_BYTES = 24_000
LOOPBACK_HOSTS = {"127.0.0.1", "localhost"}
PERSONAL_AI_OPERATOR_INTENT = "personal-ai-prepare-v1"
PERSONAL_AI_APPROVAL_INTENT = "personal-ai-approve-exact-v1"
PERSONAL_AI_RESUME_INTENT = "personal-ai-resume-v1"
CODING_MISSION_CHAT_INTENT = "coding-coding_mission_intake-v1"
MOBILE_CONSOLE_ASSETS = frozenset(('/devices','/styles.css','/app.js','/meta_mission.js',
    '/agent_mission.js','/mobile_devices.js','/mobile_devices_dom.js','/mobile_chat.js','/qr.js',
    '/cosmic_tokens.css','/cosmic_space_grotesk.ttf','/cosmic_manrope.ttf',
    '/cosmic_ibm_plex_mono.ttf','/cosmic_fonts_ofl.txt'))
_ALPHA_ASSETS = (MOBILE_CONSOLE_ASSETS - {'/devices'}) | {'/white-hole.svg'}
_ALPHA_COOKIE = 'aioa-alpha'
NATIVE_SESSION_PATH = '/api/native-operator/session'
NATIVE_READINESS_PATH = '/api/native-operator/readiness'
NATIVE_READBACK_DENIALS = frozenset({
    'READ_ACCESS_UNBOUND', 'READ_TLS', 'READ_HOST', 'READ_ORIGIN', 'READ_FETCH_SITE',
    'READ_OPERATOR_UID', 'READ_COOKIE', 'READ_CSRF', 'READ_PROXY_HEADERS', 'READ_BODY',
    'READ_OPERATOR_QUALIFICATION', 'READ_CAPTURE', 'READ_OBSERVATION', 'READ_PHASE',
    'READ_HOST_CLOSED', 'READ_PURPOSE', 'READ_CAPTURE_LIMIT', 'READ_HOST_OBSERVATION',
    'READ_FOUNDATION', 'READ_ASSIGNMENT', 'READ_ADMISSION_ROW', 'READ_LIFECYCLE_CHANGED',
    'READ_CAPTURE_IDENTITY', 'READ_ADMISSION_GENERATION', 'READ_COMPOSITION_GENERATION',
    'READ_FENCE', 'READ_SOURCE', 'READ_LEASE',
})


def _coding_mission_purpose(action):
    if type(action) is str and action.startswith('coding_mission_'):
        from runtime.mission.coding_mission import MISSION_ACTION_CAPABILITIES

        purpose = MISSION_ACTION_CAPABILITIES.get(action)
        if purpose is not None:
            return purpose.name
    return None


class WebRuntimeService:
    """Shared runtime adapter used by the local AOIA-Core UI."""

    def __init__(self, *, cpl_fixture=False, cpl_cost_policy=None, runtime=None,
                 personal_ai=None, personal_ai_catalog=None,
                 personal_ai_cost_quote=None, native_console=None,
                 meta_missions=None, meta_owner=None, mobile_gateway=None,
                 coding_principals=None, native_access=None, bounded_profile=None,
                 question=None) -> None:
        self.question = question
        if question is not None:
            from runtime.mission.question import QuestionMission

            if (type(question) is not QuestionMission or cpl_fixture is not False
                    or any(value is not None for value in (runtime, cpl_cost_policy, personal_ai,
                        personal_ai_catalog, personal_ai_cost_quote, native_console,
                        coding_principals, native_access, bounded_profile))):
                raise ValueError('QUESTION_COMPOSITION_REQUIRED')
            host = question.modular_native_host
            if any(value is not None for value in (meta_owner, meta_missions, mobile_gateway)):
                raise ValueError('QUESTION_COMPOSITION_REQUIRED')
            if host is not None:
                meta_owner, meta_missions, mobile_gateway = host, host.missions, host.mobile
                if host.foundation is not None:
                    native_access = host.foundation.access
            runtime = question.runtime
        self._bounded_profile = bounded_profile
        if bounded_profile is not None or type(meta_owner) is BoundedInspection:
            if (bounded_profile is not BoundedCoreProfile.V1
                    or type(meta_owner) is not BoundedInspection
                    or meta_owner.profile is not bounded_profile or runtime is not meta_owner.runtime):
                raise ValueError("BOUNDED_COMPOSITION_REQUIRED")
            if cpl_fixture is not False or any(binding is not None for binding in (
                cpl_cost_policy, personal_ai, personal_ai_catalog, personal_ai_cost_quote,
                native_console, meta_missions, mobile_gateway, coding_principals, native_access,
            )):
                raise ValueError("BOUNDED_BINDING_DENIED")
            meta_owner.require_read(runtime)
        if native_access is not None and (runtime is None or coding_principals is not None):
            raise ValueError('CODING_NATIVE_WEB_BINDING')
        self.native_access = native_access
        self.runtime = runtime or create_runtime(cpl_fixture=cpl_fixture, cpl_cost_policy=cpl_cost_policy)
        self._coding_principals=None
        if coding_principals is not None:
            from runtime.core_admission import Capability
            from runtime.mission.coding_tasks import CoreCodingTasks
            tasks=getattr(self.runtime,'_coding_tasks',None)
            if type(tasks) is not CoreCodingTasks or type(coding_principals) is not dict or set(coding_principals)!={'READ','MANAGE','COMMIT','OWNER_APPROVAL'}:
                raise ValueError('CODING_WEB_BINDING_REQUIRED')
            for name,principal in coding_principals.items():
                tasks.journal.ledger.core.require(principal,getattr(Capability,name),scope=tasks.scope)
            from types import MappingProxyType
            self._coding_principals=MappingProxyType(dict(coding_principals))
        self.personal_ai = personal_ai
        self.personal_ai_catalog = personal_ai_catalog
        self.personal_ai_cost_quote = personal_ai_cost_quote
        self.meta_missions, self.meta_owner = meta_missions, meta_owner
        if meta_missions is not None:
            from runtime.meta_hackathon.mission_service import MissionService
            if (type(meta_missions) is not MissionService or meta_owner is None
                    or getattr(self.runtime, '_memory_patch_admission', None) is not meta_missions.core
                    or getattr(meta_owner, 'runtime', None) is not self.runtime):
                raise ValueError('META_RUNTIME_CORE_BINDING_REQUIRED')
        if mobile_gateway is not None:
            from runtime.mobile_gateway.service import MobileGateway
            if type(mobile_gateway) is not MobileGateway or mobile_gateway.missions is not meta_missions:
                raise ValueError('MOBILE_SAME_MISSION_CORE_REQUIRED')
        if self._coding_principals is not None and meta_missions is not None:
            tasks = self.runtime._coding_tasks
            if (tasks.journal.ledger.core is not meta_missions.core
                    or tasks.journal.ledger.runner is not meta_missions.ledger.runner):
                raise ValueError('CODING_SAME_CORE_REQUIRED')
        self.mobile_gateway = mobile_gateway
        self.mobile_only=mobile_gateway is not None and mobile_gateway.native_host is not None
        if native_access is not None:
            from runtime.meta_hackathon.native_authority import NativeCoreAccess
            if (type(native_access) is not NativeCoreAccess or not self.mobile_only
                    or native_access.foundation.owner is not meta_owner or native_access.foundation.access is not native_access
                    or native_access.foundation.runtime is not self.runtime or meta_owner.mobile is not mobile_gateway
                    or meta_owner.foundation is not native_access.foundation):
                raise ValueError('CODING_NATIVE_WEB_BINDING')
            tasks = getattr(self.runtime, '_coding_tasks', None)
            if tasks is not None and (tasks is not getattr(meta_owner, 'coding_tasks', None)
                    or tasks.native_access is not native_access or tasks.journal is not native_access.foundation.intent_journal):
                raise ValueError('CODING_NATIVE_WEB_BINDING')
        # Managed questions use their own enrolled coding routes. Both UIs read
        # the same signed native observation, only the native UI serves /coding.
        self.native_coding = (question is None and native_access is not None
                              and getattr(self.runtime, '_coding_tasks', None) is not None)
        self.unified_profile = meta_missions is not None and hasattr(meta_missions, 'agent_route')
        self.core_mcp = None
        if self.unified_profile:
            from runtime.core_admission import Capability
            from runtime.mcp_bridge.adapter import CoreMissionMCPAdapter
            self.core_mcp = CoreMissionMCPAdapter(meta_missions,
                meta_missions.core.local_operator(Capability.READ), project_root=REPOSITORY_DIR)
        if native_console is not None:
            from runtime.native_console import NativeConsoleBinding
            if type(native_console) is not NativeConsoleBinding:raise ValueError("NATIVE_CONSOLE_BINDING")
            if type(self.runtime) is not AgentRuntime:raise ValueError("NATIVE_CONSOLE_RUNTIME_CORE")
            from runtime.mission.lite_runtime import LiteScheduler
            from runtime.service_guard.service import GuardLoopBinding
            scheduler=getattr(self.runtime,'_lite_scheduler',None)
            if type(scheduler) is not LiteScheduler or type(scheduler.bindings.service_guard) is not GuardLoopBinding:
                raise ValueError("NATIVE_CONSOLE_RUNTIME_CORE")
            guard=getattr(getattr(getattr(scheduler,'bindings',None),'service_guard',None),'guard',None)
            if native_console.guard is None or guard is not native_console.guard:
                raise ValueError("NATIVE_CONSOLE_RUNTIME_CORE")
        self.native_console = native_console
        self.lock = Lock()
        self.csrf_token = secrets.token_urlsafe(32)
        self._mobile_console_uid = None
        self._mobile_console_delivery = None
        self._mobile_console_cookie = None

    @property
    def bounded_profile(self):
        return self._bounded_profile

    def _require_bounded(self, profile):
        if (profile is not BoundedCoreProfile.V1 or self.bounded_profile is not profile
                or type(self.meta_owner) is not BoundedInspection or self.meta_owner.profile is not profile):
            raise ValueError("BOUNDED_COMPOSITION_REQUIRED")
        if (self.mobile_only or self.native_coding or self.unified_profile
                or any(getattr(self, name, None) is not None for name in (
                    "native_access", "native_console", "_coding_principals", "mobile_gateway",
                    "personal_ai", "personal_ai_catalog", "personal_ai_cost_quote", "meta_missions",
                    "core_mcp", "github_write_route",
                ))):
            raise ValueError("BOUNDED_BINDING_DENIED")
        self.meta_owner.require_read(self.runtime)

    def mobile_operator_request(self, value):
        """HTTP adapter for an already OS-authenticated private console grant."""
        from runtime.meta_hackathon.advisory import OPS as ADVISORY_OPS
        from runtime.meta_hackathon.github_write import OPS as GITHUB_OPS
        from runtime.mobile_gateway import wire
        from runtime.mobile_gateway.operator_chat import READ_OPS
        from runtime.mobile_gateway.pairing import OWNER_FIELDS
        if (getattr(self.meta_owner, 'foundation', None) is not None and type(value) is dict
                and value.get('op') == 'github_write_reconcile'):
            raise wire.MobileError(403)
        if (not self.mobile_only or self._mobile_console_uid is None or
                type(value) is not dict or type(value.get('op')) is not str or
                value['op'] not in {*OWNER_FIELDS, 'status','tool_read','tool_readback','tool_proposal',*READ_OPS,*GITHUB_OPS,*ADVISORY_OPS}):
            raise wire.MobileError(403)
        if (self.mobile_gateway.protected_transport and value['op'] in OWNER_FIELDS
                and value['op'] != 'pairing_list'):
            raise wire.MobileError(403)
        # Recheck actual authority, source, expiry and exact operation in Core.
        return self.meta_owner.operator_request(self._mobile_console_uid, value)

    def authority_payload(self):
        from authority_timeline import build_authority_timeline
        value=build_authority_timeline(self.runtime)
        if self.native_console is not None:
            from runtime.core_admission import Capability
            value['native_console']=self.native_console.read(self.native_console.governor.core.local_operator(Capability.READ))
        return value

    def close(self):
        if self.question is not None:
            try:
                self.question.close()
            finally:
                if self.question.modular_native_host is not None:
                    self.question.modular_native_host.close()
            return
        if self.meta_owner is not None:
            self.meta_owner.close()
        else:
            self.runtime.close()

    def meta_request(self, action, payload=None, *, intent=None):
        from runtime.core_admission import Capability
        from runtime.meta_hackathon.mission_service import MissionError
        if self.meta_missions is None:
            raise MissionError('META_RUNTIME_NOT_BOUND')
        service = self.meta_missions
        reader = service.core.local_operator(Capability.READ)
        if action == 'status': return service.status(reader)
        if action == 'preview': return service.preview(payload, reader)
        if action == 'evidence': return service.evidence(payload['task_id'], reader)
        if action == 'stop' and type(payload) is dict and set(payload) == {'task_id'}:
            return service.stop(payload['task_id'], reader)
        if action == 'run' and type(payload) is dict and set(payload) == {'task_id', 'preview_digest'}:
            record = service.evidence(payload['task_id'], reader)
            if record.get('native_spend_binding') == 'BOUND' and intent != 'meta-run-approved-v1':
                raise MissionError('META_NATIVE_OPERATOR_INTENT_REQUIRED')
            return service.run(payload['task_id'], payload['preview_digest'],
                               service.core.local_operator(Capability.OWNER_APPROVAL))
        raise MissionError('META_REQUEST_DENIED')

    def status_payload(self) -> dict:
        if self._coding_principals is not None:
            return {'product_name':'AIOA spArkHAT','coding_profile':True,'session_id':'core-coding-host',
                'cwd':'Operator-configured coding workspace','model':'WorkerPort (advisory)',
                'available_models':[],'browser_active':False,'current_url':None,
                'vault_dir':'No personal data loaded','tools':['bounded Python recipe','approved local bare Git'],
                'previous_commands':[],'recent_outputs':[],'open_tabs':[],
                'critical_loop':{'enabled':False,'mode':'CODING','authority':'NONE','live_enabled':False,
                    'run_ids':[],'session_budget_usd':'0'},'assistant':{'default_mode':'coding','plain_chat':'DISABLED'}}
        if self.meta_missions is not None:
            fixture = self.meta_missions.manager._meta_provider.mode == 'MOCK'
            payload = {'product_name': 'AIOA spArkHAT', 'subtitle': 'METAGuardiansSPARK',
                'meta_profile': True, 'demo': fixture, 'session_id': 'offline-meta-fixture' if fixture else 'native-meta-core',
                'cwd': 'Isolated local fixture' if fixture else 'Native Core host binding', 'model': 'meta_model_api/muse-spark-1.3',
                'available_models': ['meta_model_api/muse-spark-1.3'], 'browser_active': False,
                'current_url': None, 'vault_dir': 'No personal data loaded',
                'tools': ['bounded offline document read'] if fixture else ['Core-approved advisory model request; browser blocked'], 'previous_commands': [], 'recent_outputs': [],
                'open_tabs': [], 'critical_loop': {'enabled': False, 'mode': 'OFFLINE_FIXTURE' if fixture else 'LIVE_PENDING_AUTHORIZATION',
                    'authority': 'ADVISORY_ONLY', 'live_enabled': False, 'run_ids': [], 'session_budget_usd': '0'},
                'assistant': {'default_mode': 'meta', 'plain_chat': 'DISABLED'}}
            if self.unified_profile:
                from runtime.meta_hackathon.web_agent import status
                payload.update(status(self))
            return payload
        owner = getattr(self, 'personal_ai_demo_owner', None)
        if owner is not None:
            return {'product_name': 'AIOA spArkHAT', 'demo': True, 'session_id': 'isolated-personal-ai-demo',
                'cwd': str(owner.root), 'model': 'nebius/' + owner.runtime._lite_scheduler.profile.model_id,
                'available_models': [], 'browser_active': False, 'current_url': None,
                'vault_dir': 'Private native HAT backend; content hidden', 'tools': [],
                'previous_commands': [], 'recent_outputs': [], 'open_tabs': [],
                'critical_loop': {'enabled': False, 'mode': 'TEST' if owner.mode == 'FIXTURE' else 'LIVE_PENDING_AUTHORIZATION',
                    'authority': 'ADVISORY_ONLY', 'live_enabled': False, 'session_budget_usd': '0', 'run_ids': [],
                    'status': 'USE_PERSONAL_AI_PREPARE'},
                'evidence_review': {'enabled': True, 'provider_call': False, 'authority': 'METADATA_ONLY_NO_AUTHORITY'},
                'assistant': {'default_mode': 'personal-ai-demo', 'plain_chat': 'DISABLED'}}
        payload = self.runtime.snapshot_status()
        payload["available_models"] = self.runtime.provider_manager.available_models()
        payload["evidence_review"] = {
            "enabled": True,
            "provider_call": False,
            "authority": "METADATA_ONLY_NO_AUTHORITY",
        }
        payload['critical_loop'] = self.runtime.critical_loop.status()
        payload['assistant'] = {'default_mode': 'cpl', 'plain_chat': 'EXPLICIT_BYPASS_ONLY'}
        return payload

    def coding_request(self,action,payload,*,intent=None):
        mission_purpose = _coding_mission_purpose(action) if self._coding_principals is not None else None
        if mission_purpose is not None and self.mobile_only:
            raise ValueError('CODING_WEB_BINDING_REQUIRED')
        purpose=mission_purpose or {
            'read_status':'READ','get_receipts':'READ','review_effect':'READ','runtime_status':'READ',
            'get_cpl':'READ','plan_cpl':'MANAGE','approve_cpl':'OWNER_APPROVAL',
            'get_github_ci':'READ','observe_github_ci':'MANAGE',
            'github_mission_status':'READ','read_github_collaboration':'READ','get_github_collaboration':'READ',
            'create_task':'MANAGE','bind_backend':'MANAGE','review_model':'READ','approve_model':'OWNER_APPROVAL','reconcile_model':'COMMIT','start':'MANAGE','cancel':'MANAGE','stop':'MANAGE','recover':'MANAGE',
            'approve':'OWNER_APPROVAL','deny':'OWNER_APPROVAL','apply':'COMMIT','reconcile':'COMMIT'}.get(action)
        if (self._coding_principals is None and not self.native_coding) or purpose is None:
            raise ValueError('CODING_WEB_BINDING_REQUIRED')
        if purpose!='READ' and intent!='coding-'+action+'-v1':
            raise ValueError('CODING_EXACT_INTENT_REQUIRED')
        if self.native_access is None:
            return self.runtime.coding_request(action,payload,principal=self._coding_principals[purpose])
        from runtime.core_admission import Capability
        from runtime.meta_hackathon.native_authority import NativeAccessUse
        if self._mobile_console_uid != self.meta_owner.uid:
            raise ValueError('CODING_NATIVE_OPERATOR_REQUIRED')
        capability = getattr(Capability, purpose)
        # Reconcile qualifies this exact local caller by READ; only the
        # controller's registered historical child may obtain SETTLEMENT COMMIT.
        reader = Capability.READ if action == 'reconcile' else capability
        capture = self.native_access.capture(reader,
            use=(NativeAccessUse.CONTROL if action in ('recover', 'reconcile_model') else
                 NativeAccessUse.READ if reader is Capability.READ else NativeAccessUse.EXECUTION))
        try:
            self.native_access.require_capture(capture, reader)
            value = self.runtime.coding_request(action, payload,
                principal=None if action == 'reconcile' else capture.principal)
            self.native_access.require_capture(capture, reader)
            return value
        finally:
            capture.close()

    def propose_coding_mission(self, payload, *, intent):
        mission = payload.get('mission')
        if (set(payload) != {'mode', 'prompt', 'mission'} or type(mission) is not dict
                or 'prompt' in mission or type(payload['prompt']) is not str
                or payload['mode'] != 'coding-mission'):
            raise ValueError('CODING_MISSION_CHAT_FIELDS')
        proposal = self.coding_request('coding_mission_intake',
                                       {**mission, 'prompt': payload['prompt']}, intent=intent)
        return {'ok': True, 'mode': 'coding-mission', 'provider_call': False, 'mission': proposal}

    def agent_request(self, action, payload=None, *, intent=None):
        from runtime.meta_hackathon.web_agent import request
        return request(self, action, payload, intent=intent)

    def switch_model(self, model_name: str) -> dict:
        with self.lock:
            selected = self.runtime.provider_manager.switch_model(model_name)
            return {
                "ok": True,
                "model": selected,
                "notice": self.runtime.provider_manager.model_notice(selected),
                "status": self.status_payload(),
            }

    def run_prompt(self, prompt: str, *, mode='cpl', plan_options=None) -> dict:
        with self.lock:
            result = self.runtime.assistant_request(prompt, mode=mode, plan_options=plan_options)
            result['status'] = self.status_payload()
            return result

    def _personal_ai_projection(self, status):
        from competition_view import project_nebius_personal_ai

        from runtime.personal_ai_demo import PersonalAIDemoService

        if (
            type(self.personal_ai) is not PersonalAIDemoService
            or type(self.personal_ai_catalog) is not dict
            or type(self.personal_ai_cost_quote) is not dict
        ):
            raise RuntimeError("PERSONAL_AI_NOT_CONFIGURED")
        scheduler = self.personal_ai.bindings.scheduler
        value = project_nebius_personal_ai(
            status,
            scheduler.journal.reservations(),
            catalog=self.personal_ai_catalog,
            cost_quote=self.personal_ai_cost_quote,
            expected_execution_mode=self.personal_ai.bindings.execution_mode,
        )
        owner = getattr(self, "personal_ai_demo_owner", None)
        if owner is not None:
            value["judge"] = owner.readiness()
        return value

    def personal_ai_status(self):
        if self.personal_ai is None:
            raise RuntimeError("PERSONAL_AI_NOT_CONFIGURED")
        operation_id = self.personal_ai.bindings.scheduler.bindings.service_guard.operation_id
        from runtime.personal_ai_demo import PersonalAIDemoError
        try:
            return self._personal_ai_projection(self.personal_ai.status(operation_id))
        except PersonalAIDemoError as error:
            owner = getattr(self, 'personal_ai_demo_owner', None)
            if error.code != 'OPERATION_BINDING_MISMATCH' or owner is None:
                raise
            return {'status': 'READY', 'state': 'NOT_PREPARED', 'configured': True,
                'provider': {'provider_id': 'nebius', 'model_id': owner.runtime._lite_scheduler.profile.model_id,
                    'mode': owner.mode, 'execution_mode': owner.mode, 'authority': 'ADVISORY_ONLY', 'fallback': False},
                'target': {'mode': 'FIXTURE'}, 'judge': owner.readiness(), 'service_guard': {'state': 'NOT_PREPARED'},
                'blocked_reason': 'BLOCKED_BY_ADDITIONAL_COST_AUTHORIZATION' if owner.mode == 'LIVE' else None}

    def personal_ai_prepare(self, payload):
        if self.personal_ai is None:
            raise RuntimeError("PERSONAL_AI_NOT_CONFIGURED")
        with self.lock:
            owner = getattr(self, "personal_ai_demo_owner", None)
            if owner is not None:
                owner.validate_judge_request(payload)
            return self._personal_ai_projection(self.personal_ai.prepare(payload))

    def personal_ai_approve(self, proposal_id):
        if self.personal_ai is None:
            raise RuntimeError("PERSONAL_AI_NOT_CONFIGURED")
        with self.lock:
            return self._personal_ai_projection(self.personal_ai.approve(proposal_id))

    def personal_ai_resume(self, operation_id):
        if self.personal_ai is None:
            raise RuntimeError("PERSONAL_AI_NOT_CONFIGURED")
        with self.lock:
            return self._personal_ai_projection(self.personal_ai.resume(operation_id))

    def personal_ai_restart(self, operation_id):
        from runtime.personal_ai_demo import PersonalAIDemoError
        with self.lock:
            owner = getattr(self, 'personal_ai_demo_owner', None)
            if owner is None:
                raise PersonalAIDemoError('DEMO_RESTART_NOT_CONFIGURED')
            # Validate before closing; a restart cannot execute an unconsumed approval.
            current = self.personal_ai.status(operation_id)
            if current['state'] not in {'EXECUTED', 'RECONCILED'}:
                raise PersonalAIDemoError('RECONCILE_STATE_DENIED')
            from runtime.personal_ai_demo_launcher import DemoComposition
            root, mode = owner.root, owner.mode
            owner.close()
            restarted = DemoComposition(root, mode=mode)
            self.runtime, self.personal_ai = restarted.runtime, restarted.personal_ai
            self.personal_ai_catalog, self.personal_ai_cost_quote = restarted.catalog, restarted.quote
            self.personal_ai_demo_owner = restarted
            return self._personal_ai_projection(self.personal_ai.reconcile_restart(operation_id))

    def personal_ai_replay(self, operation_id):
        from runtime.personal_ai_demo import PersonalAIDemoError
        with self.lock:
            current = self.personal_ai.status(operation_id)
            if current['state'] not in {'RECONCILED', 'REPLAY_BLOCKED'}:
                raise PersonalAIDemoError('REPLAY_STATE_DENIED')
            return self._personal_ai_projection(self.personal_ai.resume(operation_id))


_SERVICE: WebRuntimeService | None = None
_SERVICE_LOCK = Lock()


def get_service() -> WebRuntimeService:
    """Initialize the model runtime only when an endpoint needs it."""

    global _SERVICE
    if _SERVICE is None:
        with _SERVICE_LOCK:
            if _SERVICE is None:
                _SERVICE = WebRuntimeService()
    return _SERVICE


def _native_coding_route(method, path):
    import re
    if method == 'GET':
        return (path in ('/coding', '/api/agent/coding/runtime')
                or re.fullmatch(r'/api/agent/coding/(?:tasks|receipts|review|model-review)/[A-Za-z0-9][A-Za-z0-9._-]{0,127}', path) is not None)
    return method == 'POST' and path in frozenset('/api/agent/coding/' + action for action in (
        'create_task','bind_backend','approve_model','reconcile_model','plan_cpl','approve_cpl','get_cpl',
        'get_github_ci','observe_github_ci',
        'github_mission_status','read_github_collaboration','get_github_collaboration',
        'start','cancel','stop','recover','approve','deny','apply','reconcile'))


class AOIAWebHandler(SimpleHTTPRequestHandler):
    """Serve one static AOIA-Core UI and its bounded local APIs."""

    server_version = "AOIA-Core/1.0"
    _bounded_profile = None

    def __init__(self, *args, service: WebRuntimeService | None = None,
                 bounded_profile=None, **kwargs):
        self.runtime_service = service
        self._bounded_profile = bounded_profile if bounded_profile is not None else (
            getattr(service, "bounded_profile", None)
        )
        super().__init__(*args, directory=str(WEB_DIR), **kwargs)

    def _service(self) -> WebRuntimeService:
        return self.runtime_service if self.runtime_service is not None else get_service()

    def handle(self):
        if getattr(self.runtime_service,'mobile_only',False):
            import ssl
            self.connection.settimeout(8)
            try:self.connection.do_handshake()
            except (OSError,ssl.SSLError):
                self.close_connection=True;return
        elif self._bounded_profile is not None or getattr(self.runtime_service, 'question', None) is not None:
            self.connection.settimeout(8)
        super().handle()

    def _question_route(self):
        if getattr(self.runtime_service, 'question', None) is None:
            return False
        if not self.runtime_service.mobile_only:
            return True
        from runtime.mission.modular_chat import READS, WRITES

        pages = {'/', '/index.html', '/white-hole.svg', '/api/session'}
        routes = READS | pages if self.command == 'GET' else WRITES
        return self.path in routes

    def parse_request(self):
        if not super().parse_request():return False
        if getattr(self.runtime_service, 'question', None) is not None and self.command not in {'GET', 'POST'}:
            self.send_error(HTTPStatus.METHOD_NOT_ALLOWED)
            return False
        if self._bounded_profile is not None:
            # BaseHTTPRequestHandler can normalize the request target.
            raw_target = self.requestline.split()[1]
            if (self.server.server_address[0] != BOUNDED_LOOPBACK or self.client_address[0] != BOUNDED_LOOPBACK
                    or not allows_bounded_request(self.command, raw_target, self.headers)):
                self._write_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "BOUNDED_ROUTE_DENIED"})
                return False
            return True
        if getattr(self.runtime_service,'mobile_only',False):
            native_access = getattr(self.runtime_service, 'native_access', None)
            readiness_route = self.command == 'GET' and self.path == NATIVE_READINESS_PATH
            route=(self.path.startswith(('/api/mobile/v1/','/api/mobile/v2/')) or
                (self.command=='GET' and self.path==NATIVE_SESSION_PATH) or
                (native_access is not None and readiness_route) or
                (getattr(self.runtime_service,'native_coding',False) and _native_coding_route(self.command,self.path)) or
                (self.command=='POST' and self.path in {'/api/native-operator','/devices'}) or
                self._question_route() or
                (self.command=='GET' and self.path in MOBILE_CONSOLE_ASSETS))
            if (self.command not in {'GET','POST'} or len(self.path)>2048 or
                    not route or any(c in self.path for c in ('?','#','%','\\'))):
                if readiness_route and native_access is None:
                    return self._native_denied('READ_ACCESS_UNBOUND', error='NATIVE_ROUTE_DENIED')
                if native_access is None:
                    self.send_error(HTTPStatus.NOT_FOUND)
                else:
                    self._write_json(HTTPStatus.FORBIDDEN, {
                        'ok': False, 'error': 'NATIVE_ROUTE_DENIED', 'automatic_retry': False,
                    })
                return False
        return True

    def send_error(self, code, message=None, explain=None):
        if self._bounded_profile is None:
            super().send_error(code, message, explain)
        else:
            self._write_json(code, {"ok": False, "error": "BOUNDED_HTTP_DENIED"})

    def end_headers(self) -> None:
        if self._bounded_profile is not None or getattr(self.runtime_service, 'mobile_only', False):
            # This bounded listener closes every response. Tell pooled clients
            # before they try to send the next signed request on a dead socket.
            self.close_connection = True
            if not any(h.lower().startswith(b'connection:') for h in getattr(self, '_headers_buffer', ())):
                self.send_header('Connection', 'close')
        self.send_header("X-Content-Type-Options", "nosniff")
        # A same-origin form submission must retain its Origin header.
        self.send_header("Referrer-Policy", "same-origin" if getattr(self, 'operator_form', False) else "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        )
        super().end_headers()

    def do_GET(self) -> None:
        if not self._check_local_request():
            return
        if self._question_route():
            self._handle_question()
            return
        if self._bounded_profile is not None:
            try:
                service = self.runtime_service
                if type(service) is not WebRuntimeService:
                    raise ValueError("BOUNDED_COMPOSITION_REQUIRED")
                service._require_bounded(self._bounded_profile)
                view = service.meta_owner.read(self.path)
            except ValueError:
                self._write_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "BOUNDED_READ_DENIED"})
            else:
                self._write_json(HTTPStatus.OK, view)
            return
        parsed = urlparse(self.path)
        if parsed.path==NATIVE_READINESS_PATH and self._service().native_access is not None:
            if not self._check_native_coding_auth('GET'):return
            from runtime.core_admission import Capability
            from runtime.meta_hackathon.native_authority import NativeAccessUse, NativeCaptureDenied
            capture = None
            try:
                with failure_boundary('NATIVE_READBACK_FAILED', preserve=(NativeCaptureDenied,)):
                    capture = self._service().native_access.capture(Capability.READ, use=NativeAccessUse.READ)
                    # Release READ before sending either response to the client.
                    with capture:
                        packet = self._service().meta_owner.readiness(capture)
            except NativeCaptureDenied as exc:
                self._native_denied(exc.predicate)
            except (ValueError, RepairBoundaryError):
                self._native_denied('READ_CAPTURE' if capture is None else 'READ_OBSERVATION')
            else:
                self._write_json(200, packet)
            return
        if parsed.path==NATIVE_SESSION_PATH and self._service().mobile_only:
            service = self._service()
            predicate = 'READ_COOKIE'
            try:
                with failure_boundary('HTTP_CALLBACK_FAILED'):
                    with service.lock:
                        self._require_console_cookie(service._mobile_console_cookie)
                        predicate = 'READ_OPERATOR_QUALIFICATION'
                        service.meta_owner._require_qualified_operator()
                        predicate = 'READ_OPERATOR_UID'
                        if service._mobile_console_uid != service.meta_owner.uid:
                            raise ValueError('LOCAL_OPERATOR_REQUIRED')
                        session = {'ok': True, 'csrf_token': service.csrf_token,
                                   'profile': service.meta_owner.profile, 'coding_profile': service.native_coding}
            except (ValueError, RepairBoundaryError):
                self._native_denied(predicate)
            else:
                self._write_json(200, session)
            return
        if parsed.path=='/devices' or parsed.path=='/coding' and self._service().native_coding:
            self.path='/index.html'
            super().do_GET()
            return
        if parsed.path.startswith('/api/mobile/'):
            self._handle_mobile('GET')
            return
        if parsed.path.startswith('/api/agent/'):
            if self._service().mobile_only and not self._check_native_coding_auth('GET'):return
            if self._check_token(): self._handle_agent('GET', parsed, None)
            return
        if parsed.path.startswith('/api/meta/'):
            if self._check_token(): self._handle_meta('GET', parsed, None)
            return
        if getattr(self.runtime_service, 'meta_missions', None) is not None and parsed.path.startswith('/api/') and parsed.path not in {
                '/api/session', '/api/status', '/api/models', '/api/health', '/api/review/scenario'}:
            self._write_json(HTTPStatus.SERVICE_UNAVAILABLE, {'ok': False, 'error': 'META_PROFILE_ONLY'})
            return
        if parsed.path.startswith("/api/memory-patch"):
            if self._check_memory_patch_operator():
                self._handle_memory_patch("GET", parsed, {})
            return
        if parsed.path == '/api/session':
            self._write_json(HTTPStatus.OK, {'token': self._service().csrf_token,
                                           'product_name': 'AIOA spArkHAT',
                                           'coding_profile':self._service()._coding_principals is not None})
            return
        if parsed.path == '/api/authority-timeline':
            if not self._check_token():
                return
            self._write_json(
                HTTPStatus.OK, self._service().authority_payload()
            )
            return
        if parsed.path == '/api/competition-demo':
            if not self._check_token():
                return
            from competition_view import load_competition_demo
            self._write_json(HTTPStatus.OK, load_competition_demo())
            return
        if parsed.path == '/api/competition-evaluation':
            if not self._check_token():
                return
            from competition_evaluation import competition_evaluation
            self._write_json(HTTPStatus.OK, competition_evaluation())
            return
        if parsed.path == '/api/provider-availability':
            if not self._check_token():
                return
            from provider_availability import provider_availability
            self._write_json(HTTPStatus.OK, provider_availability())
            return
        if parsed.path == '/api/personal-ai/status':
            if not self._check_token():
                return
            if parsed.query or parsed.fragment or parsed.params:
                self._write_json(HTTPStatus.BAD_REQUEST,
                                 {'ok': False, 'error': 'INVALID_PERSONAL_AI_REQUEST'})
                return
            self._handle_personal_ai('status', None)
            return
        if parsed.path.startswith('/api/nonzero/'):
            if not self._check_token():
                return
            self._handle_nonzero('GET', parsed, None)
            return
        if parsed.path.startswith('/api/cpl/'):
            if not self._check_token():
                return
            owner = getattr(self._service(), 'personal_ai_demo_owner', None)
            if owner is not None:
                if parsed.path == '/api/cpl/status':
                    self._write_json(HTTPStatus.OK, self._service().status_payload()['critical_loop'])
                elif parsed.path == '/api/cpl/preset':
                    self._write_json(HTTPStatus.OK, {'schema': 'aioa.cpl-preset.v1', 'enabled': False,
                        'preset_id': 'personal-ai-demo-only', 'scope': 'TEST' if owner.mode == 'FIXTURE' else 'LIVE_PENDING_AUTHORIZATION',
                        'primary_model': 'fixture/synthetic', 'observer_models': [], 'roles': [],
                        'live_preconditions_ready': False, 'blocking_reasons': ['USE_PERSONAL_AI_PREPARE'],
                        'authority': 'ADVISORY_ONLY', 'read_only': True})
                else:
                    self._write_json(HTTPStatus.SERVICE_UNAVAILABLE, {'ok': False, 'error': 'USE_PERSONAL_AI_PREPARE'})
                return
            try:
                service = self._service().runtime.critical_loop
                if parsed.path == '/api/cpl/status':
                    payload = service.status()
                elif parsed.path == '/api/cpl/preset':
                    from critical_loop.preset import build_openrouter_cpl_preset
                    payload = build_openrouter_cpl_preset(service)
                elif parsed.path == '/api/cpl/fixture':
                    from critical_loop.fixture import FIXTURE_EVIDENCE, FIXTURE_PROMPT
                    payload = {'prompt': FIXTURE_PROMPT, 'evidence': FIXTURE_EVIDENCE,
                               'scope': 'SYNTHETIC_TEST_DATA', 'model': 'fixture/synthetic'}
                elif parsed.path.startswith('/api/cpl/runs/'):
                    tail = parsed.path.removeprefix('/api/cpl/runs/')
                    payload = service.verify(tail[:-6]) if tail.endswith('/trace') else service.get(tail)
                else:
                    self._write_json(HTTPStatus.NOT_FOUND, {'ok': False, 'error': 'not_found'})
                    return
                self._write_json(HTTPStatus.OK, payload)
            except ExactCallError as error:
                self._write_cpl_error(error)
            return
        if parsed.path == "/api/health":
            owner = getattr(self._service(), "personal_ai_demo_owner", None)
            if owner is not None:
                self._write_json(HTTPStatus.OK, owner.readiness())
                return
            self._write_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "system": "AOIA-Core",
                    "product_name": "AIOA spArkHAT",
                    "network": "local-only",
                    "evidence_review": "enabled",
                },
            )
            return
        if parsed.path == "/api/status":
            if self._service().unified_profile and not self._check_token(): return
            self._write_json(HTTPStatus.OK, self._service().status_payload())
            return
        if parsed.path == "/api/models":
            service = self._service()
            if service.unified_profile and not self._check_token(): return
            self._write_json(
                HTTPStatus.OK,
                {
                    "current_model": service.runtime.provider_manager.describe(),
                    "available_models": service.runtime.provider_manager.available_models(),
                },
            )
            return
        if parsed.path == "/api/review/scenario":
            self._write_json(HTTPStatus.OK, bundled_scenario())
            return
        if parsed.path in {"/", "/index.html"}:
            self.path = "/index.html"
        return super().do_GET()

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if not self._check_local_request():
            return
        if self._question_route():
            self._handle_question()
            return
        if parsed.path=='/devices' and getattr(self.runtime_service,'mobile_only',False):
            self._handle_mobile_console_delivery()
            return
        if parsed.path=='/api/native-operator':
            self._handle_mobile_operator()
            return
        if parsed.path.startswith('/api/mobile/'):
            self._handle_mobile('POST')
            return
        if parsed.path.startswith('/api/agent/'):
            if self._service().mobile_only and not self._check_native_coding_auth('POST'):return
            if not self._check_token(): return
            intents={'/api/agent/propose':'agent-propose-v2','/api/agent/git-preview':'agent-propose-v2',
                '/api/agent/install-preview':'agent-propose-v2','/api/agent/run':'agent-approve-offline-exact-v2',
                '/api/agent/stop':'agent-stop-v2','/api/agent/mcp/submit':'agent-mcp-propose-v2',
                '/api/agent/reconcile':'agent-readback-v2'}
            if parsed.path.startswith('/api/agent/coding/'):
                action=parsed.path.removeprefix('/api/agent/coding/')
                if action in ('create_task','bind_backend','approve_model','reconcile_model','start','cancel','stop','recover','approve','deny','apply','reconcile'):
                    intents[parsed.path]='coding-'+action+'-v1'
                mission_purpose = (_coding_mission_purpose(action)
                                   if self._service()._coding_principals is not None else None)
                if mission_purpose is not None and mission_purpose != 'READ':
                    intents[parsed.path] = 'coding-' + action + '-v1'
            expected=intents.get(parsed.path)
            if expected is None or self.headers.get_all('X-AIOA-Intent',[]) != [expected]:
                self._write_json(HTTPStatus.FORBIDDEN,{'ok':False,'error':'AGENT_EXACT_INTENT_REQUIRED','automatic_retry':False})
                return
            payload=self._read_json_body()
            if payload is not None:self._handle_agent('POST',parsed,payload)
            return
        if parsed.path.startswith('/api/meta/'):
            if not self._check_token(): return
            intents = {'/api/meta/preview': 'meta-preview-v1', '/api/meta/run': 'meta-run-fixture-v1',
                       '/api/meta/stop': 'meta-stop-v1'}
            accepted = [intents.get(parsed.path)]
            if parsed.path == '/api/meta/run': accepted.append('meta-run-approved-v1')
            if self.headers.get_all('X-AIOA-Intent', []) not in [[value] for value in accepted]:
                self._write_json(HTTPStatus.FORBIDDEN, {'ok': False, 'error': 'META_OPERATOR_INTENT_REQUIRED'})
                return
            payload = self._read_json_body()
            if payload is not None: self._handle_meta('POST', parsed, payload)
            return
        mission_chat = (parsed.path == '/api/chat'
                        and self.headers.get_all('X-AIOA-Intent', []) == [CODING_MISSION_CHAT_INTENT])
        if getattr(self.runtime_service, 'meta_missions', None) is not None and not (
                mission_chat and self._service()._coding_principals is not None
                and not self._service().mobile_only):
            self._write_json(HTTPStatus.FORBIDDEN, {'ok': False, 'error': 'META_PROFILE_ONLY'})
            return
        if parsed.path.startswith("/api/memory-patch"):
            if not self._check_memory_patch_operator():
                return
            payload = self._read_json_body()
            if payload is not None:
                self._handle_memory_patch("POST", parsed, payload)
            return
        if parsed.path.startswith('/api/personal-ai/'):
            if not self._check_token():
                return
            actions = {
                '/api/personal-ai/prepare': ('prepare', PERSONAL_AI_OPERATOR_INTENT),
                '/api/personal-ai/approve': ('approve', PERSONAL_AI_APPROVAL_INTENT),
                '/api/personal-ai/resume': ('resume', PERSONAL_AI_RESUME_INTENT),
                '/api/personal-ai/restart': ('restart', 'personal-ai-restart-v1'),
                '/api/personal-ai/replay': ('replay', 'personal-ai-replay-v1'),
            }
            selected = actions.get(parsed.path)
            if selected is None or parsed.query or parsed.fragment or parsed.params:
                self._write_json(HTTPStatus.NOT_FOUND,
                                 {'ok': False, 'error': 'not_found'})
                return
            action, expected_intent = selected
            if self.headers.get_all('X-AIOA-Intent', []) != [expected_intent]:
                intent_name = {
                    'prepare': 'OPERATOR', 'approve': 'APPROVAL', 'resume': 'RESUME', 'restart': 'RESTART', 'replay': 'REPLAY'
                }[action]
                self._write_json(
                    HTTPStatus.FORBIDDEN,
                    {'ok': False, 'error': f'PERSONAL_AI_{intent_name}_INTENT_REQUIRED'},
                )
                return
            payload = self._read_json_body()
            if payload is not None:
                self._handle_personal_ai(action, payload)
            return
        if (parsed.path.startswith(('/api/cpl/', '/api/nonzero/')) or parsed.path in {'/api/chat', '/api/model'}) and not self._check_token():
            return
        if parsed.path.startswith('/api/nonzero/') and self.headers.get('X-AIOA-Intent') != 'nonzero-operator-v1':
            self._write_json(HTTPStatus.FORBIDDEN, {'ok': False, 'error': 'NONZERO_OPERATOR_INTENT_REQUIRED'})
            return
        payload = self._read_json_body()
        if payload is None:
            return
        if getattr(self._service(), 'personal_ai_demo_owner', None) is not None and (
                parsed.path.startswith('/api/cpl/') or parsed.path in {'/api/chat', '/api/model'}):
            self._write_json(HTTPStatus.FORBIDDEN, {'ok': False, 'error': 'DEMO_PERSONAL_AI_ONLY'})
            return
        if parsed.path.startswith('/api/nonzero/'):
            self._handle_nonzero('POST', parsed, payload)
            return
        if parsed.path == '/api/chat' and (mission_chat or payload.get('mode') == 'coding-mission'):
            self._handle_mission_chat(parsed, payload, has_intent=mission_chat)
            return

        try:
            with failure_boundary('HTTP_CALLBACK_FAILED', preserve=(ExactCallError,)):
                if parsed.path == '/api/cpl/plan':
                    self._write_json(HTTPStatus.CREATED, self._service().runtime.plan_critical_loop(payload))
                    return
                if parsed.path == '/api/cpl/start':
                    if set(payload) != {'run_id', 'plan_hash', 'nonce'}:
                        raise ExactCallError('INVALID_START_FIELDS')
                    result = self._service().runtime.critical_loop.start(
                        payload['run_id'], payload['plan_hash'], payload['nonce'], approval_source='LOCAL_HTTP_NONCE')
                    self._write_json(HTTPStatus.ACCEPTED, result)
                    return
                if parsed.path == '/api/cpl/cancel':
                    if set(payload) != {'run_id'}:
                        raise ExactCallError('INVALID_CANCEL_FIELDS')
                    self._write_json(HTTPStatus.OK, self._service().runtime.critical_loop.cancel(payload['run_id']))
                    return
                if parsed.path == '/api/cpl/verify':
                    if set(payload) != {'run_id', 'manifest'}:
                        raise ExactCallError('INVALID_VERIFY_FIELDS')
                    self._write_json(HTTPStatus.OK, self._service().runtime.critical_loop.verify(payload['run_id'], payload['manifest']))
                    return
                if parsed.path == "/api/chat":
                    options = {key: value for key, value in payload.items() if key not in {'prompt', 'mode'}}
                    result = self._service().run_prompt(payload.get('prompt'),
                        mode=payload.get('mode', 'cpl'), plan_options=options)
                    status = HTTPStatus.FORBIDDEN if result.get('ok') is False else (
                        HTTPStatus.CREATED if result['mode'] == 'cpl' else HTTPStatus.OK)
                    self._write_json(status, result)
                    return

                if parsed.path == "/api/model":
                    model_name = str(payload.get("model", "")).strip()
                    if not model_name:
                        self._write_json(
                            HTTPStatus.BAD_REQUEST,
                            {"ok": False, "error": "model is required"},
                        )
                        return
                    self._write_json(HTTPStatus.OK, self._service().switch_model(model_name))
                    return

                if parsed.path == "/api/review":
                    try:
                        result = review_candidate(payload.get("candidate_answer"))
                    except ReviewInputError as error:
                        self._write_json(
                            HTTPStatus.BAD_REQUEST,
                            {"ok": False, "error": "invalid_request", "detail": str(error)},
                        )
                        return
                    self._write_json(HTTPStatus.OK, result)
                    return

                self._write_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})
        except ExactCallError as error:
            self._write_cpl_error(error)
        except (ValueError, RepairBoundaryError):  # pragma: no cover - local debugging path
            if DEBUG_RAW_RESPONSE:
                traceback.print_exc()
            self._write_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"ok": False, "error": "internal_error"},
            )

    def _handle_question(self):
        from runtime.core_admission import AdmissionError
        from runtime.mission.question import QUESTION_KNOWLEDGE_PATH, QUESTION_RUN_PATH
        from runtime.mission.read_agent import MISSION_ROUTE, MISSIONS_PATH
        from runtime import web_operator_login as browser_login

        question = self._service().question
        if question.alpha is not None and (self.path.startswith('/api/alpha/')
                or self.command == 'GET' and self.path in _ALPHA_ASSETS | {'/alpha', '/healthz', '/readyz'}):
            self._handle_alpha(question)
            return
        if (self.client_address[0] != '127.0.0.1' or any(self.headers.get_all(name) for name in (
                'Forwarded', 'X-Forwarded-Host', 'X-Forwarded-For', 'X-Forwarded-Proto'))):
            self._write_json(403, {'ok': False, 'error': 'QUESTION_LOOPBACK_REQUIRED'})
            return
        path = self.path
        authorization = question.authenticates(self.headers.get_all('Authorization', []))
        port = self.server.server_address[1]
        host = f'127.0.0.1:{port}'
        origin = 'http://' + host
        browser_mode = (getattr(question.modular, 'live', None) is not None
                        and not self.runtime_service.mobile_only and question.modular_native_host is None
                        and self.server.server_address[0] == '127.0.0.1'
                        and self.headers.get_all('Host') == [host])
        if getattr(question, 'owner_public_read', None) is not None and (
                not browser_mode or self.headers.get_all('Sec-Fetch-Site', []) not in ([], ['same-origin'], ['none'])
                or self.headers.get_all('Origin', []) not in ([], [origin])):
            self._write_json(403, {'error': 'OWNER_READ_LOCAL_ONLY'})
            return
        browser_token = None
        if browser_mode:
            cookie_name = f'aioa-operator-{port}'
            cookie = browser_login.cookie_value(self.headers, cookie_name)
            if self.headers.get_all('Sec-Fetch-Site', []) in ([], ['same-origin'], ['none']):
                browser_token = question.browser_session(cookie, origin)
            if self.command == 'POST' and path in (browser_login.LOGIN, browser_login.LOGOUT):
                browser_login.submit(self, question, origin, cookie_name)
                return
            if self.command == 'GET' and path == browser_login.LOGIN:
                if browser_token:
                    browser_login.redirect(self, '/')
                else:
                    browser_login.form(self)
                return
            if self.command == 'GET' and path == browser_login.STYLE:
                super().do_GET()
                return
        if not (authorization or browser_token):
            navigation = (browser_mode and self.command == 'GET' and path in {'/', '/index.html', '/console'}
                          and self.headers.get_all('Sec-Fetch-Mode') == ['navigate']
                          and self.headers.get_all('Sec-Fetch-Dest') == ['document'])
            if navigation:
                browser_login.redirect(self, browser_login.LOGIN)
            else:
                challenge = (None if browser_mode and self.headers.get_all('Sec-Fetch-Site') else
                             'Basic realm="AIOA private question", charset="UTF-8"')
                self._write_json(401, {'ok': False, 'error': 'QUESTION_OPERATOR_REQUIRED'}, challenge=challenge)
            return
        if (self.command == 'GET' and path in {'/console', '/muse.css'}
                and getattr(question, 'modular', None) is not None
                and not self.runtime_service.mobile_only
                and not question.private_chat_readiness):
            if path == '/console':
                self.path = '/index.html'
            try:
                super().do_GET()
            finally:
                self.path = path
            return
        if self.command == 'GET' and path != '/devices' and (
                path in {'/', '/index.html', '/white-hole.svg'} or path in MOBILE_CONSOLE_ASSETS):
            super().do_GET()
            return
        if question.private_chat_readiness and self.command != 'GET':
            self._write_json(403, {'ok': False, 'error': 'PRIVATE_CHAT_READINESS_ONLY'})
            return
        try:
            if self.command == 'GET' and path == '/api/session':
                self._write_json(200, question.session_view(browser_token) if browser_token else question.create_session())
                return
            if getattr(question, 'modular', None) is not None:
                from runtime.mission.modular_chat import READS, SPARK_P1, WRITES

                if path == SPARK_P1 and question.modular.read_only and (
                        self.server.server_address != ('127.0.0.1', 40920)
                        or self.headers.get_all('Host') != [host]):
                    self._write_json(403, {'error': 'P1_QUALIFICATION_PROFILE_REQUIRED'})
                    return

                reads = self.command == 'GET' and path in READS
                writes = self.command == 'POST' and path in WRITES
                origin = (question.modular_native_host.origin if question.modular_native_host is not None
                          else 'http://' + self.headers['Host'])
                if writes and (self.headers.get_all('Origin') != [origin]
                               or self.headers.get_all('Content-Type') != ['application/json']):
                    self._write_json(403, {'error': 'MOD_ORIGIN_REQUIRED'})
                    return
            elif question.agent is None:
                reads = self.command == 'GET' and (path in {'/api/status', '/api/cpl/status'}
                                                   or QUESTION_RUN_PATH.fullmatch(path)
                                                   or question.owner_model_control and path == QUESTION_KNOWLEDGE_PATH
                                                   or question.openrouter_catalog_enabled and path in (CATALOG_PATH, REFRESH_PATH))
                writes = self.command == 'POST' and path in {'/api/chat', '/api/cpl/start', '/api/cpl/cancel'}
            else:
                match = MISSION_ROUTE.fullmatch(path)
                action = match[2] if match else None
                reads = self.command == 'GET' and (
                    path == '/api/status' or match and action in {None, 'events', 'artifact'})
                writes = self.command == 'POST' and (path == MISSIONS_PATH or action in {'start', 'stop'})
            if not (reads or writes):
                self._write_json(403, {'ok': False, 'error': 'QUESTION_ADVISORY_ONLY'})
                return
            if path == REFRESH_PATH and self.headers.get_all('X-AIOA-Intent', []) != [REFRESH_INTENT]:
                self._write_json(403, {'ok': False, 'error': 'OPENROUTER_CATALOG_INTENT_REQUIRED'})
                return
            tokens = self.headers.get_all('X-AIOA-Session-Token', [])
            if len(tokens) != 1 or browser_token and tokens[0] != browser_token:
                raise ExactCallError('QUESTION_SESSION_REQUIRED')
            payload = self._read_json_body() if writes else None
            if not writes or payload is not None:
                with failure_boundary('QUESTION_REQUEST_FAILED', preserve=(ExactCallError,)):
                    status, result = question.request(tokens[0], self.command, path, payload)
                self._write_json(status, result)
        except AdmissionError:
            self._write_json(403, {'ok': False, 'error': 'CORE_ADMISSION_DENIED'})
        except ExactCallError as error:
            if error.code == 'QUESTION_SESSION_REQUIRED':
                self._write_json(403, {'ok': False, 'error': error.code})
            elif (getattr(question, 'modular', None) is not None
                  and re.fullmatch(r'(?:PROVIDER|CATALOG)_HTTP_[45][0-9]{2}', error.code)):
                self._write_json(int(error.code[-3:]), {'ok': False, 'error': error.code})
            else:
                self._write_cpl_error(error)
        except (ValueError, RepairBoundaryError):
            self._write_json(503, {'ok': False, 'error': 'QUESTION_REQUEST_FAILED', 'automatic_retry': False})

    def _handle_alpha(self, question):
        from http.cookies import CookieError, SimpleCookie
        from runtime.core_admission import AdmissionError

        parsed = urlparse(self.path)
        host = f'127.0.0.1:{self.server.server_port}'
        origin = 'http://' + host
        writing = self.command == 'POST'
        if (self.client_address[0] != '127.0.0.1' or self.headers.get_all('Host') != [host]
                or self.headers.get_all('Origin', []) not in ([], [origin])
                or any(self.headers.get_all(name) for name in (
                    'Forwarded', 'X-Forwarded-Host', 'X-Forwarded-For', 'X-Forwarded-Proto', 'Expect'))
                or parsed.params or parsed.fragment
                or writing and (self.headers.get_all('Origin') != [origin]
                                or self.headers.get_all('Content-Type') != ['application/json'])):
            self._write_json(403, {'error': 'ALPHA_LOCAL_ORIGIN_REQUIRED'})
            return
        if not writing and (self.path == '/alpha' or self.path in _ALPHA_ASSETS):
            if self.path == '/alpha':
                self.path = '/index.html'
            super().do_GET()
            return
        if not writing and self.path in {'/healthz', '/readyz'}:
            try:
                question._require_running()
                if self.path == '/readyz':
                    question.require_alpha_ready()
            except ExactCallError:
                self._write_json(503, {'status': 'unavailable'})
            else:
                self._write_json(200, {'status': 'ready' if self.path == '/readyz' else 'ok'})
            return
        try:
            with failure_boundary('ALPHA_REQUEST_FAILED', preserve=(ExactCallError, AdmissionError)):
                if writing:
                    payload = self._read_json_body()
                    if payload is None:
                        return
                else:
                    payload = None
                if writing and self.path == '/api/alpha/session':
                    if set(payload) != {'claim_code'}:
                        raise ExactCallError('ALPHA_CLAIM_DENIED')
                    token = question.alpha.open(payload['claim_code'])
                    session, _ = question.alpha.admit(token, 'read')
                    self._write_json(201, {'mode': 'TEST', 'model': question.model,
                                           'expires_in': max(0, int(session.expires - time.monotonic()))},
                                     cookie=f'{_ALPHA_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/api/alpha')
                    return
                raw_cookies = self.headers.get_all('Cookie', [])
                if len(raw_cookies) != 1 or len(raw_cookies[0]) > 4096:
                    raise ExactCallError('ALPHA_SESSION_REQUIRED')
                cookie = SimpleCookie()
                tokens = [part.strip() for part in raw_cookies[0].split(';')
                          if part.partition('=')[0].strip() == _ALPHA_COOKIE]
                if len(tokens) != 1:
                    raise ExactCallError('ALPHA_SESSION_REQUIRED')
                try:
                    cookie.load(tokens[0])
                except CookieError:
                    raise ExactCallError('ALPHA_SESSION_REQUIRED') from None
                if _ALPHA_COOKIE not in cookie:
                    raise ExactCallError('ALPHA_SESSION_REQUIRED')
                status, result = question.alpha_request(cookie[_ALPHA_COOKIE].value, self.command,
                                                        parsed.path, parsed.query, payload)
                self._write_json(status, result, attachment=parsed.query == 'download=1')
        except AdmissionError:
            self._write_json(403, {'error': 'CORE_ADMISSION_DENIED'})
        except ExactCallError as error:
            status = {'ALPHA_SESSION_REQUIRED': 401, 'ALPHA_CLAIM_DENIED': 403,
                      'ALPHA_RATE_LIMIT': 429, 'ALPHA_SESSION_LIMIT': 429,
                      'ALPHA_BUDGET_EXHAUSTED': 429, 'ALPHA_BUDGET_HELD': 503,
                      'ALPHA_RESERVATION_DUPLICATE': 409, 'ALPHA_PREPARATION_REQUIRED': 409,
                      'RUN_NOT_FOUND': 404, 'ALPHA_ARTIFACT_UNAVAILABLE': 404,
                      'MISSION_ARTIFACT_UNAVAILABLE': 404, 'AGENT_BUSY': 409,
                      'MISSION_APPROVAL_INVALID': 409}.get(error.code, 400)
            self._write_json(status, {'error': error.code, 'automatic_retry': False})
        except (ValueError, RepairBoundaryError):
            self._write_json(503, {'error': 'ALPHA_REQUEST_FAILED', 'automatic_retry': False})

    def _handle_nonzero(self, method, parsed, payload):
        from nonzero_cloudops import NonZeroError
        try:
            with failure_boundary('HTTP_CALLBACK_FAILED', preserve=(NonZeroError,)):
                if parsed.query or parsed.fragment:
                    raise NonZeroError('NONZERO_QUERY_NOT_ALLOWED', 400)
                if method == 'GET' and parsed.path == '/api/nonzero/status':
                    self._write_json(HTTPStatus.OK, self._service().runtime.nonzero_status())
                    return
                self._write_json(HTTPStatus.FORBIDDEN, {'ok': False, 'error': 'UNSUPPORTED_EFFECT_ROUTE',
                                                           'effect_status': 'UNSUPPORTED'})
        except NonZeroError as error:
            self._write_json(error.status, {'ok': False, 'error': error.code})
        except (ValueError, RepairBoundaryError):
            self._write_json(HTTPStatus.SERVICE_UNAVAILABLE, {'ok': False, 'error': 'NONZERO_STATE_OR_DEPENDENCY_UNAVAILABLE'})

    def _handle_personal_ai(self, action, payload):
        from runtime.personal_ai_demo import PersonalAIDemoError

        if action != 'status':
            self._write_json(HTTPStatus.FORBIDDEN, {'ok': False, 'error': 'UNSUPPORTED_EFFECT_ROUTE',
                                                   'effect_status': 'UNSUPPORTED'})
            return

        try:
            result = self._service().personal_ai_status()
            if result.get('status') != 'READY':
                self._write_json(HTTPStatus.SERVICE_UNAVAILABLE,
                                 {'ok': False, 'error': 'PERSONAL_AI_PROJECTION_INVALID'})
                return
            self._write_json(HTTPStatus.OK, result)
        except PersonalAIDemoError as error:
            conflicts = {
                'PROPOSAL_BINDING_MISMATCH', 'PERSONAL_AI_OPERATION_CONFLICT',
                'APPROVAL_STATE_DENIED', 'RESUME_STATE_DENIED',
                'OPERATION_BINDING_MISMATCH',
            }
            status = HTTPStatus.CONFLICT if error.code in conflicts else HTTPStatus.BAD_REQUEST
            self._write_json(status, {'ok': False, 'error': error.code})
        except (KeyError, RuntimeError):
            self._write_json(HTTPStatus.SERVICE_UNAVAILABLE,
                             {'ok': False, 'error': 'PERSONAL_AI_NOT_CONFIGURED'})

    def _check_memory_patch_operator(self):
        from runtime.memory_patch.contract import OPERATOR_INTENT

        if not self._check_token():
            return False
        if self.headers.get_all("X-AIOA-Intent", []) != [OPERATOR_INTENT]:
            self._write_json(
                HTTPStatus.FORBIDDEN, {"ok": False, "error": "operator_intent_required"}
            )
            return False
        return True

    def _handle_memory_patch(self, method, parsed, payload):
        from runtime.memory_patch.contract import OPERATION_CAPABILITIES
        from runtime.memory_patch.errors import ErrorCode, MemoryPatchError
        from runtime.memory_patch.views import error_response

        operation = "invalid"
        try:
            with failure_boundary('HTTP_CALLBACK_FAILED'):
                if (
                    parsed.query
                    or parsed.fragment
                    or parsed.params
                    or not parsed.path.startswith("/api/memory-patch/")
                ):
                    raise MemoryPatchError(ErrorCode.INVALID_REQUEST)
                operation = parsed.path.removeprefix("/api/memory-patch/")
                if operation != "status" and operation not in OPERATION_CAPABILITIES:
                    raise MemoryPatchError(ErrorCode.INVALID_REQUEST)
                if method == "GET" and operation not in {"status", "list", "review-queue"}:
                    raise MemoryPatchError(ErrorCode.INVALID_REQUEST)
                if operation != 'status':
                    status, result = error_response(operation, MemoryPatchError(ErrorCode.ADMISSION_DENIED))
                    result['error']['safe_message'] = 'UNSUPPORTED_EFFECT_ROUTE: native authority and containment required.'
                    self._write_json(status, result)
                    return
                status, result = self._service().runtime.memory_patch_operator_request(
                    operation, payload
                )
        except (ValueError, RepairBoundaryError) as error:
            error = boundary_cause(error)
            status, result = error_response(operation, error)
        self._write_json(status, result)

    def _handle_mission_chat(self, parsed, payload, *, has_intent):
        from runtime.memory_patch.errors import CommitOutcomeUnknown

        service = self._service()
        if not has_intent or service._coding_principals is None or service.mobile_only:
            self._write_json(HTTPStatus.FORBIDDEN, {'ok': False, 'error': 'CODING_MISSION_INTENT_REQUIRED'})
            return
        try:
            with failure_boundary('HTTP_CALLBACK_FAILED', preserve=(CommitOutcomeUnknown,)):
                if parsed.query or parsed.params or parsed.fragment:
                    raise ValueError('CODING_MISSION_QUERY_DENIED')
                proposal = service.propose_coding_mission(payload, intent=CODING_MISSION_CHAT_INTENT)
        except CommitOutcomeUnknown:
            self._write_json(HTTPStatus.SERVICE_UNAVAILABLE, {
                'ok': False, 'error': 'AGENT_ACK_UNKNOWN_READBACK_REQUIRED', 'automatic_retry': False,
            })
        except (ValueError, RepairBoundaryError) as error:
            self._write_agent_denial(error)
        else:
            self._write_json(HTTPStatus.CREATED, proposal)

    def _write_agent_denial(self, error):
        import re

        code = str(boundary_cause(error))
        if not re.fullmatch(r'(?:AGENT|MCP|LOCAL|CORE|CODING)_[A-Z0-9_]{1,72}',code):
            code = 'AGENT_REQUEST_DENIED'
        status = HTTPStatus.FORBIDDEN if self._service().mobile_only else HTTPStatus.BAD_REQUEST
        self._write_json(status, {'ok': False, 'error': code, 'automatic_retry': False})

    def _handle_agent(self, method, parsed, payload):
        from runtime.memory_patch.errors import CommitOutcomeUnknown
        try:
            with failure_boundary('HTTP_CALLBACK_FAILED', preserve=(CommitOutcomeUnknown,)):
                if parsed.query or parsed.params or parsed.fragment:raise ValueError('AGENT_QUERY_DENIED')
                if parsed.path.startswith('/api/agent/coding/'):
                    route=parsed.path.removeprefix('/api/agent/coding/')
                    if method=='GET':
                        if route == 'runtime':
                            action, payload = 'runtime_status', {}
                        elif route == 'mission-capabilities':
                            action, payload = 'coding_mission_capabilities', {}
                        elif route.startswith('missions/'):
                            action, payload = 'coding_mission_status', {'mission_id': route.removeprefix('missions/')}
                        else:
                            prefix,separator,task_id=route.partition('/')
                            action={'tasks':'read_status','receipts':'get_receipts','review':'review_effect','model-review':'review_model'}.get(prefix)
                            if not separator or action is None:raise ValueError('CODING_ROUTE_DENIED')
                            payload={'task_id':task_id}
                    else:action=route
                    service = self._service()
                    intent = self.headers.get('X-AIOA-Intent')
                    if (method == 'POST' and service.native_access is not None
                            and service.native_access.foundation.spec.selected_coding):
                        # Body parsing can outlive the authenticated console.
                        # Serialize the fresh cookie check with console rotation.
                        with service.lock:
                            if not self._check_console_cookie() or not self._check_token():
                                return
                            result = service.coding_request(action, payload, intent=intent)
                    else:
                        result = service.coding_request(action, payload, intent=intent)
                    self._write_json(HTTPStatus.OK,result)
                    return
                fixed={('GET','/api/agent/status'):'status',('GET','/api/agent/providers'):'providers',
                    ('POST','/api/agent/propose'):'propose',('POST','/api/agent/run'):'run',
                    ('POST','/api/agent/stop'):'stop',('POST','/api/agent/git-preview'):'git-preview',
                    ('POST','/api/agent/install-preview'):'install-preview',('POST','/api/agent/mcp/submit'):'mcp-submit',
                    ('POST','/api/agent/reconcile'):'reconcile'}
                action=fixed.get((method,parsed.path))
                if method=='GET' and parsed.path.startswith('/api/agent/tasks/'):
                    action,payload='view',{'task_id':parsed.path.removeprefix('/api/agent/tasks/')}
                if method=='GET' and parsed.path.startswith('/api/agent/mcp/results/'):
                    action,payload='mcp-result',{'task_id':parsed.path.removeprefix('/api/agent/mcp/results/')}
                if method=='GET' and parsed.path.startswith('/api/agent/proposals/'):
                    action,payload='proposal-readback',{'request_id':parsed.path.removeprefix('/api/agent/proposals/')}
                if action is None:raise ValueError('AGENT_ROUTE_DENIED')
                result=self._service().agent_request(action,payload,intent=self.headers.get('X-AIOA-Intent'))
                self._write_json(HTTPStatus.ACCEPTED if action=='run' else HTTPStatus.OK,result)
        except CommitOutcomeUnknown:
            self._write_json(HTTPStatus.SERVICE_UNAVAILABLE,{'ok':False,'error':'AGENT_ACK_UNKNOWN_READBACK_REQUIRED','automatic_retry':False})
        except (ValueError, RepairBoundaryError) as error:
            self._write_agent_denial(error)

    def _handle_meta(self, method, parsed, payload):
        from runtime.meta_hackathon.mission_service import MissionError
        try:
            with failure_boundary('HTTP_CALLBACK_FAILED'):
                if parsed.query or parsed.fragment or parsed.params:
                    raise MissionError('META_REQUEST_DENIED')
                if method == 'GET' and parsed.path == '/api/meta/status': action = 'status'
                elif method == 'GET' and parsed.path.startswith('/api/meta/evidence/'):
                    action, payload = 'evidence', {'task_id': parsed.path.removeprefix('/api/meta/evidence/')}
                elif method == 'POST' and parsed.path in ('/api/meta/preview', '/api/meta/run', '/api/meta/stop'):
                    action = parsed.path.rsplit('/', 1)[-1]
                else: raise MissionError('META_REQUEST_DENIED')
                result = self._service().meta_request(action, payload, intent=self.headers.get('X-AIOA-Intent'))
                self._write_json(HTTPStatus.ACCEPTED if action == 'run' else HTTPStatus.OK, result)
        except (ValueError, RepairBoundaryError) as error:
            error = boundary_cause(error)
            code = getattr(error, 'code', 'META_REQUEST_DENIED')
            if not isinstance(code, str) or not code.startswith(('META_', 'CORE_')): code = 'META_REQUEST_DENIED'
            status = HTTPStatus.FORBIDDEN if 'OWNER_GO' in code or 'ADMISSION' in code else (
                HTTPStatus.CONFLICT if code in ('META_MISSION_ACTIVE', 'META_MISSION_NOT_PREVIEWED') else
                HTTPStatus.SERVICE_UNAVAILABLE if code == 'META_RUNTIME_NOT_BOUND' else HTTPStatus.BAD_REQUEST)
            self._write_json(status, {'ok': False, 'error': code})

    def _handle_mobile_console_delivery(self):
        """Redeem only the private launcher's one-time top-level form POST."""
        import re
        import time
        self.close_connection=True
        service=self._service()
        length=self.headers.get_all('Content-Length',[])
        if (self.headers.get_all('Content-Type',[])!=['application/x-www-form-urlencoded']
                or length!=['52']
                or any(self.headers.get_all(h,[]) for h in
                    ('Transfer-Encoding','Forwarded','X-Forwarded-Host','X-Forwarded-Proto'))):
            self._write_json(400,{'ok':False,'error':'INVALID_CONSOLE_DELIVERY','automatic_retry':False});return
        self.connection.settimeout(5)
        try:
            with failure_boundary('HTTP_CALLBACK_FAILED'):
                raw=self.rfile.read(52)
                if not re.fullmatch(rb'delivery=[A-Za-z0-9_-]{43}',raw):raise ValueError()
                with service.lock:
                    pending=service._mobile_console_delivery
                    if pending is None or not hmac.compare_digest(raw[9:],pending[0].encode('ascii')):
                        raise ValueError()
                    # Consume before admission or response: an ambiguous ACK never
                    # permits redelivery. Only a fresh explicit socket launch retries.
                    service._mobile_console_delivery=None
                    if time.monotonic()>=pending[1]:raise ValueError()
                    service.meta_owner.operator_principal()
                    service.meta_owner.public_settings()
                    body=(WEB_DIR/'index.html').read_bytes()
                    console_cookie=secrets.token_urlsafe(32)
                    service._mobile_console_cookie=console_cookie
                    service._mobile_console_uid=pending[2]
        except (ValueError, RepairBoundaryError):
            self._write_json(403,{'ok':False,'error':'LOCAL_OPERATOR_REQUIRED','automatic_retry':False});return
        self.send_response(200)
        self.send_header('Content-Type','text/html; charset=utf-8')
        self.send_header('Content-Length',str(len(body)))
        self.send_header('Set-Cookie','__Host-aioa-console='+console_cookie+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=3600')
        self.end_headers()
        self.wfile.write(body)

    def _handle_mobile_operator(self):
        """Same Core owner operations; a tailnet/loopback address grants nothing."""
        from runtime.core_admission import AdmissionError
        from runtime.mobile_gateway import wire
        self.close_connection=True
        service=self._service()
        if (not service.mobile_only or
                self.headers.get_all('Origin',[])!=[service.meta_owner.origin] or
                any(self.headers.get(h) for h in ('Transfer-Encoding','Forwarded','X-Forwarded-Host','X-Forwarded-Proto')) or
                len(self.headers.get_all('Content-Length',[]))!=1 or
                self.headers.get_all('Content-Type',[])!=['application/json']):
            self._write_json(403,{'ok':False,'error':'LOCAL_OPERATOR_REQUIRED','automatic_retry':False});return
        if not self._check_console_cookie() or not self._check_token():return
        payload=self._read_json_body()
        if payload is None:return
        try:
            with failure_boundary('HTTP_CALLBACK_FAILED', preserve=(wire.MobileError, AdmissionError,)):
                # Serialize grant rotation with admission and mutation dispatch.
                if type(payload) is dict and payload.get('op')=='tool_read':
                    if not service.lock.acquire(timeout=1):raise wire.MobileError(409)
                    try:
                        if not self._check_token():return
                        data=service.mobile_operator_request(payload)
                    finally:service.lock.release()
                else:
                    with service.lock:
                        if not self._check_token():return
                        data=service.mobile_operator_request(payload)
                self._write_json(200,{'ok':True,'data':data})
        except wire.MobileError as error:
            self._write_json(error.status,{'ok':False,'error':error.code,'automatic_retry':False})
        except AdmissionError:
            self._write_json(403,{'ok':False,'error':'NATIVE_OPERATOR_DENIED_OR_UNKNOWN','automatic_retry':False})
        except (ValueError, RepairBoundaryError):
            self._write_json(503,{'ok':False,'error':'UNKNOWN_READBACK_REQUIRED','automatic_retry':False})

    def _handle_mobile(self, method):
        """Exact raw-body signature, independent of the loopback UI credential."""
        from runtime.mobile_gateway import wire
        self.close_connection = True
        gateway = getattr(self._service(), 'mobile_gateway', None)
        try:
            if gateway is None:
                raise wire.MobileError(503)
            critical = ('Authorization', 'X-AIOA-Nonce', 'X-AIOA-Issued-At', 'X-AIOA-Audience',
                'X-AIOA-Source-SHA', 'X-AIOA-Capsule', 'X-AIOA-Signature', 'X-AIOA-Challenge',
                'Content-Length', 'Content-Type')
            if any(len(self.headers.get_all(h, [])) > 1 for h in critical):
                raise wire.MobileError()
            if self.headers.get('Transfer-Encoding') or any(self.headers.get(h) for h in
                    ('Forwarded', 'X-Forwarded-Host', 'X-Forwarded-Proto')):
                raise wire.MobileError()
            value = self.headers.get('Content-Length', '0')
            if not value.isascii() or not value.isdecimal() or len(value) > 6:
                raise wire.MobileError()
            length = int(value)
            if length > wire.BODY_LIMIT:
                raise wire.MobileError(413)
            if method == 'GET' and length:
                raise wire.MobileError()
            if method == 'POST' and (length == 0 or self.headers.get('Content-Type', '').split(';')[0] != 'application/json'):
                raise wire.MobileError()
            self.connection.settimeout(8)
            raw = self.rfile.read(length) if length else b''
            if len(raw) != length:
                raise wire.MobileError()
            status, payload = gateway.handle(method, self.path,
                {h:self.headers.get(h, '') for h in critical}, raw)
        except wire.MobileError as exc:
            status, payload = exc.status, {'ok':False,'error':exc.code,'automatic_retry':False}
        except (OSError, TimeoutError):
            status, payload = 503, {'ok':False,'error':wire.ERRORS[503],'automatic_retry':False}
        body = wire.canonical(payload)
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _check_local_request(self):
        port = self.server.server_address[1]
        allowed_hosts = {f'127.0.0.1:{port}', f'localhost:{port}'}
        mobile_only = self._bounded_profile is None and getattr(self.runtime_service, 'mobile_only', False)
        if mobile_only:
            import ssl
            owner=self.runtime_service.mobile_gateway.native_host
            allowed_hosts={urlparse(owner.origin).netloc}
            if not isinstance(self.connection,ssl.SSLSocket) or self.connection.version()!='TLSv1.3':
                return self._native_denied('READ_TLS', error='TLS_REQUIRED')
        hosts = self.headers.get_all('Host', [])
        origins = self.headers.get_all('Origin', [])
        valid_origin = not origins or (len(origins) == 1 and origins[0] in {('https://' if mobile_only else 'http://') + host for host in allowed_hosts})
        # The opaque-origin private launcher may only redeem its bounded secret
        # through this exact top-level form navigation. Operator actions still
        # require the actual HTTPS Origin and the existing CSRF/Core checks.
        console_delivery = (mobile_only and self.command=='POST' and self.path=='/devices'
            and origins==['null']
            and self.headers.get_all('Sec-Fetch-Site',[])==['cross-site']
            and self.headers.get_all('Sec-Fetch-Mode',[])==['navigate']
            and self.headers.get_all('Sec-Fetch-Dest',[])==['document'])
        console_delivery = console_delivery or (mobile_only and self.command=='POST' and self.path=='/devices'
            and origins==[self._service().meta_owner.origin]
            and self.headers.get_all('Sec-Fetch-Site',[])==['same-origin']
            and self.headers.get_all('Sec-Fetch-Mode',[])==['cors']
            and self.headers.get_all('Sec-Fetch-Dest',[])==['empty'])
        valid_origin=valid_origin or console_delivery
        # Public document navigation grants no owner token or authority.
        console_navigation = (self.command == 'GET' and self.path in ('/devices','/coding')
            and self.headers.get_all('Sec-Fetch-Mode', []) == ['navigate']
            and self.headers.get_all('Sec-Fetch-Dest', []) == ['document'])
        # A clicked link can reach the modular UI's Basic challenge. This is
        # only the static entry document; session and API requests get no exemption.
        question_navigation = (
            self._bounded_profile is None and not mobile_only
            and getattr(getattr(self.runtime_service, 'question', None), 'modular', None) is not None
            and self.server.server_address[0] == self.client_address[0] == '127.0.0.1'
            and hosts == [f'127.0.0.1:{port}'] and not origins
            and self.command == 'GET' and self.path in {'/', '/console', '/login'}
            and self.requestline.split()[1] == self.path
            and self.headers.get_all('Sec-Fetch-Site', []) == ['cross-site']
            and self.headers.get_all('Sec-Fetch-Mode', []) == ['navigate']
            and self.headers.get_all('Sec-Fetch-Dest', []) == ['document']
            and self.headers.get_all('Sec-Fetch-User', []) == ['?1']
        )
        if len(hosts) != 1 or hosts[0].lower() not in allowed_hosts:
            return self._native_denied('READ_HOST', error='local_origin_required')
        if not valid_origin or (mobile_only and self.command=='POST' and self.path=='/devices' and not console_delivery):
            return self._native_denied('READ_ORIGIN', error='local_origin_required')
        if self.headers.get('Sec-Fetch-Site') == 'cross-site' and not (
                console_navigation or console_delivery or question_navigation):
            return self._native_denied('READ_FETCH_SITE', error='local_origin_required')
        return True

    def _native_denied(self, predicate, *, error='LOCAL_OPERATOR_REQUIRED'):
        body = {'ok': False, 'error': error}
        if getattr(self, 'path', None) in (NATIVE_SESSION_PATH, NATIVE_READINESS_PATH):
            body['diagnostic'] = predicate if predicate in NATIVE_READBACK_DENIALS else 'READ_OBSERVATION'
            body['automatic_retry'] = False
        elif error == 'LOCAL_OPERATOR_REQUIRED':
            body['automatic_retry'] = False
        self._write_json(HTTPStatus.FORBIDDEN, body)
        return False

    def _check_native_coding_auth(self, method):
        service = self._service()
        try:
            if not service.mobile_only or service.native_access is None:
                return self._native_denied('READ_ACCESS_UNBOUND')
            if service._mobile_console_uid != service.meta_owner.uid:
                return self._native_denied('READ_OPERATOR_UID')
            if not self._check_console_cookie() or not self._check_token():return False
            if self.headers.get_all('Sec-Fetch-Site',[]) not in ([], ['same-origin']):
                return self._native_denied('READ_FETCH_SITE')
            origins = self.headers.get_all('Origin',[])
            if origins not in ([], [service.meta_owner.origin]):
                return self._native_denied('READ_ORIGIN')
            if any(self.headers.get_all(name,[]) for name in ('Transfer-Encoding','Forwarded','X-Forwarded-For',
                    'X-Forwarded-Host','X-Forwarded-Proto','Expect')):
                return self._native_denied('READ_PROXY_HEADERS')
            if method == 'POST':
                lengths = self.headers.get_all('Content-Length',[])
                if (origins != [service.meta_owner.origin] or self.headers.get_all('Content-Type',[]) != ['application/json']
                        or len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdecimal()
                        or not 0 < int(lengths[0]) <= MAX_REQUEST_BYTES):
                    return self._native_denied('READ_BODY')
            elif self.headers.get_all('Content-Length',[]) not in ([], ['0']):
                return self._native_denied('READ_BODY')
            with failure_boundary('NATIVE_OPERATOR_QUALIFICATION_FAILED'):
                service.meta_owner._require_qualified_operator()
            return True
        except (ValueError, RepairBoundaryError):
            return self._native_denied('READ_OPERATOR_QUALIFICATION')

    def _require_console_cookie(self, expected):
        from http.cookies import SimpleCookie
        values = self.headers.get_all('Cookie', [])
        if len(values) != 1 or values[0].count('__Host-aioa-console=') != 1:
            raise ValueError('LOCAL_OPERATOR_REQUIRED')
        cookie = SimpleCookie()
        cookie.load(values[0])
        supplied = cookie['__Host-aioa-console'].value
        if not expected or not hmac.compare_digest(supplied, expected):
            raise ValueError('LOCAL_OPERATOR_REQUIRED')

    def _check_console_cookie(self):
        try:
            with failure_boundary('HTTP_CALLBACK_FAILED'):
                self._require_console_cookie(self._service()._mobile_console_cookie)
                return True
        except (ValueError, RepairBoundaryError):
            return self._native_denied('READ_COOKIE')

    def _check_token(self):
        values = self.headers.get_all('X-AIOA-Session-Token', [])
        if len(values) != 1 or not hmac.compare_digest(values[0].encode('utf-8'), self._service().csrf_token.encode('ascii')):
            return self._native_denied('READ_CSRF', error='session_token_required')
        return True

    def _write_cpl_error(self, error):
        conflicts = {'AUTHORIZATION_ALREADY_CONSUMED', 'CPL_WORKER_BUSY', 'PLAN_EXPIRED', 'RUN_TERMINAL'}
        status = HTTPStatus.CONFLICT if error.code in conflicts else HTTPStatus.BAD_REQUEST
        if error.code in {'RUN_NOT_FOUND', 'PLAN_NOT_AVAILABLE'}:
            status = HTTPStatus.NOT_FOUND
        self._write_json(status, {'ok': False, 'error': error.code})

    def log_message(self, format: str, *args: object) -> None:
        # Request bodies and candidate answers are never logged.
        return

    def _read_json_body(self) -> dict | None:
        def write_json(status, payload):
            native = self._service().mobile_only and self.path.startswith('/api/agent/coding/')
            return self._write_json(HTTPStatus.FORBIDDEN if native else status, payload)
        if self.headers.get('Transfer-Encoding') or len(self.headers.get_all('Content-Length', [])) != 1:
            write_json(HTTPStatus.BAD_REQUEST, {'ok': False, 'error': 'invalid_body_framing'})
            return None
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            write_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "error": "invalid_content_length"},
            )
            return None
        if length <= 0 or length > MAX_REQUEST_BYTES:
            write_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {"ok": False, "error": "request_size_out_of_bounds"},
            )
            return None
        self.connection.settimeout(5)
        try:
            raw_body = self.rfile.read(length)
        except (TimeoutError, OSError):
            write_json(HTTPStatus.REQUEST_TIMEOUT, {'ok': False, 'error': 'request_body_timeout'})
            return None
        if len(raw_body) != length:
            write_json(HTTPStatus.BAD_REQUEST, {'ok': False, 'error': 'incomplete_request_body'})
            return None
        try:
            payload = json.loads(raw_body.decode("utf-8"), object_pairs_hook=_unique_object,
                                 parse_constant=lambda _value: (_ for _ in ()).throw(ValueError()))
        except (UnicodeDecodeError, ValueError, RecursionError):
            write_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "error": "invalid_json_body"},
            )
            return None
        if not isinstance(payload, dict):
            write_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "error": "request_body_must_be_an_object"},
            )
            return None
        return payload

    def _write_json(self, status: HTTPStatus, payload: object, *, challenge=None, cookie=None,
                    attachment=False) -> None:
        if self._bounded_profile is None and urlparse(self.path).path.startswith("/api/memory-patch") and (
            not isinstance(payload, dict)
            or set(payload) != {"ok", "module", "operation", "result", "error"}
        ):
            # Shared Core admission/framing failures also use the closed native
            # envelope. No raw Core exception or request echo crosses this route.
            from runtime.memory_patch.errors import ErrorCode, MemoryPatchError
            from runtime.memory_patch.views import error_response

            code = (
                ErrorCode.ADMISSION_DENIED
                if status == HTTPStatus.FORBIDDEN
                else ErrorCode.INVALID_REQUEST
            )
            _, payload = error_response("invalid", MemoryPatchError(code))
        body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if challenge is not None:
            self.send_header("WWW-Authenticate", challenge)
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        if attachment:
            self.send_header('Content-Disposition', 'attachment; filename="mission-evidence.json"')
        self.end_headers()
        if self._bounded_profile is None or self.command != "HEAD":
            self.wfile.write(body)


@contextmanager
def _operator_socket_address(path):
    """Use a pinned directory FD for filesystem paths beyond Linux sun_path."""
    if len(os.fsencode(path)) < 108:
        yield str(path)
        return
    directory = os.open(path.parent, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(directory)
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('NATIVE_OPERATOR_SOCKET_DENIED')
        yield f'/proc/self/fd/{directory}/{path.name}'
    finally:
        os.close(directory)


def make_mobile_operator_server(owner, *, service=None):
    """Private OS-peer authenticated transport of this same Core instance."""
    import socket
    import socketserver
    import stat
    import struct

    from runtime.core_admission import AdmissionError
    from runtime.mobile_gateway import wire
    owner.operator_principal()
    if service is not None and (not service.mobile_only or service.meta_owner is not owner
            or service.mobile_gateway is not owner.mobile):raise AdmissionError()
    path=owner.root/'operator.sock'
    if path.exists() or path.is_symlink():
        info=path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=owner.uid:raise AdmissionError()
        path.unlink()  # Only our stale socket, after the exclusive runtime lease.
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            self.request.settimeout(10)
            try:
                with failure_boundary('HTTP_CALLBACK_FAILED', preserve=(wire.MobileError,)):
                    _,uid,_=struct.unpack('3i',self.request.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                    if uid!=owner.uid:raise AdmissionError()
                    raw=self.rfile.readline(wire.BODY_LIMIT+1)
                    if not raw.endswith(b'\n'):raise wire.MobileError(400)
                    value=wire.strict_json(raw)
                    if value=={'op':'console'} and service is not None:
                        owner.operator_principal()
                        owner.public_settings()  # Requires current source and qualified TLS.
                        with service.lock:
                            import time
                            if owner.foundation is not None and owner.foundation.spec.selected_coding:
                                owner.foundation.lifecycle.stop_selected_console_work()
                            service.csrf_token=secrets.token_urlsafe(32)
                            service._mobile_console_uid=None
                            service._mobile_console_cookie=None
                            delivery=secrets.token_urlsafe(32)
                            service._mobile_console_delivery=(delivery,time.monotonic()+30,uid)
                            data={'delivery':delivery,'url':owner.origin+'/devices'}
                    elif value.get('op')=='operator_renew' and service is not None:
                        def invalidate():
                            with service.lock:
                                service._mobile_console_uid=None
                                service._mobile_console_cookie=None
                                service._mobile_console_delivery=None
                                service.csrf_token=secrets.token_urlsafe(32)
                        data=owner.operator_request(uid,value,invalidate_console=invalidate)
                    else:data=owner.operator_request(uid,value)
                    result={'ok':True,'data':data}
                    if len(wire.canonical(result))>wire.RESPONSE_LIMIT:raise wire.MobileError(413)
            except wire.MobileError as error:result={'ok':False,'error':error.code,'automatic_retry':False}
            except (ValueError, RepairBoundaryError):result={'ok':False,'error':'NATIVE_OPERATOR_DENIED_OR_UNKNOWN','automatic_retry':False}
            self.wfile.write(wire.canonical(result)+b'\n')
    class Server(socketserver.ThreadingUnixStreamServer):daemon_threads=True
    with _operator_socket_address(path) as address:
        server = Server(address, Handler)
    os.chmod(path, 0o600)
    return server


def mobile_operator_client(root,value):
    import socket
    import stat
    import struct

    from runtime.mobile_gateway import wire
    root=Path(root).absolute();path=root/'operator.sock';info=path.lstat()
    if (root.resolve()!=root or root.stat().st_uid!=os.getuid() or root.stat().st_mode&0o077
            or not stat.S_ISSOCK(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077):
        raise ValueError('NATIVE_OPERATOR_SOCKET_DENIED')
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as peer:
        op=value.get('op') if type(value) is dict else None
        if op in ('worker_model_prepare','worker_model_approve'):
            peer.settimeout(60)
        else:
            peer.settimeout(140 if op=='operator_renew' else 30 if op=='tool_read' else 10)
        with _operator_socket_address(path) as address:
            peer.connect(address)
        _,uid,_=struct.unpack('3i',peer.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        if uid!=os.getuid():raise ValueError('NATIVE_OPERATOR_PEER_DENIED')
        peer.sendall(wire.canonical(value)+b'\n')
        with peer.makefile('rb') as stream:raw=stream.readline(wire.RESPONSE_LIMIT+1)
        if not raw.endswith(b'\n'):raise ValueError('UNKNOWN_NO_AUTOMATIC_RETRY')
        return wire.strict_json(raw,limit=wire.RESPONSE_LIMIT)


def make_server(
    host: str = HOST,
    port: int = PORT,
    service: WebRuntimeService | None = None,
    *,tls_certificate=None,tls_key=None,reserved_server=None,bounded_profile=None,
) -> ThreadingHTTPServer:
    """Create the single local AOIA-Core server."""

    if bounded_profile is None:
        bounded_profile = getattr(service, "bounded_profile", None)
    if bounded_profile is not None:
        if type(service) is not WebRuntimeService:
            raise ValueError("BOUNDED_COMPOSITION_REQUIRED")
        service._require_bounded(bounded_profile)
        if host != BOUNDED_LOOPBACK:
            raise ValueError("BOUNDED_LOOPBACK_REQUIRED")
        if any(setting is not None for setting in (tls_certificate, tls_key, reserved_server)):
            raise ValueError("BOUNDED_BINDING_DENIED")
    if host not in LOOPBACK_HOSTS:
        raise ValueError("AOIA-Core web UI may bind only to a loopback interface")
    if getattr(service, 'question', None) is not None and (host != '127.0.0.1' or (
            not service.mobile_only and any(setting is not None for setting in
                                           (tls_certificate, tls_key, reserved_server)))):
        raise ValueError('QUESTION_LOOPBACK_REQUIRED')
    handler = partial(AOIAWebHandler, service=service, bounded_profile=bounded_profile)
    if reserved_server is not None:
        if (type(reserved_server) is not ThreadingHTTPServer or not getattr(service,'mobile_only',False)
                or reserved_server.server_address[0] not in LOOPBACK_HOSTS
                or port and reserved_server.server_address[1]!=port):raise ValueError('NATIVE_LISTENER_BINDING_REQUIRED')
        server=reserved_server;server.RequestHandlerClass=handler
    else:server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    if getattr(service,'mobile_only',False):
        import ssl
        import stat
        try:
            for path,private in ((tls_certificate,False),(tls_key,True)):
                path=Path(path);info=path.lstat()
                if (not stat.S_ISREG(info.st_mode) or path.resolve()!=path.absolute() or info.st_uid!=os.getuid()
                        or info.st_nlink!=1 or info.st_size>65536 or info.st_mode&(0o077 if private else 0o022)):
                    raise ValueError('MOBILE_PRIVATE_TLS_FILES_REQUIRED')
            context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version=context.maximum_version=ssl.TLSVersion.TLSv1_3
            context.load_cert_chain(tls_certificate,tls_key)
            server.socket=context.wrap_socket(server.socket,server_side=True,do_handshake_on_connect=False)
        except BaseException:server.server_close();raise
        service.meta_owner._native_listener_observation={'address':server.server_address[0],'port':server.server_address[1],'tls':'TLSv1.3'}
    elif tls_certificate is not None or tls_key is not None:
        server.server_close();raise ValueError('MOBILE_NATIVE_TLS_BINDING_REQUIRED')
    return server


def _launch_mobile_console(data, runtime_dir):
    """Private stdin/anonymous-pipe Chrome bootstrap; no credential in HTML."""
    from runtime.mobile_gateway.chrome_console import launch
    return launch(data,runtime_dir)


def _open_mobile_console(data):
    runtime_dir=Path('/run/user')/str(os.getuid())
    import subprocess
    check=subprocess.run(['/usr/bin/findmnt','--noheadings','--output','FSTYPE','--target',str(runtime_dir)],
        capture_output=True,text=True,timeout=5,check=True)
    if check.stdout.strip()!='tmpfs':raise ValueError('PRIVATE_RAM_RUNTIME_REQUIRED')
    _launch_mobile_console(data,runtime_dir)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the local AIOA spArkHAT web interface (formerly AOIA-Core).")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--modular-question', choices=('TEST', 'READY', 'FREE', 'LIVE'),
                      help='Private Direct Chat with explicit synthetic TEST or account-backed OpenRouter LIVE')
    parser.add_argument('--private-lab-provider', metavar='DIRECTORY',
                        help='Restrict Modular FREE to one networkless Browser Lab turn with a verified provider root')
    parser.add_argument('--private-lab-continuous', action='store_true',
                        help='One paid private chat turn with a fresh networkless Chromium Lab session')
    parser.add_argument('--private-lab-report', nargs=4, metavar=('RECORD', 'SHA256', 'SOURCE', 'CAPSULE'),
                        help='Restrict private chat to one paid synthesis of a host-pinned networkless Lab record')
    parser.add_argument('--modular-web-agent', action='store_true',
                        help='Enable scoped public HTTPS reads in the private Modular LIVE profile')
    parser.add_argument('--modular-read-host', action='store_true',
                        help='Use the private owner-admitted Modular LIVE READ host')
    parser.add_argument('--owner-public-read', action='store_true',
                        help='Restrict the private READ host to individually reviewed broker-fed documents')
    parser.add_argument('--spark-p1-site-sha256', metavar='SHA256',
                        help='Expose the owner-reviewed Spark P1 trial in the isolated 40920 preview')
    parser.add_argument('--modular-host-github-app', action='store_true',
                        help='Use the existing host GitHub App for owner-enrolled repository reads')
    mode.add_argument('--cpl-fixture', action='store_true', help='Explicit local synthetic HTTP transport; no model API')
    mode.add_argument('--cpl-live-policy', help='Operator-authored price/budget policy JSON; still requires per-plan approval')
    mode.add_argument('--meta-offline', action='store_true', help='One existing UI, isolated Meta fixture, zero spend')
    mode.add_argument('--unified-offline', action='store_true', help='One app: Core-gated local recipes, MCP and signed mobile fixture; no paid calls')
    mode.add_argument('--bounded-core-offline', metavar='PROFILE', help=(
        'Start aioa-core-bounded-v1 with a pinned JSON manifest and fresh private --state-dir. '
        'Loopback GET fixtures only. See /api/bounded/status.'))
    mode.add_argument('--mobile-native',action='store_true',help='System-authenticated private mobile status only; no model, task execution or fixture')
    mode.add_argument('--mobile-operator',choices=('settings','enroll','status','pairing-status','revoke','console','desktop','auth-status','renew','budget-review','budget-approve','chat-review','chat-approve','chat-session-start','chat-session-status','chat-session-stop'),help='Private native operator socket; code stays local')
    mode.add_argument('--meta-live-one-shot', action='store_true', help='Inspect the explicit one-shot LIVE gate; never implies owner GO')
    parser.add_argument('--functional-question', action='store_true',
                        help='Private owner-only question profile with scoped HAT and exact CPL')
    parser.add_argument('--agent-read-policy', help='Host-owned JSON enrollment of exact public READ inputs')
    parser.add_argument('--alpha-test-policy', help='Host-owned JSON enrollment for the loopback Alpha TEST profile')
    parser.add_argument('--agent-openrouter-free', action='store_true',
                        help='Explicit private READ profile with a zero-price exact OpenRouter route')
    parser.add_argument('--openrouter-catalog', action='store_true',
                        help='Allow a private Question TEST operator to refresh read-only OpenRouter metadata')
    parser.add_argument('--private-chat-readiness', action='store_true',
                        help='Show private chat readiness with all execution routes held (TEST only)')
    parser.add_argument('--owner-model-control', action='store_true',
                        help='Allow a private owner to bind an enrolled catalog model to a local CPL fixture')
    parser.add_argument('--state-dir', help='Private state directory for the explicit Meta offline profile')
    parser.add_argument('--coding-workspace', help='Owner-selected private sibling directory for Modular Coding saves')
    parser.add_argument('--mobile-origin')
    parser.add_argument('--mobile-chat',action='store_true',help='Explicit advisory Meta chat with separate exact local financial approval')
    parser.add_argument('--mobile-chat-direct',action='store_true',help='Owner preference: Send runs paid text chat without per-message approval or a local money cap; existing native login still applies')
    parser.add_argument('--mobile-existing-profile',action='store_true',help='Require initialized Native history and preserve its exact file through admission')
    parser.add_argument('--chat-request-id',help='Public exact chat request ID for local financial review')
    parser.add_argument('--budget-usd',default='148',help='Proposed total local allocation; configuration never approves paid calls')
    parser.add_argument('--observed-credit-usd',help='Fresh credit value personally read by the operator in the Meta dashboard; never inferred from model output')
    parser.add_argument('--native-host-composition',help='Explicit private closed Native host data')
    parser.add_argument('--native-managed-python', type=Path, help='Private task enrollment for the Native OpenRouter profile')
    parser.add_argument('--mobile-tls-certificate')
    parser.add_argument('--mobile-tls-key')
    parser.add_argument('--device-spki',help='Exact public phone SPKI for native enrollment/revocation')
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", default=PORT, type=int)
    return parser


def _launch_bounded(args, argv):
    allowed = {"--bounded-core-offline", "--state-dir", "--host", "--port"}
    options = [value.partition("=")[0] for value in argv if value.startswith("-")]
    if not allowed.issuperset(options) or len(options) != len(set(options)):
        raise SystemExit("BOUNDED_OPTION_DENIED")
    if args.host != BOUNDED_LOOPBACK:
        raise SystemExit("BOUNDED_LOOPBACK_REQUIRED")
    if not 0 <= args.port <= 65535:
        raise SystemExit("BOUNDED_PORT_DENIED")
    try:
        profile = BoundedCoreProfile.load(args.bounded_core_offline)
        with bounded_state(args.state_dir):
            owner = BoundedInspection(profile)
            try:
                service = WebRuntimeService(
                    runtime=owner.runtime, meta_owner=owner, bounded_profile=profile,
                )
                with make_server(args.host, args.port, service, bounded_profile=profile) as server:
                    host, port = server.server_address
                    print(json.dumps({"status": "BOUNDED_CORE_READY", **owner.source_view(),
                                      "host": host, "port": port}), flush=True)
                    server.serve_forever()
            finally:
                owner.close()
    except KeyboardInterrupt:
        return
    except OSError:
        raise SystemExit("BOUNDED_LISTENER_FAILED") from None
    except ValueError as error:
        raise SystemExit(str(error)) from None


def _launch_question(args, argv):
    from critical_loop.policy import load_cost_policy
    from runtime.mission.question import QuestionMission
    from runtime.mission.read_agent import load_read_workspace

    flags = {'--functional-question', '--cpl-fixture', '--cpl-live-policy', '--agent-read-policy',
             '--agent-openrouter-free', '--alpha-test-policy', '--openrouter-catalog',
             '--private-chat-readiness', '--owner-model-control', '--state-dir', '--host', '--port'}
    if (args.host != '127.0.0.1' or not args.state_dir
            or sum(map(bool, (args.cpl_live_policy, args.cpl_fixture, args.agent_openrouter_free))) != 1
            or any(arg.split('=', 1)[0] not in flags for arg in argv if arg.startswith('--'))):
        raise SystemExit('QUESTION_NEEDS_PRIVATE_STATE_AND_EXACT_CPL_MODE')
    os.umask(0o077)
    policy = load_cost_policy(args.cpl_live_policy) if args.cpl_live_policy else None
    workspace = load_read_workspace(args.agent_read_policy) if args.agent_read_policy else None
    question = QuestionMission(Path(args.state_dir), cost_policy=policy, fixture=args.cpl_fixture,
                               read_workspace=workspace, free_openrouter=args.agent_openrouter_free,
                               alpha_policy=args.alpha_test_policy, openrouter_catalog=args.openrouter_catalog,
                               private_chat_readiness=args.private_chat_readiness,
                               owner_model_control=args.owner_model_control)
    try:
        with make_server(args.host, args.port, WebRuntimeService(question=question)) as server:
            host, port = server.server_address
            print(f'AIOA private question ({question.loop.scope}) at http://{host}:{port}', flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        question.close()


def _serve_protected_question(governor):
    """The qualified supervisor's existing Governor selects the private Question graph."""
    from runtime.host_authority_platform import open_protected_endpoint
    from runtime.host_authority_platform.supervisor import _CoreHostBinding
    from runtime.mission.question import QuestionMission

    endpoint = open_protected_endpoint('core')
    try:
        binding = _CoreHostBinding(endpoint, governor)
        web = endpoint._launch['question']
        if type(web['port']) is not int or not 1 <= web['port'] <= 65535:
            raise ExactCallError('DIRECT_CHAT_PROTECTED_LISTENER_REQUIRED')
        question = QuestionMission(Path(web['state_root']), protected_direct=binding)
        try:
            # The listener presents proposals. Only the inherited peer opens the handoff.
            with make_server('127.0.0.1', web['port'], WebRuntimeService(question=question)) as server:
                import threading

                def serve_handoff():
                    try:
                        binding._serve_once()
                    except (OSError, ValueError, ExactCallError):
                        endpoint.close()

                worker = threading.Thread(target=serve_handoff, name='protected-direct-chat', daemon=True)
                worker.start()
                server.serve_forever()
        finally:
            question.close()
    finally:
        endpoint.close()


@contextmanager
def _modular_question(args):
    from runtime.browser_agent.public_navigation import PublicNavigationBroker
    from runtime.mission.question import QuestionMission, modular_read_question

    root = Path(args.state_dir)
    continuous = getattr(args, 'private_lab_continuous', False)
    if (getattr(args, 'private_lab_report', None) is not None or continuous) and args.modular_read_host:
        raise ExactCallError('LAB_COMPOSITION_DENIED')
    if args.modular_read_host:
        with modular_read_question(root, spark_p1_site_sha256=args.spark_p1_site_sha256,
                                   owner_public_read=getattr(args, 'owner_public_read', False)) as question:
            yield question
        return
    question = QuestionMission(root, modular=args.modular_question,
                               private_lab_provider=args.private_lab_provider,
                               private_lab_report=getattr(args, 'private_lab_report', None),
                               private_lab_continuous=continuous,
                               modular_web_agent=args.modular_web_agent,
                               modular_host_github_app=args.modular_host_github_app,
                               modular_coding_workspace=args.coding_workspace,
                               modular_browser_broker=PublicNavigationBroker() if args.modular_web_agent else None,
                               spark_p1_site_sha256=args.spark_p1_site_sha256)
    try:
        yield question
    finally:
        question.close()


def main() -> None:
    argv = sys.argv[1:]
    args = _parser().parse_args(argv)
    if args.native_managed_python and (not args.mobile_native or not args.native_host_composition
            or args.mobile_chat or args.modular_question or args.coding_workspace):
        raise SystemExit('NATIVE_MANAGED_PYTHON_PROFILE_REQUIRED')
    paid_lab = args.private_lab_report is not None or args.private_lab_continuous
    if paid_lab and (args.modular_question != 'LIVE' or args.modular_web_agent
            or args.private_lab_provider is not None or args.modular_read_host
            or (args.private_lab_continuous and args.private_lab_report is not None)):
        raise SystemExit('LAB_COMPOSITION_DENIED')
    if args.private_lab_provider is not None and (args.modular_question != 'FREE' or not args.private_lab_provider):
        raise SystemExit('LAB_COMPOSITION_DENIED')
    if args.owner_public_read and (not args.modular_read_host or args.spark_p1_site_sha256 is not None):
        raise SystemExit('OWNER_READ_PROFILE_DENIED')
    if args.modular_web_agent and args.modular_question != 'LIVE':
        raise SystemExit('MOD_AGENT_LIVE_REQUIRED')
    if args.modular_read_host and (args.modular_question != 'LIVE' or not args.modular_web_agent):
        raise SystemExit('READ_PROFILE_DENIED')
    if args.modular_host_github_app and not args.modular_web_agent:
        raise SystemExit('MOD_AGENT_LIVE_REQUIRED')
    if args.coding_workspace and not args.modular_web_agent:
        raise SystemExit('CODING_PRIVATE_DESTINATION_REQUIRED')
    if args.spark_p1_site_sha256 is not None and (not args.modular_web_agent or args.port != 40920):
        raise SystemExit('P1_QUALIFICATION_PROFILE_REQUIRED')
    if args.modular_question:
        supplied = {arg.split('=', 1)[0] for arg in argv if arg.startswith('--')}
        flags = {'--modular-question', '--modular-web-agent', '--host', '--port', '--state-dir'}
        if args.private_lab_provider is not None:
            flags.add('--private-lab-provider')
        if args.private_lab_report is not None:
            flags.add('--private-lab-report')
        if args.private_lab_continuous:
            flags.add('--private-lab-continuous')
        if args.modular_read_host:
            flags.update({'--modular-read-host', '--spark-p1-site-sha256', '--owner-public-read'})
            if args.spark_p1_site_sha256 is not None and not {'--host', '--port'} <= supplied:
                raise SystemExit('P1_QUALIFICATION_PROFILE_REQUIRED')
        else:
            flags.update({'--coding-workspace', '--modular-host-github-app', '--spark-p1-site-sha256'})
        if args.host != '127.0.0.1' or not args.state_dir or not supplied <= flags:
            raise SystemExit('MOD_PRIVATE_LOOPBACK_REQUIRED')
        os.umask(0o077)
        try:
            with _modular_question(args) as question, make_server(
                    args.host, args.port, WebRuntimeService(question=question)) as server:
                if args.modular_read_host or args.private_lab_provider is not None or paid_lab:
                    server.daemon_threads = False
                try:
                    print(f'MOD-01 {args.modular_question} http://127.0.0.1:{server.server_port}/', flush=True)
                    server.serve_forever()
                finally:
                    if args.modular_read_host or args.private_lab_provider is not None or paid_lab:
                        question.stop_read_requests()
        except KeyboardInterrupt:
            pass
        except ExactCallError as error:
            raise SystemExit(error.code) from None
        return
    if args.owner_model_control and (not (args.functional_question and args.cpl_fixture and args.openrouter_catalog)
            or args.agent_read_policy is not None or args.alpha_test_policy is not None or args.private_chat_readiness):
        raise SystemExit('OWNER_MODEL_CONTROL_TEST_REQUIRED')
    if args.private_chat_readiness and (not (args.functional_question and args.cpl_fixture)
            or args.agent_read_policy is not None or args.alpha_test_policy is not None or args.openrouter_catalog):
        raise SystemExit('PRIVATE_CHAT_READINESS_TEST_REQUIRED')
    if args.openrouter_catalog and not (args.functional_question and args.cpl_fixture):
        raise SystemExit('OPENROUTER_CATALOG_PRIVATE_TEST_REQUIRED')
    if (args.agent_read_policy or args.agent_openrouter_free or args.alpha_test_policy) and not args.functional_question:
        raise SystemExit('READ_POLICY_REQUIRES_FUNCTIONAL_PROFILE')
    if args.functional_question:
        try:
            _launch_question(args, argv)
        except ExactCallError as error:
            raise SystemExit(error.code) from None
        return
    if args.bounded_core_offline is not None:
        _launch_bounded(args, argv)
        return
    if args.native_host_composition and not args.mobile_native:raise SystemExit('NATIVE_HOST_COMPOSITION_REQUIRES_NATIVE')
    if args.mobile_chat_direct and args.mobile_operator not in ('desktop','chat-session-start'):
        raise SystemExit('DIRECT_CHAT_REQUIRES_NATIVE_OWNER_CHANNEL')
    if args.mobile_operator:
        if not args.state_dir:raise SystemExit('NATIVE_STATE_REQUIRED')
        if args.mobile_operator in ('budget-review','budget-approve'):
            from runtime.mobile_gateway.operator_chat import financial_budget_review
            financial_budget_review(args.state_dir,args.budget_usd,approve=args.mobile_operator=='budget-approve',observed_credit_usd=args.observed_credit_usd);return
        if args.mobile_operator=='desktop':
            from runtime.mobile_gateway.desktop import open_desktop
            try:
                with failure_boundary('HTTP_CALLBACK_FAILED'):
                    open_desktop(args)
            except (ValueError, RepairBoundaryError) as error:
                error = boundary_cause(error)
                code=error.args[0] if error.args else 'DESKTOP_OPEN_FAILED'
                raise SystemExit(code if type(code) is str and code.isupper() else 'DESKTOP_OPEN_FAILED_CHECK_PRIVATE_LOG') from None
            print('AIOA_MISSION_CONTROL_OPENED',flush=True);return
        if args.mobile_operator in ('auth-status','renew'):
            status=mobile_operator_client(args.state_dir,{'op':'operator_auth_status'})
            if args.mobile_operator=='renew':
                if status.get('ok') is not True:raise SystemExit('AUTH_STATUS_REQUIRED')
                data=status['data']
                status=mobile_operator_client(args.state_dir,{'op':'operator_renew','request_id':secrets.token_hex(16),
                    **{k:data[k] for k in ('source_sha','capsule_digest','core_instance_id','admission_revision')}})
            print(json.dumps(status),flush=True);return
        if args.mobile_operator in ('chat-review','chat-approve'):
            from runtime.mobile_gateway.operator_chat import financial_review
            financial_review(args.state_dir,args.chat_request_id,approve=args.mobile_operator=='chat-approve')
            return
        if args.mobile_operator.startswith('chat-session-'):
            if args.mobile_operator=='chat-session-start':
                if not args.mobile_chat_direct:raise SystemExit('EXPLICIT_DIRECT_CHAT_PREFERENCE_REQUIRED')
                from runtime.mobile_gateway.desktop import prepare_chat_session
                print(json.dumps(prepare_chat_session(args.state_dir)),flush=True)
            else:
                print(json.dumps(mobile_operator_client(args.state_dir,{'op':args.mobile_operator.replace('-','_')})),flush=True)
            return
        value={'op':args.mobile_operator}
        if args.mobile_operator=='pairing-status':value={'op':'pairing_list'}
        if args.mobile_operator in ('enroll','revoke'):value['device_spki']=args.device_spki
        if args.mobile_operator=='enroll':value['request_id']=secrets.token_hex(16)
        try:
            with failure_boundary('HTTP_CALLBACK_FAILED'):
                result=mobile_operator_client(args.state_dir,value)
        except (ValueError, RepairBoundaryError):result={'ok':False,'error':'UNKNOWN_NO_AUTOMATIC_RETRY','automatic_retry':False}
        if args.mobile_operator=='console':
            if not result.get('ok'):raise SystemExit('LOCAL_OPERATOR_REQUIRED')
            try:
                with failure_boundary('HTTP_CALLBACK_FAILED'):
                    _open_mobile_console(result['data'])
            except (ValueError, RepairBoundaryError):raise SystemExit('CONSOLE_OPEN_FAILED_NO_AUTOMATIC_RETRY') from None
            print('AIOA_DEVICE_CONSOLE_OPENED',flush=True)
            return
        if args.mobile_operator == 'pairing-status' and result['ok'] is True:
            devices = result['data']['devices']
            revoked = sum(device['revoked'] for device in devices)
            result = {'ok': True, 'data': {
                'approved_devices': len(devices) - revoked, 'revoked_devices': revoked,
                'active_sessions': sum(device['active_sessions'] for device in devices),
            }}
        print(json.dumps(result,ensure_ascii=False),flush=True)
        return
    if args.mobile_native:
        import threading

        from runtime.meta_hackathon.runtime_adapter import NativeMobileComposition
        if not all((args.state_dir,args.mobile_origin,args.mobile_tls_certificate,args.mobile_tls_key)):
            raise SystemExit('NATIVE_STATE_OR_TLS_CONFIG_REQUIRED')
        owner=server=control=question=None;http_started=control_started=False
        try:
            if args.host not in LOOPBACK_HOSTS:raise ValueError('NATIVE_LOOPBACK_REQUIRED')
            # Reserve the exact listener before PolicyKit/Core admission. An
            # occupied port cannot change an existing journal or policy epoch.
            server=ThreadingHTTPServer((args.host,args.port),AOIAWebHandler)
            from runtime.meta_hackathon.native_authority import (
                NativeHostCompositionConfig,
            )
            host_spec=NativeHostCompositionConfig.load(args.native_host_composition) if args.native_host_composition else None
            enrollment = None
            if args.native_managed_python:
                from runtime.mission.rapid_coding import ManagedPythonEnrollment
                from urllib.parse import urlsplit

                if args.host != '127.0.0.1' or urlsplit(args.mobile_origin).port != args.port:
                    raise ValueError('NATIVE_OPENROUTER_ORIGIN_PORT_MISMATCH')
                enrollment = ManagedPythonEnrollment.load(args.native_managed_python)
            owner=NativeMobileComposition(args.state_dir,origin=args.mobile_origin,chat=args.mobile_chat,
                                          existing_profile=args.mobile_existing_profile, host_composition=host_spec,
                                          openrouter_coding=enrollment is not None, managed_python=enrollment)
            if enrollment is not None:
                from runtime.browser_agent.public_navigation import PublicNavigationBroker
                from runtime.mission.question import QuestionMission

                question = QuestionMission(owner.root, modular='LIVE', modular_web_agent=True,
                                           modular_host_github_app=True, live_coding=enrollment,
                                           modular_native_host=owner, modular_browser_broker=PublicNavigationBroker())
                service = WebRuntimeService(question=question)
            else:
                service=WebRuntimeService(runtime=owner.runtime,meta_missions=owner.missions,meta_owner=owner,mobile_gateway=owner.mobile,
                    native_access=owner.foundation.access if host_spec is not None else None)
            server=make_server(args.host,args.port,service,tls_certificate=Path(args.mobile_tls_certificate),tls_key=Path(args.mobile_tls_key),reserved_server=server)
            worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start();http_started=True
            owner.qualify_tls(server.server_address[1])
            control=make_mobile_operator_server(owner,service=service)
            threading.Thread(target=control.serve_forever,daemon=True).start()
            control_started=True
            ready = {'status':'NATIVE_MOBILE_HOST_READY','profile':owner.profile,
                     'source_sha':owner.source[0],'capsule_digest':owner.source[1]}
            if enrollment is not None:
                ready['composition'] = host_spec.digest
                ready['enrollment'] = enrollment.digest
                try:
                    enrollment.require_graph(owner)
                except ExactCallError as error:
                    ready['coding_gate'] = error.code
                else:
                    ready['coding_gate'] = 'NATIVE_CAPACITY_REVIEW_REQUIRED'
            print(json.dumps(ready),flush=True)
            threading.Event().wait()
        except KeyboardInterrupt:pass
        finally:
            if control is not None:
                if control_started:control.shutdown()
                control.server_close()
            if server is not None:
                if http_started:server.shutdown()
                server.server_close()
            try:
                if question is not None:
                    question.close()
            finally:
                if owner is not None:
                    owner.close()
        return
    if args.meta_live_one_shot:
        from runtime.providers.meta_model_api import MetaModelProvider
        print(json.dumps({'mode': 'META_LIVE_ONE_SHOT', **MetaModelProvider().diagnostics(),
            'required': ['trusted Core spend binding', 'exact model/cost/count owner GO',
                         'key type and billing confirmation'], 'api_calls': 0}))
        return
    from critical_loop.policy import load_cost_policy
    policy = load_cost_policy(args.cpl_live_policy) if args.cpl_live_policy else None
    if args.meta_offline or args.unified_offline:
        if args.unified_offline and args.host not in LOOPBACK_HOSTS:
            raise ValueError('UNIFIED_LOOPBACK_ONLY')
        from runtime.meta_hackathon.runtime_adapter import OfflineMetaComposition
        root = Path(args.state_dir) if args.state_dir else Path.home()/('.local/state/aioa-unified-offline-v2' if args.unified_offline else '.local/state/aioa-meta-offline-v1')
        owner = OfflineMetaComposition(root)
        if args.unified_offline:owner.enable_unified()
        service = WebRuntimeService(runtime=owner.runtime, meta_missions=owner.missions, meta_owner=owner,
                                    mobile_gateway=owner.mobile if args.unified_offline else None)
    else:
        service = WebRuntimeService(cpl_fixture=args.cpl_fixture, cpl_cost_policy=policy)
    server = make_server(args.host, args.port, service)
    address, bound_port = server.server_address[:2]
    print(f"AIOA spArkHAT web UI running on http://{address}:{bound_port}",flush=True)
    print("One local runtime | dated evidence review | human authority retained")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        service.close()


if __name__ == "__main__":
    main()
