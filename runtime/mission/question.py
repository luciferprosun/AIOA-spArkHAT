"""Private question admission for the existing Core, Memory HAT and CPL."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import time
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from threading import RLock

from critical_loop.policy import CostPolicy, DIRECT_CHAT_CONTRACT, INPUT_BOUND_POLICY, Limits, money
from critical_loop.review import canonical_sha256
from critical_loop.service import CriticalPromptLoopService, SEQUENCE
from evidence_review import bundled_scenario
from providers.config import FREE_READ_MODEL, FREE_READ_UPSTREAM, ProviderManager, _read_api_file, read_openrouter_api_key
from providers.exact import ExactCallError
from providers.nebius import DEFAULT_NEBIUS_BASE_URL, NebiusProvider
from providers.openrouter_catalog import (CATALOG_PATH, PAID_QUESTION_MODEL, PAID_QUESTION_UPSTREAM, REFRESH_PATH)
from providers.openai_compatible import OpenAICompatibleProvider
from tools.memory_hats import DEFAULT_HATS, MemoryHatStore

from runtime.core_admission import AdmissionError, Capability, CoreAdmission, LocalOwnerAssignment, OwnerScope
from runtime.mission.direct_chat import DirectChatTurn, DirectExchange, MAX_PRIOR_EXCHANGES, select_model

QUESTION_MODEL = 'google/gemma-3-27b-it'
QUESTION_LIMITS = Limits(draft_tokens=512, critic_tokens=512, revision_tokens=512,
                         input_tokens=16384, request_timeout_seconds=20, run_deadline_seconds=110)
QUESTION_RUN_PATH = re.compile(r'/api/cpl/runs/(cpl-[a-f0-9]{32})(/trace)?')
QUESTION_KNOWLEDGE_PATH = '/api/review/scenario'
ALPHA_MISSIONS_PATH = '/api/alpha/missions'
_ALPHA_ROUTE = re.compile(ALPHA_MISSIONS_PATH +
                          r'/(cpl-[a-f0-9]{32})(?:/(start|stop|events|artifacts|artifacts/read-evidence))?')
_CAPABILITIES = frozenset({Capability.READ, Capability.PROPOSE, Capability.OWNER_APPROVAL})
_QUESTION_SCOPE = OwnerScope('local', 'operator', 'question', 'assistant')
_SESSION_SECONDS = 1800
_OPERATOR_TOKEN = 'AIOA_QUESTION_TOKEN'


def _question_operator_token(root):
    if (not root.is_absolute() or not root.is_dir() or root.resolve() != root
            or root.is_relative_to(Path(__file__).resolve().parents[2])):
        raise ExactCallError('PRIVATE_QUESTION_STATE_REQUIRED')
    info = root.stat()
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ExactCallError('PRIVATE_QUESTION_STATE_REQUIRED')
    token = _read_api_file(root / 'operator.env', frozenset({_OPERATOR_TOKEN})).get(_OPERATOR_TOKEN, '')
    if not re.fullmatch(r'[0-9a-f]{64}', token):
        raise ExactCallError('PRIVATE_QUESTION_OPERATOR_REQUIRED')
    return token


@contextmanager
def modular_read_question(state_root, *, spark_p1_site_sha256=None, owner_public_read=False, owner_search=None):
    """Own the private local READ composition for webapp or an in-process runner."""
    from providers.openrouter_catalog import EXACT_MODEL_DENIED, MODEL_ID
    from runtime.browser_agent.public_navigation import PublicNavigationBroker
    from runtime.memory_patch.errors import MemoryPatchError
    from runtime.memory_patch.persistence.ports import LocalCoreRecordFactory, TransactionRunner
    from runtime.meta_hackathon.runtime_adapter import _desktop_operator_uid
    from runtime.mission.governor import CoreDualGovernor, GovernorPolicy, Limits as GovernorLimits
    from runtime.mission.intent import CoreIntentJournal
    from runtime.mission.warrant import CoreWarrantLedger
    from runtime.red_hat.native_stop_gate import NativeStopCasGate, StopGateUnavailable, bind_transaction_runner
    from runtime.secret_redaction import contains_sensitive_material

    if owner_search is not None:
        from runtime.mission.owner_public_search import OfflineSearch, OwnerSearchProfile
        from runtime.mission.owner_search_live import LiveSearch, QuestionIntake
        from runtime.mission.owner_private_search import PrivateIntake
        from runtime.mission.owner_session_search import SessionIntake
        host_types = (LiveSearch, QuestionIntake, PrivateIntake, SessionIntake)
        if (type(owner_search) not in (OfflineSearch, *host_types) or owner_public_read
                or spark_p1_site_sha256 is not None):
            raise ExactCallError('OWNER_SEARCH_PROFILE_DENIED')
        owner_search.validate()
        if type(owner_search) in host_types and owner_search.root != Path(state_root):
            raise ExactCallError('OWNER_SEARCH_LIVE_DENIED')
        if type(owner_search) is LiveSearch and (owner_search.question is not None or owner_search.used.is_set()):
            raise ExactCallError('OWNER_SEARCH_LIVE_DENIED')
    if type(owner_public_read) is not bool or owner_public_read and spark_p1_site_sha256 is not None:
        raise ExactCallError('OWNER_READ_PROFILE_DENIED')
    root = Path(state_root)
    _question_operator_token(root)
    risk_keys = ('TASK_RISK_UNITS', 'PROVIDER_RISK_UNITS', 'GLOBAL_RISK_UNITS')
    keys = frozenset(('MODEL_ID', *risk_keys))
    enrollment = _read_api_file(root / 'read-host.env', keys, reject_duplicates=True)
    model = enrollment.get('MODEL_ID', '')
    if (set(enrollment) != keys or len(model) > 180 or not MODEL_ID.fullmatch(model)
            or model.startswith('~') or model.lower() in EXACT_MODEL_DENIED
            or contains_sensitive_material(model)
            or any(not re.fullmatch(r'[1-9][0-9]{0,18}', enrollment[key]) for key in risk_keys)
            or os.environ.get('AIOA_AGENT_LOOP') != '1'):
        raise ExactCallError('READ_HOST_ENROLLMENT_REQUIRED')
    scope = _QUESTION_SCOPE
    try:
        # READ journal reservations carry risk. Model and Brave ceilings stay in AgentUsage.
        policy = GovernorPolicy(scope, 'question-read', *(GovernorLimits(0, int(enrollment[key]))
                                                          for key in risk_keys))
    except MemoryPatchError:
        raise ExactCallError('READ_HOST_ENROLLMENT_REQUIRED') from None
    try:
        uid, authentication = _desktop_operator_uid()
        admitted = uid == os.getuid() == os.geteuid() and authentication['uid'] == uid
        if not admitted:
            raise AdmissionError()
    except AdmissionError:
        raise ExactCallError('READ_OWNER_ADMISSION_REQUIRED') from None

    # COMMIT is the journal's internal purpose. MANAGE is used for the authenticated epoch takeover.
    capabilities = {Capability.READ, Capability.PROPOSE, Capability.OWNER_APPROVAL,
                    Capability.COMMIT, Capability.MANAGE}
    with ExitStack() as resources:
        try:
            gate = NativeStopCasGate(str(root))
            resources.callback(gate.close)
            with ExitStack() as unbound:
                core = CoreAdmission(LocalOwnerAssignment(scope, capabilities, {'research'}, {model},
                                                           operator_approved=admitted))
                unbound.callback(core.close)
                runner = TransactionRunner(core, LocalCoreRecordFactory(root / 'modular-read.sqlite3', core))
                resources.callback(runner.close)
                bind_transaction_runner(runner, gate)
                governor = CoreDualGovernor(core, runner, policy)
                journal = CoreIntentJournal(CoreWarrantLedger(core, runner, scope), governor)
                broker = owner_search.broker if owner_search is not None else PublicNavigationBroker()
                question = QuestionMission(root, modular='LIVE', modular_web_agent=True,
                                           modular_browser_broker=broker, modular_read_journal=journal,
                                           modular_read_only=True, spark_p1_site_sha256=spark_p1_site_sha256)
                resources.callback(question.close)
                unbound.pop_all()  # QuestionMission now owns Core close.
            host = question.modular.read_host
            host.current()
            if broker._source != (host.source['head'], host.source['seal']):
                raise ExactCallError('READ_SOURCE_CHANGED')
            if owner_search is not None and type(owner_search) in (LiveSearch, QuestionIntake, PrivateIntake):
                from runtime.mission.owner_session_ledger import require_legacy_available
                require_legacy_available(root)
            # The ModularChat state writer is already held. Preserve a stopped governor.
            with gate.hold():
                if governor.inspect(core.local_operator(Capability.READ))['kill']:
                    raise ExactCallError('READ_EPOCH_CHANGED')
                question._read_epoch = governor.start_epoch(core.local_operator(Capability.MANAGE))
            if owner_public_read:
                from runtime.mission.owner_public_read import OwnerReadProfile
                question.owner_public_read = OwnerReadProfile(question)
            elif owner_search is not None:
                question.owner_public_read = OwnerSearchProfile(question, owner_search)
        except (MemoryPatchError, OSError, StopGateUnavailable):
            raise ExactCallError('READ_HOST_START_HELD') from None
        yield question


def _exact_manager(root, *, free_openrouter):
    setting = 'OPENROUTER_API_KEY' if free_openrouter else 'NEBIUS_API_KEY'
    review = 'AIOA_OPENROUTER_ZERO_COST_SCOPE'
    allowed = frozenset({setting, review}) if free_openrouter else frozenset({setting})
    configuration = _read_api_file(root / 'provider.env', allowed, reject_duplicates=free_openrouter)
    if free_openrouter and configuration.get(review) != 'VERIFIED':
        raise ExactCallError('FREE_WORKSPACE_BILLING_REVIEW_REQUIRED')
    key = configuration.get(setting, '')
    if not key:
        raise ExactCallError('PROVIDER_UNCONFIGURED')
    if len(key) > 4096 or any(not 32 < ord(char) < 127 for char in key):
        raise ExactCallError('INVALID_PROVIDER_CREDENTIAL')
    if free_openrouter:
        resolved = read_openrouter_api_key()
        if not hmac.compare_digest(resolved, key):
            raise ExactCallError('OPENROUTER_OWNER_CREDENTIAL_MISMATCH')
        key = resolved
        adapter = OpenAICompatibleProvider(provider='openrouter', api_key=key, model=FREE_READ_MODEL,
                                           base_url='https://openrouter.ai/api/v1')
    else:
        adapter = NebiusProvider(key, model=QUESTION_MODEL, base_url=DEFAULT_NEBIUS_BASE_URL)
    return ProviderManager(root, exact_adapter=adapter)


@dataclass
class _Session:
    expires: float
    identity_sha256: str
    run_ids: list[str] = field(default_factory=list)
    direct_run_ids: set[str] = field(default_factory=set)
    owner_model_plan_id: str | None = None


class QuestionMission:
    """Bind the owner and browser session to each private advisory run."""

    def __init__(self, state_root: Path, *, cost_policy=None, fixture=False, read_workspace=None,
                 free_openrouter=False, alpha_policy=None, coding_factory=None, live_coding=None, live_read=None,
                 chromium_fixture=False, openrouter_catalog=False, private_chat_readiness=False,
                 owner_model_control=False, protected_direct=None, modular=None, modular_web_agent=False,
                 modular_coding_workspace=None, modular_git_factory=None, modular_host_github_app=False,
                 modular_native_host=None, modular_browser_broker=None, spark_p1_site_sha256=None,
                 modular_read_journal=None, modular_read_only=False, private_lab_provider=None,
                 private_lab_report=None, private_lab_continuous=False):
        from main import create_runtime

        read_host = None
        self._read_epoch = None
        self.owner_public_read = None
        if modular_read_only and modular_read_journal is None:
            raise ExactCallError('READ_PROFILE_DENIED')
        if modular_read_journal is not None:
            from runtime.mission.modular_read import ReadHost
            if (modular != 'LIVE' or not modular_web_agent or modular_native_host is not None
                    or live_coding is not None or modular_git_factory is not None or modular_host_github_app
                    or modular_coding_workspace is not None or protected_direct is not None
                    or spark_p1_site_sha256 is not None and not modular_read_only):
                raise ExactCallError('READ_PROFILE_DENIED')
            read_host = ReadHost(modular_read_journal)
            if read_host.ledger.scope != _QUESTION_SCOPE:
                raise ExactCallError('READ_PROFILE_DENIED')
        if modular_native_host is not None:
            from runtime.meta_hackathon.runtime_adapter import NativeMobileComposition

            if (type(modular_native_host) is not NativeMobileComposition or not modular_native_host.openrouter_coding
                    or modular_native_host.openrouter_handoff is not None or modular != 'LIVE'
                    or not modular_web_agent or live_coding is None or modular_git_factory is not None
                    or modular_coding_workspace is not None
                    or (modular_native_host.foundation is not None
                        and modular_native_host.managed_python is not live_coding)):
                raise ExactCallError('CODING_NATIVE_COMPOSITION_REQUIRED')
        self.modular_native_host = modular_native_host
        if modular_host_github_app and (modular != 'LIVE' or not modular_web_agent):
            raise ExactCallError('MOD_AGENT_LIVE_REQUIRED')
        if protected_direct is not None:
            from runtime.host_authority_platform.supervisor import _CoreHostBinding

            if (type(protected_direct) is not _CoreHostBinding or fixture or free_openrouter or read_workspace is not None
                    or cost_policy is not None or any(value is not None for value in (
                        alpha_policy, coding_factory, live_coding, live_read)) or chromium_fixture
                    or openrouter_catalog or private_chat_readiness or owner_model_control):
                raise ExactCallError('DIRECT_CHAT_PROTECTED_COMPOSITION_REQUIRED')
            protected_direct.endpoint._require_current(protected_direct.endpoint._launch['expires_ns'])
            protected_direct._check_store()
        self._direct_host = protected_direct
        root = Path(state_root)
        token = _question_operator_token(root)
        self._authorization = b'Basic ' + base64.b64encode(b'operator:' + token.encode('ascii'))
        self._browser_sessions = {}
        self.modular = None
        # Host-only composition. The provider root is read-only and never supplied by a chat client.
        if type(private_lab_continuous) is not bool or (private_lab_continuous and private_lab_report is not None):
            raise ExactCallError('LAB_COMPOSITION_DENIED')
        priced_lab = private_lab_report is not None or private_lab_continuous
        self._private_lab = private_lab_provider is not None or priced_lab
        self._paid_lab = None
        self._lab_sample = None
        if priced_lab:
            from runtime.mission.modular_commander import LabObservation, PrivateLabTurn

            if (modular != 'LIVE' or private_lab_provider is not None or modular_web_agent or modular_read_only
                    or modular_host_github_app
                    or any(v is not None for v in (modular_native_host, modular_read_journal, modular_browser_broker,
                                                  modular_coding_workspace, spark_p1_site_sha256, live_coding))):
                raise ExactCallError('LAB_COMPOSITION_DENIED')
            if private_lab_continuous:
                # One host challenge per private session. A saved report cannot open this mode.
                self._lab_sample = 'Spark ' + secrets.token_hex(4).upper()
            else:
                self._paid_lab = LabObservation.from_host(private_lab_report)
        if private_lab_provider is not None:
            provider_root = Path(private_lab_provider)
            if (modular != 'FREE' or modular_native_host is not None or not provider_root.is_absolute()
                    or provider_root.resolve() != provider_root or not provider_root.is_dir()
                    or provider_root.is_relative_to(Path(__file__).resolve().parents[2])
                    or provider_root.stat().st_uid != os.getuid()
                    or stat.S_IMODE(provider_root.stat().st_mode) != 0o700):
                raise ExactCallError('LAB_COMPOSITION_DENIED')
        if modular_coding_workspace is not None and (modular != 'LIVE' or not modular_web_agent):
            raise ExactCallError('CODING_PRIVATE_DESTINATION_REQUIRED')
        if modular_git_factory is not None and (
                not callable(modular_git_factory) or modular_coding_workspace is None):
            raise ExactCallError('CODING_LOCAL_GIT_ENROLLMENT_INVALID')
        if modular_web_agent and modular != 'LIVE':
            raise ExactCallError('MOD_AGENT_LIVE_REQUIRED')
        if modular_browser_broker is not None and not modular_web_agent:
            raise ExactCallError('MOD_AGENT_LIVE_REQUIRED')
        if spark_p1_site_sha256 is not None and (not modular_web_agent or modular_native_host is not None
                or type(spark_p1_site_sha256) is not str or not re.fullmatch('[a-f0-9]{64}', spark_p1_site_sha256)):
            raise ExactCallError('P1_QUALIFICATION_PROFILE_REQUIRED')
        if modular_read_only and spark_p1_site_sha256 is not None:
            from runtime.browser_agent.public_navigation import PublicNavigationBroker

            if type(modular_browser_broker) is not PublicNavigationBroker:
                raise ExactCallError('BROWSER_DOCUMENT_BROKER_UNBOUND')
            if modular_browser_broker._source != (read_host.source['head'], read_host.source['seal']):
                raise ExactCallError('READ_SOURCE_CHANGED')
        if modular is not None:
            if (modular not in ('TEST', 'READY', 'FREE', 'LIVE') or protected_direct is not None
                    or any((fixture, free_openrouter, chromium_fixture, openrouter_catalog,
                            private_chat_readiness, owner_model_control))
                    or any(value is not None for value in (read_workspace, cost_policy, alpha_policy,
                                                           coding_factory, live_read))):
                raise ExactCallError('MOD_EXCLUSIVE_PROFILE_REQUIRED')
            from runtime.mission.modular_chat import ModularChat, TEST_MODEL
            from runtime.mcp_bridge.github_app_read import GitHubAppReadProvider
            from runtime.mcp_bridge.github_remote import owner_github_app_root
            from providers.modular_nosana import ModularNosana
            from providers.modular_openrouter import ModularOpenRouter

            if live_coding is not None:
                from runtime.mission.rapid_coding import LivePythonEnrollment, ManagedPythonEnrollment

                managed = modular_native_host is not None and modular_native_host.foundation is not None
                if (type(live_coding) is not (ManagedPythonEnrollment if managed else LivePythonEnrollment)
                        or modular != 'LIVE' or not modular_web_agent):
                    raise ExactCallError('CODING_LIVE_ENROLLMENT_REQUIRED')

            state = root / 'modular-chat'
            state.mkdir(mode=0o700, exist_ok=True)
            if (state.resolve() != state or state.stat().st_uid != os.getuid()
                    or stat.S_IMODE(state.stat().st_mode) != 0o700):
                raise ExactCallError('PRIVATE_QUESTION_STATE_REQUIRED')
            self._lock, self._sessions, self._closed = RLock(), {}, False
            self.alpha = self.agent = None
            self.private_chat_readiness = False
            self.scope = _QUESTION_SCOPE if modular_native_host is None else modular_native_host.ledger.scope
            manager = (_exact_manager(provider_root if self._private_lab else root, free_openrouter=True)
                       if modular == 'FREE' else None)
            capabilities = {Capability.READ, Capability.PROPOSE, Capability.OWNER_APPROVAL}
            self._modular_effect_approval = modular_coding_workspace is not None or live_coding is not None
            models = ({'openrouter/' + PrivateLabTurn.PAID_MODEL} if priced_lab
                      else {TEST_MODEL, 'openrouter/' + FREE_READ_MODEL})
            if modular_coding_workspace is not None or live_coding is not None:
                capabilities.update({Capability.OWNER_APPROVAL, Capability.COMMIT})
            if modular_git_factory is not None:
                capabilities.update({Capability.MANAGE, Capability.VALIDATE})
            if live_coding is not None:
                from runtime.mission.job_contracts import MODEL as JOURNAL_ADVISORY_MODEL

                capabilities.update({Capability.MANAGE, Capability.VALIDATE})
                models.add(JOURNAL_ADVISORY_MODEL)
            self.core = read_host.core if read_host else modular_native_host.core if modular_native_host is not None else CoreAdmission(LocalOwnerAssignment(
                self.scope, frozenset(capabilities), frozenset({'research'}), frozenset(models),
                operator_approved=True))
            managed = modular_native_host is not None and modular_native_host.foundation is not None
            disk = enrolled = None
            try:
                github_root = owner_github_app_root() if modular_host_github_app else root / 'github-app'
                self.modular = ModularChat(state, manager=manager, allow_test=modular == 'TEST',
                                           live=ModularOpenRouter() if modular == 'LIVE' else None,
                                           operator_secret=token, web_agent=modular_web_agent,
                                           coding=True if managed else None,
                                           nosana=ModularNosana(state)
                                           if modular == 'LIVE' and not (managed or modular_read_only or self._private_lab) else None,
                                           github_app=GitHubAppReadProvider(github_root, mode='LIVE')
                                           if modular_web_agent and not modular_read_only else None,
                                           browser_broker=modular_browser_broker,
                                           spark_p1_site_sha256=spark_p1_site_sha256, read_only=modular_read_only)
                self.modular.read_host = read_host
                self.modular.private_lab = self._private_lab
                if priced_lab:
                    self.modular.paid_lab = True
                    self.modular.lab_sample = self._lab_sample
                    self.modular.lab_observation = self._paid_lab
                self.runtime = (create_runtime(inspection_only=True, borrowed_admission=self.core)
                                if modular_native_host is None else modular_native_host.runtime)
                if modular_coding_workspace is not None or live_coding is not None:
                    from runtime.mission.modular_coding_effects import CodingEffects, PrivateCodingWorkspace

                    if not self.modular.coding:
                        raise ExactCallError('CODING_PROFILE_REQUIRED')
                    if modular_coding_workspace is not None:
                        disk = PrivateCodingWorkspace(Path(modular_coding_workspace), root)
                    if live_coding is not None and not managed:
                        enrolled = live_coding.compose(self.core, self.scope, state)

                    def check_effect():
                        if self._closed or self.runtime.safeguards.kill_switch:
                            raise ExactCallError('QUESTION_STOPPED')
                        if modular_native_host is not None:
                            modular_native_host._require_qualified_operator()
                            if managed:
                                modular_native_host.foundation.lifecycle.require_execution()

                    def check_enrollment():
                        if managed:
                            effects = self.modular.coding_effects
                            if effects.enrolled is None:
                                effects.enrolled = live_coding.compose(modular_native_host)
                            live_coding.check_workspace(effects.enrolled, host=modular_native_host)
                        else:
                            live_coding.check_workspace(enrolled, core=self.core, scope=self.scope, state=state)

                    self.modular.coding_effects = CodingEffects(
                        self.core, self.scope, state, disk=disk, enrolled=enrolled, guard=check_effect,
                        check_enrollment=None if live_coding is None else check_enrollment,
                        managed_host=modular_native_host if managed else None,
                        ledger=None if modular_native_host is None else modular_native_host.ledger,
                    )
                    if modular_native_host is not None:
                        from runtime.mission.openrouter_handoff import OpenRouterHandoff

                        handoff = OpenRouterHandoff(modular_native_host, self.modular, enrolled)
                        if managed:
                            from runtime.mission.openrouter_cpl import OpenRouterCodingCPL

                            self.modular.coding_effects.formal_cpl = OpenRouterCodingCPL(
                                modular_native_host, self.modular, state / 'coding-cpl')
                        self.modular.openrouter_handoff = modular_native_host.openrouter_handoff = handoff
                if modular_git_factory is not None:
                    from runtime.mission.modular_local_git import ModularLocalGit

                    binding, task_id = modular_git_factory(self.core, self.scope, state / 'local-git')
                    self.modular.local_git = ModularLocalGit(self.core, self.scope, state, binding, task_id)
            except BaseException:
                if disk is not None:
                    disk.close()
                if enrolled is not None:
                    enrolled.close()
                if self.modular is not None:
                    self.modular.close()
                if modular_native_host is None and hasattr(self, 'runtime'):
                    self.runtime.close()
                if modular_native_host is None:
                    self.core.close()
                raise
            return
        if type(fixture) is not bool or type(free_openrouter) is not bool:
            raise ExactCallError('QUESTION_MODE_INVALID')
        if type(private_chat_readiness) is not bool or (private_chat_readiness and (
                not fixture or read_workspace is not None or openrouter_catalog)):
            raise ExactCallError('PRIVATE_CHAT_READINESS_TEST_REQUIRED')
        self.private_chat_readiness = private_chat_readiness
        if type(owner_model_control) is not bool or (owner_model_control and (
                not fixture or not openrouter_catalog or read_workspace is not None or private_chat_readiness)):
            raise ExactCallError('OWNER_MODEL_CONTROL_TEST_REQUIRED')
        self.owner_model_control = owner_model_control or protected_direct is not None
        if type(openrouter_catalog) is not bool or (openrouter_catalog and (
                not fixture or free_openrouter or read_workspace is not None or cost_policy is not None)):
            raise ExactCallError('OPENROUTER_CATALOG_PRIVATE_TEST_REQUIRED')
        self.openrouter_catalog_enabled = openrouter_catalog or protected_direct is not None
        if type(chromium_fixture) is not bool or (chromium_fixture and (
                not fixture or read_workspace is None or alpha_policy is not None or coding_factory is not None
                or live_coding is not None or live_read is not None or free_openrouter or cost_policy is not None)):
            raise ExactCallError('CHROMIUM_TEST_COMPOSITION_REQUIRED')
        if alpha_policy is not None and (not fixture or read_workspace is None):
            raise ExactCallError('ALPHA_TEST_READ_COMPOSITION_REQUIRED')
        if coding_factory is not None and (not fixture or read_workspace is None or alpha_policy is not None
                                           or not callable(coding_factory)):
            raise ExactCallError('CODING_TEST_READ_COMPOSITION_REQUIRED')
        if live_coding is not None:
            from runtime.mission.rapid_coding import LivePythonEnrollment

            if (type(live_coding) is not LivePythonEnrollment or fixture or not free_openrouter
                    or read_workspace is None or alpha_policy is not None or coding_factory is not None
                    or live_read is not None):
                raise ExactCallError('CODING_LIVE_ENROLLMENT_REQUIRED')
            live_coding.budget.require_current()
        if live_read is not None:
            from runtime.mission.read_agent import LiveReadEnrollment, _Workspace

            if (type(live_read) is not LiveReadEnrollment or fixture or not free_openrouter
                    or read_workspace is None or alpha_policy is not None or coding_factory is not None):
                raise ExactCallError('LIVE_READ_ENROLLMENT_REQUIRED')
            live_read.budget.require_current()
        if free_openrouter:
            if fixture or cost_policy is not None or read_workspace is None:
                raise ExactCallError('FREE_READ_PROFILE_REQUIRED')
            quote = {'currency': 'USD', 'quoted_utc': datetime.now(timezone.utc).isoformat(),
                     'input_usd_per_million': '0', 'output_usd_per_million': '0',
                     'input_bound_policy': INPUT_BOUND_POLICY}
            cost_policy = CostPolicy(True, '0', json.dumps({FREE_READ_MODEL: quote}), zero_price_only=True)
        elif not fixture and protected_direct is None and (type(cost_policy) is not CostPolicy or not cost_policy.live_enabled
                              or cost_policy.zero_price_only or money(cost_policy.session_budget_usd) <= 0):
            raise ExactCallError('LIVE_POLICY_REQUIRED')
        if fixture is True and cost_policy is not None:
            raise ExactCallError('TEST_LIVE_POLICY_CONFLICT')
        state = root / ('question-test' if fixture else 'question-live')
        state.mkdir(mode=0o700, exist_ok=True)
        if state.resolve() != state or state.stat().st_uid != os.getuid() or state.stat().st_mode & 0o077:
            raise ExactCallError('PRIVATE_QUESTION_STATE_REQUIRED')
        self._sessions: dict[str, _Session] = {}
        self._lock = RLock()
        self._closed = False
        self._owner_catalog_refreshing = False
        self._fixture = None
        self.agent = None
        self.alpha = None
        self._coding = None
        self._live_coding = live_coding
        self._state = state
        self.scope = (OwnerScope('local', 'operator', 'question', 'assistant') if protected_direct is None
                      else protected_direct.scope)
        self.model = ('openrouter/' + PAID_QUESTION_MODEL if protected_direct is not None else
                      'fixture/synthetic' if fixture else
                      'openrouter/' + FREE_READ_MODEL if free_openrouter else 'nebius/' + QUESTION_MODEL)
        capabilities = frozenset({Capability.READ}) if private_chat_readiness else _CAPABILITIES
        advisory_models = {self.model}
        if owner_model_control:
            advisory_models.update('openrouter/' + model for model in (FREE_READ_MODEL, PAID_QUESTION_MODEL))
        if coding_factory is not None or live_coding is not None:
            from runtime.mission.job_contracts import MODEL as JOURNAL_ADVISORY_MODEL

            capabilities |= {Capability.MANAGE, Capability.COMMIT, Capability.VALIDATE}
            # The local sandbox job ledger retains its fixed advisory model identity.
            advisory_models.add(JOURNAL_ADVISORY_MODEL)
        self.core = protected_direct.core if protected_direct is not None else CoreAdmission(LocalOwnerAssignment(
            self.scope, capabilities, frozenset({'research'}), frozenset(advisory_models),
            operator_approved=True,
        ))
        self.runtime = create_runtime(inspection_only=True, borrowed_admission=self.core)
        try:
            budget_options = {}
            if live_coding is not None:
                self._coding = live_coding.compose(self.core, self.scope, state)
                budget_options['live_budget'] = live_coding.budget
            elif live_read is not None:
                live_read.check_workspace(_Workspace.enroll(self.scope, read_workspace, {}))
                budget_options['live_budget'] = live_read.budget
            hats = MemoryHatStore(state, state_dir=state)
            self._hat = hats.load_hat('research')
            if budget_options and self._hat != next(hat for hat in DEFAULT_HATS if hat.name == 'research'):
                raise ExactCallError('LIVE_MISSION_DEFAULT_HAT_REQUIRED')
            if fixture:
                from critical_loop.fixture import LocalCPLFixture
                from runtime.mission.alpha_budget import ALPHA_FIXTURE_REQUEST_LIMIT

                options = {'max_requests': ALPHA_FIXTURE_REQUEST_LIMIT} if alpha_policy is not None else {}
                self._fixture = LocalCPLFixture(**options)
                manager = ProviderManager(state, fixture_base_url=self._fixture.base_url, state_dir=state)
            elif protected_direct is not None:
                manager = ProviderManager(state, direct_catalog=protected_direct.catalog)
            else:
                manager = _exact_manager(root, free_openrouter=free_openrouter)
            self.loop = CriticalPromptLoopService(manager, state / 'critical_loop', cost_policy=cost_policy,
                                                  execution_guard=self._require_running, **budget_options)
            self.runtime._cpl_service = self.loop
            if protected_direct is not None:
                protected_direct._attach(self)
            if alpha_policy is not None:
                from runtime.mission.alpha_sessions import AlphaSessions, load_alpha_policy

                self.alpha = AlphaSessions(self.core, self.core.local_operator(Capability.OWNER_APPROVAL),
                                           load_alpha_policy(alpha_policy), claim_root=state / 'alpha-claims',
                                           owner_reads=read_workspace,
                                           protected_roots=(root, Path(__file__).resolve().parents[2]))
            if read_workspace is not None:
                from runtime.mission.read_agent import CoreReadAgent

                if coding_factory is not None:
                    from runtime.mission.rapid_coding import RapidCodingWorkspace

                    coding = coding_factory(self.core, self.scope, state)
                    if type(coding) is not RapidCodingWorkspace or coding.core is not self.core or coding.scope != self.scope:
                        raise ExactCallError('CODING_EXACT_RUN_REQUIRED')
                    self._coding = coding
                self.agent = CoreReadAgent(
                    core=self.core, scope=self.scope, loop=self.loop, reads=read_workspace,
                    trace_root=state / 'read_missions', limits=QUESTION_LIMITS, model=self.model,
                    hat={'name': self._hat.name, 'role': self._hat.role, 'instructions': self._hat.instructions},
                    guard=self._require_running, coding=self._coding, alpha=self.alpha, live_coding=live_coding,
                    live_read=live_read, chromium_fixture=chromium_fixture,
                )
                self.runtime.bind_read_agent(self.agent)
        except BaseException:
            self.close()
            raise

    def _require_running(self):
        if self._closed or self.runtime.safeguards.kill_switch:
            raise ExactCallError('QUESTION_STOPPED')
        if self.owner_model_control and self._direct_host is None and (self._fixture is None or self.loop.scope != 'TEST'
                                         or self.loop.manager.fixture_base_url != self._fixture.base_url):
            raise ExactCallError('OWNER_MODEL_CONTROL_TEST_REQUIRED')
        if self._fixture is None and self.runtime.safeguards.disable_model:
            raise ExactCallError('EPISTEMIC_DISABLE_MODEL')
        if self._live_coding is not None:
            self._live_coding.check_workspace(self._coding, core=self.core, scope=self.scope, state=self._state)

    def require_alpha_ready(self):
        from runtime.mission.alpha_budget import MAX_GENERATIONS_PER_START

        self.agent.require_ready()
        if (not self.alpha.start_budget_ready() or self._fixture.remaining_requests() < MAX_GENERATIONS_PER_START):
            raise ExactCallError('ALPHA_BUDGET_HELD')

    def authenticates(self, values):
        return len(values) == 1 and hmac.compare_digest(values[0].encode('utf-8'), self._authorization)

    def create_browser_session(self, username, password, origin):
        authorization = 'Basic ' + base64.b64encode(f'{username}:{password}'.encode()).decode('ascii')
        if not self.authenticates([authorization]):
            raise ExactCallError('QUESTION_OPERATOR_REQUIRED')
        with self._lock:
            session = self.create_session()
            cookie = secrets.token_urlsafe(32)
            self._browser_sessions[cookie] = (origin, session['token'])
            return cookie, _SESSION_SECONDS

    def browser_session(self, cookie, origin):
        with self._lock:
            entry = self._browser_sessions.get(cookie)
            if entry is None or entry[0] != origin or self._closed:
                return None
            token = entry[1]
            session = self._sessions.get(token)
            if session is None or session.expires <= time.monotonic():
                return None
            return token

    def revoke_browser_session(self, cookie, origin):
        with self._lock:
            token = self.browser_session(cookie, origin)
            if token is not None:
                del self._browser_sessions[cookie]
                del self._sessions[token]
                self.modular.prune({session.identity_sha256 for session in self._sessions.values()})

    def session_view(self, token):
        result = {'token': token, 'question_profile': True, 'coding_profile': False,
                  'agent_read_profile': self.agent is not None}
        if self.modular is not None:
            result['modular_chat'] = True
        if self.private_chat_readiness:
            result['private_chat_readiness'] = True
        return result

    def create_session(self):
        with self._lock:
            now = time.monotonic()
            self._sessions = {key: session for key, session in self._sessions.items() if session.expires > now}
            self._browser_sessions = {cookie: entry for cookie, entry in self._browser_sessions.items()
                                      if entry[1] in self._sessions}
            if self._closed or len(self._sessions) >= 32:
                raise ExactCallError('QUESTION_SESSION_UNAVAILABLE')
            token = secrets.token_urlsafe(32)
            self._sessions[token] = _Session(now + _SESSION_SECONDS, hashlib.sha256(token.encode()).hexdigest())
            if self.modular is not None:
                self.modular.prune({session.identity_sha256 for session in self._sessions.values()})
            return self.session_view(token)

    def _admit(self, token, capability):
        session = self._sessions.get(token)
        if self._closed or session is None or session.expires <= time.monotonic():
            raise ExactCallError('QUESTION_SESSION_REQUIRED')
        principal = self.core.local_operator(capability)
        self.core.require(principal, capability, scope=self.scope)
        if self.model not in principal.model_binding_ids or self._hat.name not in principal.hat_ids:
            raise ExactCallError('QUESTION_SCOPE_DENIED')
        return session

    def _status(self, session):
        loop = self.loop.status()
        loop.pop('session_reserved_usd', None)
        loop['run_ids'] = [run_id for run_id in session.run_ids if run_id not in session.direct_run_ids]
        if loop['active_run_id'] not in loop['run_ids']:
            loop['active_run_id'] = None
        status = {
            'question_profile': True, 'product_name': 'AIOA spArkHAT',
            'model': self.model, 'available_models': [self.model], 'critical_loop': loop,
            'session_id': 'Private question', 'cwd': 'Isolated Core', 'vault_dir': 'Session-scoped Memory HAT',
            'browser_active': False, 'current_url': None, 'tools': [],
            'openrouter_catalog': self.openrouter_catalog_enabled,
            'previous_commands': [], 'recent_outputs': [], 'open_tabs': [],
            'assistant': {'default_mode': 'agent_read' if self.agent else 'cpl', 'plain_chat': 'DISABLED'},
            'agent_read': None if self.agent is None else {
                'capabilities': self.agent.capabilities() if self._live_coding is None else [],
                'mode': self.loop.scope, 'public': False,
            },
            'coding_test': None if self._coding is None or self._live_coding is not None else {
                'profile': 'PYTHON_TEST', 'capabilities': self.agent.capabilities(coding=True),
                'mode': 'TEST', 'public': False,
            },
        }
        if self._live_coding is not None:
            status['coding_live'] = {
                'profile': 'PYTHON_LIVE', 'capabilities': self.agent.capabilities(coding=True),
                'mode': 'LIVE', 'public': False, 'artifact_evidence_scope': 'TEST',
            }
        if self.private_chat_readiness:
            status['private_chat_readiness'] = self._chat_readiness()
        if self.owner_model_control:
            status['assistant'] = {'default_mode': 'plain', 'plain_chat': 'TEST'}
            status['direct_chat'] = {
                'preferred_model': PAID_QUESTION_MODEL, 'test_scope': 'TEST',
                'live_status': 'HELD', 'live_reason': 'DIRECT_CHAT_HOST_AUTHORITY_REQUIRED',
            }
            status['owner_model_control'] = {
                'scope': 'TEST', 'provider': 'openrouter', 'test_model': FREE_READ_MODEL,
                'test_upstream': FREE_READ_UPSTREAM, 'transport': 'LOCAL_HTTP_FIXTURE',
                'upper_bound_usd': '0', 'live_status': 'HELD',
                'paid_test_model': PAID_QUESTION_MODEL, 'paid_upstream': PAID_QUESTION_UPSTREAM,
                'monthly_budget_proposal_usd': '1',
            }
        if self._direct_host is not None:
            status['assistant']['plain_chat'] = 'PROTECTED_LIVE_PROPOSAL'
            status['direct_chat'].update(protected_proposal=True, test_scope=None)
            status['owner_model_control'].update(scope='LIVE', transport='PROTECTED_PROPOSAL',
                                                 upper_bound_usd=None)
        return status

    def _chat_readiness(self):
        # This read-only profile can observe the current protected binding.
        # Workspace evidence and grants are never inferred from its status.
        try:
            read_openrouter_api_key()
            credential = 'CREDENTIAL_BOUND'
        except ExactCallError:
            credential = 'HELD'
        return {
            'status': 'HELD',
            'model_status': 'MODEL_SELECTED',
            'model': FREE_READ_MODEL,
            'provider': 'openrouter',
            'credential_status': credential,
            'cost_policy_status': 'HELD',
            'owner_review_status': 'HELD',
            'final_dispatch_status': 'HELD',
            'reason': ('OWNER_WORKSPACE_ZERO_COST_EVIDENCE_REQUIRED' if credential == 'CREDENTIAL_BOUND'
                       else 'CREDENTIAL_BINDING_REQUIRED'),
            'dispatch_allowed': False,
            'target_cost_usd': '0.00',
            'verified_upper_bound_usd': None,
            'planned_questions': 1,
            'planned_cpl_calls': len(SEQUENCE),
            'limits': QUESTION_LIMITS.to_dict(),
            'plan_ttl_seconds': self.loop.plan_ttl_seconds,
        }

    @staticmethod
    def _knowledge_references(profile):
        if profile == 'general':
            return None
        if profile != 'german-law':
            raise ExactCallError('OWNER_KNOWLEDGE_PROFILE_INVALID')
        registry = bundled_scenario()
        return {'profile': profile, 'registry': registry['id'], 'as_of_date': registry['as_of_date'],
                'source_sha256': canonical_sha256(registry['evidence']), 'sources': registry['evidence'],
                'use': 'Dated reference material for advisory review. Preserve dates and uncertainty.'}

    def _context_parts(self, knowledge, include_hat=True):
        context = {'scope': 'SESSION_ADVISORY_ONLY'}
        if include_hat:
            hat = {'name': self._hat.name, 'role': self._hat.role, 'instructions': self._hat.instructions}
            context.update(hat=hat, hat_sha256=canonical_sha256(hat))
        if knowledge is not None:
            context['knowledge'] = knowledge
        return context

    def _completed_exchanges(self, session, scope):
        for run_id in reversed(session.run_ids):
            previous = self.loop.get(run_id)
            if previous['execution_status'] != 'COMPLETED' or previous['plan']['scope'] != scope:
                continue
            proof = self.loop.verify(run_id, previous['evidence_chain'])
            if not proof['ok']:
                raise ExactCallError('QUESTION_MEMORY_EVIDENCE_INVALID')
            yield previous

    def _context(self, session, knowledge=None):
        context = self._context_parts(knowledge)
        previous = next(self._completed_exchanges(session, self.loop.scope), None)
        if previous is not None:
            context['previous_exchange'] = {
                'question': previous['plan']['prompt'][:600], 'answer': previous['final_answer'][:900],
                'terminal_hash': previous['evidence_chain']['terminal_hash'],
            }
        return json.dumps(context, ensure_ascii=False, sort_keys=True)

    def _direct_history(self, session, scope):
        from itertools import islice

        def clip(text, size):
            return text.encode('utf-8')[:size].decode('utf-8', errors='ignore').strip()

        exchanges = []
        for previous in islice(self._completed_exchanges(session, scope), MAX_PRIOR_EXCHANGES):
            question = clip(previous['plan']['prompt'].strip(), 600)
            answer = clip(previous['final_answer'], 900)
            exchanges.append(DirectExchange(question, answer, previous['evidence_chain']['terminal_hash']))
        return tuple(reversed(exchanges))

    def _direct_model(self, primary, revision, scope, capability):
        self._require_running()
        if self._owner_catalog_refreshing:
            raise ExactCallError('DIRECT_CHAT_CATALOG_HELD')
        binding = select_model(self.loop.manager.openrouter_catalog(), primary, revision, scope)
        principal = self.core.local_operator(capability)
        self.core.require(principal, capability, scope=self.scope)
        if 'openrouter/' + binding.model not in principal.model_binding_ids:
            raise ExactCallError('DIRECT_CHAT_ROUTE_HELD')
        return binding

    def _plan_direct(self, session, payload):
        if self._direct_host is not None:
            if payload.get('execution_scope') != 'LIVE':
                raise ExactCallError('DIRECT_CHAT_EXPLICIT_LIVE_PROPOSAL_REQUIRED')
            if self.loop.status()['active_run_id'] is not None:
                raise ExactCallError('CPL_WORKER_BUSY')
        session.owner_model_plan_id = None
        if (set(payload) - {'mode', 'prompt', 'model_selection', 'execution_scope', 'memory_hat', 'knowledge_profile'}
                or type(payload.get('memory_hat', True)) is not bool
                or payload.get('execution_scope') not in ('TEST', 'LIVE')):
            raise ExactCallError('DIRECT_CHAT_REQUEST_INVALID')
        prompt = payload.get('prompt')
        if (type(prompt) is not str or not prompt.strip()
                or len(prompt.encode('utf-8', errors='surrogatepass')) > 4096
                or any(0xD800 <= ord(char) <= 0xDFFF for char in prompt)):
            raise ExactCallError('INVALID_QUESTION')
        selection = payload.get('model_selection')
        if (type(selection) is not dict or set(selection) != {'primary', 'catalog_retrieved_at'}
                or type(selection['primary']) is not str or not 1 <= len(selection['primary']) <= 180):
            raise ExactCallError('OWNER_MODEL_SELECTION_INVALID')
        scope = payload['execution_scope']
        binding = self._direct_model(selection['primary'], selection['catalog_retrieved_at'], scope, Capability.PROPOSE)
        knowledge = self._knowledge_references(payload.get('knowledge_profile', 'general'))
        context = self._context_parts(knowledge, include_hat=payload.get('memory_hat', True))
        turn = DirectChatTurn(binding, session.identity_sha256, scope, prompt,
                              json.dumps(context, ensure_ascii=False, sort_keys=True),
                              self._direct_history(session, scope))
        plan = self.loop.plan_direct_chat(turn)
        run_id = plan['run_id']
        session.run_ids.append(run_id)
        session.direct_run_ids.add(run_id)
        if scope == 'TEST' or self._direct_host is not None:
            session.owner_model_plan_id = run_id
        return {'ok': True, 'mode': 'plain', 'status': 'PLANNED' if scope == 'TEST' else 'HELD',
                'direct_chat': plan, 'transcript': None,
                'reason': None if scope == 'TEST' else 'DIRECT_CHAT_HOST_AUTHORITY_REQUIRED'}

    def _protected_direct_session(self, plan):
        turn = DirectChatTurn.from_plan(plan)
        with self._lock:
            self._require_running()
            if self._direct_host is not None and turn.scope == 'LIVE':
                for session in self._sessions.values():
                    if (session.identity_sha256 == turn.session_sha256 and session.expires > time.monotonic()
                            and session.owner_model_plan_id == plan['run_id'] and plan['run_id'] in session.direct_run_ids
                            and turn.history == self._direct_history(session, 'LIVE')):
                        context = json.loads(turn.context)
                        knowledge = context.get('knowledge')
                        current = self._knowledge_references(knowledge['profile']) if knowledge is not None else None
                        if context == self._context_parts(current, include_hat='hat' in context):
                            return session.expires
        raise ExactCallError('DIRECT_CHAT_SESSION_CHANGED')

    def _start_direct(self, session, payload, view):
        plan = view['plan']
        if plan['scope'] != 'TEST':
            from runtime.host_authority_platform.core import require_direct_chat_authority

            require_direct_chat_authority()
        if not self.owner_model_control or session is None or session.owner_model_plan_id != payload['run_id']:
            raise ExactCallError('OWNER_MODEL_PLAN_SUPERSEDED')
        if view['execution_status'] == 'PLANNED':
            self._require_current_direct(session, payload['run_id'], plan)
        return self.loop.start_direct_test(payload['run_id'], payload['plan_hash'], payload['nonce'],
                                           fixture_base_url=self._fixture.base_url, session_deadline=session.expires)

    def _require_current_direct(self, session, run_id, plan):
        try:
            turn = DirectChatTurn.from_plan(plan)
            binding = turn.binding
            context = json.loads(turn.context)
            knowledge = context.get('knowledge')
            current_knowledge = self._knowledge_references(knowledge['profile']) if knowledge is not None else None
            current_context = self._context_parts(current_knowledge, include_hat='hat' in context)
            if (session.identity_sha256 != turn.session_sha256 or context != current_context
                    or turn.history != self._direct_history(session, 'TEST')
                    or binding != self._direct_model(binding.model, binding.catalog_retrieved_at, 'TEST',
                                                     Capability.OWNER_APPROVAL)):
                raise ExactCallError('DIRECT_CHAT_PLAN_CHANGED')
        except ExactCallError:
            session.owner_model_plan_id = None
            self.loop.cancel(run_id)
            raise

    def _owner_model_binding(self, selection, capability):
        self._require_running()
        if type(selection) is not dict or set(selection) != {'primary', 'critics', 'catalog_retrieved_at'}:
            raise ExactCallError('OWNER_MODEL_SELECTION_REQUIRED')
        primary, critics = selection['primary'], selection['critics']
        if (type(primary) is not str or not 1 <= len(primary) <= 180
                or type(critics) is not list or len(critics) != 3
                or any(item is not None and (type(item) is not str or not 1 <= len(item) <= 180)
                       for item in critics)):
            raise ExactCallError('OWNER_MODEL_SELECTION_INVALID')
        models = [primary, *(primary if item is None else item for item in critics)]
        if self._owner_catalog_refreshing:
            raise ExactCallError('OWNER_MODEL_CATALOG_REFRESH_REQUIRED')
        snapshot = self.loop.manager.openrouter_catalog()
        revision = snapshot['retrieved_at']
        if (snapshot['status'] != 'CATALOG_AVAILABLE' or not revision
                or selection['catalog_retrieved_at'] != revision):
            raise ExactCallError('OWNER_MODEL_CATALOG_REFRESH_REQUIRED')
        rows = {model['id']: model for model in snapshot['models']}
        principal = self.core.local_operator(capability)
        self.core.require(principal, capability, scope=self.scope)
        paid_route = snapshot.get('paid_question_route')
        role_upstreams = []
        output = max(QUESTION_LIMITS.draft_tokens, QUESTION_LIMITS.critic_tokens, QUESTION_LIMITS.revision_tokens)
        for model in models:
            row = rows.get(model)
            if row is None or row['kind'] != 'EXACT' or not row['proposal_selectable']:
                raise ExactCallError('OWNER_MODEL_EXACT_ID_REQUIRED')
            if model == PAID_QUESTION_MODEL:
                if (row['price_class'] != 'PAID' or not paid_route or paid_route['status'] != 'TARIFF_OBSERVED'
                        or paid_route['model'] != model or paid_route['upstream'] != PAID_QUESTION_UPSTREAM):
                    raise ExactCallError('OWNER_PAID_ROUTE_HELD')
                if (not timedelta() <= datetime.now(timezone.utc) - datetime.fromisoformat(revision) <= timedelta(days=1)
                        or paid_route['context_length'] < QUESTION_LIMITS.input_tokens + output
                        or paid_route['max_completion_tokens'] < output):
                    raise ExactCallError('OWNER_PAID_QUOTE_OR_LIMITS_HELD')
                upstream = paid_route['upstream']
            else:
                prices = row['pricing_usd']
                if (row['price_class'] != 'FREE' or row['pricing_override_count'] != 0
                        or prices.get('prompt') != '0' or prices.get('completion') != '0'
                        or any(value != '0' for value in prices.values())):
                    raise ExactCallError('OWNER_MODEL_COST_HELD')
                if model != FREE_READ_MODEL:
                    raise ExactCallError('OWNER_MODEL_UPSTREAM_NOT_ENROLLED')
                upstream = FREE_READ_UPSTREAM
            if 'openrouter/' + model not in principal.model_binding_ids:
                raise ExactCallError('OWNER_MODEL_UPSTREAM_NOT_ENROLLED')
            if (type(row['context_length']) is not int or row['context_length'] < QUESTION_LIMITS.input_tokens + output
                    or 'text' not in row['input_modalities'] or 'text' not in row['output_modalities']
                    or 'response_format' not in row['supported_parameters']):
                raise ExactCallError('OWNER_MODEL_LIMITS_HELD')
            role_upstreams.append(upstream)
        binding = {
            'models': models, 'provider': 'openrouter', 'upstream': role_upstreams[0],
            'role_upstreams': role_upstreams,
            'transport': 'LOCAL_HTTP_FIXTURE', 'catalog_retrieved_at': revision,
            'catalog_model_sha256': canonical_sha256(rows[primary]),
            'catalog_roles_sha256': canonical_sha256([rows[model] for model in models]),
            'upper_bound_usd': '0',
        }
        if PAID_QUESTION_MODEL in models:
            paid_slots = (*models, primary)
            limits = QUESTION_LIMITS
            output_limits = (limits.draft_tokens, *([limits.critic_tokens] * 3), limits.revision_tokens)
            prices = paid_route['pricing_usd']
            input_rate = max(Decimal(prices.get(field, '0')) for field in ('prompt', 'input_cache_read', 'input_cache_write'))
            stage_costs = [limits.input_tokens * input_rate + tokens * Decimal(prices['completion'])
                           + Decimal(prices.get('request', '0')) for model, tokens in zip(paid_slots, output_limits)
                           if model == PAID_QUESTION_MODEL]
            binding['paid_review'] = {
                'route': paid_route, 'requests_on_paid_route': len(stage_costs),
                'published_rate_estimate_usd': format(sum(stage_costs), 'f'),
                'verified_live_cost_ceiling_usd': None, 'host_authority': 'HELD',
                'proposed_provider_filter': {'only': [paid_route['upstream']], 'allow_fallbacks': False,
                                             'require_parameters': True},
                'key_budget': snapshot.get('paid_question_key_budget', 'UNVERIFIED'), 'dispatch_allowed': False,
            }
        return binding

    def _plan(self, session, payload):
        if self.owner_model_control and payload.get('mode') == 'plain':
            return self._plan_direct(session, payload)
        if self._direct_host is not None:
            raise ExactCallError('DIRECT_CHAT_PROTECTED_PROFILE_REQUIRED')
        fields = {'prompt', 'mode', 'model_selection'} if self.owner_model_control else {'prompt', 'mode'}
        knowledge = None
        if self.owner_model_control:
            # A new proposal supersedes this session's previous unstarted plan.
            session.owner_model_plan_id = None
            if 'knowledge_profile' in payload:
                fields.add('knowledge_profile')
                knowledge = self._knowledge_references(payload['knowledge_profile'])
        if set(payload) != fields or payload['mode'] != 'cpl':
            raise ExactCallError('QUESTION_ADVISORY_ONLY')
        prompt = payload['prompt']
        if (type(prompt) is not str or prompt.lstrip().startswith('/')
                or not 1 <= len(prompt.encode('utf-8', errors='surrogatepass')) <= 4096
                or any(0xD800 <= ord(char) <= 0xDFFF for char in prompt)):
            raise ExactCallError('INVALID_QUESTION')
        plan_input = {'prompt': prompt, 'limits': QUESTION_LIMITS.to_dict(),
                      'run_budget_usd': self.loop.cost_policy.session_budget_usd,
                      'evidence': self._context(session, knowledge)}
        if self.owner_model_control:
            binding = self._owner_model_binding(payload['model_selection'], Capability.PROPOSE)
            context = json.loads(plan_input['evidence'])
            context['owner_model_test_binding'] = binding
            plan_input.update(models=binding['models'], evidence=json.dumps(context, ensure_ascii=False, sort_keys=True))
        plan = self.loop.plan(plan_input)
        if self.owner_model_control:
            session.owner_model_plan_id = plan['run_id']
        session.run_ids.append(plan['run_id'])
        return {'ok': True, 'mode': 'cpl', 'cpl': plan, 'transcript': None,
                'review_status': 'AWAITING_ONE_USE_APPROVAL'}

    def _start(self, payload, *, session=None):
        if self.owner_model_control:
            view = self.loop.get(payload['run_id'])
            plan = view['plan']
            if plan['contract_version'] == DIRECT_CHAT_CONTRACT:
                return self._start_direct(session, payload, view)
            if session is None or session.owner_model_plan_id != payload['run_id']:
                raise ExactCallError('OWNER_MODEL_PLAN_SUPERSEDED')
            context = json.loads(plan['evidence'])
            knowledge = context.get('knowledge')
            if knowledge is not None and knowledge != self._knowledge_references(knowledge['profile']):
                raise ExactCallError('OWNER_KNOWLEDGE_BINDING_CHANGED')
            binding = context['owner_model_test_binding']
            selection = {'primary': plan['models'][0], 'critics': plan['models'][1:],
                         'catalog_retrieved_at': binding['catalog_retrieved_at']}
            current = self._owner_model_binding(selection, Capability.OWNER_APPROVAL)
            if (binding != current or plan['scope'] != 'TEST' or plan['provider_connection_id'] != current['provider']
                    or plan['limits'] != QUESTION_LIMITS.to_dict() or plan['cost']['upper_bound_usd'] != '0'):
                raise ExactCallError('OWNER_MODEL_PLAN_BINDING_CHANGED')
        if self.loop.scope == 'LIVE':
            # Retained approvals account for the original cost after restart.
            # Do not open a new run over a failed or uncertain provider outcome.
            reserved = Decimal(0)
            for run_id in self.loop.status()['run_ids']:
                run = self.loop.get(run_id)
                if run['approval'] is None:
                    continue
                if run_id != payload['run_id'] and run['execution_status'] != 'COMPLETED':
                    raise ExactCallError('QUESTION_PRIOR_RUN_HELD')
                reserved += money(run['plan']['cost']['upper_bound_usd'])
            current = self.loop.get(payload['run_id'])
            if current['approval'] is None:
                reserved += money(current['plan']['cost']['upper_bound_usd'])
            if reserved > money(self.loop.cost_policy.session_budget_usd):
                raise ExactCallError('SESSION_BUDGET_EXCEEDED')
        return self.loop.start(payload['run_id'], payload['plan_hash'], payload['nonce'],
                               approval_source='LOCAL_HTTP_NONCE')

    def run_offline_browser_lab(self, token, request_id, arguments, choose, *, fixture_runner=None,
                                _turn_cancel=None):
        """Internal owner entry. Neither the chooser nor a runner is supplied over HTTP."""
        with self._lock:
            if (self.modular is None or self._paid_lab is not None
                    or self._private_lab != (_turn_cancel is not None)):
                raise ExactCallError('LAB_COMPOSITION_DENIED')
            effects = self.modular.coding_effects
            if effects is not None and effects.managed_host is not None:
                raise ExactCallError('CODING_NATIVE_PROFILE_ONLY')
            capability = Capability.OWNER_APPROVAL
            session = self._sessions.get(token)
            if self._closed or session is None or session.expires <= time.monotonic():
                raise ExactCallError('QUESTION_SESSION_REQUIRED')
            principal = self.core.local_operator(capability)
            self.core.require(principal, capability, scope=self.scope)

        def guard():
            if self._closed or self.runtime.safeguards.kill_switch:
                raise ExactCallError('QUESTION_STOPPED')
            if self._sessions.get(token) is not session or session.expires <= time.monotonic():
                raise ExactCallError('QUESTION_SESSION_REQUIRED')
            self.core.require(principal, capability, scope=self.scope)

        def protected(text):
            return any(value and value in text for value in (self.modular.operator_secret, token))

        return self.modular.connect._run_browser_lab(
            session.identity_sha256, request_id, arguments, session.expires, protected, guard, choose,
            fixture_runner=fixture_runner, turn_cancel=_turn_cancel)

    def manual_interval(self, token, *, lane, profile_sha256, until_ns, channel):
        """For the protected process manager only. There is deliberately no web route for admission or Resume."""
        from runtime.browser_agent.sparkhat_browser.owner_interval import ProtectedInterval
        from runtime.host_authority_platform.launch_channel import ControlLink

        if type(channel) is not ControlLink:
            raise ExactCallError('OWNER_PROTECTED_LINK')
        try:
            with self._lock:
                session = self._sessions.get(token)
                chat = self.modular
                if (not session or chat is None or chat.read_host is None or self.modular_native_host is not None
                        or len(self._sessions) != 1 or type(until_ns) is not int or until_ns > session.expires * 10**9):
                    raise ExactCallError('OWNER_ISOLATED_SESSION_REQUIRED')
                principal = self.core.local_operator(Capability.OWNER_APPROVAL)
                reader = self.core.local_operator(Capability.READ)
                host = chat.read_host
                host.current()
                epoch = host.journal.governor.inspect(reader)['epoch']

            def guard():
                if (self._closed or self.runtime.safeguards.kill_switch or self.modular is not chat
                        or chat.read_host is not host or self._sessions.get(token) is not session
                        or len(self._sessions) != 1 or session.expires <= time.monotonic()):
                    raise ExactCallError('OWNER_PAUSE_REVOKED')
                self.core.require(principal,Capability.OWNER_APPROVAL,scope=self.scope)
                state = host.journal.governor.inspect(reader)
                if state['kill'] or state['epoch'] != epoch:
                    raise ExactCallError('OWNER_PAUSE_REVOKED')

            guard()
            return ProtectedInterval(gate=chat.connect.interlock,session=session.identity_sha256,
                                     lane=lane,profile=profile_sha256,until=until_ns,channel=channel,guard=guard).run()
        finally:
            channel.close()

    def request(self, token, method, path, payload=None):
        if self.modular is None:
            return self._request(token,method,path,payload)
        # An authorized revocation must be able to interrupt sendall before
        # traffic() takes chat.lock. The normal admission and revoke path
        # below still runs in full. No other request can use this signal.
        profile = self.owner_public_read
        recurring = getattr(profile, 'session_search', False)
        revoke = (path == '/api/mod/read-approval' and profile is not None
                  and payload == {'action': 'revoke', 'profile': profile.name})
        if (method == 'POST' and type(payload) is dict and (
                recurring and (revoke or path == '/api/mod/stop' and payload == {})
                or revoke and getattr(profile, 'live_search', False)
                and profile.name in ('OWNER_PUBLIC_SEARCH_V1', 'OWNER_PRIVATE_SEARCH_V1'))):
            with self._lock:
                session = self._sessions.get(token)
                if self._closed or session is None or session.expires <= time.monotonic():
                    raise ExactCallError('QUESTION_SESSION_REQUIRED')
                principal = self.core.local_operator(Capability.OWNER_APPROVAL)
                self.core.require(principal, Capability.OWNER_APPROVAL, scope=self.scope)
                self.modular.connect.interlock.guard()
                if recurring:
                    if profile.session not in (None, session.identity_sha256):
                        raise ExactCallError('OWNER_READ_SESSION_HELD')
                    profile.intake.interrupt(profile)
                elif session.identity_sha256 == profile.session:
                    profile.ports.interrupt(profile)
        with self.modular.connect.interlock.traffic(method,path):
            return self._request(token,method,path,payload)

    def _request(self, token, method, path, payload=None):
        if self.modular is not None:
            from runtime.mission.modular_chat import CHAT, CODING, CONNECTIONS, MISSION, READS, SPARK_P1, WRITES, READ_APPROVAL

            if not (method == 'GET' and path in READS or method == 'POST' and path in WRITES):
                raise ExactCallError('MOD_ROUTE_DENIED')
            profile = self.owner_public_read
            if profile is not None:
                from runtime.mission.modular_chat import READ, PROGRESS
                if path not in (CHAT, READ, READ_APPROVAL, PROGRESS, '/api/mod/stop'):
                    raise ExactCallError('OWNER_READ_PROFILE_DENIED')
            elif path == CHAT and type(payload) is dict and 'profile' in payload:
                raise ExactCallError('OWNER_READ_PROFILE_DISABLED')
            p1 = self.modular.spark_p1 if self.modular.read_only else None
            p1_request = p1 is not None and path == SPARK_P1
            p1_stop = method == 'POST' and path == SPARK_P1 and payload == {'action': 'stop'}
            capability = Capability.READ if method == 'GET' else Capability.PROPOSE
            if path == READ_APPROVAL:
                if self.modular.read_host is None:
                    raise ExactCallError('READ_HOST_REQUIRED')
                if method == 'POST':
                    capability = Capability.OWNER_APPROVAL
            if method == 'POST' and path == CONNECTIONS:
                capability = (Capability.READ if type(payload) is dict and payload.get('action') == 'read'
                              else Capability.OWNER_APPROVAL)
            if method == 'POST' and path == SPARK_P1 and not p1_stop:
                capability = Capability.OWNER_APPROVAL
            if method == 'POST' and path == CODING and type(payload) is dict:
                capability = {'approve': Capability.OWNER_APPROVAL, 'readback': Capability.READ,
                              'approve_spark_report': Capability.OWNER_APPROVAL,
                              'review_spark_report': Capability.READ,
                              'approve_local_git': Capability.OWNER_APPROVAL, 'read_local_git': Capability.READ,
                              'reconcile_local_git': Capability.OWNER_APPROVAL}.get(
                    payload.get('action') if type(payload.get('action')) is str else None, capability)
            if method == 'POST' and path == MISSION and type(payload) is dict:
                if payload.get('action') == 'approve':
                    capability = Capability.OWNER_APPROVAL
                elif payload.get('action') == 'recover':
                    capability = Capability.READ
            with self._lock:
                session = self._sessions.get(token)
                if self._closed or session is None or session.expires <= time.monotonic():
                    raise ExactCallError('QUESTION_SESSION_REQUIRED')
                if (capability is Capability.OWNER_APPROVAL and path not in (CONNECTIONS, SPARK_P1, READ_APPROVAL)
                        and not self._modular_effect_approval):
                    raise AdmissionError()
                principal = self.core.local_operator(capability)
                self.core.require(principal, capability, scope=self.scope)
            read_host = self.modular.read_host
            if self.modular.read_only and (path == CHAT or p1_request and not p1_stop):
                if read_host is None:
                    raise ExactCallError('READ_HOST_REQUIRED')
                if path == CHAT:
                    model = payload.get('model') if type(payload) is dict else None
                    if type(model) is not str or model not in principal.model_binding_ids:
                        raise ExactCallError('READ_MODEL_DENIED')
                read_host.current()

            reader = None

            def check_document():
                nonlocal reader
                check_connection()
                if reader is None:
                    reader = self.core.local_operator(Capability.READ)
                self.core.require(reader, Capability.READ, scope=self.scope)
                if p1 is not None:
                    check_p1_broker()

            def check_p1_broker():
                broker = p1.browser_broker
                if broker is None or self.modular.connect.browser_broker is not broker:
                    raise ExactCallError('BROWSER_DOCUMENT_BROKER_UNBOUND')
                if broker._source != (read_host.source['head'], read_host.source['seal']):
                    raise ExactCallError('READ_SOURCE_CHANGED')

            def check_connection():
                if self._closed or self.runtime.safeguards.kill_switch:
                    raise ExactCallError('QUESTION_STOPPED')
                if self._sessions.get(token) is not session or session.expires <= time.monotonic():
                    raise ExactCallError('QUESTION_SESSION_REQUIRED')
                self.core.require(principal, capability, scope=self.scope)
                if p1_request:
                    from runtime.memory_patch.errors import MemoryPatchError

                    if self._read_epoch is None or self.modular.read_host is not read_host:
                        raise ExactCallError('READ_HOST_REQUIRED')
                    check_p1_broker()
                    try:
                        state = read_host.journal.governor.inspect(self.core.local_operator(Capability.READ))
                    except (MemoryPatchError, OSError):
                        raise ExactCallError('READ_EPOCH_CHANGED') from None
                    if state['kill'] or state['epoch'] != self._read_epoch:
                        raise ExactCallError('READ_EPOCH_CHANGED')

            if method == 'POST' and path == CODING and type(payload) is dict and payload.get('action') in (
                    'review_spark_report', 'approve_spark_report'):
                handoff = self.modular.openrouter_handoff
                report = getattr(handoff, 'spark_report', None)
                approving = payload['action'] == 'approve_spark_report'
                fields = {'action', 'turn_id', 'review_digest'} if approving else {'action', 'turn_id'}
                if not approving and 'document_transport' in payload:
                    fields.add('document_transport')
                if (report is None or set(payload) != fields or type(payload['turn_id']) is not str
                        or not re.fullmatch('[a-f0-9]{32}', payload['turn_id'])):
                    raise ExactCallError('REPORT_REQUEST_DENIED')
                check_document()
                if not approving:
                    from runtime.browser_agent.public_navigation import TRANSPORT

                    return 200, {'review': report.prepare(session.identity_sha256, payload['turn_id'],
                                                          payload.get('document_transport', TRANSPORT))}

                def execute_report(body, check_review):
                    def guard():
                        check_document()
                        check_review()
                    guard()
                    return self.modular.request(session.identity_sha256, CHAT, body, session_token=token,
                                                session_expires=session.expires, allowed_hats=principal.hat_ids,
                                                document_guard=guard, report=report)[1]

                return 200, report.run(session.identity_sha256, payload['turn_id'], payload['review_digest'],
                                       execute_report)

            if profile is not None:
                if path == READ:
                    if getattr(profile, 'live_search', False) or getattr(profile, 'intake', None) is not None:
                        check_document()
                        return 200, profile.status(session.identity_sha256)
                    return 200, profile.status()
                if getattr(profile, 'session_search', False) and method == 'POST' and (
                        path == '/api/mod/stop' and payload == {}
                        or path == READ_APPROVAL and payload == {'action': 'revoke', 'profile': profile.name}):
                    check_connection()
                    profile.intake.interrupt(profile)
                    revoked = profile.revoke()
                    return 200, revoked if path == READ_APPROVAL else {'state': 'STOP_REQUESTED'}
                if path == '/api/mod/stop' and method == 'POST' and payload == {}:
                    if getattr(profile, 'live_search', False):
                        profile.ports.stop(profile)
                    elif getattr(profile, 'intake', None) is not None:
                        profile.revoke()
                        return 200, {'state': 'STOP_REQUESTED'}
                if path == READ_APPROVAL and method == 'POST' and payload == {
                        'action': 'revoke', 'profile': profile.name}:
                    check_connection()
                    if getattr(profile, 'live_search', False):
                        profile.ports.stop(profile)
                    return 200, profile.revoke()
                if path in (READ_APPROVAL, CHAT):
                    check_document()
                    profile.current()
                if (path == READ_APPROVAL and method == 'POST' and getattr(profile, 'session_search', False)
                        and type(payload) is dict and payload.get('action') == 'prepare-turn'):
                    from runtime.mission.owner_session_search import prepare
                    return prepare(profile, session, principal, payload, check_document, profile.protected(token))
                if (path == READ_APPROVAL and method == 'POST' and getattr(profile, 'live_search', False)
                        and type(payload) is dict and payload.get('action') == 'authorize-search'):
                    return profile.ports.authorize(profile, session.identity_sha256, principal, payload)
                if path == CHAT:
                    return self.runtime.run_owner_public_read(
                        self, token, session, payload, check_document)
            if path == READ_APPROVAL:
                check_connection()
                if method == 'POST' and getattr(profile, 'session_search', False):
                    from runtime.mission.owner_session_risk import review_turn
                    with review_turn(profile, session.identity_sha256, payload):
                        return self.modular.read_host.request(session.identity_sha256, principal, method, payload)
                return self.modular.read_host.request(session.identity_sha256, principal, method, payload)
            def dispatch(document):
                return self.modular.request(session.identity_sha256,path,payload,session_token=token,
                    session_expires=session.expires,allowed_hats=principal.hat_ids,
                    owner=principal if capability is Capability.OWNER_APPROVAL else None,
                    connect_guard=check_connection if path in (CONNECTIONS,SPARK_P1) else None,
                    document_guard=document)

            if self._private_lab:
                from runtime.mission.modular_chat import PROGRESS, READ

                if path == CHAT:
                    from runtime.mission.modular_commander import PrivateLabTurn

                    approver = self.core.local_operator(Capability.OWNER_APPROVAL)
                    lab_model = PrivateLabTurn.PAID_MODEL if self.modular.paid_lab else FREE_READ_MODEL

                    def lab_guard():
                        check_document()
                        self.core.require(approver, Capability.OWNER_APPROVAL, scope=self.scope)
                        if 'openrouter/' + lab_model not in principal.model_binding_ids:
                            raise ExactCallError('READ_MODEL_DENIED')

                    lab_guard()
                    return self.runtime.run_private_browser_lab(self, token, session, payload, lab_guard)
                if path not in (READ, PROGRESS, '/api/mod/stop'):
                    raise ExactCallError('LAB_SCOPE_DENIED')
            elif path == CHAT and type(payload) is dict and 'browser_lab' in payload:
                raise ExactCallError('LAB_COMPOSITION_DENIED')

            program = self.modular.connect.program
            if path == CHAT and (program is not None or self.runtime._spark_turn is not None):
                if (program is None or p1 is None or read_host is None or self._read_epoch is None
                        or program.session != session.identity_sha256):
                    raise ExactCallError('SPARK_PROGRAM_UNBOUND')
                approver = self.core.local_operator(Capability.OWNER_APPROVAL)
                def review_guard():
                    check_document()
                    self.core.require(approver,Capability.OWNER_APPROVAL,scope=self.scope)
                    if (self.modular.spark_p1 is not p1 or self.modular.read_host is not read_host
                            or self.modular.connect.program is not program or program.stop.is_set()):
                        raise ExactCallError('SPARK_PROGRAM_REVOKED')

                def protected(value):
                    from runtime.secret_redaction import contains_sensitive_material
                    return contains_sensitive_material(value) or any(
                        secret and secret in value for secret in (self.modular.operator_secret,token))

                review_guard()
                check_p1_broker()
                state = read_host.journal.governor.inspect(reader)
                if state['kill'] or state['epoch'] != self._read_epoch:
                    raise ExactCallError('READ_EPOCH_CHANGED')
                return self.runtime.run_spark_program(self, program, session.identity_sha256, payload,
                                                      session.expires, protected, review_guard, dispatch)
            return dispatch(check_document if path == CHAT else None)
        if self.private_chat_readiness and method != 'GET':
            raise ExactCallError('PRIVATE_CHAT_READINESS_ONLY')
        if self.openrouter_catalog_enabled and method == 'GET' and path in (CATALOG_PATH, REFRESH_PATH):
            def guard():
                with self._lock:
                    self._admit(token, Capability.READ)
                    self._require_running()

            refresh = path == REFRESH_PATH
            with self._lock:
                guard()
                if self.owner_model_control and refresh:
                    if self._owner_catalog_refreshing:
                        raise ExactCallError('OWNER_MODEL_CATALOG_REFRESH_REQUIRED')
                    self._owner_catalog_refreshing = True
            try:
                return 200, self.loop.manager.openrouter_catalog(
                    refresh=refresh, guard=guard, review_paid_question=self.owner_model_control)
            finally:
                if self.owner_model_control and refresh:
                    with self._lock:
                        self._owner_catalog_refreshing = False
        with self._lock:
            if self.agent is not None and path != '/api/status':
                return self._agent_request(token, method, path, payload)
            if method == 'GET':
                session = self._admit(token, Capability.READ)
                if path == '/api/status':
                    return 200, self._status(session)
                if path == '/api/cpl/status':
                    return 200, self._status(session)['critical_loop']
                if self.owner_model_control and path == QUESTION_KNOWLEDGE_PATH:
                    return 200, bundled_scenario()
                run = QUESTION_RUN_PATH.fullmatch(path)
                if run is not None and run[1] in session.run_ids:
                    return 200, self.loop.verify(run[1]) if run[2] else self.loop.get(run[1])
                raise ExactCallError('RUN_NOT_FOUND')
            if method == 'POST' and path == '/api/chat':
                return 201, self._plan(self._admit(token, Capability.PROPOSE), payload)
            if method != 'POST' or path not in {'/api/cpl/start', '/api/cpl/cancel'}:
                raise ExactCallError('QUESTION_ADVISORY_ONLY')
            starting = path == '/api/cpl/start'
            if starting and self._direct_host is not None:
                from runtime.host_authority_platform.core import require_direct_chat_authority

                require_direct_chat_authority()
            session = self._admit(token, Capability.OWNER_APPROVAL if starting else Capability.READ)
            fields = {'run_id', 'plan_hash', 'nonce'} if starting else {'run_id'}
            if set(payload) != fields or type(payload['run_id']) is not str:
                raise ExactCallError('INVALID_QUESTION_RUN_REQUEST')
            if payload['run_id'] not in session.run_ids:
                raise ExactCallError('RUN_NOT_FOUND')
            return (202, self._start(payload, session=session)) if starting else (200, self.loop.cancel(payload['run_id']))

    def _agent_request(self, token, method, path, payload):
        from runtime.mission.read_agent import MISSION_ROUTE, MISSIONS_PATH

        match = MISSION_ROUTE.fullmatch(path)
        if method == 'POST' and path == MISSIONS_PATH:
            self._admit(token, Capability.PROPOSE)
            return 201, self.agent.prepare(token, self.core.local_operator(Capability.PROPOSE), payload)
        if match is None:
            raise ExactCallError('AGENT_READ_ROUTE_REQUIRED')
        run_id, action, cursor = match.groups()
        if cursor is not None and (method, action) != ('GET', 'events'):
            raise ExactCallError('AGENT_READ_ROUTE_REQUIRED')
        if method == 'POST' and action == 'start':
            session = self._admit(token, Capability.OWNER_APPROVAL)
            principal = self.core.local_operator(Capability.OWNER_APPROVAL)
            return 202, self.runtime.agent_run(session=token, principal=principal, run_id=run_id, approval=payload,
                                               session_expires=session.expires)
        self._admit(token, Capability.READ)
        principal = self.core.local_operator(Capability.READ)
        if method == 'POST' and action == 'stop' and payload == {}:
            return 200, self.agent.stop(token, principal, run_id)
        if method == 'GET' and action in {None, 'events', 'artifact'}:
            return 200, self.agent.read(token, principal, run_id, action, after=int(cursor or '0'))
        raise ExactCallError('AGENT_READ_ROUTE_REQUIRED')

    def alpha_request(self, token, method, path, query, payload=None):
        from runtime.mission.alpha_sessions import alpha_artifact, alpha_events_view, alpha_mission_view

        if self.alpha is None or self.loop.scope != 'TEST':
            raise ExactCallError('ALPHA_TEST_READ_COMPOSITION_REQUIRED')
        if method == 'GET' and path == '/api/alpha/status' and not query:
            session, _ = self.alpha.admit(token, 'read')
            return 200, {'model': self.model, 'mode': 'TEST', 'capabilities': self.agent.capabilities(),
                         'expires_in': max(0, int(session.expires - time.monotonic()))}
        if method == 'POST' and path == ALPHA_MISSIONS_PATH and not query:
            session, principal = self.alpha.admit(token, 'prepare')
            return 201, alpha_mission_view(self.agent.prepare(session.session_id, principal, payload, guest=session))
        route = _ALPHA_ROUTE.fullmatch(path)
        if route is None:
            raise ExactCallError('RUN_NOT_FOUND')
        run_id, action = route.groups()
        if method == 'POST' and action in {'start', 'stop'} and not query:
            session, principal = self.alpha.admit(token, action)
            if action == 'start':
                view = self.runtime.agent_run(session=session.session_id, principal=principal, run_id=run_id,
                                              approval=payload, session_expires=session.expires, guest=True)
                return 202, alpha_mission_view(view)
            if payload == {}:
                return 200, alpha_mission_view(self.agent.stop(session.session_id, principal, run_id, guest=True))
            raise ExactCallError('INVALID_MISSION')
        if method != 'GET':
            raise ExactCallError('RUN_NOT_FOUND')
        session, principal = self.alpha.admit(token, 'read')
        if action == 'events':
            cursor = re.fullmatch(r'after=([0-9]{1,3})', query) if query else None
            if query and cursor is None:
                raise ExactCallError('RUN_NOT_FOUND')
            view = self.agent.read(session.session_id, principal, run_id, 'events',
                                   after=int(cursor[1]) if cursor else 0, guest=True)
            return 200, alpha_events_view(view)
        if action is None and not query:
            return 200, alpha_mission_view(self.agent.read(session.session_id, principal, run_id, guest=True))
        if (action == 'artifacts' and not query
                or action == 'artifacts/read-evidence' and query in {'', 'download=1'}):
            if action == 'artifacts':
                view = self.agent.read(session.session_id, principal, run_id, guest=True)
                if view['status'] != 'COMPLETED':
                    return 200, {'artifacts': []}
            artifact = alpha_artifact(self.agent.read(session.session_id, principal, run_id, 'artifact', guest=True))
            if action == 'artifacts/read-evidence':
                return 200, artifact
            data = json.dumps(artifact, ensure_ascii=False, sort_keys=True).encode('utf-8')
            return 200, {'artifacts': [{'artifact_id': 'read-evidence', 'name': 'mission-evidence.json',
                                        'media_type': 'application/json', 'size_bytes': len(data),
                                        'sha256': hashlib.sha256(data).hexdigest()}]}
        raise ExactCallError('RUN_NOT_FOUND')

    def _stop_accepting(self):
        with self._lock:
            self._closed = True
            self._sessions.clear()
            self._browser_sessions.clear()

    def stop_read_requests(self):
        self._stop_accepting()
        with self.modular.lock:
            if self.modular.connect.program is not None:
                self.modular.connect.stop(self.modular.connect.program.session)
            for cancel in self.modular.pending.values():
                cancel.cancel()

    def close(self):
        self._stop_accepting()
        if self.modular is not None:
            self.modular.close()
            if self.modular_native_host is not None:
                self.modular_native_host.openrouter_handoff = None
                return
            try:
                self.runtime.close()
            finally:
                self.core.close()
            return
        try:
            self.runtime.close()
        finally:
            if self.agent is None and self._coding is not None:
                self._coding.close()
            if self.alpha is not None:
                self.alpha.close()
            if self._direct_host is None:
                self.core.close()
            else:
                self._direct_host.endpoint.close()
            if self._fixture is not None:
                self._fixture.close()
