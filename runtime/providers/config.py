from __future__ import annotations

import hmac
import json
import logging
import os
import re
import stat
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from threading import Lock
from typing import TYPE_CHECKING

from runtime_paths import runtime_state_dir

from .aureon_provider import AureonProvider
from .base import ModelProvider
from .exact import NOSANA_MODEL_ID, PAID_QUESTION_MODEL, ExactCallError
from .gemini_provider import GeminiProvider
from .nebius import DEFAULT_NEBIUS_BASE_URL, DEFAULT_NEBIUS_MODEL, NebiusProvider
from .openai_compatible import LLAMA_SELECTOR, OpenAICompatibleProvider

if TYPE_CHECKING:
    from .coding_contracts import SelectedCodingProfileV2


logger = logging.getLogger(__name__)


# Public protocol marker required by LocalCPLFixture's loopback-only gate.
# This is not an operator credential and must never be used for LIVE transport.
LOCAL_FIXTURE_AUTH_MARKER = "fixture-key-not-a-real-credential"

DEFAULT_MODEL = "openrouter/google/gemma-3-27b-it"
FREE_READ_MODEL = "liquid/lfm-3-1.7b:free"
FREE_READ_UPSTREAM = "liquid"
NEBIUS_COMPETITION_PROFILE = "nebius-personal-ai"
DEFAULT_PROVIDER_CHAIN = [
    {"name": "openrouter", "model": "google/gemma-3-27b-it", "enabled": True},
    {"name": "nebius", "model": DEFAULT_NEBIUS_MODEL, "enabled": False},
    {"name": "gemini", "model": "gemini-2.5-flash", "enabled": True},
    {"name": "xai", "model": "grok-4.3", "enabled": True},
    {"name": "deepseek", "model": "deepseek-chat", "enabled": True},
]

DEFAULT_MODEL_PRESETS: dict[str, str] = {
    "gemma": "openrouter/google/gemma-3-27b-it",
    "openrouter": "openrouter/free",
    "openrouter-gemma": "openrouter/google/gemma-3-27b-it",
    "nebius": f"nebius/{DEFAULT_NEBIUS_MODEL}",
    "nemotron": f"nebius/{DEFAULT_NEBIUS_MODEL}",
    "nebius-nemotron-super": f"nebius/{DEFAULT_NEBIUS_MODEL}",
    "gemini": "gemini/gemini-2.5-flash",
    "grok": "xai/grok-4.3",
    "xai": "xai/grok-4.3",
    "deepseek": "deepseek/deepseek-chat",
    "aureon": "aureon/aureon-queen",
    # Meta Llama via OpenRouter (same provider/key as the default chain).
    "llama": "openrouter/meta-llama/llama-3.3-70b-instruct",
    "llama-openrouter": "openrouter/meta-llama/llama-3.3-70b-instruct",
    # Meta Llama via any OpenAI-compatible endpoint the owner points at
    # (Groq, Together, Ollama, vLLM, ...). No new provider class: the
    # endpoint comes from OPENAI_COMPATIBLE_BASE_URL and the key from
    # OPENAI_COMPATIBLE_API_KEY. Muse has no API to plug in here — it is
    # an application, not an OpenAI-compatible endpoint.
    "llama-compat": LLAMA_SELECTOR,
}

API_FILE_CANDIDATES = [
    Path.home() / ".config" / "aoia" / "secrets" / "nebius.env",
    Path.home() / ".config" / "aoia" / "secrets" / "gemini.env",
    Path.home() / ".config" / "aoia" / "secrets" / "xai.env",
    Path.home() / ".config" / "aoia" / "secrets" / "deepseek.env",
    Path.home() / ".config" / "nebius" / "api.env",
    Path.home() / ".config" / "gemini" / "api.env",
    Path.home() / ".config" / "xai" / "api.env",
    Path.home() / ".config" / "grok" / "api.env",
    Path.home() / ".config" / "deepseek" / "api.env",
]
API_FILE_SETTINGS = {
    "nebius": frozenset({"NEBIUS_MODEL", "NEBIUS_BASE_URL"}),
    "gemini": frozenset({"GEMINI_API_KEY"}),
    "xai": frozenset({"XAI_API_KEY", "XAI_BASE_URL"}),
    "grok": frozenset({"XAI_API_KEY", "XAI_BASE_URL"}),
    "deepseek": frozenset({"DEEPSEEK_API_KEY", "DEEPSEEK_BASE_URL"}),
}
MAX_API_FILE_BYTES = 16_384

REMOVED_PROVIDERS = {"openai", "huggingface", "gemma-hf"}


@dataclass
class ProviderConfig:
    name: str
    model: str
    enabled: bool = True

    @property
    def full_name(self) -> str:
        return f"{self.name}/{self.model}"


def _api_file_provider(path: Path) -> str:
    return path.parent.name if path.name == "api.env" else path.stem


def _read_api_file(path: Path, allowed: frozenset[str], *, reject_duplicates=False) -> dict[str, str]:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_nlink != 1 or info.st_mode & 0o077
                    or info.st_size > MAX_API_FILE_BYTES):
                return {}
            data = stream.read(MAX_API_FILE_BYTES + 1)
        if len(data) > MAX_API_FILE_BYTES or b"\0" in data:
            return {}
        lines = data.decode("utf-8").splitlines()
    except (OSError, UnicodeError):
        return {}

    values = {}
    for raw in lines:
        name, _, value = raw.strip().removeprefix("export ").partition("=")
        name = name.strip()
        value = value.strip().strip('"').strip("'")
        if name in allowed:
            if reject_duplicates and (name in values or not value):
                return {}
            if value:
                values[name] = value
    return values


def load_api_environment() -> None:
    """Load the supported settings from private provider files."""
    for path in API_FILE_CANDIDATES:
        allowed = API_FILE_SETTINGS.get(_api_file_provider(path))
        if allowed is None:
            continue
        for name, value in _read_api_file(path, allowed).items():
            if not os.getenv(name):
                os.environ[name] = value


def _read_provider_store(home: Path, parts: tuple[str, ...], error_prefix: str) -> str:
    directory = None
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        directory = os.open(home, flags)
        for name in parts[:-1]:
            info = os.fstat(directory)
            if info.st_uid != os.getuid() or info.st_mode & 0o022:
                raise ExactCallError(f'{error_prefix}_STORE_INVALID')
            child = os.open(name, flags, dir_fd=directory)
            os.close(directory)
            directory = child
        info = os.fstat(directory)
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ExactCallError(f'{error_prefix}_STORE_INVALID')
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)
                    or not 0 < info.st_size <= MAX_API_FILE_BYTES):
                raise ExactCallError(f'{error_prefix}_STORE_INVALID')
            data = stream.read(MAX_API_FILE_BYTES + 1)
            after = os.fstat(stream.fileno())
            if len(data) != info.st_size or after.st_ctime_ns != info.st_ctime_ns or b'\0' in data:
                raise ExactCallError(f'{error_prefix}_STORE_INVALID')
        return data.decode('utf-8')
    except FileNotFoundError:
        raise ExactCallError(f'{error_prefix}_STORE_MISSING') from None
    except (OSError, UnicodeError):
        raise ExactCallError(f'{error_prefix}_STORE_INVALID') from None
    finally:
        if directory is not None:
            os.close(directory)


def read_openrouter_api_key() -> str:
    """Resolve the designated private key only when the canonical binding matches."""
    home = Path.home()
    primary = _read_provider_store(home, ('.config', 'sparkhat', 'secrets', 'openrouter-shell.key'),
                                   'OPENROUTER_PRIMARY').strip()
    if not re.fullmatch(r'sk-or-v1-[0-9a-f]{64}', primary):
        raise ExactCallError('OPENROUTER_PRIMARY_FORMAT_INVALID')
    configuration = _read_provider_store(home, ('.config', 'aoia', 'secrets', 'openrouter.env'),
                                         'OPENROUTER_CANONICAL')
    values = []
    for line in configuration.splitlines():
        name, _, value = line.strip().removeprefix('export ').partition('=')
        if name.strip() == 'OPENROUTER_API_KEY':
            value = value.strip()
            if len(value) >= 2 and value[0] in ('"', "'") and value[-1] == value[0]:
                value = value[1:-1]
            values.append(value)
    if len(values) != 1 or not re.fullmatch(r'sk-or-v1-[0-9a-f]{64}', values[0]):
        raise ExactCallError('OPENROUTER_CANONICAL_FORMAT_INVALID')
    if not hmac.compare_digest(primary, values[0]):
        raise ExactCallError('OPENROUTER_CREDENTIAL_MISMATCH')
    return primary


def read_brave_search_api_key() -> str:
    """Use a host-injected key or the existing private provider store."""
    value = os.environ.get('BRAVE_SEARCH_API_KEY')
    if value is None:
        try:
            raw = _read_provider_store(Path.home(), ('.config', 'aoia', 'secrets', 'brave.env'), 'BRAVE_SEARCH')
        except ExactCallError as error:
            if error.code == 'BRAVE_SEARCH_STORE_MISSING':
                raise ExactCallError('BRAVE_SEARCH_KEY_REQUIRED') from None
            raise
        name, _, value = raw.strip().partition('=')
        if name != 'BRAVE_SEARCH_API_KEY':
            raise ExactCallError('BRAVE_SEARCH_KEY_REQUIRED')
    if not re.fullmatch(r'[A-Za-z0-9._~-]{16,256}', value):
        raise ExactCallError('BRAVE_SEARCH_KEY_REQUIRED')
    return value


def read_nebius_api_key() -> str:
    """Resolve a Nebius credential at the provider boundary without exporting it."""
    key = os.getenv("NEBIUS_API_KEY", "").strip()
    if key:
        return key
    for path in API_FILE_CANDIDATES:
        if _api_file_provider(path) == "nebius":
            values = _read_api_file(path, frozenset({"NEBIUS_API_KEY"}))
            key = values.get("NEBIUS_API_KEY", "").strip()
            if key:
                return key
    return ""


class ProviderManager:
    """Cloud-provider manager with fallback routing and no fake offline mode."""

    _exact_adapter = None
    _fixture_provider = "openrouter"
    _direct_proposals_only = False

    def __init__(self, project_dir: Path, *, fixture_base_url: str | None = None,
                 state_dir: Path | None = None, meta_only: bool = False,
                 strict_coding: SelectedCodingProfileV2 | None = None, exact_adapter=None,
                 fixture_provider: str = "openrouter", direct_catalog=None) -> None:
        if fixture_provider not in ("openrouter", "nosana") or (
                fixture_provider == "nosana" and (fixture_base_url is None or meta_only
                                                   or strict_coding is not None or exact_adapter is not None)):
            raise ValueError("FIXTURE_PROVIDER_NOT_ADMITTED")
        self._fixture_provider = fixture_provider
        self._strict_coding = None
        self._exact_adapter = exact_adapter
        self._catalog_lock = Lock()
        self._openrouter_catalog = None
        if direct_catalog is not None:
            if (type(direct_catalog) is not dict or fixture_provider != 'openrouter'
                    or any(value is not None for value in (fixture_base_url, strict_coding, exact_adapter, state_dir))
                    or meta_only):
                raise ExactCallError('DIRECT_CHAT_COMPOSITION_REQUIRED')
            # Metadata for proposals. Neither construction nor status reads a key.
            self._direct_proposals_only = True
            self._openrouter_catalog = deepcopy(direct_catalog)
            self.fixture_base_url = None
            self.project_dir = project_dir
            self._meta_only = False
            self._meta_provider = None
            self.provider = None
            self.provider_chain = []
            self.current_model = 'openrouter/' + PAID_QUESTION_MODEL
            self.last_used_model = ''
            self.competition_profile = ''
            return
        if exact_adapter is not None:
            nebius = type(exact_adapter) is NebiusProvider and (
                exact_adapter.provider, exact_adapter.base_url) == ('nebius', DEFAULT_NEBIUS_BASE_URL)
            openrouter = type(exact_adapter) is OpenAICompatibleProvider and (
                exact_adapter.provider, exact_adapter.base_url, exact_adapter.model
            ) == ('openrouter', 'https://openrouter.ai/api/v1', FREE_READ_MODEL)
            if (not (nebius or openrouter) or strict_coding is not None or meta_only
                    or fixture_base_url is not None or state_dir is not None):
                raise ValueError('EXACT_ADAPTER_BINDING_DENIED')
            self.fixture_base_url = None
            self.project_dir = project_dir
            self._meta_only = False
            self._meta_provider = None
            self.provider = None
            self.provider_chain = []
            self.current_model = exact_adapter.provider + '/' + exact_adapter.model
            self.last_used_model = ''
            self._exact_identity = (exact_adapter.provider, exact_adapter.model, exact_adapter.base_url)
            return
        if strict_coding is not None:
            from .coding_contracts import CodingContractError, SelectedCodingProfileV2
            if (type(strict_coding) is not SelectedCodingProfileV2 or meta_only is not False
                    or state_dir is not None or fixture_base_url is not None):
                raise CodingContractError("CODING_PROFILE_CONSTRUCTOR_DENIED")
            # Validate and retain only an exact detached data snapshot. No
            # provider, key, availability, environment or state path is touched.
            self._strict_coding = SelectedCodingProfileV2.from_dict(strict_coding.to_dict())
            self.project_dir = project_dir
            self.fixture_base_url = None
            self._meta_only = False
            self._meta_provider = None
            self.provider = None
            self.provider_chain = []
            self.current_model = self._coding_full_name()
            self.last_used_model = ""
            self.competition_profile = ""
            return
        self._meta_provider = None
        self._meta_only = meta_only
        if meta_only:
            # Explicit bounded profile: no .env import, legacy state or fallback.
            from .meta_model_api import MODEL, PROVIDER, MetaModelProvider
            self.project_dir = project_dir
            self.fixture_base_url = None
            self.current_model = PROVIDER+'/'+MODEL
            self.provider_chain = [ProviderConfig(PROVIDER, MODEL, True)]
            self.provider = None
            self.last_used_model = ''
            self.competition_profile = ''
            self._meta_provider = MetaModelProvider()
            return
        if fixture_base_url is None:
            load_api_environment()
        self.fixture_base_url = fixture_base_url
        self.project_dir = project_dir
        state_dir = runtime_state_dir(project_dir) if state_dir is None else Path(state_dir)
        self.config_path = state_dir / "state" / "model_config.json"
        self.providers_path = state_dir / "state" / "providers.json"
        self.provider: ModelProvider | None = None
        self.last_used_model = ""
        if self._fixture_provider == "nosana":
            self.competition_profile = ""
            self.current_model = f"nosana/{NOSANA_MODEL_ID}"
            self.provider_chain = [ProviderConfig("nosana", NOSANA_MODEL_ID)]
            return
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.competition_profile = os.getenv("AIOA_COMPETITION_PROFILE", "").strip()
        if self.competition_profile not in {"", NEBIUS_COMPETITION_PROFILE}:
            raise ValueError(f"Unsupported competition profile: {self.competition_profile}")
        self.provider_chain = self._load_provider_chain()
        self.current_model = self.normalize_model_name(self._load_model_name())
        if self.competition_profile == NEBIUS_COMPETITION_PROFILE:
            selected = os.getenv("NEBIUS_MODEL", DEFAULT_NEBIUS_MODEL).strip()
            if not selected.lower().startswith("nvidia/nemotron"):
                raise ValueError("Nebius competition profile requires an NVIDIA Nemotron model")
            self.current_model = f"nebius/{selected}"
            self.provider_chain = [ProviderConfig("nebius", selected, True)]

    @property
    def free_openrouter(self):
        return self._exact_adapter is not None and self._exact_identity == (
            'openrouter', FREE_READ_MODEL, 'https://openrouter.ai/api/v1')

    def coding_status(self) -> dict:
        from .coding_contracts import CodingContractError
        if self._strict_coding is None:
            raise CodingContractError("CODING_PROFILE_REQUIRED")
        body = self._strict_coding.to_dict()
        return {"schema": "aioa.coding-provider-status.v1", "backend": body["backend"],
                "provider_id": body["provider_id"], "model_id": body["model_id"],
                "selection_digest": self._strict_coding.selection_digest,
                "configured": True, "mock_status": "NOT_RUN", "protocol_status": "NOT_RUN",
                "live_status": "NOT_CERTIFIED", "billing_status": "UNVERIFIED",
                "automatic_fallback": False, "retry": False, "authority": "NONE", "verified": False}

    def generate_coding(self, request, cancel, deadline, *, live_binding):
        from .coding_contracts import CodingContractError
        raise CodingContractError("CODING_SHARED_GATE_REQUIRED")

    def _reject_legacy_coding(self) -> None:
        if self._direct_proposals_only:
            from .exact import ExactCallError
            raise ExactCallError('DIRECT_CHAT_HOST_AUTHORITY_REQUIRED')
        if self._exact_adapter is not None:
            from .exact import ExactCallError
            raise ExactCallError("EXACT_PROVIDER_ENTRY_REQUIRED")
        if self._strict_coding is not None:
            from .coding_contracts import CodingContractError
            raise CodingContractError("CODING_PROFILE_ENTRY_REQUIRED")

    def _coding_full_name(self) -> str:
        body = self._strict_coding.to_dict()
        return body["provider_id"] + "/" + body["model_id"]

    def generate(self, prompt: str) -> str:
        self._reject_legacy_coding()
        if self.current_model.startswith('meta_model_api/'):
            raise RuntimeError('META_TYPED_MISSION_REQUIRED')
        if self.fixture_base_url is not None:
            raise RuntimeError("TEST_TRANSPORT_ONLY: ordinary cloud chat is disabled in fixture mode")
        return self.generate_with_fallback(prompt)

    def configure_meta(self, provider):
        self._reject_legacy_coding()
        from .meta_model_api import MetaModelProvider
        if type(provider) is not MetaModelProvider:
            raise ValueError('META_PROVIDER_BINDING_DENIED')
        self._meta_provider = provider

    def generate_meta_plan(self, request, cancel, *, live_binding=None):
        self._reject_legacy_coding()
        from .meta_model_api import MetaAPIError
        if self._meta_provider is None:
            raise MetaAPIError('META_API_LIVE_BLOCKED_OWNER_GO')
        return self._meta_provider.plan(request, cancel, live_binding=live_binding)

    def generate_meta_chat(self, request, cancel, *, live_binding=None):
        self._reject_legacy_coding()
        from .meta_model_api import MetaAPIError
        if self._meta_provider is None:
            raise MetaAPIError('META_API_LIVE_BLOCKED_OWNER_GO')
        return self._meta_provider.chat_text(request,cancel,live_binding=live_binding)

    def strict_status(self) -> dict:
        if self._direct_proposals_only:
            return {'provider': 'openrouter', 'enabled': False, 'configured': False,
                    'mode': 'PROTECTED_PROPOSAL', 'fallback': False, 'retry': False}
        if self._exact_adapter is not None:
            return {'provider': self._exact_identity[0], 'enabled': True, 'configured': True,
                    'mode': 'LIVE_PENDING_AUTHORIZATION', 'fallback': False, 'retry': False}
        if self._strict_coding is not None:
            return self.coding_status()
        provider = self._fixture_provider
        if self.fixture_base_url is None and self.current_model.startswith("nebius/"):
            provider = "nebius"
        enabled = any(p.name == provider and p.enabled for p in self.provider_chain)
        return {"provider": provider, "enabled": enabled,
                "mode": "TEST" if self.fixture_base_url is not None else "LIVE_PENDING_AUTHORIZATION",
                "configured": self.fixture_base_url is not None or self._provider_is_available(provider),
                "fallback": False, "retry": False}

    def openrouter_catalog(self, *, refresh=False, guard=None, review_paid_question=False):
        """Read catalog metadata without changing execution providers or models."""
        from .openrouter_catalog import catalog_view, discover

        if not refresh:
            return deepcopy(self._openrouter_catalog) if self._openrouter_catalog else catalog_view(reason='REFRESH_REQUIRED')
        if self._direct_proposals_only:
            raise ExactCallError('DIRECT_CHAT_PROTECTED_CATALOG_REQUIRED')
        if not self._catalog_lock.acquire(blocking=False):
            return catalog_view(reason='CATALOG_REFRESH_IN_PROGRESS')
        try:
            options = {'review_paid_question': True} if review_paid_question else {}
            self._openrouter_catalog = discover(read_openrouter_api_key, guard=guard, **options)
            return deepcopy(self._openrouter_catalog)
        finally:
            self._catalog_lock.release()

    @staticmethod
    def normalize_tool_call(provider_family, payload):
        """Normalize an observed tool proposal without selecting or invoking a provider."""
        from .tool_calling import ToolCall

        return ToolCall.from_provider(provider_family, payload)

    @staticmethod
    def tool_continuation(provider_family, assistant, call, observation):
        """Render a bounded native continuation for the same provider turn."""
        from .tool_calling import ToolObservation

        if type(observation) is not ToolObservation:
            raise ExactCallError('MODEL_TOOL_OBSERVATION_REQUIRED')
        return observation.continuation(provider_family, call, assistant)

    def bind_tool_fixture(self, capabilities, evidence, transport):
        """One in-memory TEST exchange on an already selected fixture connection."""
        from .model_capabilities import ModelCapabilities
        from .tool_calling import NATIVE_FIXTURE_FAMILIES, checked

        checked(not self._direct_proposals_only and getattr(self, '_strict_coding', None) is None
                and type(capabilities) is ModelCapabilities and capabilities.provider in NATIVE_FIXTURE_FAMILIES
                and self.fixture_base_url == 'fixture://' + capabilities.provider
                and not hasattr(self, '_tool_fixture') and callable(transport), 'MODEL_ROUTE_BINDING_MISMATCH')
        self._tool_fixture = (capabilities, evidence, transport)
        self._tool_phase = 'initial'
        self._tool_lock = Lock()

    def finish_tool_fixture(self, agent):
        if hasattr(self, '_tool_fixture'):
            with self._tool_lock:
                if self._tool_phase == 'initial' or (
                        self._tool_phase == 'continuation' and self._tool_pending[1] is agent):
                    self._tool_phase, self._tool_pending = 'terminal', None

    def _fixture_binding(self, request, agent):
        import hashlib
        import time
        from .model_capabilities import Verification
        from .tool_calling import checked
        from runtime.mission.agent_identity import InvocationRole
        from runtime.mission.model_entrypoint import ModelEntrypoint
        from runtime.mission.modular_read import ReadTurn

        context = ModelEntrypoint._check(request)
        cap = self.model_capabilities(request.requested_model)
        evidence = self._tool_fixture[1]
        read = agent.read_turn
        frame = agent.task
        checked(type(read) is ReadTurn and context.role is InvocationRole.PRIMARY_AGENT
                and context.transport_scope == 'TEST' and not request.direct_chat
                and context.provider == 'fixture-' + cap.provider
                and context.model == cap.model == read.model
                and self.current_model == cap.provider + '/' + cap.model
                and sum(p.full_name == self.current_model and p.enabled is True for p in self.provider_chain) == 1
                and cap.endpoint == self.fixture_base_url == 'fixture://' + cap.provider
                and context.turn_id_sha256 == hashlib.sha256(frame.turn_id.encode()).hexdigest()
                and context.session_sha256 == frame.session_id == hashlib.sha256(read.session.encode()).hexdigest()
                and frame.turn_id == read.turn and request.messages[-1].content == frame.original_input == read.goal,
                'MODEL_ROUTE_BINDING_MISMATCH')
        checked(cap.status('native_tool_calling', evidence=evidence, now=time.time()) is Verification.FIXTURE_VERIFIED
                and cap.tool_choices is not None and cap.supports_choice('auto'), 'MODEL_TOOL_CHOICE_UNSUPPORTED')
        return (cap.identity, evidence.receipt_sha256, context.turn_id_sha256, context.session_sha256,
                frame.task_id, frame.evidence_scope_id, context.identity_sha256, context.limits)

    def generate_agent(self, request, turns, tools, cancel, deadline, *, final, observe, guard, budget,
                       native_public_read, forced_tool, agent_turn):
        """Native AUTO calls this manager directly. No HTTP, credentials or fallback here."""
        import hashlib
        import time
        from decimal import Decimal
        from .tool_calling import (checked, native_payload, native_response, strict_json, ToolObservation)
        from runtime.memory_patch.contracts.serialization import canonical_sha256 as digest
        from runtime.mission.model_entrypoint import InvocationPhase, ModelEntrypoint
        from runtime.mission.modular_hsce import READ_TOOLS, definitions
        from runtime.secret_redaction import contains_sensitive_material

        denied = 'MODEL_ROUTE_BINDING_MISMATCH'
        checked(hasattr(self, '_tool_fixture') and self._tool_lock.acquire(False), denied)
        phase, self._tool_phase = self._tool_phase, 'terminal'
        reserved = False
        try:
            checked(native_public_read and budget is not None and guard is not None and not final
                    and phase in ('initial', 'continuation'), 'MODEL_TOOL_MESSAGE_PAIR')
            checked(forced_tool is None, 'MODEL_TOOL_CHOICE_UNSUPPORTED')
            cap, evidence, transport = self._tool_fixture
            binding = self._fixture_binding(request, agent_turn)
            after = phase == 'continuation'
            replay = ()
            budget.proposal_sha256 = budget.selected_call_sha256 = None
            if after:
                previous, owner, original_budget, assistant, call, ack, route = self._tool_pending
                checked(owner is agent_turn and original_budget is budget and binding == previous
                        and agent_turn.read_turn.managed == route
                        and route == (cap.endpoint, cap.revision, digest([assistant, call.to_wire(), ack])), denied)
                checked(len(turns) == 2 and turns[0].tool_calls == (call,)
                        and turns[1].tool_call_id == call.call_id, 'MODEL_TOOL_CORRELATION_REQUIRED')
                checked(type(turns[1].content) is str and len(turns[1].content.encode()) <= 32768,
                        'TOOL_OBSERVATION_BOUNDS')
                data = strict_json(turns[1].content)
                checked(type(data) is dict and set(data) == {'untrusted_web_data'}, 'MODEL_TOOL_MESSAGE_PAIR')
                observation = ToolObservation('untrusted_web_data', data['untrusted_web_data'])
                agent_turn.read_turn.verify_continuation(agent_turn, observation, call)
                replay = self.tool_continuation(cap.provider, strict_json(assistant), call, observation)
                tools = []
            else:
                checked(not turns and not budget.model and tools == definitions(agent_turn.native_tools, True)
                        and agent_turn.read_turn.managed is None, 'MODEL_TOOL_GRANT_MISMATCH')
            request = ModelEntrypoint.round(request, tools, None if after else 'auto',
                InvocationPhase.FINAL if after else InvocationPhase.INITIAL)
            payload = dict(model=cap.model, stream=False, n=1, max_tokens=request.max_output_tokens,
                           messages=[dict(role=m.role, content=m.content) for m in request.messages])
            if tools:
                payload.update(tools=tools, tool_choice='auto')
            rows = [turn.to_wire() for turn in turns]
            canonical = json.dumps({**payload, 'messages': payload['messages'] + rows},
                                   allow_nan=False, ensure_ascii=False).encode()
            receipt = ModelEntrypoint.wire(request, canonical, observations=rows)
            body = json.dumps(native_payload(cap.provider, payload, replay), ensure_ascii=False, allow_nan=False).encode()
            checked(len(body) <= min(32768, request.max_input_tokens)
                    and cap.context_limit and len(body) + request.max_output_tokens <= cap.context_limit,
                    'INPUT_LIMIT_EXCEEDED')
            checked(not contains_sensitive_material(body.decode()), 'MOD_PROTECTED_VALUE')
            receipt.update(request_sha256=hashlib.sha256(body).hexdigest(), capability_revision=cap.revision)
            deadline = min(deadline, time.monotonic() + request.timeout_seconds)
            guard()
            cancel.check(deadline)
            checked(self._tool_fixture[2] is transport
                    and self._fixture_binding(request, agent_turn) == binding, denied)
            budget.reserve_model(Decimal(0), receipt)
            reserved = True
            guard()
            cancel.check(deadline)
            checked(self._tool_fixture[2] is transport
                    and self._fixture_binding(request, agent_turn) == binding, denied)
            raw = transport(cap.identity, body, cancel, deadline)
            cancel.check(deadline)
            checked(type(raw) is bytes and len(raw) <= request.max_response_bytes, 'HTTP_BODY_LIMIT_EXCEEDED')
            generation, state, proposal, text = native_response(cap.provider, cap.model, raw, final=after)
            checked(not contains_sensitive_material(state), 'MOD_PROTECTED_VALUE')
            checked(self._tool_fixture[2] is transport
                    and self._fixture_binding(request, agent_turn) == binding, denied)
            if after:
                checked(generation != ack, 'MOD_AGENT_MODEL_ACK_UNKNOWN')
                checked(len(text.encode()) <= request.max_output_tokens * 4, 'MODEL_INVOCATION_LIMIT')
                result = text, 'stop', None
            else:
                call = self.normalize_tool_call(cap.provider, proposal)
                checked(call.name in READ_TOOLS and call.name in request.invocation.grant.names,
                        'MODEL_TOOL_GRANT_MISMATCH')
                budget.proposal_sha256 = digest(proposal)
                route = (cap.endpoint, cap.revision, digest([state, call.to_wire(), generation]))
                def check_route():
                    checked(self._tool_fixture[2] is transport and self._fixture_binding(request, agent_turn) == binding
                            and agent_turn.read_turn.managed == route, denied)
                agent_turn.read_turn.managed = route
                agent_turn.read_turn.route_guard = check_route
                self._tool_pending = binding, agent_turn, budget, state, call, generation, route
                result = None, 'tool_calls', call
            budget.settle_model(receipt, 'OBSERVED', cost='0')
            reserved = False
            ModelEntrypoint.observe(request, receipt, cost='0')
            observe(generation, '0', None)
            if not after:
                self._tool_phase = 'continuation'
            return result
        except Exception as error:
            if reserved:
                budget.settle_model(receipt, 'UNKNOWN', reason='PROVIDER_ACK_UNVERIFIED')
            if isinstance(error, ExactCallError):
                raise
            raise ExactCallError('INVALID_PROVIDER_RESPONSE') from None
        finally:
            if self._tool_phase == 'terminal':
                self._tool_pending = None
            self._tool_lock.release()

    def model_capabilities(self, model_id):
        """Project a cached descriptor without credentials or network access."""
        if hasattr(self, '_tool_fixture'):
            capabilities = self._tool_fixture[0]
            if model_id != capabilities.model:
                raise ExactCallError('MODEL_CAPABILITIES_UNKNOWN')
            return capabilities
        from .model_capabilities import ModelCapabilities

        row = next((row for row in self.openrouter_catalog().get('models', ())
                    if row['id'] == model_id), None)
        if row is None:
            raise ExactCallError('MODEL_CAPABILITIES_UNKNOWN')
        return ModelCapabilities.from_catalog('openrouter', row)

    @contextmanager
    def direct_fixture_catalog(self):
        """Pin the cached revision through the local fixture's POST."""
        if self.fixture_base_url is None:
            raise ExactCallError('DIRECT_CHAT_FIXTURE_FENCE_REQUIRED')
        if not self._catalog_lock.acquire(blocking=False):
            raise ExactCallError('DIRECT_CHAT_CATALOG_HELD')
        try:
            yield self.openrouter_catalog()
        finally:
            self._catalog_lock.release()

    def modular_free_chat(self, request, cancel):
        """Use only the existing private zero-price adapter and current catalog."""
        import time

        if (not self.free_openrouter or request.requested_model != FREE_READ_MODEL
                or not request.require_framed_response or request.direct_chat):
            raise ExactCallError('FREE_OPENROUTER_BINDING_DENIED')
        deadline = time.monotonic() + 20
        key = self._exact_adapter.api_key
        if any(key in message.content for message in request.messages):
            raise ExactCallError('MOD_PROTECTED_VALUE')
        catalog = self.openrouter_catalog(refresh=True, guard=lambda: cancel.check(deadline))
        if (catalog['authentication_status'] != 'AUTHENTICATION_VERIFIED'
                or not any(row['id'] == FREE_READ_MODEL and row['price_class'] == 'FREE'
                           for row in catalog['models'])):
            raise ExactCallError('MOD_FREE_CATALOG_HELD')
        result = self.generate_exact(request, cancel, deadline)
        if key in result.content:
            raise ExactCallError('MOD_PROTECTED_VALUE')
        return result

    def generate_exact(self, request, cancel, deadline, *, fixture_dispatch=None, expected_fixture_base_url=None):
        """Bounded advisory transport on the same manager; never mutates current_model."""
        if getattr(self, '_strict_coding', None) is not None:
            self._reject_legacy_coding()
        if request.direct_chat:
            if request.transport_scope != 'TEST':
                from runtime.host_authority_platform.core import require_direct_chat_authority

                require_direct_chat_authority()
            if fixture_dispatch is None or expected_fixture_base_url is None:
                raise ExactCallError('DIRECT_CHAT_FIXTURE_FENCE_REQUIRED')
        if (request.provider_connection_id == 'openrouter' and type(request.requested_model) is str
                and request.requested_model.lower() == PAID_QUESTION_MODEL and request.transport_scope != 'TEST'):
            raise ExactCallError('PAID_HOST_AUTHORITY_REQUIRED')
        if self._direct_proposals_only:
            raise ExactCallError('DIRECT_CHAT_HOST_AUTHORITY_REQUIRED')
        if self._exact_adapter is not None:
            adapter = self._exact_adapter
            if (fixture_dispatch is not None or expected_fixture_base_url is not None
                    or request.transport_scope != 'LIVE' or request.free_openrouter_route is not None
                    or (adapter.provider, adapter.model, adapter.base_url) != self._exact_identity
                    or (request.provider_connection_id, request.requested_model) != self._exact_identity[:2]):
                raise ExactCallError('EXACT_ADAPTER_BINDING_CHANGED')
            if self.free_openrouter:
                request = replace(request, free_openrouter_route=FREE_READ_UPSTREAM)
            return adapter.generate_exact(request, cancel, deadline)
        request.validate()
        provider = request.provider_connection_id
        if provider.startswith('fixture-'):
            raise ExactCallError('TRANSPORT_SCOPE_MISMATCH')
        if provider != self._fixture_provider and 'nosana' in (provider, self._fixture_provider):
            raise ExactCallError("FIXTURE_PROVIDER_NOT_ADMITTED")
        if not any(p.name == request.provider_connection_id and p.enabled for p in self.provider_chain):
            raise ExactCallError("PROVIDER_DISABLED")
        fixture_base_url = self.fixture_base_url
        fixture = fixture_base_url is not None
        if expected_fixture_base_url is not None and (
            fixture_dispatch is None
            or type(expected_fixture_base_url) is not str
            or type(fixture_base_url) is not str
            or fixture_base_url != expected_fixture_base_url
        ):
            raise ExactCallError("CPL_CODING_FIXTURE_DESTINATION_CHANGED")
        if (request.transport_scope == "TEST") != fixture:
            raise ExactCallError("TRANSPORT_SCOPE_MISMATCH")
        if fixture_dispatch is not None and (not fixture or provider != "openrouter"):
            raise ExactCallError("FIXTURE_DISPATCH_REQUIRED")
        if not fixture and provider not in {"nebius", "openrouter"} and not self._provider_is_available(provider):
            raise ExactCallError("PROVIDER_UNCONFIGURED")
        if fixture:
            adapter = OpenAICompatibleProvider(
                provider="nosana" if self._fixture_provider == "nosana" else "openrouter",
                model=request.requested_model,
                api_key=LOCAL_FIXTURE_AUTH_MARKER,
                base_url=fixture_base_url,
            )
        elif provider == "nebius":
            key = read_nebius_api_key()
            if not key:
                raise ExactCallError("PROVIDER_UNCONFIGURED")
            adapter = NebiusProvider(
                api_key=key,
                model=request.requested_model,
                base_url=os.getenv("NEBIUS_BASE_URL") or None,
            )
        elif provider == "openrouter":
            adapter = OpenAICompatibleProvider(
                provider="openrouter",
                model=request.requested_model,
                api_key=read_openrouter_api_key(),
                base_url="https://openrouter.ai/api/v1",
            )
        else:
            raise ExactCallError("UNSUPPORTED_STRICT_CPL")
        if fixture_dispatch is not None:
            from .exact import generate_http_exact

            before_send, begin_post = fixture_dispatch
            return generate_http_exact(adapter, request, cancel, deadline, fixture=True,
                                       before_send=before_send, begin_post=begin_post)
        return adapter.generate_exact(request, cancel, deadline, fixture=fixture)

    def _paid_direct_key(self, execution):
        import hashlib
        import hmac

        from runtime.host_authority_platform.core import require_direct_chat_authority

        require_direct_chat_authority(execution, self, 'credential')
        raw = execution._read_credential()
        if (type(raw) is not bytes or re.fullmatch(rb'sk-or-v1-[0-9a-f]{64}', raw) is None
                or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), execution.credential_sha256)):
            raise ExactCallError('DIRECT_CHAT_CREDENTIAL_CHANGED')
        return raw.decode('ascii')

    def _paid_direct_provider(self, execution):
        from .paid_openrouter import _PaidDirectProvider

        key = self._paid_direct_key(execution)
        return _PaidDirectProvider(key, execution.admission.authorization_sha256)

    def _paid_direct_exchange(self, execution, call, provider, cancel, deadline):
        from .exact import _exchange_paid_direct

        return _exchange_paid_direct(self, execution, call, provider, cancel, deadline)

    def strict_known_secrets(self) -> tuple[str, ...]:
        if self._direct_proposals_only:
            return ()
        if self._exact_adapter is not None:
            return (self._exact_adapter.api_key,)
        self._reject_legacy_coding()
        if self.fixture_base_url is not None:
            return ("fixture-key-not-a-real-credential",)
        if self.current_model.startswith("nebius/"):
            value = read_nebius_api_key()
        else:
            try:
                value = read_openrouter_api_key()
            except ExactCallError:
                return ()
        return (value,) if value else ()

    def generate_with_fallback(self, prompt: str) -> str:
        self._reject_legacy_coding()
        if self.current_model.lower() == 'openrouter/' + PAID_QUESTION_MODEL:
            raise ExactCallError('PAID_HOST_AUTHORITY_REQUIRED')
        if self.current_model.startswith('meta_model_api/'):
            raise RuntimeError('META_TYPED_MISSION_REQUIRED')
        if self.fixture_base_url is not None:
            raise RuntimeError("TEST_TRANSPORT_ONLY: ordinary cloud chat is disabled in fixture mode")
        if self.current_model.startswith('nosana/'):
            raise RuntimeError('NOSANA_LIVE_QUALIFICATION_REQUIRED')
        errors: list[str] = []
        tried: set[str] = set()
        for full_model in self._fallback_candidates():
            if full_model in tried:
                continue
            tried.add(full_model)
            try:
                provider = self._build_provider(full_model)
                response = provider.generate(prompt)
                self.provider = provider
                self.current_model = full_model
                self.last_used_model = provider.full_name
                return response
            except Exception as error:
                # Log an explicitly generic substitute, never the caught
                # exception, its context/traceback, model, prompt or body.
                logger.exception(
                    "Legacy provider attempt failed; original exception details redacted",
                    exc_info=(Exception, Exception("Provider failure details redacted"), None),
                )
                errors.append(f"{full_model}: {error}")

        if not errors:
            raise RuntimeError("No enabled cloud providers are configured.")

        raise RuntimeError(
            "No configured cloud provider succeeded. Checked:\n- " + "\n- ".join(errors)
        )

    def switch_model(self, model_name: str) -> str:
        self._reject_legacy_coding()
        if self._fixture_provider == "nosana":
            if model_name != self.current_model:
                raise ValueError("NOSANA_MODEL_NOT_PINNED")
            return self.current_model
        if self._meta_only:
            if model_name != self.current_model:
                raise ValueError('META_PROFILE_MODEL_LOCKED')
            return self.current_model
        normalized = self.normalize_model_name(model_name)
        if (
            self.competition_profile == NEBIUS_COMPETITION_PROFILE
            and not normalized.lower().startswith("nebius/nvidia/nemotron")
        ):
            raise ValueError("Competition profile is locked to Nebius-hosted NVIDIA Nemotron")
        self.current_model = normalized
        self.last_used_model = ""
        self.provider = None
        self.config_path.write_text(
            json.dumps({"model": normalized}, indent=2),
            encoding="utf-8",
        )
        return self.current_model

    def describe(self) -> str:
        if self._strict_coding is not None:
            return self._coding_full_name()
        return self.last_used_model or self.current_model

    def active_fallback_chain(self) -> list[str]:
        if self._strict_coding is not None:
            return []
        return [provider.full_name for provider in self.provider_chain if provider.enabled]

    def available_models(self) -> list[str]:
        if self._direct_proposals_only or self._exact_adapter is not None or self._fixture_provider == "nosana":
            return [self.current_model]
        if self._strict_coding is not None:
            return [self._coding_full_name()]
        if self._meta_only:
            return [self.current_model]
        return [
            f"{alias:<15} -> {model}"
            for alias, model in DEFAULT_MODEL_PRESETS.items()
            if model.split("/", 1)[0] not in REMOVED_PROVIDERS
            and self._provider_is_available(model.split("/", 1)[0])
        ]

    def provider_status(self) -> list[dict[str, object]]:
        if self._strict_coding is not None:
            status = self.coding_status()
            return [{"name": status["provider_id"], "model": status["model_id"], "enabled": True,
                     "available": False, "full_name": self._coding_full_name(),
                     "live_verified": False, "coding_status": status}]
        if self._meta_only:
            return [{'name': 'meta_model_api', 'model': self._meta_provider.diagnostics()['model_id'],
                'enabled': True, 'available': self._meta_provider.mode == 'MOCK',
                'full_name': self.current_model, 'transport': self._meta_provider.mode,
                'live_verified': False}]
        rows: list[dict[str, str | bool]] = []
        for provider in self.provider_chain:
            rows.append(
                {
                    "name": provider.name,
                    "model": provider.model,
                    "enabled": provider.enabled,
                    "available": self._provider_is_available(provider.name),
                    "full_name": provider.full_name,
                }
            )
        return rows

    def unified_catalog(self, *, receipt_view=None, last_fixture_invocation=None):
        """Truthful choices for the bounded unified profile; never reads keys.

        Presence of old provider code or a configured credential is not live
        admission. This catalog neither switches a provider nor enables fallback.
        """
        self._reject_legacy_coding()
        from .meta_model_api import MODEL, PROVIDER
        provider=self._meta_provider
        fixture=provider is not None and provider.mode=='MOCK'
        diagnostic=provider.diagnostics(receipt_view=receipt_view) if provider is not None else {}
        live=diagnostic.get('last_live_receipt')
        base={'live_enabled':False,'billing_status':'UNVERIFIED','automatic_fallback':False,
            'budget_limit_usd':None,'last_invocation':None,'paid_api_calls_verified':None}
        meta={**base,'provider_id':PROVIDER,'model_id':MODEL,
            'availability':'AVAILABLE_OFFLINE' if fixture else 'BLOCKED_EXACT_LIVE_OWNER_GO',
            'mode':'OFFLINE_FIXTURE' if fixture else 'LIVE','selectable':fixture,
            'budget_limit_usd':'0' if fixture else None,'budget_status':'FIXTURE_ZERO_COST' if fixture else 'NOT_AUTHORIZED',
            'last_invocation':last_fixture_invocation if fixture else live,
            'paid_api_calls_verified':0 if live is None else 1,'receipt_count_scope':'LAST_VERIFIED_CORE_RECEIPT',
            'credit_balance':'UNVERIFIED','source_of_truth':'EXISTING_CORE_RECEIPTS',
            'live_gate':'EXACT_CORE_BINDING_BILLING_BUDGET_AND_OWNER_GO_REQUIRED'}
        return {'schema':'aioa.provider-catalog.v1','automatic_fallback':False,
            'selected_provider_id':PROVIDER,'selected_model_id':MODEL,
            'providers':[meta,{**base,'provider_id':'nebius','model_id':DEFAULT_NEBIUS_MODEL,
                'mode':'LIVE','availability':'NOT_BOUND_IN_UNIFIED_PROFILE','selectable':False,
                'budget_status':'UNKNOWN_NO_NEW_SPEND_GO','source_of_truth':'EXISTING_NEBIUS_LEDGER_NOT_IMPORTED'},
                {**base,'provider_id':'local_llama','model_id':'UNSELECTED','mode':'OFFLINE_FIXTURE',
                'availability':'DESIGN_ONLY_NO_INFERENCE','selectable':False,
                'budget_status':'NOT_APPLICABLE','source_of_truth':'NO_INVOCATIONS'}]}

    def model_notice(self, model_name: str) -> str | None:
        if self._strict_coding is not None:
            return "Coding profile is configured data only; LIVE is NOT_CERTIFIED and billing is UNVERIFIED."
        normalized = self.normalize_model_name(model_name)
        provider = normalized.split("/", 1)[0]
        if provider == "gemini":
            return "Gemini uses GEMINI_API_KEY and the google-genai SDK."
        if provider == "openrouter":
            return "OpenRouter uses the protected key store and a matching canonical binding."
        if provider == "nebius":
            return (
                "Nebius Token Factory uses NEBIUS_API_KEY and an official "
                "NEBIUS_BASE_URL; explicit Nebius selection fails closed with no provider fallback."
            )
        if provider == "deepseek":
            return "DeepSeek uses DEEPSEEK_API_KEY and an OpenAI-compatible endpoint."
        if provider == "xai":
            return "Grok uses XAI_API_KEY and the OpenAI-compatible xAI endpoint."
        if provider == "aureon":
            return "Aureon requires a live AUREON_API_BASE_URL. No offline fake mode is used."
        if provider in REMOVED_PROVIDERS:
            return "This provider was removed from the terminal app because it is not configured."
        return None

    def normalize_model_name(self, model_name: str) -> str:
        self._reject_legacy_coding()
        value = model_name.strip()
        if not value:
            raise ValueError("Model name cannot be empty.")

        lowered = value.lower()
        if lowered in DEFAULT_MODEL_PRESETS:
            return DEFAULT_MODEL_PRESETS[lowered]

        if ":" in value and "/" not in value:
            provider, model = value.split(":", 1)
            value = f"{provider.strip()}/{model.strip()}"

        if "/" not in value:
            return f"gemini/{value}"

        provider, model = value.split("/", 1)
        provider = provider.strip().lower()
        model = model.strip()
        if not provider or not model:
            raise ValueError(f"Invalid model name: {model_name}")
        return f"{provider}/{model}"

    def _fallback_candidates(self) -> list[str]:
        if self.current_model.split("/", 1)[0] == "nebius":
            return [self.current_model]
        candidates = [self.current_model]
        candidates.extend(
            provider.full_name
            for provider in self.provider_chain
            if provider.enabled and self._provider_is_available(provider.name)
        )
        return candidates

    def _load_provider_chain(self) -> list[ProviderConfig]:
        if not self.providers_path.exists():
            providers = [ProviderConfig(**payload) for payload in DEFAULT_PROVIDER_CHAIN]
            self.providers_path.write_text(
                json.dumps({"providers": [asdict(provider) for provider in providers]}, indent=2),
                encoding="utf-8",
            )
            return providers

        try:
            payload = json.loads(self.providers_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            payload = {"providers": DEFAULT_PROVIDER_CHAIN}

        providers: list[ProviderConfig] = []
        for item in payload.get("providers", []):
            if not isinstance(item, dict):
                continue
            name = str(item.get("name", "")).strip()
            model = str(item.get("model", "")).strip()
            if name in REMOVED_PROVIDERS:
                continue
            if name and model:
                providers.append(
                    ProviderConfig(
                        name=name,
                        model=model,
                        enabled=bool(item.get("enabled", True)),
                    )
                )

        if not providers:
            return [ProviderConfig(**item) for item in DEFAULT_PROVIDER_CHAIN]

        existing = {(provider.name, provider.model) for provider in providers}
        for item in DEFAULT_PROVIDER_CHAIN:
            key = (item["name"], item["model"])
            if key not in existing:
                providers.append(ProviderConfig(**item))
        return providers

    def _load_model_name(self) -> str:
        if not self.config_path.exists():
            return DEFAULT_MODEL
        try:
            payload = json.loads(self.config_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return DEFAULT_MODEL
        model = str(payload.get("model") or DEFAULT_MODEL)
        provider = model.split("/", 1)[0]
        if provider in REMOVED_PROVIDERS:
            return DEFAULT_MODEL
        return model

    def _build_provider(self, model_name: str) -> ModelProvider:
        provider, model = model_name.split("/", 1)

        if provider == "aureon":
            return AureonProvider(model)
        if provider == "gemini":
            api_key = os.getenv("GEMINI_API_KEY")
            if not api_key:
                raise FileNotFoundError("GEMINI_API_KEY not found")
            return GeminiProvider(api_key, model)
        if provider == "nebius":
            return NebiusProvider(
                api_key=read_nebius_api_key(),
                model=model,
                base_url=os.getenv("NEBIUS_BASE_URL") or None,
            )
        if provider == "openrouter":
            if model.lower() == PAID_QUESTION_MODEL:
                raise ExactCallError('PAID_HOST_AUTHORITY_REQUIRED')
            return OpenAICompatibleProvider(
                provider="openrouter",
                api_key=read_openrouter_api_key(),
                model=model,
                base_url="https://openrouter.ai/api/v1",
            )
        if provider == "deepseek":
            return OpenAICompatibleProvider(
                provider="deepseek",
                api_key=self._load_env_key("DEEPSEEK_API_KEY"),
                model=model,
                base_url=os.getenv("DEEPSEEK_BASE_URL", "https://api.deepseek.com/v1"),
            )
        if provider == "xai":
            return OpenAICompatibleProvider(
                provider="xai",
                api_key=self._load_xai_key(),
                model=model,
                base_url=os.getenv("XAI_BASE_URL", "https://api.x.ai/v1"),
            )
        if provider == "openai-compat":
            return OpenAICompatibleProvider.from_environment(model)
        if provider in REMOVED_PROVIDERS:
            raise ValueError(f"Provider removed from terminal app: {provider}")

        raise ValueError(f"Unsupported provider: {provider}")

    @staticmethod
    def _load_env_key(env_name: str) -> str:
        value = os.getenv(env_name, "").strip()
        if value:
            return value
        raise FileNotFoundError(f"{env_name} not found")

    @staticmethod
    def _load_xai_key() -> str:
        value = os.getenv("XAI_API_KEY", "").strip()
        if value:
            return value
        raise FileNotFoundError("XAI_API_KEY not found")

    def _provider_is_available(self, provider: str) -> bool:
        if self._direct_proposals_only:
            return False
        if provider == "aureon":
            return bool(os.getenv("AUREON_API_BASE_URL", "").strip())
        if provider == "gemini":
            return bool(os.getenv("GEMINI_API_KEY", "").strip())
        if provider == "nebius":
            return self.fixture_base_url is None and bool(read_nebius_api_key())
        if provider == "openrouter":
            if self.fixture_base_url is not None:
                return False
            try:
                return bool(read_openrouter_api_key())
            except ExactCallError:
                return False
        if provider == "xai":
            return bool(os.getenv("XAI_API_KEY", "").strip())
        if provider == "deepseek":
            return bool(os.getenv("DEEPSEEK_API_KEY", "").strip())
        if provider == "openai-compat":
            return (bool(os.getenv("OPENAI_COMPATIBLE_API_KEY", "").strip())
                    and bool(os.getenv("OPENAI_COMPATIBLE_BASE_URL", "").strip()))
        if provider in REMOVED_PROVIDERS:
            return False
        return False
