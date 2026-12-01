from __future__ import annotations

import json
import logging
import os
import stat
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from runtime_paths import runtime_state_dir

from .aureon_provider import AureonProvider
from .base import ModelProvider
from .exact import NOSANA_MODEL_ID
from .gemini_provider import GeminiProvider
from .nebius import DEFAULT_NEBIUS_MODEL, NebiusProvider
from .openai_compatible import OpenAICompatibleProvider

if TYPE_CHECKING:
    from .coding_contracts import SelectedCodingProfileV2


logger = logging.getLogger(__name__)


# Public protocol marker required by LocalCPLFixture's loopback-only gate.
# This is not an operator credential and must never be used for LIVE transport.
LOCAL_FIXTURE_AUTH_MARKER = "fixture-key-not-a-real-credential"

DEFAULT_MODEL = "openrouter/google/gemma-3-27b-it"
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
}

API_FILE_CANDIDATES = [
    Path.home() / ".config" / "aoia" / "secrets" / "nebius.env",
    Path.home() / ".config" / "aoia" / "secrets" / "openrouter.env",
    Path.home() / ".config" / "aoia" / "secrets" / "gemini.env",
    Path.home() / ".config" / "aoia" / "secrets" / "xai.env",
    Path.home() / ".config" / "aoia" / "secrets" / "deepseek.env",
    Path.home() / ".config" / "nebius" / "api.env",
    Path.home() / ".config" / "openrouter" / "api.env",
    Path.home() / ".config" / "gemini" / "api.env",
    Path.home() / ".config" / "xai" / "api.env",
    Path.home() / ".config" / "grok" / "api.env",
    Path.home() / ".config" / "deepseek" / "api.env",
]
API_FILE_SETTINGS = {
    "nebius": frozenset({"NEBIUS_MODEL", "NEBIUS_BASE_URL"}),
    "openrouter": frozenset({"OPENROUTER_API_KEY"}),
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


def _read_api_file(path: Path, allowed: frozenset[str]) -> dict[str, str]:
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
        if name in allowed and value:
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

    _fixture_provider = "openrouter"

    def __init__(self, project_dir: Path, *, fixture_base_url: str | None = None,
                 state_dir: Path | None = None, meta_only: bool = False,
                 fixture_provider: str = 'openrouter',
                 strict_coding: SelectedCodingProfileV2 | None = None) -> None:
        if fixture_provider not in ('openrouter', 'nosana') or (
                fixture_provider == 'nosana' and (fixture_base_url is None
                                                   or meta_only or strict_coding is not None)):
            raise ValueError('FIXTURE_PROVIDER_NOT_ADMITTED')
        self._fixture_provider = fixture_provider
        self._strict_coding = None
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
        if self._fixture_provider == 'nosana':
            self.current_model = f'nosana/{NOSANA_MODEL_ID}'
            self.provider_chain = [ProviderConfig('nosana', NOSANA_MODEL_ID)]
        self.provider: ModelProvider | None = None
        self.last_used_model = ""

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

    def generate_exact(self, request, cancel, deadline, *, fixture_dispatch=None, expected_fixture_base_url=None):
        """CPL policy on the same manager; never mutates current_model."""
        self._reject_legacy_coding()
        from .exact import ExactCallError

        request.validate()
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
        provider = request.provider_connection_id
        if provider == 'nosana' and not fixture:
            raise ExactCallError('NOSANA_LIVE_QUALIFICATION_REQUIRED')
        if fixture and provider != self._fixture_provider and (
                provider == 'nosana' or self._fixture_provider == 'nosana'):
            raise ExactCallError('FIXTURE_PROVIDER_NOT_ADMITTED')
        if fixture_dispatch is not None and (not fixture or provider != "openrouter"):
            raise ExactCallError("FIXTURE_DISPATCH_REQUIRED")
        if not fixture and provider != "nebius" and not self._provider_is_available(provider):
            raise ExactCallError("PROVIDER_UNCONFIGURED")
        if fixture:
            adapter = OpenAICompatibleProvider(
                provider=provider if provider == 'nosana' else "openrouter",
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
                api_key=self._load_env_key("OPENROUTER_API_KEY"),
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

    def strict_known_secrets(self) -> tuple[str, ...]:
        self._reject_legacy_coding()
        if self.fixture_base_url is not None:
            return ("fixture-key-not-a-real-credential",)
        value = (read_nebius_api_key() if self.current_model.startswith("nebius/")
                 else os.getenv("OPENROUTER_API_KEY", "").strip())
        return (value,) if value else ()

    def generate_with_fallback(self, prompt: str) -> str:
        self._reject_legacy_coding()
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
            return "OpenRouter uses OPENROUTER_API_KEY. Current Gemma preset: google/gemma-3-27b-it."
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
            return OpenAICompatibleProvider(
                provider="openrouter",
                api_key=self._load_env_key("OPENROUTER_API_KEY"),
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
        if provider == "aureon":
            return bool(os.getenv("AUREON_API_BASE_URL", "").strip())
        if provider == "gemini":
            return bool(os.getenv("GEMINI_API_KEY", "").strip())
        if provider == "nebius":
            return self.fixture_base_url is None and bool(read_nebius_api_key())
        if provider == "openrouter":
            return bool(os.getenv("OPENROUTER_API_KEY", "").strip())
        if provider == "xai":
            return bool(os.getenv("XAI_API_KEY", "").strip())
        if provider == "deepseek":
            return bool(os.getenv("DEEPSEEK_API_KEY", "").strip())
        if provider in REMOVED_PROVIDERS:
            return False
        return False
