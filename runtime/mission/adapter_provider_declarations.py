"""Provider metadata for the Core adapter projection."""


OPENROUTER_ADAPTER = "provider.openrouter"
NEBIUS_ADAPTER = "provider.nebius"
NVIDIA_ADAPTER = "provider.nvidia-integrate"

_EXACT_HTTP_SOURCE_FILES = (
    "runtime/mission/agent_identity.py",
    "runtime/mission/model_entrypoint.py",
    "runtime/mission/modular_capabilities.py",
    "runtime/providers/base.py",
    "runtime/providers/exact.py",
    "runtime/providers/messages.py",
    "runtime/providers/openai_compatible.py",
)
_EXACT_HTTP = "OPENAI_COMPATIBLE_EXACT_HTTP"


PROVIDER_DECLARATIONS = (
    {
        "adapter_id": OPENROUTER_ADAPTER,
        "implementation_sha256": "cf2326e64a64ab0232d2bc28dfd58642d05b4279bb1e97eea26e69f45db7818a",
        "version": 2,
        "source_files": (
            "runtime/critical_loop/fixture.py",
            "runtime/critical_loop/live_budget.py",
            "runtime/critical_loop/policy.py",
            "runtime/critical_loop/service.py",
            "runtime/mission/coding_cpl.py",
            "runtime/providers/config.py",
            *_EXACT_HTTP_SOURCE_FILES,
        ),
        "family": "MODEL_PROVIDER",
        "scope": "TEST",
        "production": "DISABLED",
        "required_permissions": ("OWNER_APPROVAL", "CORE_COMMIT", "EXACT_CPL_FIXTURE_WARRANT", "RISK_RESERVATION"),
        "capabilities": {"critical_prompt_loop": "exact_cpl_fixture_generate"},
        "routes": ("coding_mission_plan_cpl", "coding_mission_approve_cpl", "plan_cpl", "approve_cpl"),
        "schemas": {
            "input": ("ExactRequest", "aioa.coding-cpl-candidate.v1", "aioa.local-operation.v2"),
            "output": ("ProviderResult", "aioa.coding-cpl-receipt.v1"),
        },
        "destinations": ("HOST_ENROLLED_HTTP_IPV4_LOOPBACK",),
        "methods": ("POST",),
        "filesystem": {"access": "NONE"},
        "credentials": {"reference": "LOCAL_CPL_FIXTURE_MARKER"},
        "limits": {
            "model": "fixture/synthetic", "calls_per_run": 5, "input_admission_units": 32768,
            "draft_tokens": 1024, "critic_tokens": 512, "revision_tokens": 1024, "response_bytes": 65536,
            "request_seconds": 30, "run_seconds": 180, "money_nano_usd": 0, "automatic_retries": 0,
        },
        "evidence": ("SIGNED_CORE_APPROVAL", "EXACT_FIXTURE_DESTINATION", "EXACT_REQUEST_SHA256", "CPL_TRACE"),
        "redaction": ("SANITIZED_PROVIDER_DIAGNOSTICS", "BOUNDED_ADVISORY_OUTPUT"),
        "audit": ("DURABLE_START", "RISK_ONLY_RESERVATION", "HELD_ON_UNCERTAIN_DELIVERY"),
        "transport": _EXACT_HTTP,
    },
    {
        "adapter_id": NEBIUS_ADAPTER,
        "implementation_sha256": "22cbe72dd1f439fbb7e9070c7f830df0ae83efdfa319e4e10ac1561f8be8221d",
        "version": 2,
        "source_files": (
            "runtime/providers/config.py",
            "runtime/providers/nebius.py",
            "runtime/providers/nebius_routing.py",
            *_EXACT_HTTP_SOURCE_FILES,
        ),
        "family": "MODEL_PROVIDER",
        "scope": "DESCRIPTIVE",
        "production": "HELD",
        "blocking_reason": "NO_ENROLLED_NEBIUS_BINDING_IN_THE_GOVERNED_CPL_FIXTURE",
        "required_permissions": ("EXACT_MODEL_CONNECTION", "HOST_CREDENTIAL_REFERENCE", "EXISTING_CALLER_ADMISSION"),
        "capabilities": {"exact_advisory": "exact_token_factory_generation"},
        "routes": ("ProviderManager.generate_exact", "NebiusProviderPort.request"),
        "schemas": {"input": ("ExactRequest", "ProviderRequest"), "output": ("ProviderResult", "ProviderResponse")},
        "destinations": (
            "https://api.tokenfactory.nebius.com/v1/chat/completions",
            "OFFICIAL_TOKEN_FACTORY_REGIONAL_HTTPS_ENDPOINTS",
        ),
        "methods": ("POST",),
        "filesystem": {"access": "NONE"},
        "credentials": {"reference": "NEBIUS_API_KEY", "resolution": "HOST_PROVIDER_BOUNDARY"},
        "limits": {
            "transport_attempts": 1, "input_admission_units": 65536, "output_tokens": 4096,
            "response_bytes": 262144, "request_seconds": 30, "automatic_retries": 0,
        },
        "evidence": ("EXACT_RESPONSE_MODEL", "ADVISORY_ONLY", "TYPED_PROVIDER_RESULT"),
        "redaction": ("SANITIZED_PROVIDER_DIAGNOSTICS", "NO_RAW_PROVIDER_ERROR_BODY"),
        "audit": ("EXISTING_CALLER_ACCOUNTING", "POSSIBLE_DELIVERY_RETAINS_UNCERTAINTY"),
        "transport": _EXACT_HTTP,
    },
    {
        "adapter_id": NVIDIA_ADAPTER,
        "implementation_sha256": "a232fb20ca18de357bb8c8098defbff0eaa1ed42cda1938c931fd4ea89988eef",
        "source_files": (
            "runtime/mission/agent_identity.py",
            "runtime/mission/lite_cli.py",
            "runtime/mission/lite_contracts.py",
            "runtime/mission/model_entrypoint.py",
            "runtime/mission/modular_capabilities.py",
            "runtime/providers/live_gate.py",
            "runtime/providers/nvidia.py",
            "runtime/providers/safety.py",
        ),
        "family": "MODEL_PROVIDER",
        "scope": "DESCRIPTIVE",
        "production": "HELD",
        "blocking_reason": "NO_ENROLLED_NVIDIA_BINDING_IN_THE_GOVERNED_CPL_FIXTURE",
        "required_permissions": ("EXACT_MODEL_CONNECTION", "HOST_CREDENTIAL_REFERENCE", "ONE_USE_LIVE_CALL_PERMIT"),
        "capabilities": {"lite_readonly_advice": "fixed_model_advisory"},
        "routes": ("run_lite_cli", "NvidiaProvider.request"),
        "schemas": {
            "input": ("ProviderRequest",),
            "output": ("ProviderResponse", "aioa-readonly-advice-v1", "aioa-nachwg-claims-v1", "aioa-service-proposal-v1"),
        },
        "destinations": ("https://integrate.api.nvidia.com/v1/chat/completions",),
        "methods": ("POST",),
        "filesystem": {"access": "NONE"},
        "credentials": {"reference": "NVIDIA_API_KEY", "resolution": "AFTER_PERMIT_CHECK"},
        "limits": {
            "model": "nvidia/nemotron-3.5-lightning-30b-a3b", "transport_attempts": 1,
            "request_bytes": 16384, "output_tokens": 2048, "response_bytes": 24000,
            "request_seconds": 120, "sse_events": 4096, "automatic_retries": 0,
        },
        "evidence": ("EXACT_RESPONSE_MODEL", "ADVISORY_ONLY", "BOUNDED_TYPED_PROVIDER_RESULT"),
        "redaction": ("BOUNDED_PROVIDER_DIAGNOSTICS", "NO_RAW_PROVIDER_ERROR_BODY"),
        "audit": ("DURABLE_ONE_USE_LIVE_PERMIT", "EXACT_REQUEST_BYTES", "UNKNOWN_QUARANTINE_WHEN_BOUND"),
        "transport": "FIXED_HTTPS_SSE",
    },
)
