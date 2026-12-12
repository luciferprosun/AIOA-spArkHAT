"""Readiness projection for the capabilities bound to the existing coding Core."""

import json
import os
import stat
from contextlib import ExitStack
from pathlib import Path, PurePosixPath
from types import MappingProxyType

from runtime.memory_patch.contracts.serialization import canonical_json_bytes, canonical_sha256, sha256_hex
from runtime.memory_patch.persistence.ports import LocalCoreRecordFactory
from runtime.mission.adapter_execution_declarations import EXECUTION_DECLARATIONS
from runtime.mission.adapter_platform_declarations import (
    MEMORY_HAT_ADAPTER, NATIVE_ADAPTER, PLATFORM_DECLARATIONS, SQLITE_ADAPTER,
)
from runtime.mission.adapter_provider_declarations import OPENROUTER_ADAPTER, PROVIDER_DECLARATIONS
from runtime.mission.git_publish import ARTIFACT_FIXTURE_REPOSITORY, ARTIFACT_FIXTURE_REPOSITORY_ID
from runtime.mission.mission_intake import MISSION_MODEL_ID, MISSION_PROVIDER_ID
from runtime.mission.patchset import _stamp
from runtime.mission.warrant import WarrantError, require
from runtime.mobile_gateway.wire import RESPONSE_LIMIT, MobileError, canonical, strict_json

READINESS_STATES = (
    "DECLARED", "IMPLEMENTED", "OFFLINE_VERIFIED", "LIVE_VERIFIED", "DISABLED", "HELD", "BLOCKED", "NOT_QUALIFIED",
)

GITHUB_REPOSITORY_ADAPTER = "acr.repository-inspection"
GITHUB_PUBLICATION_ADAPTER = "acr.github-publication"
GITHUB_COLLABORATION_ADAPTER = "acr.github-collaboration"
GITHUB_CI_ADAPTER = "acr.github-ci"
CODING_WORKER_ADAPTER = "acr.coding-worker"
_GITHUB_ADAPTER_IDS = (GITHUB_REPOSITORY_ADAPTER, GITHUB_PUBLICATION_ADAPTER,
                      GITHUB_COLLABORATION_ADAPTER, GITHUB_CI_ADAPTER)
_GITHUB_CATALOG_SCHEMA = "aioa.acr-github-adapter-manifests.v1"
_CATALOG_SCHEMA = "aioa.adapter-manifests.v1"
_MANIFEST_SCHEMA = "aioa.acr-github-adapter-manifest.v1"
_SOURCE_ROOT = Path(__file__).resolve().parents[2]
_SOURCE_FILE_LIMIT = 1024 * 1024
_GITHUB_DESTINATION = ("https://api.github.com:443",)
_FIXTURE_REPOSITORY = {"id": ARTIFACT_FIXTURE_REPOSITORY_ID, "slug": ARTIFACT_FIXTURE_REPOSITORY}
_UAR01_CHECKPOINT = "f477c8b78ec1aef61bc28b24377964ac1930b083"
_PUBLIC_SOURCE_CHECKPOINT = "014916aa31fc9f679b7da9efddc91edb8ffed4ca"
_CURRENT = object()


def _declare(adapter_id, implementation_sha256, source_files, *, version=1, **contracts):
    legacy = adapter_id in _GITHUB_ADAPTER_IDS
    manifest = {
        "schema": _MANIFEST_SCHEMA if legacy else "aioa.adapter-manifest.v1",
        "adapter_id": adapter_id, "adapter_version": version,
        "implementation_sha256": implementation_sha256, "source_files": source_files,
        "scope": "TEST", "production": "DISABLED", "authority": "NONE",
        "provenance": {"repository": "luciferprosun/AIOA-spArkHAT",
                       "contract_origin": "12ceb5a757a3b52f06323dccbd841750d641f75f" if legacy else _UAR01_CHECKPOINT,
                       "baseline_commit": (_PUBLIC_SOURCE_CHECKPOINT if version == 2 else
                                           "3ce00dd437e87f32215f477f18f9d7ae0855d25e" if legacy else _UAR01_CHECKPOINT)},
        **contracts,
    }
    return canonical_json_bytes({**manifest, "manifest_sha256": canonical_sha256(manifest)})


def _catalog(declarations):
    adapters = {}
    capabilities = set()
    for raw in declarations:
        row = json.loads(raw)
        adapter_id = row["adapter_id"]
        require(adapter_id not in adapters and capabilities.isdisjoint(row["capabilities"]), "GITHUB_ADAPTER_DUPLICATE")
        require(row["authority"] == "NONE", "GITHUB_ADAPTER_MANIFEST_SCHEMA")
        adapters[adapter_id] = raw
        capabilities.update(row["capabilities"])
    return MappingProxyType(adapters)


# These declarations describe the existing Core routes. All route and schema names
# are descriptive identifiers. The Core's registered handlers own execution.
_ADAPTER_MANIFESTS = _catalog((
    _declare(
        GITHUB_REPOSITORY_ADAPTER, "9f2ae32890891d9d451e2475fb642a9ad88423686fef64c3ea1cc081ad856092",
        ("runtime/mission/coding_mission.py", "runtime/mission/git_publish.py", "runtime/mission/git_objects.py",
         "runtime/mission/mission_authority.py", "runtime/mission/mission_intake.py", "runtime/mission/patchset.py"),
        version=2,
        capabilities={"repository_inspection": "inspect_enrolled_export"},
        routes=("coding_mission_inspect",),
        schemas={"input": ("CodingMissionRegistration", "GitSourceSnapshot"),
                 "output": ("aioa.coding-mission-source-inspection.v1",)},
        destinations=(), repository="HOST_ENROLLED_EXACT_SOURCE", methods=(), transport="LOCAL_EXPORT",
        filesystem={"access": "READ", "root": "ENROLLED_EXPORT", "symlinks": "DENY"},
        credentials={"reference": None},
        limits={"source_files": 256, "source_bytes": 1048576, "automatic_retries": 0},
        evidence=("EXACT_MISSION_STAGE", "EXACT_SOURCE_EXPORT"),
        redaction=("PUBLIC_SOURCE_TEXT_ONLY",), audit=("SIGNED_SOURCE_INSPECTION",),
    ),
    _declare(
        GITHUB_PUBLICATION_ADAPTER, "ef42ca0374488e4b3296678c59466b970bcb5be4803b86b8444a5b140eedca27",
        ("runtime/mcp_bridge/github_remote.py", "runtime/meta_hackathon/github_write.py",
         "runtime/mission/coding_mission.py", "runtime/mission/coding_publication.py", "runtime/mission/git_publish.py",
         "runtime/mission/git_objects.py", "runtime/mission/github_qualification.py",
         "runtime/service_guard/service.py"),
        version=2,
        capabilities={"remote_commit_publication": "create_commit", "branch_creation": "create_ref",
                      "draft_pull_request": "create_draft_pull_request"},
        routes=("coding_mission_prepare_publication", "coding_mission_approve_publication",
                "coding_mission_dispatch_publication", "coding_mission_reconcile_publication"),
        schemas={"input": ("aioa.github-artifact-plan.v1", "aioa.github-artifact-remote-operation.v1"),
                 "output": ("aioa.github-write-receipt.v1", "aioa.github-result.v1")},
        destinations=_GITHUB_DESTINATION, repository=_FIXTURE_REPOSITORY, methods=("GET", "POST"),
        transport="OFFLINE_FIXTURE",
        filesystem={"access": "READ", "root": "ENROLLED_EXPORT", "symlinks": "DENY"},
        credentials={"reference": "CORE_GITHUB_APP_INSTALLATION",
                     "permissions": {"contents": "write", "pull_requests": "write"}},
        limits={"wall_seconds": 120, "requests": 48, "response_bytes": RESPONSE_LIMIT, "automatic_retries": 0},
        evidence=("VERIFIED_CPL_ARTIFACT", "EXACT_OWNER_WARRANT", "DURABLE_START", "INDEPENDENT_GET"),
        redaction=("REVIEWED_PUBLIC_CONTENT", "NO_CREDENTIAL_IN_RECEIPT"),
        audit=("SIGNED_APPROVAL", "ONE_ARTIFACT_PLAN", "DURABLE_STEP_MARKERS", "SIGNED_EFFECT_RECEIPT"),
    ),
    _declare(
        GITHUB_COLLABORATION_ADAPTER, "4de937e1ec61abab2d13ae69d3e079d83d01214b05f39263055ac2fc693a5d52",
        ("runtime/mcp_bridge/github_collaboration.py", "runtime/mcp_bridge/github_remote.py",
         "runtime/mission/coding_collaboration.py", "runtime/mission/coding_mission.py",
         "runtime/mission/github_collaboration.py"),
        version=2,
        capabilities={"issue_creation": "create_issue", "issue_comment": "issue_comment",
                      "pull_request_comment": "pr_comment", "review_reply": "review_reply"},
        routes=("read_github_collaboration", "prepare_github_collaboration", "approve_github_collaboration",
                "dispatch_github_collaboration", "reconcile_github_collaboration",
                "coding_mission_prepare_report", "coding_mission_approve_report", "coding_mission_dispatch_report",
                "coding_mission_reconcile_report"),
        schemas={"input": ("aioa.github-collaboration-plan.v1", "aioa.github-collaboration-operation.v1"),
                 "output": ("aioa.github-collaboration-read.v1", "aioa.github-collaboration-receipt.v1")},
        destinations=_GITHUB_DESTINATION, repository=_FIXTURE_REPOSITORY, methods=("GET", "POST"),
        transport="OFFLINE_FIXTURE",
        filesystem={"access": "NONE"},
        credentials={"reference": "CORE_GITHUB_APP_INSTALLATION", "permissions_by_operation": {
            "create_issue": {"issues": "write"}, "issue_comment": {"issues": "write"},
            "pr_comment": {"pull_requests": "write"}, "review_reply": {"pull_requests": "write"},
        }},
        limits={"wall_seconds": 45, "requests": 20, "response_bytes": RESPONSE_LIMIT, "automatic_retries": 0},
        evidence=("EXACT_TARGET_AND_CONTENT", "EXACT_OWNER_WARRANT", "DURABLE_START", "INDEPENDENT_GET"),
        redaction=("NORMALIZED_PUBLIC_CONTENT", "NO_CREDENTIAL_IN_RECEIPT"),
        audit=("SIGNED_APPROVAL", "DURABLE_ATTEMPT_AND_ACK", "SIGNED_EFFECT_RECEIPT"),
    ),
    _declare(
        GITHUB_CI_ADAPTER, "8d84ec370d571ee33758b069629764dc9cef18c21ea64be4c2beb8af5e082b1b",
        ("runtime/mcp_bridge/github_ci.py", "runtime/mcp_bridge/github_remote.py",
         "runtime/mission/coding_ci.py", "runtime/mission/coding_mission.py"),
        version=2,
        capabilities={"github_ci": "observe_exact_head"},
        routes=("coding_mission_observe_ci", "observe_github_ci", "get_github_ci"),
        schemas={"input": ("GitHubCITarget", "GitHubRequiredCheck"),
                 "output": ("aioa.github-ci-observation.v1", "aioa.coding-ci-evidence.v1")},
        destinations=_GITHUB_DESTINATION, repository="ENROLLED_TEST_SOURCE_OR_SIGNED_PUBLICATION", methods=("GET",),
        transport="OFFLINE_FIXTURE",
        filesystem={"access": "NONE"}, credentials={"reference": None},
        limits={"wall_seconds": 45, "requests": 32, "request_seconds": 15, "response_bytes": RESPONSE_LIMIT,
                "required_checks": 8, "automatic_retries": 0},
        evidence=("EXACT_REPOSITORY_PR_HEAD_TREE", "EXACT_WORKFLOW_CHECK_AND_ATTEMPT"),
        redaction=("BOUNDED_TYPED_DIAGNOSTICS", "RAW_LOGS_EXCLUDED"), audit=("SIGNED_CI_EVIDENCE",),
    ),
    *(_declare(**entry) for entry in (*PROVIDER_DECLARATIONS, *EXECUTION_DECLARATIONS, *PLATFORM_DECLARATIONS)),
))


def _read_implementation(root_fd, name):
    reason = "GITHUB_ADAPTER_IMPLEMENTATION_MISMATCH"
    path = PurePosixPath(name)
    require(path.parts and not path.is_absolute() and ".." not in path.parts and path.as_posix() == name, reason)
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with ExitStack() as opened:
        parent = root_fd
        for component in path.parts[:-1]:
            parent = os.open(component, directory_flags, dir_fd=parent)
            opened.callback(os.close, parent)
        fd = os.open(path.name, file_flags, dir_fd=parent)
        with os.fdopen(fd, "rb") as source:
            before = os.fstat(source.fileno())
            require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= _SOURCE_FILE_LIMIT, reason)
            content = source.read(_SOURCE_FILE_LIMIT + 1)
            named = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            require(len(content) == before.st_size
                    and _stamp(before) == _stamp(os.fstat(source.fileno())) == _stamp(named), reason)
    return content


def _implementation_sha256(source_files):
    """Fingerprint bounded, descriptor-confined reads of the packaged sources."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    root_fd = os.open(_SOURCE_ROOT, flags)
    try:
        files = {name: sha256_hex(_read_implementation(root_fd, name)) for name in source_files}
    finally:
        os.close(root_fd)
    return canonical_sha256({"schema": "aioa.acr-adapter-source.v1", "files": files})


def _declared(adapter_id, version=_CURRENT):
    require(type(adapter_id) is str and adapter_id in _ADAPTER_MANIFESTS, "GITHUB_ADAPTER_UNKNOWN")
    manifest = json.loads(_ADAPTER_MANIFESTS[adapter_id])
    require(version is _CURRENT or type(version) is int and version == manifest["adapter_version"],
            "GITHUB_ADAPTER_VERSION_UNKNOWN")
    return manifest


def _check_implementation(manifest):
    try:
        actual = _implementation_sha256(manifest["source_files"])
    except (OSError, RuntimeError):
        raise WarrantError("GITHUB_ADAPTER_IMPLEMENTATION_MISMATCH") from None
    require(actual == manifest["implementation_sha256"], "GITHUB_ADAPTER_IMPLEMENTATION_MISMATCH")


def _check_manifest(manifest):
    require(manifest["authority"] == "NONE" and
            manifest["manifest_sha256"] == canonical_sha256(manifest, exclude_fields=("manifest_sha256",)),
            "GITHUB_ADAPTER_MANIFEST_MISMATCH")
    _check_implementation(manifest)


def checked_adapter_binding(adapter_id, *, scope, version=_CURRENT):
    """Read the exact implementation identity used by an existing Core decision."""
    manifest = _declared(adapter_id, version)
    require(type(scope) is str and scope == manifest["scope"] == "TEST" and manifest["production"] == "DISABLED",
            "GITHUB_ADAPTER_DISABLED")
    _check_manifest(manifest)
    return _manifest_identity(manifest)


def _manifest_identity(manifest):
    return {key: manifest[key] for key in (
        "adapter_id", "adapter_version", "manifest_sha256", "implementation_sha256",
    )}


def mission_tool_contracts(adapter_id, *, bound=()):
    """Describe tools for a host-installed mission adapter. No authority is issued here."""
    manifest = _declared(adapter_id)
    _check_manifest(manifest)
    if bound:
        require(manifest["scope"] == "TEST" and manifest["production"] == "DISABLED",
                "MISSION_TOOL_CONTRACT_UNREGISTERED")
        contracts = {entry["operation"]: {key: value for key, value in entry.items() if key != "operation"}
                     for entry in bound}
    else:
        contracts = {name: {**spec, "effect": manifest["tool_effects"][name]}
                     for name, spec in manifest.get("tool_contracts", {}).items()}
    require(set(contracts) == set(manifest["capabilities"].values()), "MISSION_TOOL_CONTRACT_UNREGISTERED")
    return _manifest_identity(manifest), [
        {"operation": name, **contract, "adapter_id": adapter_id,
         "required_permissions": manifest["required_permissions"],
         "resources": manifest["limits"],
         "environment": contract.get("execution_environment", manifest["transport"]),
         "timeout_seconds": manifest["limits"]["wall_seconds"],
         "cancellation": manifest["cancellation"], "evidence": manifest["evidence"]}
        for name, contract in contracts.items()
    ]


def adapter_review_digest(plan_sha256, binding):
    """Bind the owner's visible review to both the exact plan and adapter."""
    return canonical_sha256({"schema": "aioa.adapter-operation-review.v1",
                             "plan_sha256": plan_sha256, "adapter": binding})


def require_current_adapter_binding(adapter_id, approved_binding, *, scope):
    current = checked_adapter_binding(adapter_id, scope=scope)
    require(type(approved_binding) is dict and approved_binding.keys() == current.keys()
            and all(type(approved_binding[key]) is type(value) and approved_binding[key] == value
                    for key, value in current.items()), "GITHUB_ADAPTER_AUTHORIZATION_STALE")


def require_adapter(adapter_id, *, scope, version=_CURRENT):
    return checked_adapter_binding(adapter_id, scope=scope, version=version)["manifest_sha256"]


def require_current_adapter(adapter_id, approved_sha256, *, scope):
    current = require_adapter(adapter_id, scope=scope)
    require(type(approved_sha256) is str and approved_sha256 == current, "GITHUB_ADAPTER_AUTHORIZATION_STALE")


def validate_adapter_manifests(raw):
    """Verify a detached catalog against the known declarations and local source."""
    require(type(raw) is bytes and 0 < len(raw) <= RESPONSE_LIMIT, "GITHUB_ADAPTER_MANIFEST_SCHEMA")
    try:
        catalog = strict_json(raw, limit=RESPONSE_LIMIT)
    except MobileError:
        raise WarrantError("GITHUB_ADAPTER_MANIFEST_SCHEMA") from None
    require(set(catalog) == {"schema", "adapters"} and catalog["schema"] in (_CATALOG_SCHEMA, _GITHUB_CATALOG_SCHEMA)
            and type(catalog["adapters"]) is list,
            "GITHUB_ADAPTER_MANIFEST_SCHEMA")
    seen = set()
    for candidate in catalog["adapters"]:
        require(type(candidate) is dict, "GITHUB_ADAPTER_MANIFEST_SCHEMA")
        adapter_id = candidate.get("adapter_id")
        _declared(adapter_id, candidate.get("adapter_version"))
        require(adapter_id not in seen, "GITHUB_ADAPTER_DUPLICATE")
        seen.add(adapter_id)
        require(canonical(candidate) == _ADAPTER_MANIFESTS[adapter_id], "GITHUB_ADAPTER_MANIFEST_MISMATCH")
    expected = _GITHUB_ADAPTER_IDS if catalog["schema"] == _GITHUB_CATALOG_SCHEMA else _ADAPTER_MANIFESTS
    require(seen == set(expected), "GITHUB_ADAPTER_MANIFEST_SCHEMA")
    for manifest in catalog["adapters"]:
        _check_manifest(manifest)
    return catalog


_ACR_FAMILIES = {
    GITHUB_REPOSITORY_ADAPTER: "EXECUTION", GITHUB_PUBLICATION_ADAPTER: "GITHUB",
    GITHUB_COLLABORATION_ADAPTER: "GITHUB", GITHUB_CI_ADAPTER: "GITHUB",
}
_ACR_PERMISSIONS = {
    GITHUB_REPOSITORY_ADAPTER: ("CORE_MANAGE", "EXACT_MISSION_SOURCE"),
    GITHUB_PUBLICATION_ADAPTER: ("CORE_OWNER_APPROVAL", "CORE_COMMIT", "EXACT_GITHUB_WARRANT"),
    GITHUB_COLLABORATION_ADAPTER: ("CORE_READ", "CORE_OWNER_APPROVAL", "CORE_COMMIT", "EXACT_GITHUB_WARRANT"),
    GITHUB_CI_ADAPTER: ("CORE_MANAGE", "EXACT_CI_TARGET"),
}


def _descriptor(manifest, bindings):
    adapter_id = manifest["adapter_id"]
    family = manifest.get("family", _ACR_FAMILIES.get(adapter_id))
    scope = bindings.get(adapter_id)
    code = None
    try:
        _check_manifest(manifest)
    except WarrantError as error:
        readiness, availability = "BLOCKED", "UNVERIFIED"
        code = str(error)
    else:
        if adapter_id == NATIVE_ADAPTER:
            readiness, availability = "NOT_QUALIFIED", "DISABLED"
        elif scope is not None:
            readiness, availability = "IMPLEMENTED", "BOUND"
        else:
            readiness = "HELD" if manifest["production"] == "HELD" else "DECLARED"
            availability = "HOST_BINDING_NOT_OBSERVED"
        if scope is None:
            code = manifest.get("blocking_reason") or "EXACT_HOST_BINDING_NOT_OBSERVED"
    credentials = manifest["credentials"]
    return {
        "family": family, "adapter_id": adapter_id, "version": manifest["adapter_version"],
        "readiness": readiness, "qualification": "NOT_QUALIFIED", "production": manifest["production"],
        "availability": {"state": availability, "scope": scope if availability == "BOUND" else None},
        "required_permissions": {"core": list(manifest.get("required_permissions", _ACR_PERMISSIONS.get(adapter_id, ()))),
                                 "credential": credentials.get("permissions", {}),
                                 "credential_by_operation": credentials.get("permissions_by_operation", {})},
        "blocking_reason": code, "manifest_identity": _manifest_identity(manifest),
        "capabilities": sorted(manifest["capabilities"]),
    }


def project(mission, *, status=None, controller=None):
    """Expose bound ports and their scope; qualification comes from verified receipts."""
    bound = {} if mission is None else mission.capabilities()
    collaboration = mission is not None and mission.collaboration is not None
    capabilities = {
        "coding_and_patch_generation": (bound.get("CODING"), "MISSION"),
        "trusted_validation": (bound.get("CODING"), "MISSION"),
        "critical_prompt_loop": (bound.get("CPL_REVIEW"), "MISSION"),
        "completion_report": (bound.get("GITHUB_COLLABORATION"), "MISSION"),
        "memory_hat_evidence": (mission is not None, "MISSION"),
    }
    adapter_bindings = {
        GITHUB_REPOSITORY_ADAPTER: (bound.get("CODING"), "MISSION"),
        GITHUB_PUBLICATION_ADAPTER: (bound.get("GITHUB_PUBLICATION"), "MISSION"),
        GITHUB_COLLABORATION_ADAPTER: (collaboration, "COLLABORATION"),
        GITHUB_CI_ADAPTER: (bound.get("GITHUB_CI"), "MISSION"),
    }
    github = [json.loads(_ADAPTER_MANIFESTS[adapter_id]) for adapter_id in _GITHUB_ADAPTER_IDS]
    for manifest in github:
        capabilities.update(dict.fromkeys(manifest["capabilities"], adapter_bindings[manifest["adapter_id"]]))
    readiness = {name: {"readiness": "IMPLEMENTED" if enabled else "BLOCKED",
                        "scope": "TEST" if enabled else "NONE", "interface": interface}
                 for name, (enabled, interface) in capabilities.items()}
    if status is not None and mission is not None:
        _apply_evidence(readiness, status)
    result = {
        "schema": "aioa.coding-mission-capabilities.v1",
        "readiness_states": list(READINESS_STATES),
        "capabilities": readiness,
        "registration": None if mission is None else mission.registration.to_dict(),
        "provider": None if mission is None else {"provider_id": MISSION_PROVIDER_ID,
                                                  "model_id": MISSION_MODEL_ID, "scope": "TEST"},
        "live": {"models": "HELD", "github": "HELD", "native_writer": "NOT_QUALIFIED"},
        "authority": "NONE",
        "acceptance_granted": False,
    }
    if status is None:
        visible_bindings = {adapter_id: "TEST" for adapter_id, (enabled, _) in adapter_bindings.items() if enabled}
        if bound.get("CODING"):
            visible_bindings[CODING_WORKER_ADAPTER] = "TEST"
        if bound.get("CPL_REVIEW"):
            visible_bindings[OPENROUTER_ADAPTER] = "TEST"
        if mission is not None:
            visible_bindings[MEMORY_HAT_ADAPTER] = "TEST"
            controller = mission.tasks
        if controller is not None and type(controller.journal.ledger.runner._factory) is LocalCoreRecordFactory:
            visible_bindings[SQLITE_ADAPTER] = "LOCAL_CORE"
        manifests = [json.loads(data) for data in _ADAPTER_MANIFESTS.values()]
        result["github_adapter_manifests"] = {"schema": _GITHUB_CATALOG_SCHEMA, "adapters": github}
        result["adapter_manifests"] = {"schema": _CATALOG_SCHEMA, "adapters": manifests}
        result["adapters"] = [_descriptor(manifest, visible_bindings) for manifest in manifests]
    return result


def _apply_evidence(readiness, status):
    # Status is assembled from scoped, verified Core rows by the same controller.
    receipt_capabilities = {
        "inspection": ("repository_inspection",),
        "validation": ("coding_and_patch_generation", "trusted_validation"),
        "publication": ("remote_commit_publication", "branch_creation", "draft_pull_request"),
        "collaboration": ("pull_request_comment", "completion_report"),
        "memory_hat": ("memory_hat_evidence",),
    }
    for field, capabilities in receipt_capabilities.items():
        if status.get(field):
            for name in capabilities:
                readiness[name]["readiness"] = "OFFLINE_VERIFIED"
    if status.get("cpl") and status["cpl"]["status"] == "COMPLETED":
        readiness["critical_prompt_loop"]["readiness"] = "OFFLINE_VERIFIED"
    if status.get("ci"):
        ci_status = status["ci"]["observation"]["status"]
        readiness["github_ci"]["readiness"] = {
            "PASS": "OFFLINE_VERIFIED", "FAIL": "OFFLINE_VERIFIED", "BLOCKED": "BLOCKED",
            "STALE": "HELD", "UNKNOWN": "HELD",
        }.get(ci_status, "IMPLEMENTED")


def selected_publication_qualification():
    """Publish the new review contract without registering an effect adapter."""
    from runtime.mission.git_publish import AIOA_REPOSITORY_ID, REPOSITORY
    from runtime.mission.github_qualification import OWNER_AUTHORITY_MISSING
    from runtime.mission.selected_publication import (
        OPERATION_CLASS, OPERATION_SCHEMA, PLAN_SCHEMA, QUALIFICATION_REQUIRED,
    )

    return {"operation_class": OPERATION_CLASS, "operation_schema": OPERATION_SCHEMA,
            "plan_schema": PLAN_SCHEMA, "repository": REPOSITORY, "repository_id": AIOA_REPOSITORY_ID,
            "base": "refs/heads/main", "base_access": "READ_ONLY", "branch_prefix": "refs/heads/aioa/change-",
            "draft": True, "merge": False, "path_prefixes": ["src/", "docs/", "examples/"], "path_limit": 3,
            "production": "DISABLED", "scope": "REVIEW_ONLY", "reason": QUALIFICATION_REQUIRED,
            "authority_blocker": OWNER_AUTHORITY_MISSING,
            "required_evidence": ["APPROVED_SOURCE_AND_ACTUATOR_IDENTITY", "NATIVE_HOST_ADMISSION",
                                  "EXACT_ONE_USE_OWNER_WARRANT", "INDEPENDENT_REMOTE_GET_READBACK"]}
