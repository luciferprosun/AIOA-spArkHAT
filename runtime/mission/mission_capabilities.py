"""Readiness projection for the capabilities bound to the existing coding Core."""

from runtime.mission.mission_intake import MISSION_MODEL_ID, MISSION_PROVIDER_ID

READINESS_STATES = (
    "IMPLEMENTED", "OFFLINE_VERIFIED", "LIVE_VERIFIED", "HELD", "BLOCKED", "NOT_QUALIFIED",
)


def project(mission, *, status=None):
    """Expose bound ports and their scope; qualification comes from verified receipts."""
    bound = {} if mission is None else mission.capabilities()
    collaboration = mission is not None and mission.collaboration is not None
    capabilities = {
        "repository_inspection": (bound.get("CODING"), "MISSION"),
        "coding_and_patch_generation": (bound.get("CODING"), "MISSION"),
        "trusted_validation": (bound.get("CODING"), "MISSION"),
        "critical_prompt_loop": (bound.get("CPL_REVIEW"), "MISSION"),
        "remote_commit_publication": (bound.get("GITHUB_PUBLICATION"), "MISSION"),
        "branch_creation": (bound.get("GITHUB_PUBLICATION"), "MISSION"),
        "draft_pull_request": (bound.get("GITHUB_PUBLICATION"), "MISSION"),
        "github_ci": (bound.get("GITHUB_CI"), "MISSION"),
        "issue_creation": (collaboration, "COLLABORATION"),
        "issue_comment": (collaboration, "COLLABORATION"),
        "pull_request_comment": (collaboration, "COLLABORATION"),
        "review_reply": (collaboration, "COLLABORATION"),
        "completion_report": (bound.get("GITHUB_COLLABORATION"), "MISSION"),
        "memory_hat_evidence": (mission is not None, "MISSION"),
    }
    readiness = {name: {"readiness": "IMPLEMENTED" if enabled else "BLOCKED",
                        "scope": "TEST" if enabled else "NONE", "interface": interface}
                 for name, (enabled, interface) in capabilities.items()}
    if status is not None and mission is not None:
        _apply_evidence(readiness, status)
    return {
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
