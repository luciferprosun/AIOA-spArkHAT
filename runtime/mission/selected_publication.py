"""Host-selected publication scope for the enrolled public AIOA repository."""
import re

from runtime.mission.git_objects import git_object
from runtime.mission.git_recipe import require
from runtime.mission.patchset import _protected_change, normalize_patch_relative_path


def check_paths(paths):
    require(type(paths) is tuple and 1 <= len(paths) <= 3
            and all(type(path) is str for path in paths)
            and paths == tuple(sorted(set(paths)))
            and len({path.casefold() for path in paths}) == len(paths), "GITHUB_SELECTION_SCOPE")
    spellings = {}
    for path in paths:
        # A registered task can name small product sources or documents. The number
        # of path components also bounds the existing 15-request App READ port.
        require(re.fullmatch(r"(?:src|examples|docs)/(?:[A-Za-z][A-Za-z0-9_-]{0,31}/)?"
                             r"[A-Za-z][A-Za-z0-9_-]{0,47}\.(?:py|txt|md)", path)
                and all(part.split(".")[0].lower() not in {
                    "con", "aux", "prn", "nul", "setup", "sitecustomize", "usercustomize",
                    *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))
                } for part in path.split("/")), "GITHUB_SELECTION_SCOPE")
        normalize_patch_relative_path(path)
        _protected_change(path.casefold())
        parts = path.split("/")
        for depth in range(1, len(parts)):
            parent = "/".join(parts[:depth])
            require(spellings.setdefault(parent.casefold(), parent) == parent, "GITHUB_SELECTION_PATH_ALIAS")


def selected_entry(path, lookup):
    """Resolve literal components from complete trees, including proven absence."""
    parent = ""
    for part in path.split("/"):
        entries = lookup(parent)
        matches = [name for name in entries if name.casefold() == part.casefold()]
        if not matches:
            return None
        require(matches == [part], "GITHUB_SELECTION_PATH_ALIAS")
        mode, kind, oid = entries[part]
        parent = part if not parent else parent + "/" + part
        if parent == path:
            require((mode, kind) == ("100644", "blob"), "GITHUB_SELECTION_FILE_MODE")
            return oid
        require((mode, kind) == ("040000", "tree"), "GITHUB_SELECTION_PARENT_MODE")


def selection_rows(source):
    """Contents come from the enrolled local projection. Never include bytes in receipts."""
    from runtime.mission.git_publish import GitSourceSnapshot
    from runtime.mission.git_recipe import sha256

    require(type(source) is GitSourceSnapshot and source.publication_projection
            and source.selected_paths, "GITHUB_SELECTION_ENROLLMENT_REQUIRED")
    files = dict(source.files)
    return [{"path": path, "git_blob_sha": git_object("blob", files[path]),
             "sha256": sha256(files[path]), "bytes": len(files[path])}
            if path in files else {"path": path, "git_blob_sha": None, "sha256": None, "bytes": None}
            for path in source.selected_paths]


def verified_selection(source, recipe, patch, capsule_digest, files):
    """Reconstruct the signed candidate diff from enrolled bytes and exact postimages."""
    from runtime.mission.git_publish import VerifiedPatchSet

    selection_rows(source)
    paths = tuple(change.path for change in patch.files)
    require(paths == source.selected_paths == recipe.allowed_paths and set(files) == set(paths)
            and (patch.repository_id, patch.workspace_id, patch.source_base_sha, patch.base_tree_sha256)
            == (source.repository_id, source.workspace_id, source.source_base_sha, source.export_tree_sha256)
            and (recipe.repository_id, recipe.source_base_sha) == (patch.repository_id, patch.source_base_sha),
            "GITHUB_SELECTION_CANDIDATE_CHANGED")
    require(all(change.operation in ("ADD", "MODIFY") and change.after.mode == 0o644
                and (change.before is None or change.before.mode == 0o644) for change in patch.files),
            "GITHUB_SELECTION_FILE_MODE")
    before = dict(source.files)
    postimages = tuple((path, files[path].encode()) for path in paths)
    preimages = tuple((path, before.get(path)) for path in paths)
    return VerifiedPatchSet(patch, postimages, capsule_digest, preimages)


OPERATION_CLASS = "GITHUB_REVIEWED_PATCH_COMMIT_PR_V1"
OPERATION_SCHEMA = "aioa.github-reviewed-patch-operation.v1"
PLAN_SCHEMA = "aioa.github-selected-patch.v1"
QUALIFICATION_REQUIRED = "VERSIONED_MODIFY_ACTUATOR_QUALIFICATION"


def build_selected_review(*, base_sha, base, preimages, files, operation_id, issued_at, title, body,
                          source_receipt, session_id, epoch):
    """Build the existing exact plan and closed envelope solely for review."""
    from runtime.memory_patch.contracts.serialization import canonical_sha256
    from runtime.mission.git_publish import AIOA_REPOSITORY_ID, SelectedGitPlan, VerifiedPatchSet, sha256
    from runtime.mission.patchset import BoundedPatchSetPolicy, FileIdentity, SourceIdentity, _Tree, _TreeFile, _tree_digest
    from runtime.mission.worker import Task

    paths = tuple(sorted(preimages))
    check_paths(paths)
    require(set(paths) == {row["path"] for row in files} and len(paths) == len(files),
            "GITHUB_SELECTION_SCOPE")
    require(all((preimages[row["path"]] is None) == (row["operation"] == "ADD") for row in files),
            "GITHUB_SELECTION_PREIMAGE_CHANGED")

    def projected_tree(images):
        entries = {path: _TreeFile(FileIdentity(sha256(raw), len(raw), 0o644), raw)
                   for path, raw in images.items() if raw is not None}
        return _Tree(_tree_digest(entries), entries)

    before = projected_tree(preimages)
    after = {row["path"]: row["content"].encode() for row in files}
    task = Task(operation_id, operation_id, operation_id, str(AIOA_REPOSITORY_ID), base_sha,
                "Review bounded GitHub proposal", issued_at + 60)
    source = SourceIdentity(task.repository_id, task.workspace_id, base_sha, before.digest)
    patch = BoundedPatchSetPolicy._derive(before, projected_tree(after), source, task, operation_id)
    ordered = tuple(sorted(after.items()))
    source_digest = canonical_sha256(source_receipt)
    capsule_digest = canonical_sha256({"source": source_digest, "patchset": patch.patchset_sha256})
    verified = VerifiedPatchSet(patch, ordered, capsule_digest, tuple(sorted(preimages.items())))
    plan = SelectedGitPlan(
        title=title, body=body, operation_id=operation_id, issued_at=issued_at,
        base_sha=base_sha, base_tree_sha=base.sha, source_sha=base_sha, patch=verified,
        capsule_digest=capsule_digest, source_snapshot_digest=source_digest, recipe_digest=task.digest,
        source_reply_sha256=canonical_sha256({"title": title, "body": body, "files": files}),
        source_receipt_sha256=source_digest, openrouter_read_context_sha256=source_digest,
    )
    tree = plan.tree_for(base)
    operation = {
        "operation_class": OPERATION_CLASS,
        "target_fingerprint": "sha256:" + canonical_sha256(
            {"repository": plan.repository, "repository_id": plan.repository_id}),
        "expected_target_revision": "git-" + base_sha,
        "payload": {
            "schema": OPERATION_SCHEMA, "repository_id": plan.repository_id,
            "principal_session_id": session_id, "policy_epoch": epoch, "mode": "REVIEW_ONLY",
            "plan": plan.payload(), "plan_digest": plan.digest, "tree_sha": tree.sha,
            "commit_sha": plan.commit_sha_for_tree(tree.sha),
        },
    }
    require_review_operation(operation, session_id=session_id, epoch=epoch)
    return plan, operation


def require_review_operation(operation, *, session_id, epoch):
    """Check the closed Native review envelope before any effect admission."""
    from runtime.memory_patch.contracts.serialization import canonical_sha256
    from runtime.mission.git_publish import (
        AIOA_GITHUB_APP_ID, AIOA_GITHUB_INSTALLATION_ID, AIOA_REPOSITORY_ID, REPOSITORY, canonical, sha256,
    )

    require(type(operation) is dict and set(operation) == {
        "operation_class", "target_fingerprint", "expected_target_revision", "payload"
    } and operation["operation_class"] == OPERATION_CLASS, "GITHUB_SELECTION_OPERATION_BINDING")
    payload = operation["payload"]
    require(type(payload) is dict and set(payload) == {
        "schema", "repository_id", "principal_session_id", "policy_epoch", "mode", "plan",
        "plan_digest", "tree_sha", "commit_sha"
    } and payload["schema"] == OPERATION_SCHEMA and payload["mode"] == "REVIEW_ONLY"
        and type(payload["repository_id"]) is int and payload["repository_id"] == AIOA_REPOSITORY_ID
        and payload["principal_session_id"] == session_id and type(session_id) is str and bool(session_id)
        and type(payload["policy_epoch"]) is int and payload["policy_epoch"] == epoch,
        "GITHUB_SELECTION_OPERATION_BINDING")

    plan = payload["plan"]
    require(type(plan) is dict and plan.get("schema") == PLAN_SCHEMA and plan.get("repository") == REPOSITORY
            and plan.get("repository_id") == AIOA_REPOSITORY_ID
            and plan.get("app_id") == AIOA_GITHUB_APP_ID and plan.get("installation_id") == AIOA_GITHUB_INSTALLATION_ID
            and type(plan.get("operation_id")) is str and re.fullmatch(r"[a-f0-9]{32}", plan["operation_id"])
            and plan.get("base_ref") == "main" and plan.get("branch") == "aioa/change-" + plan["operation_id"]
            and plan.get("draft") is True and plan.get("force") is False and plan.get("merge") is False
            and plan.get("maintainer_can_modify") is False and plan.get("write_retry_limit") == 0
            and plan.get("api_request_limit") == 48 and "spark_report" not in plan,
            "GITHUB_SELECTION_OPERATION_SCOPE")
    git_digests = [plan.get("base_sha"), plan.get("base_tree_sha"), payload["tree_sha"], payload["commit_sha"]]
    require(all(type(value) is str and re.fullmatch(r"[a-f0-9]{40}", value) for value in git_digests),
            "GITHUB_SELECTION_OPERATION_BINDING")
    files, before, manifest = (plan.get(key) for key in ("files", "base_blobs", "manifest"))
    require(type(files) is dict and type(before) is dict and type(manifest) is dict
            and set(files) == set(before) == set(manifest) and all(type(path) is str for path in files),
            "GITHUB_SELECTION_OPERATION_SCOPE")
    check_paths(tuple(sorted(files)))
    require(all(oid is None or type(oid) is str and re.fullmatch(r"[a-f0-9]{40}", oid) for oid in before.values())
            and all(type(text) is str for text in files.values()), "GITHUB_SELECTION_OPERATION_BINDING")
    for path, text in files.items():
        raw = text.encode("utf-8")
        require(len(raw) <= 8192 and manifest[path] == {"sha256": sha256(raw),
                "git_blob_sha": git_object("blob", raw), "bytes": len(raw), "mode": "100644"},
                "GITHUB_SELECTION_OPERATION_BINDING")
    evidence = ("diff_sha256", "source_snapshot_sha256", "recipe_sha256", "patchset_sha256",
                "candidate_capsule_sha256", "source_receipt_sha256", "openrouter_read_context_sha256")
    require(all(type(plan.get(key)) is str and re.fullmatch(r"[a-f0-9]{64}", plan[key]) for key in evidence)
            and payload["plan_digest"] == sha256(canonical(plan))
            and operation["expected_target_revision"] == "git-" + plan["base_sha"]
            and operation["target_fingerprint"] == "sha256:" + canonical_sha256(
                {"repository": REPOSITORY, "repository_id": AIOA_REPOSITORY_ID}),
            "GITHUB_SELECTION_OPERATION_BINDING")
