"""Owner-selected preimages on the enrolled local Git and offline publication paths."""
from dataclasses import replace
import hashlib
import subprocess
import tempfile
from unittest.mock import patch

import pytest

import test_acr01_coding_cpl as cpl_fixture
import test_acr02_coding_publication as remote_fixture
import test_acr05_coding_mission as mission_fixture
import test_nsn_alpha05a_local_git as local_fixture
from providers.exact import ExactCallError
from runtime.core_admission import Capability
from runtime.mission import mission_capabilities
from runtime.mission.git_publish import git_object
from runtime.mission.git_selection import edit_context
from runtime.mission.modular_local_git import ModularLocalGit
from runtime.mission.worker import CandidateFile, CandidatePatch
from runtime.providers.exact import CancellationToken


NORMALIZE = 'def slug(text):\n    return "-".join(text.lower().split())\n'
SPLIT = 'def slug(text):\n    parts = text.lower().split()\n    return "-".join(parts)\n'
EXTRA = 'def has_text(value):\n    return bool(value.strip())\n'


TASKS = [
    ("normalize-label", "Normalize whitespace and case in a label.", {"src/textutil.py": NORMALIZE}),
    ("extend-label-tools", "Normalize labels and add a text presence helper.",
     {"src/textutil.py": SPLIT, "src/extra.py": EXTRA}),
]


def seed_readback_fixture(case, plan, files):
    """Populate only the disposable Git DB and synthetic PR state for a GET-only test."""
    postimages = {**case.repo.files, **{p: text.encode() for p, text in files.items()}}
    sample = case.repo.commit(postimages)
    tree = case.repo.git("rev-parse", sample + "^{tree}").decode().strip()
    metadata = plan.commit_payload(tree)
    env = dict(case.repo.env)
    for role in ("author", "committer"):
        for key in ("name", "email", "date"):
            env["GIT_" + role.upper() + "_" + key.upper()] = metadata[role][key]
    cmd = ["/usr/bin/git", "--git-dir=" + str(case.repo.path), "commit-tree", tree, "-p", case.repo.base]
    commit = subprocess.run(cmd, input=metadata["message"].encode(), env=env, capture_output=True,
                            check=True, timeout=10).stdout.decode().strip()
    ref = "refs/heads/" + plan.branch
    case.repo.git("update-ref", ref, commit, "0" * 40)
    case.commits[commit] = metadata
    case.created_pull = {"number": 7, "state": "open", "draft": True, "merged": False,
                         "html_url": "https://github.com/" + plan.repository + "/pull/7",
                         "title": plan.title, "body": plan.body, "maintainer_can_modify": False,
                         "head": {"ref": plan.branch, "sha": commit, "repo": case.repository},
                         "base": {"ref": "main", "sha": case.repo.base, "repo": case.repository}}
    return ref, commit


@pytest.mark.parametrize("task_id,prompt,files", TASKS, ids=["edit", "edit-and-create"])
def test_selected_artifact_readback(task_id, prompt, files, record_property):
    case = remote_fixture.PublicationTests()
    validate = cpl_fixture.CodingCPLTests.validate

    def materialize(env, task, worker):
        env.task = replace(task, task_id=task_id, run_id=task_id + "-run", instruction=prompt)
        candidate = tuple(CandidateFile(path, body) for path, body in files.items())
        return validate(env, env.task, worker, files=candidate)

    try:
        with patch.object(cpl_fixture.CodingCPLTests, "validate", materialize):
            case.setUp()
        env = case.case
        env.approve(env.plan())
        assert env.result()["verdict"] == "ACCEPTED"
        context = edit_context(env.snapshot, env.recipe, task_id)
        preimages = {p: git_object("blob", case.repo.files[p]) if p in case.repo.files else None for p in files}
        assert {p: context["base_blobs"][p] for p in files} == preimages
        selected = {**context, "base_blobs": preimages}
        params = {**env.payload, "title": prompt, "body": "Selected changes validated in the enrolled workspace."}
        reader = case.p(Capability.READ)
        for field in ("repository_id", "task_id", "base_ref", "base_sha", "base_tree_sha", "workspace_id", "recipe_sha256"):
            with pytest.raises(ValueError, match="GIT_SELECTED_SOURCE_CHANGED"):
                case.publication.prepare_review(reader, **params, selection={**selected, field: "other"})
        for blobs in ({}, {**preimages, ".github/workflows/test.yml": None}):
            with pytest.raises(ValueError, match="GIT_SELECTED_PATHS_CHANGED"):
                case.publication.prepare_review(reader, **params, selection={**selected, "base_blobs": blobs})
        for path in files:
            with pytest.raises(ValueError, match="GIT_SELECTED_BLOB_CHANGED"):
                case.publication.prepare_review(reader, **params, selection={**selected, "base_blobs": {
                    **preimages, path: "0" * 40}})
        plan = case.publication.prepare(reader, **params, selection=selected)
        assert not plan.preview()["execution_authorized"]
        port = case.publication._readback_api(plan, case.publication._base(plan), case.publication._budget())
        assert case.calls == []
        options = {"check": lambda: env.principal(Capability.READ), "cancel": CancellationToken()}
        case.remote_base = "2" * 40
        with pytest.raises(ValueError, match="GITHUB_BASE_CHANGED"):
            port.preflight(**options)
        case.remote_base = case.repo.base
        port.preflight(**options)
        # A mismatched installed implementation cannot issue even a standalone adapter review.
        catalog = mission_capabilities
        record = catalog._declared(catalog.GITHUB_PUBLICATION_ADAPTER, 1)
        if catalog._implementation_sha256(record["source_files"]) != record["implementation_sha256"]:
            with pytest.raises(ValueError, match="GITHUB_ADAPTER_IMPLEMENTATION_MISMATCH"):
                case.publication.prepare_review(reader, **params, selection=selected)
        else:
            _, review = case.publication.prepare_review(reader, **params, selection=selected)
            assert review["selection"] == selected
        assert case.app.calls == [] and case.posts() == []
        ref, commit = seed_readback_fixture(case, plan, files)
        claim = port.readback(**options)
        assert claim["state"] == "COMMIT_AND_DRAFT_PR_VERIFIED"
        assert (claim["scope"], claim["live_verified"], claim["ref"], claim["commit_sha"]) == ("TEST", False, ref, commit)
        assert claim["blobs"] == {p: hashlib.sha256(body.encode()).hexdigest() for p, body in files.items()}
        assert case.repo.git("rev-parse", commit + "^").decode().strip() == selected["base_sha"]
        assert case.repo.git("rev-parse", commit + "^{tree}").decode().strip() == claim["tree_sha"]
        assert case.repo.git("rev-parse", "refs/heads/main").decode().strip() == selected["base_sha"]
        assert all(channel == "independent" and method == "GET" for channel, method, _, _ in case.calls)
        assert any(url.endswith("/pulls/7") for _, _, url, _ in case.calls)
        case.corrupt = "draft"
        with pytest.raises(ValueError, match="GITHUB_PR_READBACK_MISMATCH"):
            case.publication._readback_api(plan, port.base, case.publication._budget()).readback(**options)
        record_property("transport", "GET_ONLY_SYNTHETIC_GITHUB")
        for key in ("commit_sha", "ref", "tree_sha"):
            record_property(key, claim[key])
    finally:
        case.doCleanups()


@pytest.mark.parametrize("task_id,prompt,files", TASKS, ids=["edit", "edit-and-create"])
def test_local_owner_selection_and_signed_readback(tmp_path, monkeypatch, record_property, task_id, prompt, files):
    enrolled = tmp_path / "local-git"
    enrolled.mkdir(mode=0o700)
    monkeypatch.setattr(tempfile, "tempdir", str(enrolled))
    case = local_fixture.LocalGitCompositionTests()
    try:
        repo_id = "local-" + task_id
        monkeypatch.setattr(cpl_fixture.CodingCPLTests, "repository_id", repo_id)
        case.setUp()
        case.case.task = replace(case.case.task, instruction=prompt, task_id=task_id, run_id=task_id + "-run")
        monkeypatch.setattr(local_fixture, "CANDIDATE", files["src/textutil.py"])
        worker = local_fixture.SyntheticWorker
        candidates = tuple(CandidateFile(p, body) for p, body in files.items())
        monkeypatch.setattr(local_fixture, "SyntheticWorker", lambda _, **kw: worker((CandidatePatch(candidates),), **kw))
        task = case.code()
        case.review(task)
        api = ModularLocalGit(case.case.core, case.case.tasks.scope, tmp_path, case.binding, task["task_id"])
        context = api.edit_context()
        path = "src/textutil.py"
        assert context["repository_id"] == repo_id and context["task_id"] == task_id
        bases = {p: git_object("blob", case.source.files[p]) if p in case.source.files else None for p in files}
        selected = {**context, "base_blobs": bases}
        saved = {**files, "README.md": case.source.files["README.md"].decode()}
        with pytest.raises(ExactCallError, match="SAVED_CANDIDATE_MISMATCH"):
            api.review({**saved, "README.md": "unreviewed\n"}, selection=selected)
        with pytest.raises(ValueError, match="GIT_SELECTED_BLOB_CHANGED"):
            api.review(saved, selection={**selected, "base_blobs": {**bases, path: None}})
        preview = api.review(saved, selection=selected)
        assert preview["selection"] == selected
        exact = case.exact(preview)
        with pytest.raises(ValueError, match="HUMAN_APPROVAL_REQUIRED"):
            case.request("apply", exact, Capability.COMMIT)
        case.request("approve", exact, Capability.OWNER_APPROVAL)
        case.request("apply", exact, Capability.COMMIT)
        receipt = case.verify_local_readback(preview)
        assert api.readback()["receipt"] == receipt
        for p, body in files.items():
            assert case.target.git("cat-file", "blob", receipt["ref"] + ":" + p) == body.encode()
        record_property("repository", repo_id)
        record_property("transport", "LOCAL_BARE_GIT")
        record_property("commit_sha", receipt["commit_sha"])
    finally:
        case.doCleanups()


def test_selected_mission_request_needs_genuine_existing_evidence():
    case = mission_fixture.CodingMissionLifecycleTests()
    try:
        case.setUp()
        case.mission_id = "mission-" + "0" * 64
        with pytest.raises(ValueError, match="GIT_SELECTED_SOURCE_CHANGED"):
            case.act("prepare_publication", selection=None)
        with pytest.raises(ValueError, match="CODING_MISSION_EVIDENCE_REQUIRED"):
            case.act("prepare_publication", selection={})
        assert case.fixture.calls == []
    finally:
        case.doCleanups()
