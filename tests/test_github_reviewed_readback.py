"""GET-only acceptance for independently reading the base and head of a reviewed change."""
from dataclasses import replace
import hashlib
import json
from unittest.mock import patch

import pytest

import test_acr01_coding_cpl as cpl_fixture
import test_acr02_coding_publication as publication_fixture
import test_git_selected_files as selection_fixture
import test_github_remote_execution as protocol_fixture
from runtime.core_admission import Capability
from runtime.mcp_bridge.github_remote import GitHubCreateOnly
from runtime.mission.git_publish import AIOA_GITHUB_INSTALLATION_ID, git_object
from runtime.mission.git_selection import edit_context
from runtime.mission.worker import CandidateFile
from runtime.providers.exact import CancellationToken


@pytest.fixture(scope="module")
def reviewed_edit():
    case = publication_fixture.PublicationTests()
    files = {"src/textutil.py": selection_fixture.SPLIT, "src/extra.py": selection_fixture.EXTRA}
    validate = cpl_fixture.CodingCPLTests.validate

    def materialize(env, task, worker):
        return validate(env, task, worker, files=tuple(CandidateFile(p, body) for p, body in files.items()))

    try:
        with patch.object(cpl_fixture.CodingCPLTests, "validate", materialize):
            case.setUp()
        env = case.case
        env.approve(env.plan())
        assert env.result()["verdict"] == "ACCEPTED"
        selected = edit_context(env.snapshot, env.recipe, env.task.task_id)
        assert set(selected["base_blobs"]) == set(files)
        plan = case.publication.prepare(case.p(Capability.READ), **env.payload, title="Update labels",
                                        body="Reviewed edit and add.", selection=selected)
        selection_fixture.seed_readback_fixture(case, plan, files)
        yield case, plan, files
        assert not case.posts() and case.app.calls == []
    finally:
        case.doCleanups()


@pytest.mark.parametrize("fault", ["none", "base-commit", "base-tree"])
def test_independent_read_of_reviewed_blobs_and_diff(reviewed_edit, fault):
    case, plan, files = reviewed_edit
    reads = []
    prefix = case.prefix
    base_url = prefix + "/git/commits/" + plan.base_sha
    tree_url = prefix + "/git/trees/" + plan.base_tree_sha + "?recursive=1"

    def observe(method, path, body, bearer, cancel, timeout):
        assert (method, body, bearer) == ("GET", None, None)
        reads.append(path)
        status, raw = case.read_transport(method, path, body, bearer, cancel, timeout)
        if fault == "base-commit" and path == base_url:
            data = json.loads(raw)
            data["tree"]["sha"] = "0" * 40
            return status, json.dumps(data).encode()
        if fault == "base-tree" and path == tree_url:
            data = json.loads(raw)
            next(row for row in data["tree"] if row["path"] == "src/textutil.py")["sha"] = "0" * 40
            return status, json.dumps(data).encode()
        return status, raw

    port = GitHubCreateOnly(plan, case.publication._base(plan), None, mode="OFFLINE_FIXTURE", transport=observe)
    args = {"check": lambda: case.p(Capability.READ), "cancel": CancellationToken()}
    if fault != "none":
        code = "GITHUB_BASE_CHANGED" if fault == "base-commit" else "GITHUB_TREE_HASH_MISMATCH"
        with pytest.raises(ValueError, match=code):
            port.readback(**args)
        return
    result = port.readback(**args)
    assert result["state"] == "COMMIT_AND_DRAFT_PR_VERIFIED" and not result["live_verified"]
    expected = {p: {"before": git_object("blob", case.repo.files[p]) if p in case.repo.files else None,
                    "after": git_object("blob", body.encode())} for p, body in files.items()}
    assert result["reviewed_changes"] == {"diff_sha256": hashlib.sha256(plan.diff_bytes()).hexdigest(),
                                          "git_blobs": expected}
    assert base_url in reads and tree_url in reads
    assert reads[-2:] == [prefix + "/git/ref/heads/main", prefix + "/git/ref/heads/" + plan.branch]
    assert port.request_count == len(reads) <= plan.payload()["api_request_limit"]


def native_protocol(files):
    case = protocol_fixture.RemoteExecutionTests()
    case.setUp()
    plan = case.plan = replace(case.plan, files=files, aioa_repository=True)
    case.tree = plan.tree_for(case.base)
    case.commit = plan.commit_sha_for_tree(case.tree.sha)
    case.credential = replace(case.credential, repository=plan.repository, repository_id=plan.repository_id,
                              installation_id=AIOA_GITHUB_INSTALLATION_ID, plan_digest=plan.digest)
    return case


@pytest.mark.parametrize("fault", ["none", "moved", "unprotected"])
def test_native_plan_rechecks_base_after_draft_read(fault):
    case = native_protocol({"agent-demo/label.py": b"VALUE = 1\n"})
    plan = case.plan
    prefix = "/repos/" + plan.repository
    case.objects.update({prefix + path: {} for path in ("/git/trees", "/git/commits", "/git/refs", "/pulls")})
    after_pr = False

    def observe(method, path, *args):
        nonlocal after_pr
        assert method == "GET"
        status, raw = case.transport(method, path, *args)
        if path == prefix + "/pulls/1":
            after_pr = True
        if after_pr and fault == "moved" and path == prefix + "/git/ref/heads/main":
            data = json.loads(raw)
            data["object"]["sha"] = "0" * 40
            return status, json.dumps(data).encode()
        if after_pr and fault == "unprotected" and path == prefix + "/branches/main":
            data = json.loads(raw)
            data["protected"] = False
            return status, json.dumps(data).encode()
        return status, raw

    port = GitHubCreateOnly(plan, case.base, case.credential, mode="OFFLINE_FIXTURE", transport=observe)
    if fault == "none":
        observed = port.readback(check=case.check, cancel=case.cancel)
        assert observed["state"] == "COMMIT_AND_DRAFT_PR_VERIFIED" and not observed["live_verified"]
        assert [p for _, p, _ in case.calls][-3:] == [prefix + "/git/ref/heads/main",
            prefix + "/branches/main", prefix + "/git/ref/heads/" + plan.branch]
    else:
        code = "GITHUB_BASE_CHANGED" if fault == "moved" else "GITHUB_MAIN_PROTECTION_UNVERIFIED"
        with pytest.raises(ValueError, match=code):
            port.readback(check=case.check, cancel=case.cancel)
    assert after_pr and case.markers == {}


def test_final_reads_fit_the_existing_native_request_limit(record_property):
    files = {f"agent-demo/label{n}.py": f"VALUE = {n}\n".encode() for n in range(4)}
    case = native_protocol(files)
    port = GitHubCreateOnly(case.plan, case.base, case.credential, mode="OFFLINE_FIXTURE", transport=case.transport)
    result = port.execute(check=case.check, cancel=case.cancel, begin_step=case.begin)
    assert result["remote_effect_verified"] and not result["live_verified"]
    # Five proposal GETs plus installation identity, token and the repository-scope check.
    prefix_requests = 8
    assert len(case.calls) == port.request_count
    assert prefix_requests + port.request_count <= case.plan.payload()["api_request_limit"] == 48
    record_property("observed_transport_requests", port.request_count)
    record_property("reserved_proposal_and_credential_requests", prefix_requests)
