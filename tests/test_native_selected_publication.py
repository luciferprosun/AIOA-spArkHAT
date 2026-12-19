"""Versioned Native selection acceptance. Git is real and disposable, GitHub is a test port."""
import base64
from dataclasses import asdict, replace
from datetime import UTC, datetime
import hashlib
import json
import os
import shutil
import subprocess
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from runtime.mcp_bridge import github_remote, native_read
from runtime.meta_hackathon import github_write
from runtime.mission.git_publish import (
    AIOA_GITHUB_INSTALLATION_ID, AIOA_REPOSITORY_ID, GitSourceSnapshot, GitTreeSnapshot,
    REPOSITORY, RemoteGitPlan, SelectedGitPlan, git_object,
)
from runtime.mission.openrouter_handoff import OpenRouterHandoff
from runtime.mission.patchset import BoundedPatchSetPolicy
from runtime.mission.project_recipe import PythonFunctionCase, PythonRepositoryRecipe
from runtime.mission.repair import TEST_STAGES
from runtime.mission.sandbox_contracts import PYTHON_ARGV
from runtime.mission.selected_publication import selection_rows
from runtime.mission.worker import Task
from runtime.mobile_gateway import wire
from runtime.providers.exact import CancellationToken


class GitPort:
    """A local Git object database and a synthetic draft PR with separate writer and reader ports."""

    def __init__(self, directory):
        self.repo = directory
        self.repo.mkdir()
        self.git("init", "-q", "-b", "main")
        data = {"LICENSE": "Public fixture\n", "src/units.py": "def twice(x):\n    return x + x\n",
                ".github/workflows/check.yml": "name: retained\n", "docs/note.md": "First note.\n"}
        for path, body in data.items():
            dest = self.repo / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(body)
        self.git("add", ".")
        self.git("commit", "-qm", "Fixture base")
        self.base = self.rev("main")
        self.calls = []
        self.pr = None
        self.head_reads = 0
        self.drift_at = None
        self.bad_blob = False

    def git(self, *args, data=None, env=None):
        config = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                  "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
                  "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.invalid", **(env or {})}
        return subprocess.run(["/usr/bin/git", "-C", str(self.repo), *args], input=data, capture_output=True,
                              check=True, timeout=4, env=config).stdout

    def rev(self, ref):
        return self.git("rev-parse", "--verify", ref).decode().strip()

    def tree(self, oid, recursive=False):
        args = ["-r", "-t"] if recursive else []
        entries = []
        for row in self.git("ls-tree", "-z", *args, oid).split(b"\0"):
            if row:
                header, path = row.decode().split("\t", 1)
                mode, kind, child = header.split()
                entries.append({"mode": mode, "type": kind, "sha": child, "path": path})
        return {"sha": oid, "truncated": False, "tree": entries}

    def ref(self, name):
        return {"ref": "refs/heads/" + name, "object": {"type": "commit", "sha": self.rev("refs/heads/" + name)}}

    def get(self, path):
        prefix = "/repos/" + REPOSITORY
        assert path.startswith(prefix)
        route = path[len(prefix):]
        if not route:
            return dict(id=AIOA_REPOSITORY_ID, full_name=REPOSITORY, default_branch="main",
                        private=False, archived=False, disabled=False)
        if route == "/branches/main":
            return {"name": "main", "protected": True, "commit": {"sha": self.rev("main")}}
        if route.startswith("/git/ref/heads/"):
            name = route.removeprefix("/git/ref/heads/")
            if name == "main":
                self.head_reads += 1
                if self.head_reads == self.drift_at:
                    return {"ref": "refs/heads/main", "object": {"type": "commit", "sha": "1"*40}}
            return self.ref(name)
        if route.startswith("/git/blobs/"):
            oid = route.rsplit("/", 1)[1]
            raw = self.git("cat-file", "blob", oid)
            if self.bad_blob:
                raw += b"changed"
            return {"sha": oid, "size": len(raw), "encoding": "base64", "content": base64.b64encode(raw).decode()}
        if route.startswith("/git/trees/"):
            oid, _, recursive = route.rsplit("/", 1)[1].partition("?")
            return self.tree(oid, bool(recursive))
        if route.startswith("/git/commits/"):
            oid = route.rsplit("/", 1)[1]
            raw = self.git("cat-file", "commit", oid).decode()
            headers, msg = raw.split("\n\n", 1)
            parents = [{"sha": line[7:]} for line in headers.splitlines() if line.startswith("parent ")]
            values = self.git("show", "-s", "--format=%an%x00%ae%x00%at%x00%cn%x00%ce%x00%ct", oid).decode().rstrip("\n").split("\0")
            def identity(start):
                name, email, seconds = values[start:start + 3]
                date = datetime.fromtimestamp(int(seconds), UTC).isoformat().replace("+00:00", "Z")
                return {"name": name, "email": email, "date": date}
            return {"sha": oid, "tree": {"sha": self.rev(oid + "^{tree}")}, "parents": parents, "message": msg,
                    "author": identity(0), "committer": identity(3)}
        if route.startswith("/pulls?"):
            return [] if not self.pr else [{"number": 1}]
        assert route == "/pulls/1" and self.pr
        identity = {"id": AIOA_REPOSITORY_ID, "full_name": REPOSITORY}
        head = self.pr["head"]
        return {**self.pr, "number": 1, "id": 7001, "user": {"id": 601}, "state": "open", "merged": False,
                "html_url": "https://github.com/" + REPOSITORY + "/pull/1",
                "head": {"ref": head, "sha": self.rev("refs/heads/"+head), "repo": identity},
                "base": {"ref": "main", "sha": self.rev("main"), "repo": identity}}

    def post(self, path, body):
        prefix = "/repos/" + REPOSITORY
        if path == prefix+"/git/trees":
            index = {"GIT_INDEX_FILE": str(self.repo.parent/"write-index")}
            self.git("read-tree", body["base_tree"], env=index)
            for row in body["tree"]:
                assert (row["mode"], row["type"]) == ("100644", "blob")
                oid = self.git("hash-object", "-w", "--stdin", data=row["content"].encode()).decode().strip()
                self.git("update-index", "--add", "--cacheinfo", "100644", oid, row["path"], env=index)
            return {"sha": self.git("write-tree", env=index).decode().strip()}
        if path == prefix+"/git/commits":
            env = {"GIT_"+role.upper()+"_"+k.upper(): v for role in ("author", "committer")
                   for k,v in body[role].items()}
            oid = self.git("commit-tree", body["tree"], "-p", body["parents"][0], data=body["message"].encode(), env=env)
            return {"sha": oid.decode().strip()}
        if path == prefix+"/git/refs":
            assert body["ref"].startswith("refs/heads/aioa/change-")
            self.git("update-ref", body["ref"], body["sha"], "0"*40)
            return self.ref(body["ref"].removeprefix("refs/heads/"))
        assert path == prefix+"/pulls" and body["draft"] and body["base"] == "main" and self.pr is None
        self.pr = dict(body)
        return self.get(prefix+"/pulls/1")

    def transport(self, role):
        def send(method, path, payload, bearer, cancel, timeout):
            self.calls.append((role, method, path))
            if role == "reader":
                assert method == "GET" and bearer is None
            try:
                value = self.get(path) if method == "GET" else self.post(path, payload)
            except subprocess.CalledProcessError:
                assert method == "GET" and "/git/ref/heads/aioa/change-" in path
                return 404, b""
            return (200 if method == "GET" else 201), json.dumps(value).encode()
        return send


CASES = [("correct-units", "src/units.py", "def twice(x):\n    return x * 2\n", "MODIFY"),
         ("add-parity", "examples/parity.py", "def even(x):\n    return x % 2 == 0\n", "ADD")]


def prepare(tmp, case):
    task_id, path, text, kind = case
    port = GitPort(tmp/"git")
    source = GitSourceSnapshot.capture_publication(port.repo, expected_sha=port.base, workspace_id="library",
                                                   selected_paths=(path,))
    assert source.verify(port.repo) == source.digest
    identity = source.export(tmp/"base")
    final = tmp/"post"
    shutil.copytree(tmp/"base", final)
    dest = final/path
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(text)
    dest.chmod(0o644)
    task = Task(task_id, "change-run", source.workspace_id, source.repository_id, port.base,
                "Apply the enrolled "+task_id+" change.", int(time.time())+600)
    mod, fn, argument, expected = ("units","twice",b"[3]",b"6") if kind=="MODIFY" else ("parity","even",b"[4]",b"true")
    example = PythonFunctionCase("one",mod,fn,argument,expected)
    recipe = PythonRepositoryRecipe(source.repository_id, port.base, (path,), (path.split("/")[0],),
            tuple((s,(example,)) for s in TEST_STAGES), PYTHON_ARGV, execution_profile="ISOLATED_PYTHON_FUNCTIONS_V1")
    patchset = BoundedPatchSetPolicy().evaluate(tmp/"base", final, source=identity, task=task, worker_session_id="worker")
    assert patchset.files[0].operation == kind
    obs = native_read._repository_context("github.code_context", lambda: None, time.monotonic()+15,
                                          read_json=port.get, selected_source=source)
    context = {**obs,"request_id":"9"*32}
    record = json.loads(json.dumps(asdict(patchset)))
    capsule = {"capsule_digest":"d"*64, "capsule":{"patchset_sha256":patchset.patchset_sha256,
                                                    "expires_at":int(time.time())+200}}
    evidence = {"selected_patch":record,"selected_recipe_sha256":recipe.digest,"source_snapshot_sha256":source.digest,
                "base_sha":port.base,"base_tree_sha":source.git_tree_sha,"patchset_sha256":patchset.patchset_sha256,
                "diff_sha256":hashlib.sha256(patchset.canonical_diff.encode()).hexdigest(),"signed_candidate":{"receipt":capsule}}
    statement = {"evidence":evidence,"files":[{"path":path}],"reply_sha256":"a"*64}
    handoff = object.__new__(OpenRouterHandoff)
    handoff.chat = SimpleNamespace(coding_effects=SimpleNamespace(enrolled=SimpleNamespace(
        run=SimpleNamespace(producer=SimpleNamespace(materializer=SimpleNamespace(source_snapshot=source))),profile=recipe)))
    base = GitTreeSnapshot.from_github(port.tree(source.git_tree_sha,True),expected_sha=source.git_tree_sha)
    handoff.verify_preimage(statement,port.base,base)
    checked = handoff.selected_preparation(statement,{path:text},context)
    from runtime.memory_patch.contracts.serialization import canonical_sha256
    binding = dict(operation_id="8"*32,issued_at=int(time.time()),base_sha=port.base,base_tree_sha=source.git_tree_sha,
                   source_sha="a"*40,capsule_digest="c"*64,source_reply_sha256=statement["reply_sha256"],
                   source_receipt_sha256=canonical_sha256(statement),openrouter_read_context_sha256=canonical_sha256(context))
    plan = SelectedGitPlan(patch=checked,recipe_digest=recipe.digest,source_snapshot_digest=source.digest,
                           title="Review "+task_id,body="Review the enrolled file.",**binding)
    return SimpleNamespace(port=port,source=source,recipe=recipe,context=context,statement=statement,
                           handoff=handoff,base=base,plan=plan,files={path:text},task=task)


def fixture_ports(e):
    cred = github_remote.InstallationCredential("synthetic-offline-only",AIOA_GITHUB_INSTALLATION_ID,
            int(time.time())+300,"a"*64,"OFFLINE_FIXTURE",AIOA_REPOSITORY_ID,REPOSITORY,plan_digest=e.plan.digest)
    build = lambda role,credential: github_remote.GitHubCreateOnly(e.plan,e.base,credential,mode="OFFLINE_FIXTURE",
                                                                    transport=e.port.transport(role))
    return build("writer",cred),build("reader",None)


@pytest.mark.parametrize("case",CASES,ids=[c[0] for c in CASES])
def test_enrolled_changes_through_git_objects_and_independent_pr_readback(tmp_path,case):
    e=prepare(tmp_path,case)
    path,text=case[1:3]
    assert e.context["data"]["files"] == selection_rows(e.source)
    expected_before=e.plan.payload()["base_blobs"][path]
    assert (expected_before is None) == (case[3]=="ADD")
    assert e.plan.preview()["diff"] == e.statement["evidence"]["selected_patch"]["canonical_diff"]
    data={"plan":e.plan.payload(),"base_entries":{k:list(v) for k,v in e.base.entries.items()},
          "selection_proof":{"patchset":e.statement["evidence"]["selected_patch"],
                             "before":{p:None if raw is None else raw.decode() for p,raw in e.plan.patch.preimages}}}
    assert github_write._decode(data)==(e.plan,e.base)
    api,reader=fixture_ports(e)
    steps=[]
    def begin(step,digest):
        assert len(digest)==64 and step not in steps
        steps.append(step)
        return True
    obs=api.execute(check=lambda:None,cancel=CancellationToken(),begin_step=begin,reader=reader)
    assert steps==["tree","commit","branch","draft_pr"]
    assert obs["remote_effect_verified"] and not obs["live_verified"] and obs["mode"]=="OFFLINE_FIXTURE"
    assert obs["reviewed_changes"]=={"diff_sha256":hashlib.sha256(e.plan.diff_bytes()).hexdigest(),
                                    "git_blobs":{path:{"before":expected_before,"after":git_object("blob",text.encode())}}}
    assert e.port.git("show",e.plan.branch+":"+path)==text.encode()
    assert e.port.rev(e.plan.branch+"^")==e.port.rev("main")==e.source.source_base_sha
    assert e.port.rev(e.plan.branch+"^{tree}")==obs["tree_sha"] and obs["pr_number"]==1
    assert obs["publication_ack"]["draft_identity"]==obs["draft_identity"]=={"number":1,"id":7001,"creator_id":601}
    assert obs["publication_ack"]["plan_digest"]==e.plan.digest
    # This TEST port starts after the five base GETs and three installation
    # requests charged to the Native envelope. Each additional file adds two GETs.
    assert 8+len(e.port.calls)+2*(3-len(e.plan.files))<=e.plan.payload()["api_request_limit"]
    assert any(role=="reader" and "/git/blobs/" in route for role,_,route in e.port.calls)
    assert e.port.git("show",e.plan.branch+":.github/workflows/check.yml")==b"name: retained\n"


def test_rejects_moving_base_before_first_post_and_during_read(tmp_path):
    e=prepare(tmp_path,CASES[0])
    api,reader=fixture_ports(e)
    e.port.drift_at=e.port.head_reads+1
    with pytest.raises(ValueError,match="GITHUB_BASE_CHANGED"):
        api.execute(check=lambda:None,cancel=CancellationToken(),begin_step=lambda *_:pytest.fail("write marker"),reader=reader)
    assert not any(method=="POST" for _,method,_ in e.port.calls)
    e.port.drift_at=e.port.head_reads+2
    with pytest.raises(ValueError,match="GITHUB_SELECTION_BASE_CHANGED"):
        native_read._repository_context("github.code_context",lambda:None,time.monotonic()+20,
                                        read_json=e.port.get,selected_source=e.source)


def test_unrelated_draft_post_ack_cannot_attribute_an_independent_pr(tmp_path):
    e=prepare(tmp_path,CASES[1])
    real_post=e.port.post
    def different_ack(path,body):
        value=real_post(path,body)
        return {**value,"id":7002} if path.endswith("/pulls") else value
    e.port.post=different_ack
    api,reader=fixture_ports(e)
    with pytest.raises(ValueError,match="GITHUB_DRAFT_EFFECT_UNATTRIBUTED"):
        api.execute(check=lambda:None,cancel=CancellationToken(),begin_step=lambda *_:True,reader=reader)
    assert sum(m=="POST" and p.endswith("/pulls") for _,m,p in e.port.calls)==1
    only_get=reader.readback(check=lambda:None,cancel=CancellationToken())
    assert "publication_ack" not in only_get and only_get["draft_identity"]["id"]==7001


def test_base_drift_after_new_tree_stops_before_commit_or_ref(tmp_path):
    e=prepare(tmp_path,CASES[0])
    e.port.drift_at=e.port.head_reads+2
    api,reader=fixture_ports(e)
    with pytest.raises(ValueError,match="GITHUB_BASE_CHANGED"):
        api.execute(check=lambda:None,cancel=CancellationToken(),begin_step=lambda *_:True,reader=reader)
    assert [p for _,m,p in e.port.calls if m=="POST"]==["/repos/"+REPOSITORY+"/git/trees"]
    assert e.port.rev("main")==e.source.source_base_sha and e.port.pr is None


def test_refuses_unselected_bytes_and_missing_qualification_before_credential_use(tmp_path):
    e=prepare(tmp_path,CASES[0])
    with pytest.raises(ValueError,match="GITHUB_SELECTION_READ_CHANGED"):
        e.handoff.selected_preparation(e.statement,e.files,{**e.context,"data":{**e.context["data"],"files":[]}})
    with pytest.raises(ValueError,match="GITHUB_SELECTION_CANDIDATE_CHANGED"):
        e.handoff.selected_preparation(e.statement,{"src/other.py":"new\n"},e.context)
    with pytest.raises(ValueError,match="GIT_PATCH_POSTIMAGES"):
        e.handoff.selected_preparation(e.statement,{"src/units.py":"unreviewed\n"},e.context)
    with pytest.raises(ValueError,match="VERSIONED_MODIFY_ACTUATOR_QUALIFICATION"):
        github_remote.GitHubCreateOnly(e.plan,e.base,None,mode="LIVE")
    with pytest.raises(ValueError,match="VERSIONED_MODIFY_ACTUATOR_QUALIFICATION"):
        github_write._warrant(None,{},SimpleNamespace(plan=e.plan))
    app=github_remote.GitHubAppCredentialSource(tmp_path/"absent",mode="LIVE")
    with patch.object(app,"configuration",side_effect=AssertionError("credential read")):
        with pytest.raises(ValueError,match="VERSIONED_MODIFY_ACTUATOR_QUALIFICATION"):
            app.mint(cancel=CancellationToken(),check=lambda:None,publication_plan=e.plan)
    legacy=RemoteGitPlan
    with pytest.raises(ValueError,match="GITHUB_PATH_DENIED"):
        legacy(files={"src/units.py":b"new\n"},title="x",body="y",operation_id="1"*32,issued_at=1,
               base_sha=e.port.base,base_tree_sha=e.base.sha,source_sha="1"*40,capsule_digest="1"*64,
               source_reply_sha256="1"*64,source_receipt_sha256="1"*64)


@pytest.mark.parametrize("path",[".github/workflows/ship.yml","src/../other.py","runtime/webapp.py","src/credentials.py"])
def test_enrollment_rejects_out_of_scope_paths_before_git_io(tmp_path,path):
    with pytest.raises(ValueError):
        GitSourceSnapshot.capture_publication(tmp_path/"intentionally-missing",expected_sha="a"*40,
                                               workspace_id="library",selected_paths=(path,))


def test_missing_directories_cannot_introduce_two_case_spellings(tmp_path):
    with pytest.raises(ValueError,match="GITHUB_SELECTION_PATH_ALIAS"):
        GitSourceSnapshot.capture_publication(tmp_path/"absent", expected_sha="a"*40, workspace_id="library",
            selected_paths=("src/Tools/a.py","src/tools/b.py"))


def test_absence_cannot_hide_alias_symlink_or_tampered_blob(tmp_path):
    e=prepare(tmp_path,CASES[0])
    for name in ("src/Units.py","src/pointer.py"):
        target=e.port.repo/name
        if name.endswith("pointer.py"):
            target.symlink_to("units.py")
        else:
            target.write_text("duplicate\n")
    e.port.git("add","src")
    e.port.git("commit","-qm","Fixture aliases")
    for path,code in (("src/units.py","GITHUB_SELECTION_PATH_ALIAS"),("src/pointer.py","GITHUB_SELECTION_FILE_MODE")):
        with pytest.raises(ValueError,match=code):
            GitSourceSnapshot.capture_publication(e.port.repo,expected_sha=e.port.rev("main"),
                                                   workspace_id="library",selected_paths=(path,))
    e.port.git("update-ref","refs/heads/main",e.port.base)
    e.port.bad_blob=True
    with pytest.raises(ValueError,match="GITHUB_CONTEXT_BLOB_INVALID"):
        native_read._repository_context("github.code_context",lambda:None,time.monotonic()+20,
                                        read_json=e.port.get,selected_source=e.source)

def test_owner_descriptor_and_signed_read_are_bound_to_the_same_scope(tmp_path):
    from cryptography.hazmat.primitives.asymmetric import ec
    from runtime.meta_hackathon import native_tools
    from runtime.meta_hackathon.native_authority import NativeHostCompositionConfig
    from test_native_openrouter_composition import profile

    e = prepare(tmp_path, CASES[0])
    directory = tmp_path / "descriptor"
    directory.mkdir()
    data, original = profile(directory)
    source = e.source
    data["source_snapshot"] = {**asdict(source), "files": [
        [path, base64.b64encode(raw).decode()] for path, raw in source.files]}
    data["recipe"] = json.loads(e.recipe.manifest_bytes())
    data["project_source"] = {"base_tree_sha256": source.export_tree_sha256, "repository_id":source.repository_id,
                              "workspace_id":source.workspace_id, "source_base_sha":source.source_base_sha}
    spec = NativeHostCompositionConfig.from_dict(json.loads(json.dumps(data)))
    now = int(time.time())
    enrollment = replace(original, task=e.task, source_sha256=source.digest, recipe_sha256=e.recipe.digest,
                         not_before=now-5, expires_at=now+200)
    enrollment.check_spec(spec)
    identity = wire.Identity(ec.generate_private_key(ec.SECP256R1()))
    host = SimpleNamespace(identity=identity, instance_id="isolated-test", source=("a"*40, "b"*64),
        mobile=SimpleNamespace(owner_scope_digest="3"*64), foundation=SimpleNamespace(spec=spec),
        managed_python=enrollment, _require_qualified_operator=lambda:None)
    request_id="9"*32
    binding={"request_id":request_id,"operation":"github.code_context","source_sha":host.source[0],
             "capsule_digest":host.source[1],"selection_sha256":source.digest}
    observed = e.context["data"]
    receipt={"schema":"aioa.native-tool-read-receipt.v1",**binding,"task_id":"read-"+request_id,"effect":"READ",
             "authority":"LOCAL_NATIVE_OWNER_READ","core_instance_id":host.instance_id,"owner_scope_digest":host.mobile.owner_scope_digest,
             "data_sha256":wire.digest(wire.canonical(observed)),"transport":"LIVE_GITHUB_APP_GET","automatic_retry":False,
             "observed_at":int(time.time()),"app_read":{"app_id":6090013,"installation_id":AIOA_GITHUB_INSTALLATION_ID,
                                                       "scope_readback_sha256":"a"*64}}
    packet={"receipt":receipt,"data":observed,"signature":identity.sign(receipt)}
    host.mobile._get=lambda key:SimpleNamespace(payload={"state":"TOOL_READ_VERIFIED","binding":binding,"result":packet})
    context=native_tools.chat_read_context(host,request_id)
    assert context["data"]==observed and context["data_sha256"]==receipt["data_sha256"]
    host.core = SimpleNamespace(require=lambda *args,**kwargs:None)
    host.missions = SimpleNamespace(scope="fixture-scope")
    req = {"op":"tool_read","operation":"github.code_context","request_id":request_id}
    with patch.object(native_tools,"_perform_read",return_value="fixture-dispatch") as perform:
        for body in (req,{**req,"selection_sha256":"7"*64}):
            with pytest.raises(ValueError,match="GITHUB_SELECTION_READ_CHANGED"):
                native_tools.dispatch(host,None,body)
        perform.assert_not_called()
        assert native_tools.dispatch(host,None,{**req,"selection_sha256":source.digest})=="fixture-dispatch"
        assert perform.call_args.args[2]["selection_sha256"]==source.digest
        with patch.object(native_tools.time,'time',return_value=enrollment.expires_at):
            with pytest.raises(ValueError,match="GITHUB_SELECTION_ENROLLMENT_EXPIRED"):
                native_tools.dispatch(host,None,{**req,"selection_sha256":source.digest})
        assert perform.call_count==1
    packet["data"]={**observed,"files":[]}
    with pytest.raises(wire.MobileError):
        native_tools.chat_read_context(host,request_id)
    data["source_snapshot"]["selected_paths"]=["examples/other.py"]
    with pytest.raises((ValueError,TypeError)):
        NativeHostCompositionConfig.from_dict(json.loads(json.dumps(data)))


def test_native_owner_view_signs_exact_diff_and_keeps_unqualified_write_closed(tmp_path):
    from runtime.core_admission import Capability
    from runtime.memory_patch.contracts.serialization import canonical_sha256
    from runtime.mission.intent import CoreIntentJournal
    from test_native_github_write import NativeGitHubWriteTests

    e=prepare(tmp_path,CASES[0])
    case=NativeGitHubWriteTests()
    case.setUp()
    try:
        host=case.app
        host.intent_journal=CoreIntentJournal(host.ledger,host.missions._chat_governor)
        request={"op":"tool_proposal","request_id":"b"*32,"chat_request_id":"c"*32,"read_request_id":"9"*32,
                 "title":"Improve existing unit helper","body":"Review this source change."}
        now=int(time.time())
        context={**e.context,"data_sha256":canonical_sha256(e.context["data"]),"receipt_sha256":"f"*64,
                 "observed_at":now,"expires_at":now+290}
        host.openrouter_handoff=SimpleNamespace(resolve=lambda turn:(e.statement,e.files),
            verify_preimage=e.handoff.verify_preimage,selected_preparation=e.handoff.selected_preparation)
        # PairingTests supplies a private test Core. Provider/effect evidence here
        # is deliberately synthetic. This test exercises Native review and refusal only.
        with patch("runtime.meta_hackathon.native_tools.chat_read_context", return_value=context), \
             patch("runtime.mcp_bridge.github_remote.read_demo_base",return_value=(e.port.base,e.base)), \
             patch.object(github_remote.GitHubAppCredentialSource,"configuration",
                          return_value=({"installation_id":AIOA_GITHUB_INSTALLATION_ID},None)), \
             patch.object(github_remote.GitHubAppCredentialSource,"mint",side_effect=AssertionError("unexpected mint")):
            reply=host.operator_request(os.getuid(),request)
            assert reply["status"]=="GITHUB_PROPOSED"
            wire.verify(host.identity.spki,reply["signature"],{k:v for k,v in reply.items() if k!="signature"})
            assert not reply["approval_available"] and "VERSIONED_MODIFY_ACTUATOR_QUALIFICATION" in reply["blockers"]
            assert reply["review"]["diff"]==e.plan.preview()["diff"]
            row=github_write._get(host,request["request_id"])
            assert row.payload["operation"]["payload"]["mode"]=="REVIEW_ONLY"
            assert reply["review_digest"]==canonical_sha256(row.payload["operation"])
            denied=github_write.dispatch(host,host.core.local_operator(Capability.OWNER_APPROVAL),
                {"op":"github_write_approve","operation_id":request["request_id"],"review_digest":reply["review_digest"]})
            assert not denied["execution_authorized"] and not denied["owner_approval"]
            assert denied["session_requests"]["repository_post_attempts"]==denied["session_requests"]["token_mint_attempts"]==0
    finally:
        case.tearDown()
        case.doCleanups()


def test_versioned_selection_operation_bound_to_core_warrant_but_never_admitted(tmp_path):
    from copy import deepcopy
    from datetime import timedelta
    from runtime.core_admission import Capability
    from runtime.memory_patch.contracts.serialization import canonical_sha256
    from runtime.mission.git_publish import CoreRemoteGitRoute
    from runtime.mission.governor import ReservationRequest
    from runtime.mission.intent import CoreIntentJournal
    from runtime.mission.selected_publication import OPERATION_SCHEMA, require_review_operation
    from test_native_github_write import NativeGitHubWriteTests

    e = prepare(tmp_path, CASES[1])
    case = NativeGitHubWriteTests()
    case.setUp()
    try:
        host = case.app
        journal = CoreIntentJournal(host.ledger, host.missions._chat_governor)
        principal = host.core.local_operator(Capability.COMMIT)
        session = principal.actor_session_id
        route = CoreRemoteGitRoute(journal, plan=e.plan, base=e.base, identity=host.identity,
                                  api_factory=lambda *_: pytest.fail("unqualified credential"),
                                  check=lambda: None, target_guard=lambda: host.missions._lock, mode="REVIEW_ONLY")
        reviewed = route.operation(session, 1)
        assert reviewed["payload"]["schema"] == OPERATION_SCHEMA
        now = host.ledger.clock()
        warrant = github_write.reviewed_remote_warrant(host.ledger, route, reviewed, now=now,
                                                       expiry=now + timedelta(seconds=180))
        reservation = ReservationRequest(warrant.risk_reservation_id, warrant.task_id, "github", "fixture",
                                         canonical_sha256(reviewed), 0, 1)
        with pytest.raises(ValueError, match="VERSIONED_MODIFY_ACTUATOR_QUALIFICATION"):
            journal.start_remote_zero(principal, warrant, reviewed, reservation)
        changed = deepcopy(reviewed)
        changed["payload"]["plan"]["branch"] = "main"
        with pytest.raises(ValueError, match="GITHUB_SELECTION_OPERATION_SCOPE"):
            require_review_operation(changed, session_id=session, epoch=1)
        with pytest.raises(ValueError, match="INTENT_BINDING"):
            journal.start_remote_zero(principal, warrant, changed, reservation)
        with pytest.raises(ValueError, match="GITHUB_SELECTION_OPERATION_BINDING"):
            require_review_operation(reviewed, session_id=session, epoch=2)

        source = github_remote.GitHubAppCredentialSource(tmp_path / 'never-opened', mode="LIVE")
        with patch.object(github_remote.GitHubAppCredentialSource, "configuration",
                          side_effect=AssertionError("private configuration opened")):
            with pytest.raises(ValueError, match="VERSIONED_MODIFY_ACTUATOR_QUALIFICATION"):
                source.mint(cancel=CancellationToken(), check=lambda: None, publication_plan=e.plan)

        api, independent = fixture_ports(e)
        e.port.drift_at = e.port.head_reads + 1
        with pytest.raises(ValueError, match="GITHUB_BASE_CHANGED"):
            api.execute(check=lambda: None, cancel=CancellationToken(),
                        begin_step=lambda *_: pytest.fail("write effect on stale base"), reader=independent)
        assert not any(method == "POST" for _, method, _ in e.port.calls)
        api, independent = fixture_ports(e)
        result = api.execute(check=lambda: None, cancel=CancellationToken(),
                             begin_step=lambda *_: True, reader=independent)
        assert result["publication_ack"]["plan_digest"] == reviewed["payload"]["plan_digest"]
        assert result["commit_sha"] == reviewed["payload"]["commit_sha"]
        assert result["tree_sha"] == reviewed["payload"]["tree_sha"]
        assert result["publication_ack"]["draft_identity"] == independent.readback(
            check=lambda: None, cancel=CancellationToken())["draft_identity"]
        assert result["live_verified"] is False
    finally:
        case.tearDown()
        case.doCleanups()
