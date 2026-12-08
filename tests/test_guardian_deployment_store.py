"""Canonical deployment admission and restart on disposable local SQLite."""

from contextlib import closing
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

import pytest

from runtime.core_admission import AdmissionError, Capability, DeploymentStoreMode
from runtime.memory_patch.errors import ErrorCode, MemoryPatchError
from runtime.memory_patch.persistence.ports import LocalCoreRecordFactory, TransactionContext, TransactionRunner
from test_guardian_protected_store import LocalStore, deployment, local, new_core


def _open(core):
    return LocalCoreRecordFactory.for_deployment(core, core.local_operator(Capability.MANAGE))


def _snapshot(path):
    return sha256(path.read_bytes()).hexdigest()


def _child(path, action):
    return [sys.executable, "-B", __file__, str(path), action]


def test_alternate_path_and_unbound_core_cannot_create_history(local, tmp_path, monkeypatch):
    assert local.epoch() == 1
    before = _snapshot(local.path)
    alternate = tmp_path / "other-checkout"
    alternate.mkdir(mode=0o700)
    proposed = alternate / local.path.name
    monkeypatch.setenv("AOIA_HOME", str(alternate))
    monkeypatch.chdir(alternate)
    with pytest.raises(MemoryPatchError):
        LocalCoreRecordFactory(proposed, local.core)
    with pytest.raises(MemoryPatchError):
        _open(local.core)
    unbound = new_core()
    try:
        with pytest.raises(AdmissionError):
            _open(unbound)
        with pytest.raises(AdmissionError):
            LocalCoreRecordFactory.for_deployment(local.core, unbound.local_operator(Capability.MANAGE))
        with pytest.raises(MemoryPatchError):
            TransactionRunner(local.core, None)
    finally:
        unbound.close()
    assert not proposed.exists() and not tuple(alternate.iterdir())
    assert local.inspect()["version"] == 1 and _snapshot(local.path) == before
    with monkeypatch.context() as mismatch:
        mismatch.setattr(local.runner, "_factory", None)
        with pytest.raises(MemoryPatchError) as denied:
            local.runner.run(TransactionContext(local.principal(Capability.READ), Capability.READ), lambda tx: None)
        assert denied.value.code == ErrorCode.INTEGRITY_FAILED


def test_active_lease_and_clean_restart_in_fresh_process(local, monkeypatch):
    assert local.epoch() == 1
    before = _snapshot(local.path)
    alternate = local.path.parent / "other-runtime"
    alternate.mkdir(mode=0o700)
    monkeypatch.setenv("AOIA_HOME", str(alternate))
    blocked = subprocess.run(_child(local.path, "observe"), check=True, capture_output=True,
                             text=True, timeout=15)
    assert json.loads(blocked.stdout) == {"status": "RECOVERY_REQUIRED"}
    local.close()
    reopened = subprocess.run(_child(local.path, "observe"), check=True, capture_output=True,
                              text=True, timeout=15)
    assert json.loads(reopened.stdout) == {"status": "OPEN", "version": 1, "sha256": before}
    assert not tuple(alternate.iterdir())
    print(reopened.stdout.strip())


def test_two_fresh_processes_can_provision_only_once(tmp_path):
    path = tmp_path / "core-records.sqlite3"
    processes = []
    try:
        for _ in range(2):
            processes.append(subprocess.Popen(_child(path, "provision"), text=True,
                                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                              stderr=subprocess.PIPE))
        for process in processes:
            process.stdin.write("go\n")
            process.stdin.flush()
        observed = []
        for process in processes:
            out, err = process.communicate(timeout=15)
            assert process.returncode == 0, err
            observed.append(json.loads(out))
        assert sorted(row["status"] for row in observed) == ["OPEN", "RECOVERY_REQUIRED"]
        before = _snapshot(path)
        assert next(row for row in observed if row["status"] == "OPEN") == {
            "status": "OPEN", "version": 1, "sha256": before,
        }
        assert set(p.name for p in tmp_path.iterdir()) == {path.name, ".guardian-provisioned"}
        print(json.dumps({"competing_provision": observed}, sort_keys=True))
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=5)


def test_crash_releases_lease_without_recreating_database(tmp_path):
    path = tmp_path / "core-records.sqlite3"
    child = subprocess.run(_child(path, "crash"), timeout=15, capture_output=True, text=True)
    assert child.returncode == 73, child.stderr
    before = _snapshot(path)
    recovered = subprocess.run(_child(path, "observe"), timeout=15, check=True,
                               capture_output=True, text=True)
    assert json.loads(recovered.stdout) == {"status": "OPEN", "version": 1, "sha256": before}
    assert not path.with_name(path.name + "-journal").exists()
    print(json.dumps({"unclean_process_exit": child.returncode, "restart": json.loads(recovered.stdout)}))


def test_missing_on_restart_and_spent_provisioning_stay_held(local):
    local.epoch()
    original = deployment(local.path.parent, fresh=True)
    local.close()
    history = local.path.with_name("retained-test-history.sqlite3")
    local.path.rename(history)
    before = _snapshot(history)
    for mode in DeploymentStoreMode:
        core = new_core(store=replace(original, mode=mode))
        try:
            with pytest.raises(MemoryPatchError) as denied:
                _open(core)
            assert denied.value.code == ErrorCode.RECOVERY_REQUIRED
            assert not local.path.exists() and _snapshot(history) == before
        finally:
            core.close()
    history.rename(local.path)
    local.open(fresh=False)
    assert local.inspect()["version"] == 1


def test_restart_refuses_different_path_and_directory_replacement(local, tmp_path):
    local.epoch()
    expected = deployment(local.path.parent)
    baseline = _snapshot(local.path)
    local.close()
    alternate = tmp_path / "empty"
    alternate.mkdir(mode=0o700)
    redirected = new_core(store=replace(expected, directory=str(alternate)))
    try:
        with pytest.raises(MemoryPatchError):
            _open(redirected)
        assert not tuple(alternate.iterdir())
    finally:
        redirected.close()
    # Use a second dedicated child directory to stage a real rename. The old
    # directory remains available for readback during the failed restart.
    directory = tmp_path / "swap"
    directory.mkdir(mode=0o700)
    swap = LocalStore(directory / local.path.name)
    swap.epoch()
    binding = deployment(directory)
    swap_digest = _snapshot(swap.path)
    saved = directory.with_name("saved")
    swap.close()
    directory.rename(saved)
    directory.mkdir(mode=0o700)
    core = new_core(store=binding)
    try:
        with pytest.raises(MemoryPatchError):
            _open(core)
        assert not tuple(directory.iterdir())
        assert _snapshot(saved / local.path.name) == swap_digest
        assert _snapshot(local.path) == baseline
    finally:
        core.close()


def test_reopen_refuses_path_aliases_and_preserves_manifest(local, tmp_path):
    local.epoch()
    expected = deployment(local.path.parent)
    before = _snapshot(local.path)
    local.close()
    alias = tmp_path / "alias"
    alias.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(AdmissionError):
        replace(expected, directory=str(alias / ".."))
    core = new_core(store=replace(expected, directory=str(alias)))
    try:
        with pytest.raises(MemoryPatchError):
            _open(core)
    finally:
        core.close()
    with closing(sqlite3.connect(local.path.as_uri() + "?mode=ro", uri=True)) as db:
        schemas = db.execute("SELECT name, sql FROM sqlite_schema ORDER BY name").fetchall()
        identity = json.loads(db.execute("SELECT manifest FROM guardian_identity WHERE slot=1").fetchone()[0])
    assert [schema[0] for schema in schemas] == ["core_records_v1", "guardian_identity"]
    assert identity["directory"] == list(expected.directory_identity)
    assert identity["deployment"] == expected.deployment and identity["generation"] == expected.generation
    assert identity["path_digest"] == sha256(os.fsencode(local.path)).hexdigest()
    assert _snapshot(local.path) == before
    print(json.dumps({"schema": schemas, "identity": identity, "sha256": before}, sort_keys=True))


def _run_child(path, action):
    if action == "provision":
        assert sys.stdin.readline().rstrip() == "go"
    if action not in ("provision", "crash", "observe"):
        raise ValueError("unknown fixture mode")
    try:
        store = LocalStore(path, fresh=action != "observe")
    except MemoryPatchError as error:
        return {"status": error.code.value}
    try:
        if action != "observe":
            assert store.epoch() == 1
            if action == "crash":
                os._exit(73)
        return {"status": "OPEN", "version": store.inspect()["version"], "sha256": _snapshot(path)}
    finally:
        store.close()


if __name__ == "__main__":
    print(json.dumps(_run_child(Path(sys.argv[1]), sys.argv[2]), sort_keys=True))
