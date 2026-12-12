"""Staged, instrumented TEST qualification on the actual local Linux broker."""

import ctypes
import hashlib
import json
import os
from pathlib import Path
import sys
from time import monotonic_ns
from unittest.mock import patch

import nz11_kernel_acceptance as kernel
import test_nz11_general_recipe as source_fixture
from test_rapid_coding import bound_workspace

from runtime.mission.project_recipe import snapshot_python_runtime
from runtime.mission.repair import TEST_STAGES


class Observation:
    """Timings are diagnostic metadata and never a validation proof."""

    def __init__(self):
        self.samples = []

    def measure(self, name, operation, *args, **kwargs):
        start = monotonic_ns()
        status = "RETURNED"
        try:
            return operation(*args, **kwargs)
        except BaseException:
            status = "INTERRUPTED"
            raise
        finally:
            record = {"phase": name, "elapsed_ms": (monotonic_ns() - start) // 1_000_000, "status": status}
            self.samples.append(record)
            print(json.dumps(record), flush=True)


def _read_receipts(preparer):
    results = []
    for config in preparer.configs:
        for path in sorted(config.root.glob("run-*/receipt.json")):
            raw = path.read_bytes()
            receipt = json.loads(raw)
            results.append({
                "sha256": hashlib.sha256(raw).hexdigest(),
                **{name: receipt.get(name) for name in (
                    "status", "exit_code", "project_code_started", "cgroup_absent_after_cleanup",
                    "unit_terminal_observed", "cgroup_populated_zero_directly_observed",
                )},
            })
    return results


def main(root, evidence):
    assert sys.version.split()[0] == "3.12.3"
    assert os.geteuid() != 0 and os.umask(0o077) == 0o077
    abi = ctypes.CDLL(None, use_errno=True).syscall(444, None, 0, 1)
    assert abi >= 6
    timer = Observation()
    runtime = timer.measure(
        "pinned_python_runtime", snapshot_python_runtime, root / "runtime",
        include_git=True, include_function_isolation=True,
    )
    case = source_fixture.GeneralRecipeTests()
    case.setUp()
    fixture = kernel.fixture_core()
    preparer = kernel.SandboxPreparer(fixture, runtime, root)
    original_prepare = kernel.support.prepare_linux_sandbox
    verified = None

    def prepare(*args, **kwargs):
        return timer.measure("sandbox_prepare", original_prepare, *args, **kwargs)

    def prepare_patch(spec, predicted):
        return timer.measure("materialization_prepare_and_core_admission", preparer.materialize, spec, predicted)

    def prepare_tests(profile, candidate, patchset):
        return timer.measure(
            "validation_prepare_and_core_admission", preparer.validation, profile, candidate, patchset,
        )

    try:
        with patch.object(kernel.support, "prepare_linux_sandbox", new=prepare):
            coding = timer.measure(
                "explicit_task_enrollment", bound_workspace, case, fixture, root / "workspace",
                prepare=prepare_patch, prepare_tests=prepare_tests, function_profile=True,
            )
            try:
                # This scenario is TEST input for the adapter, without model
                # calls. The corrective branch requires a settled real FAIL.
                def act(name, args=None):
                    return timer.measure(name, coding.execute, name, args or {}, check=lambda: None)

                base = act("read_file", {"path": "src/textutil.py"})
                act("write_file", {
                    "path": "src/textutil.py", "expected_sha256": base["sha256"],
                    "text": "def slug(text):\n    return text.lower().strip()\n",
                })
                red = act("run_python")
                assert red["status"] == "FAIL" and len(red["steps"]) == 1
                failure = act("inspect_test_failure")
                assert failure["evidence"] == red["steps"][0]["evidence_sha256"]
                assert ["spaces", "VALUE_MISMATCH"] in [list(pair) for pair in failure["failures"]]
                assert act("run_tests") == red
                preimage = act("read_file", {"path": "src/textutil.py"})["sha256"]
                act("apply_patch", {"changes": [{
                    "path": "src/textutil.py", "expected_sha256": preimage,
                    "text": 'def slug(text):\n    return "-".join(text.lower().split())\n',
                }]})
                first = act("run_python")
                assert first["status"] == "PASS" and len(first["steps"]) == 1
                green = act("run_tests")
                assert green["status"] == "PASS" and green["steps"][0] == first["steps"][0]
                assert tuple(step["stage"] for step in green["steps"]) == TEST_STAGES
                assert green["patchset_sha256"] != red["patchset_sha256"]
                artifact = timer.measure("artifact_readback", coding.artifact)
                assert artifact["authority"] == "NONE" and artifact["scope"] == "TEST"
                assert artifact["capsule_sha256"] == green["capsule_sha256"]
                assert act("list_artifacts")["artifacts"][0]["content_sha256"] == artifact["content_sha256"]
                assert (coding.run.base_root / "src/textutil.py").read_text() == base["text"]
                verified = {"failed": red, "passed": green, "artifact_sha256": artifact["content_sha256"]}
            finally:
                coding.close()
    finally:
        broker = _read_receipts(preparer)
        status = "INCOMPLETE"
        if verified is not None and len(broker) == 6 and all(
            item["status"] == "READBACK_VERIFIED"
            and all(item[key] is True for key in (
                "project_code_started", "cgroup_absent_after_cleanup", "unit_terminal_observed",
                "cgroup_populated_zero_directly_observed",
            )) for item in broker
        ):
            status = "PASS_LOCAL_KERNEL_TEST"
        result = {
            "schema": "aioa.rapid-coding-kernel-evidence.v1",
            "status": status, "scope": "TEST", "landlock_abi": abi, "provider_calls": 0,
            "provider_latency": "MEASUREMENT_PENDING", "cpl_latency": "NOT_IN_THIS_PROBE",
            "broker_receipts": broker, "samples": timer.samples, "observed": verified,
        }
        with evidence.open("x", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2)
            handle.write("\n")
        print(json.dumps({"status": status, "receipts": len(broker), "scope": "TEST"}), flush=True)
        fixture.doCleanups()
        case.doCleanups()
    assert status == "PASS_LOCAL_KERNEL_TEST"


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
