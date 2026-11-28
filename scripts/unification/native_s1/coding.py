"""Operator-only input and review flow for a disposable real-model task."""

import hashlib
import hmac
import json
import os
import re
import select
import stat
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from runtime.memory_patch.contracts.serialization import canonical_json_bytes
from runtime.mission.project_recipe import PythonFunctionCase, PythonRepositoryRecipe
from runtime.mission.qualified_worker import BASE_URL, MAX_COST_NANO
from runtime.mission.repair import TEST_STAGES
from runtime.mission.sandbox_contracts import PYTHON_ARGV
from runtime.mission.worker import Task
from runtime.mobile_gateway.wire import strict_json
from scripts.unification.native_role_supervisor import trusted
from scripts.unification.native_s1 import host

_HEX = re.compile(r"[0-9a-f]{64}\Z")
_SHA = re.compile(r"[0-9a-f]{40}\Z")
SCHEMA = "aioa.acg.operator-plan.v1"


def _input(path, limit, *, private=False):
    meta = trusted(path)
    host.require(
        meta.st_nlink == 1
        and 0 < meta.st_size <= limit
        and (not private or stat.S_IMODE(meta.st_mode) == 0o600),
        "ACG_OPERATOR_INPUT",
    )
    signature = lambda info: (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        host.require(
            signature(os.fstat(fd)) == signature(meta), "ACG_OPERATOR_INPUT_CHANGED"
        )
        raw = stream.read(limit + 1)
        host.require(
            len(raw) == meta.st_size and signature(os.fstat(fd)) == signature(meta),
            "ACG_OPERATOR_INPUT_CHANGED",
        )
    return raw


def _digest(path, expected, limit):
    host.require(type(expected) is str and _HEX.fullmatch(expected), "ACG_INPUT_DIGEST")
    raw = _input(path, limit)
    host.require(hashlib.sha256(raw).hexdigest() == expected, "ACG_INPUT_DIGEST")
    return raw


def task_recipe(workload, budget, *, now):
    task_data = workload["task"]
    host.require(
        type(task_data) is dict
        and set(task_data)
        == {
            "task_id",
            "run_id",
            "workspace_id",
            "repository_id",
            "instruction",
            "max_output_tokens",
        }
        and all(
            type(task_data[k]) is str and task_data[k].startswith("acg-")
            for k in ("task_id", "run_id", "workspace_id", "repository_id")
        )
        and type(task_data["max_output_tokens"]) is int
        and 1 <= task_data["max_output_tokens"] <= budget["max_output_tokens"],
        "ACG_TASK_SCOPE",
    )
    task = Task(
        **task_data,
        source_base_sha=workload["source_sha"],
        deadline_at=now + budget["seconds"],
    )
    host.require(
        type(workload["cases"]) is list and len(workload["cases"]) == 3,
        "ACG_INITIAL_TEST_COUNT",
    )
    cases = []
    for case in workload["cases"]:
        host.require(
            type(case) is dict
            and set(case) == {"case_id", "module", "function", "arguments", "expected"},
            "ACG_TEST_SCHEMA",
        )
        cases.append(
            PythonFunctionCase(
                case["case_id"],
                case["module"],
                case["function"],
                canonical_json_bytes(case["arguments"]),
                canonical_json_bytes(case["expected"]),
            )
        )
    host.require(
        type(workload["allowed_paths"]) is list
        and type(workload["import_roots"]) is list,
        "ACG_REPOSITORY_LAYOUT",
    )
    recipe = PythonRepositoryRecipe(
        task.repository_id,
        task.source_base_sha,
        tuple(workload["allowed_paths"]),
        tuple(workload["import_roots"]),
        tuple((stage, tuple(cases)) for stage in TEST_STAGES),
        PYTHON_ARGV,
    )
    return task, recipe


@dataclass(frozen=True, slots=True)
class OperatorPlan:
    workload: dict
    budget: dict
    egress: dict
    bundle: Path
    plan_digest: str
    directory: Path = field(repr=False)

    @classmethod
    def load(cls, path, pin):
        plan = strict_json(_digest(path, pin, 8192))
        host.require(
            set(plan) == {"schema", "workload_sha256", "egress_sha256", "budget"}
            and plan["schema"] == SCHEMA,
            "ACG_PLAN_SCHEMA",
        )
        budget = plan["budget"]
        host.require(
            type(budget) is dict
            and set(budget)
            == {
                "max_calls",
                "seconds",
                "max_total_nano_usd",
                "max_output_tokens",
                "max_total_input_units",
            }
            and all(type(v) is int for v in budget.values())
            and 1 <= budget["max_calls"] <= 3
            and 60 <= budget["seconds"] <= 300
            and 32 <= budget["max_output_tokens"] <= 256
            and budget["max_total_nano_usd"] == budget["max_calls"] * MAX_COST_NANO
            and budget["max_total_input_units"] == budget["max_calls"] * 2048,
            "ACG_OPERATOR_BUDGET",
        )
        root = path.parent
        workload = strict_json(
            _digest(root / "workload.json", plan["workload_sha256"], 8192)
        )
        host.require(
            set(workload)
            == {
                "schema",
                "source_sha",
                "source_tree",
                "source_bundle_sha256",
                "task",
                "allowed_paths",
                "import_roots",
                "cases",
            }
            and workload["schema"] == "aioa.acg.workload.v1"
            and all(
                type(workload[k]) is str and _SHA.fullmatch(workload[k])
                for k in ("source_sha", "source_tree")
            ),
            "ACG_WORKLOAD_SCHEMA",
        )
        task_recipe(workload, budget, now=int(time.time()))
        bundle = root / "initial.bundle"
        _digest(bundle, workload["source_bundle_sha256"], 1048576)
        egress = strict_json(_digest(root / "egress.json", plan["egress_sha256"], 8192))
        host.require(
            set(egress)
            == {
                "schema",
                "source_sha",
                "image_sha256",
                "boot_sha256",
                "endpoint",
                "restriction",
            }
            and egress["schema"] == "aioa.acg.provider-egress.v1"
            and egress["endpoint"] == BASE_URL + "/chat/completions"
            and egress["restriction"] == "CORE_NEBIUS_ONLY",
            "BLOCKED_HOST:ACG_EXTERNAL_EGRESS_REQUIRED",
        )
        return cls(workload, budget, egress, bundle, pin, root)

    def require_host(self, source, management):
        host.require(
            self.egress["source_sha"] == source
            and self.egress["image_sha256"] == management["image_sha256"]
            and self.egress["boot_sha256"] == management["boot_sha256"]
            and self.egress["boot_sha256"]
            == hashlib.sha256(
                Path("/proc/sys/kernel/random/boot_id").read_bytes().strip()
            ).hexdigest(),
            "BLOCKED_HOST:ACG_EXTERNAL_EGRESS_PIN",
        )
        host.require(
            sys.stdin.isatty() and sys.stderr.isatty(),
            "BLOCKED_HOST:ACG_OPERATOR_TERMINAL",
        )

    def credential(self):
        raw = _input(
            self.directory / "provider-handle", 2049, private=True
        ).removesuffix(b"\n")
        host.require(
            1 <= len(raw) <= 2048 and all(32 < char < 127 for char in raw),
            "ACG_PROVIDER_HANDLE_REQUIRED",
        )
        return raw.decode("ascii")

    def copy_account_review(self, destination, uid, gid):
        (destination / "profile").mkdir(mode=0o700, exist_ok=True)
        os.chown(destination / "profile", uid, gid)
        directory = destination / "profile" / "worker-model"
        directory.mkdir(mode=0o700)
        os.chown(directory, uid, gid)
        for name, limit in (("billing.json", 4096), ("account-review.bin", 65536)):
            host.write_new(
                directory / name,
                _input(self.directory / name, limit, private=True),
                uid=uid,
                gid=gid,
            )
        # The parsed price review is used only to pin the private selected model.
        return strict_json(_input(self.directory / "billing.json", 4096, private=True))

    def approve(self, kind, digest, review):
        host.require(
            kind in ("INERT_TARGET", "CAPACITY", "MODEL_TURN", "LOCAL_GIT")
            and type(digest) is str
            and _HEX.fullmatch(digest),
            "ACG_REVIEW_FRAME",
        )
        print(
            json.dumps(
                {"review_kind": kind, "digest": digest, "review": review},
                indent=2,
                ensure_ascii=True,
            ),
            file=sys.stderr,
            flush=True,
        )
        print(
            "To approve the exact displayed operation, enter its digest within 45 seconds.",
            file=sys.stderr,
            flush=True,
        )
        # Read on the admitted local terminal. A broad approval, empty line or
        # CLI flag cannot stand in for review of the material operation.
        host.require(
            bool(select.select([sys.stdin], [], [], 45)[0]),
            "ACG_EXACT_OWNER_APPROVAL_REQUIRED",
        )
        reply = sys.stdin.readline(100).strip()
        if reply == "STOP":
            return False
        host.require(
            hmac.compare_digest(reply, digest), "ACG_EXACT_OWNER_APPROVAL_REQUIRED"
        )
        return True


def run_policy(task, profile, budget):
    now = int(time.time())
    calls = budget["max_calls"]
    return {
        "schema": "aioa.coding-run-policy.v1",
        "task_digest": task.digest,
        "selection_digest": profile.selection_digest,
        "max_model_calls": calls,
        "max_repairs": calls - 1,
        "max_total_input_units": budget["max_total_input_units"],
        "max_total_output_tokens": calls * task.max_output_tokens,
        "model_risk_units": calls,
        "max_total_cost_nano_usd": budget["max_total_nano_usd"],
        "issued_at": now,
        "expires_at": task.deadline_at,
    }
