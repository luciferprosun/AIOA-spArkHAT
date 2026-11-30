"""Bounded, read-only CI observations for an exact same-repository PR head."""

import re
from collections.abc import Callable
from dataclasses import asdict, dataclass
from urllib.parse import quote

from runtime.mission.git_recipe import require
from runtime.secret_redaction import contains_sensitive_material

_MAX_WORKFLOWS = 4
_MAX_CHECKS = 8
MAX_CI_GETS = 8 + _MAX_WORKFLOWS + 2 * _MAX_CHECKS
_RUN_PAGE = 10
_JOB_PAGE = 20
_ANNOTATION_PAGE = 10
_MAX_FAILED_TESTS = 3
_SHA = re.compile(r"[0-9a-f]{40}")
_REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}")
_REF = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._/-]{0,127}")
_CHECK_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._()/+,:=-]{0,95}")
_PYTEST_NODE = re.compile(
    r"(?P<path>(?:[A-Za-z0-9][A-Za-z0-9_-]*/)*(?:test_[A-Za-z0-9_]+|[A-Za-z0-9_]+_test)\.py)"
    r"(?:::Test[A-Za-z0-9_]+){0,2}::test[A-Za-z0-9_]+"
)
_UNITTEST_NODE = re.compile(
    r"(?P<module>(?:[A-Za-z][A-Za-z0-9_]*\.)*test_[A-Za-z0-9_]+)"
    r"\.[A-Za-z][A-Za-z0-9_]*\.test[A-Za-z0-9_]+"
)

_PHASES = {
    "queued": "PENDING", "requested": "PENDING", "pending": "PENDING",
    "in_progress": "RUNNING", "waiting": "BLOCKED",
}
_CONCLUSIONS = {
    "success": "PASS", "failure": "FAIL", "timed_out": "FAIL", "startup_failure": "FAIL",
    "cancelled": "CANCELLED", "action_required": "BLOCKED", "neutral": "BLOCKED",
    "skipped": "BLOCKED", "stale": "STALE",
}
_STATUS_REASONS = {
    "NOT_STARTED": "NO_BOUND_WORKFLOW_RUN",
    "PENDING": "REQUIRED_CI_PENDING",
    "RUNNING": "REQUIRED_CI_RUNNING",
    "PASS": "REQUIRED_CHECKS_PASSED",
    "FAIL": "REQUIRED_CI_FAILED",
    "CANCELLED": "REQUIRED_CI_CANCELLED",
    "STALE": "REQUIRED_CI_STALE",
    "UNKNOWN": "REQUIRED_CI_INDETERMINATE",
    "BLOCKED": "REQUIRED_CI_BLOCKED",
}
_STATUS_RECOMMENDATIONS = {
    "NOT_STARTED": ("WAIT_FOR_REQUIRED_CI",),
    "PENDING": ("WAIT_FOR_REQUIRED_CI",),
    "RUNNING": ("WAIT_FOR_REQUIRED_CI",),
    "PASS": (),
    "CANCELLED": ("REVIEW_CI_CANCELLATION",),
    "STALE": ("REFRESH_EXACT_HEAD_CI",),
    "UNKNOWN": ("VERIFY_CI_EVIDENCE",),
    "BLOCKED": ("REVIEW_REQUIRED_CI_CONFIGURATION",),
}
_FAILURE_RECOMMENDATIONS = (
    "REVIEW_FAILED_TESTS", "REVIEW_FAILED_CI_STEPS", "REVIEW_REQUIRED_CI_FAILURE",
    "VERIFY_NEXT_CANDIDATE_LOCALLY",
)
RECOMMENDATIONS = frozenset(_FAILURE_RECOMMENDATIONS).union(*_STATUS_RECOMMENDATIONS.values())


def _positive_id(value):
    return type(value) is int and 0 < value < 2**53


def _valid_ref(value):
    return (
        type(value) is str and _REF.fullmatch(value) is not None and ".." not in value
        and all(part and not part.startswith(".") and not part.endswith((".", ".lock"))
                for part in value.split("/"))
    )


@dataclass(frozen=True, slots=True)
class GitHubCITarget:
    repository_id: int
    repository: str
    pr_number: int
    head_sha: str
    tree_sha: str
    base_ref: str

    def __post_init__(self):
        require(
            _positive_id(self.repository_id) and _positive_id(self.pr_number)
            and type(self.repository) is str and _REPOSITORY.fullmatch(self.repository)
            and self.repository.split("/", 1)[1] not in (".", "..")
            and type(self.head_sha) is str and _SHA.fullmatch(self.head_sha)
            and type(self.tree_sha) is str and _SHA.fullmatch(self.tree_sha) and _valid_ref(self.base_ref),
            "GITHUB_CI_TARGET_DENIED",
        )


@dataclass(frozen=True, slots=True)
class GitHubRequiredCheck:
    workflow_id: int
    name: str
    app_id: int

    def __post_init__(self):
        require(
            _positive_id(self.workflow_id) and _positive_id(self.app_id) and type(self.name) is str
            and _CHECK_NAME.fullmatch(self.name) and self.name == self.name.strip()
            and not contains_sensitive_material(self.name),
            "GITHUB_CI_REQUIRED_CHECK_DENIED",
        )


class _ReadDenied(Exception):
    def __init__(self, status, reason):
        self.status = status
        self.reason = reason


def _read(get, path):
    try:
        return get(path)
    except PermissionError:
        raise _ReadDenied("BLOCKED", "CI_READ_BLOCKED") from None
    except Exception:  # noqa: BLE001 - Never surface injected transport errors.
        # Read transports may include headers, bodies or URLs in their errors.
        raise _ReadDenied("UNKNOWN", "CI_READ_UNAVAILABLE") from None


def _object(value):
    if type(value) is not dict:
        raise _ReadDenied("UNKNOWN", "CI_RESPONSE_MALFORMED")
    return value


def _id(value):
    if not _positive_id(value):
        raise _ReadDenied("UNKNOWN", "CI_RESPONSE_MALFORMED")
    return value


def _sha(value):
    if type(value) is not str or not _SHA.fullmatch(value):
        raise _ReadDenied("UNKNOWN", "CI_RESPONSE_MALFORMED")
    return value


def _bounded_rows(value, limit):
    if type(value) is not list or len(value) > limit or any(type(row) is not dict for row in value):
        raise _ReadDenied("UNKNOWN", "CI_RESPONSE_MALFORMED")
    return value


def _complete_page(value, key, limit):
    value = _object(value)
    count = value.get("total_count")
    if type(count) is not int or not 0 <= count <= limit:
        raise _ReadDenied("UNKNOWN", "CI_PAGE_INCOMPLETE")
    rows = _bounded_rows(value.get(key), limit)
    if len(rows) != count:
        raise _ReadDenied("UNKNOWN", "CI_PAGE_INCOMPLETE")
    return rows


def _exact(condition, reason):
    if not condition:
        raise _ReadDenied("STALE", reason)


def _repository(value, target, *, compact=False):
    row = _object(value)
    _exact(_id(row.get("id")) == target.repository_id, "CI_REPOSITORY_CHANGED")
    if not compact or "full_name" in row:
        _exact(row.get("full_name") == target.repository, "CI_REPOSITORY_CHANGED")


@dataclass(frozen=True, slots=True)
class _Pull:
    id: int
    number: int
    head_ref: str
    base_sha: str


def _pull_binding(value, target, *, compact=False):
    row = _object(value)
    number = _id(row.get("number"))
    _exact(number == target.pr_number, "CI_PULL_CHANGED")
    head, base = _object(row.get("head")), _object(row.get("base"))
    _repository(head.get("repo"), target, compact=compact)
    _repository(base.get("repo"), target, compact=compact)
    _exact(_sha(head.get("sha")) == target.head_sha, "CI_HEAD_CHANGED")
    _exact(base.get("ref") == target.base_ref, "CI_PULL_CHANGED")
    head_ref = head.get("ref")
    if not _valid_ref(head_ref):
        raise _ReadDenied("UNKNOWN", "CI_RESPONSE_MALFORMED")
    return _Pull(_id(row.get("id")), number, head_ref, _sha(base.get("sha")))


def _open_pull(value, target):
    pull = _pull_binding(value, target)
    if value.get("state") != "open":
        raise _ReadDenied("BLOCKED", "CI_PULL_NOT_OPEN")
    return pull


def _linked_pull(value, target, pull, *, required):
    rows = _bounded_rows(value, _RUN_PAGE)
    matches = [row for row in rows if _id(row.get("number")) == pull.number]
    if len(matches) > 1:
        raise _ReadDenied("UNKNOWN", "CI_PULL_LINK_AMBIGUOUS")
    if matches:
        _exact(_pull_binding(matches[0], target, compact=True) == pull, "CI_PULL_LINK_CHANGED")
        return True
    if required and not rows:
        raise _ReadDenied("UNKNOWN", "CI_PULL_LINK_MISSING")
    return False


def _branch_policy(value, required):
    row = _object(value)
    checks, contexts, strict = row.get("checks"), row.get("contexts", []), row.get("strict")
    expected = {(check.name, check.app_id) for check in required}
    if (type(checks) is not list or len(checks) != len(required) or type(strict) is not bool
            or type(contexts) is not list or len(contexts) > _MAX_CHECKS
            or any(type(name) is not str or len(name) > 96 for name in contexts)
            or any(type(check) is not dict or type(check.get("context")) is not str
                   or len(check["context"]) > 96 or not _positive_id(check.get("app_id")) for check in checks)):
        raise _ReadDenied("BLOCKED", "CI_REQUIRED_POLICY_UNBOUND")
    if ({(check["context"], check["app_id"]) for check in checks} != expected
            or set(contexts) - {check.name for check in required}):
        raise _ReadDenied("BLOCKED", "CI_REQUIRED_POLICY_UNBOUND")
    return strict


def _state(row):
    status, conclusion = row.get("status"), row.get("conclusion")
    if status == "completed" and type(conclusion) is str:
        return _CONCLUSIONS.get(conclusion, "UNKNOWN")
    if type(status) is str and conclusion is None:
        return _PHASES.get(status, "UNKNOWN")
    return "UNKNOWN"


@dataclass(frozen=True, slots=True)
class _Run:
    workflow_id: int
    run_id: int
    run_number: int
    run_attempt: int
    check_suite_id: int
    state: str


def _latest_runs(value, target, pull, workflow_ids):
    latest = {}
    run_ids, run_numbers = set(), set()
    for row in _complete_page(value, "workflow_runs", _RUN_PAGE):
        workflow_id = _id(row.get("workflow_id"))
        if workflow_id not in workflow_ids:
            continue
        _repository(row.get("repository"), target)
        if not _linked_pull(row.get("pull_requests"), target, pull, required=True):
            continue
        _repository(row.get("head_repository"), target)
        _exact(row.get("event") == "pull_request" and row.get("head_branch") == pull.head_ref,
               "CI_WORKFLOW_BINDING_CHANGED")
        commit = _object(row.get("head_commit"))
        _exact(_sha(row.get("head_sha")) == _sha(commit.get("id")) == target.head_sha
               and _sha(commit.get("tree_id")) == target.tree_sha, "CI_WORKFLOW_HEAD_CHANGED")
        run = _Run(workflow_id, _id(row.get("id")), _id(row.get("run_number")),
                   _id(row.get("run_attempt")), _id(row.get("check_suite_id")), _state(row))
        number = (workflow_id, run.run_number)
        if run.run_id in run_ids or number in run_numbers:
            raise _ReadDenied("UNKNOWN", "CI_WORKFLOW_RUN_AMBIGUOUS")
        run_ids.add(run.run_id)
        run_numbers.add(number)
        if workflow_id not in latest or run.run_number > latest[workflow_id].run_number:
            latest[workflow_id] = run
    return latest


def _jobs(value, target, run):
    jobs = {}
    for row in _complete_page(value, "jobs", _JOB_PAGE):
        identifier = _id(row.get("id"))
        _exact(_id(row.get("run_id")) == run.run_id and _sha(row.get("head_sha")) == target.head_sha,
               "CI_JOB_BINDING_CHANGED")
        # Reruns can share the same head, suite and job names with earlier attempts.
        if run.run_attempt > 1 or "run_attempt" in row:
            _exact(_id(row.get("run_attempt")) == run.run_attempt, "CI_JOB_ATTEMPT_CHANGED")
        if identifier in jobs or type(row.get("name")) is not str or len(row["name"]) > 256:
            raise _ReadDenied("UNKNOWN", "CI_JOB_RESPONSE_AMBIGUOUS")
        jobs[identifier] = row
    return jobs


def _check_id(job, prefix):
    url = job.get("check_run_url")
    if url is None:
        return None
    # Extract the identity only, then construct the scoped GET independently.
    origin = "https://api.github.com" + prefix + "/check-runs/"
    match = re.fullmatch(re.escape(origin) + r"([1-9][0-9]{0,15})", url) if type(url) is str else None
    _exact(match is not None, "CI_CHECK_LOCATOR_CHANGED")
    return _id(int(match[1]))


def _check_binding(value, target, pull, required, run, check_id):
    row = _object(value)
    app, suite = _object(row.get("app")), _object(row.get("check_suite"))
    _exact(_id(row.get("id")) == check_id and row.get("name") == required.name
           and _sha(row.get("head_sha")) == target.head_sha and _id(app.get("id")) == required.app_id
           and _id(suite.get("id")) == run.check_suite_id, "CI_CHECK_BINDING_CHANGED")
    links = _bounded_rows(row.get("pull_requests", []), _RUN_PAGE)
    if links:
        _exact(_linked_pull(links, target, pull, required=False), "CI_CHECK_PULL_CHANGED")
    return row


def _test_identifier(row):
    title = row.get("title")
    if type(title) is not str or len(title) > 512:
        return None
    if title.startswith("unittest: "):
        node = title.removeprefix("unittest: ")
        match = _UNITTEST_NODE.fullmatch(node) if len(node) <= 120 else None
        if match:
            path = match["module"].replace(".", "/") + ".py"
            if row.get("path") in (path, "tests/" + path) and not contains_sensitive_material(node):
                return node
        return None
    node = title.removeprefix("pytest: ").partition("[")[0]
    match = _PYTEST_NODE.fullmatch(node) if len(node) <= 120 else None
    if match and match["path"] == row.get("path") and not contains_sensitive_material(node):
        return node
    return None


def _failure_diagnostics(get, path, check, job):
    steps = job.get("steps")
    step_numbers = set()
    if type(steps) is list:
        for step in steps[:100]:
            if type(step) is dict and _state(step) == "FAIL" and _positive_id(step.get("number")):
                step_numbers.add(step["number"])
    output = check.get("output")
    count = output.get("annotations_count") if type(output) is dict else None
    count = count if type(count) is int and 0 <= count < 2**53 else None
    result = {
        "failed_step_numbers": sorted(step_numbers)[:10], "annotations_total": count,
        "failure_annotations_seen": 0, "annotation_state": "UNAVAILABLE", "failed_tests": [],
    }
    if count is None:
        return result
    annotations_path = f"{path}/annotations?per_page={_ANNOTATION_PAGE}&page=1"
    try:
        rows = _bounded_rows(_read(get, annotations_path), _ANNOTATION_PAGE) if count else []
    except _ReadDenied:
        return result
    if len(rows) != min(count, _ANNOTATION_PAGE):
        return result
    failures = [row for row in rows if row.get("annotation_level") == "failure"]
    tests = sorted({node for row in failures if (node := _test_identifier(row)) is not None})
    result.update(
        failure_annotations_seen=len(failures), failed_tests=tests[:_MAX_FAILED_TESTS],
        annotation_state="TRUNCATED" if count > _ANNOTATION_PAGE or len(tests) > _MAX_FAILED_TESTS else "COMPLETE",
    )
    return result


def _required_observation(required, state, *, run=None, job_id=None, check_id=None, diagnostics=None):
    return {
        **asdict(required), "state": state, "run_id": run.run_id if run else None,
        "run_attempt": run.run_attempt if run else None, "job_id": job_id, "check_id": check_id,
        "diagnostics": diagnostics,
    }


def _observe_check(get, prefix, target, pull, required, run, jobs):
    if run is None:
        return _required_observation(required, "NOT_STARTED")
    matches = [(identifier, row) for identifier, row in jobs.items() if row["name"] == required.name]
    if len(matches) > 1:
        raise _ReadDenied("UNKNOWN", "CI_REQUIRED_JOB_AMBIGUOUS")
    missing_state = "PENDING" if run.state in ("PENDING", "RUNNING") else "UNKNOWN"
    if not matches:
        return _required_observation(required, missing_state, run=run)
    job_id, job = matches[0]
    check_id = _check_id(job, prefix)
    if check_id is None:
        return _required_observation(required, missing_state, run=run, job_id=job_id)
    path = f"{prefix}/check-runs/{check_id}"
    row = _check_binding(_read(get, path), target, pull, required, run, check_id)
    check_state = _state(row)
    state = check_state if check_state == _state(job) else "UNKNOWN"
    diagnostics = _failure_diagnostics(get, path, row, job) if state == "FAIL" else None
    return _required_observation(required, state, run=run, job_id=job_id, check_id=check_id,
                                 diagnostics=diagnostics)


def _recommendations(status, checks):
    if status != "FAIL":
        return list(_STATUS_RECOMMENDATIONS[status])
    failures = [row["diagnostics"] for row in checks if row["diagnostics"] is not None]
    failed_tests, failed_steps, generic, verify = _FAILURE_RECOMMENDATIONS
    if any(row["failed_tests"] for row in failures):
        return [failed_tests, verify]
    if any(row["failed_step_numbers"] for row in failures):
        return [failed_steps, verify]
    return [generic, verify]


def _overall_state(workflows, checks):
    if not workflows:
        return "NOT_STARTED"
    states = {row["state"] for row in workflows + checks}
    for status in ("STALE", "FAIL", "CANCELLED", "BLOCKED", "UNKNOWN", "RUNNING", "PENDING"):
        if status in states:
            return status
    return "PENDING" if "NOT_STARTED" in states else "PASS"


def observe_github_ci(
    target: GitHubCITarget, required_checks: tuple[GitHubRequiredCheck, ...],
    get: Callable[[str], object],
) -> dict:
    """Observe approved GitHub Actions checks using a caller-owned scoped JSON GET.

    Reports project advisory evidence only. This observer supports the protected
    branch's App-pinned Actions check contexts, including an exact workflow mapping
    supplied by Core. The latest listed attempt and current PR are read again before
    returning any observations. The observer never follows response URLs or logs.
    """
    require(type(target) is GitHubCITarget and callable(get), "GITHUB_CI_TARGET_DENIED")
    require(type(required_checks) is tuple and 0 < len(required_checks) <= _MAX_CHECKS
            and all(type(check) is GitHubRequiredCheck for check in required_checks)
            and len({check.name for check in required_checks}) == len(required_checks),
            "GITHUB_CI_REQUIRED_CHECKS_DENIED")
    workflow_ids = {check.workflow_id for check in required_checks}
    require(len(workflow_ids) <= _MAX_WORKFLOWS, "GITHUB_CI_REQUIRED_CHECKS_DENIED")
    required = sorted(required_checks, key=lambda check: (check.workflow_id, check.name))
    prefix = f"/repos/{target.repository}"
    pull_path = f"{prefix}/pulls/{target.pr_number}"
    policy_path = f"{prefix}/branches/{quote(target.base_ref, safe='')}/protection/required_status_checks"
    runs_path = f"{prefix}/actions/runs?head_sha={target.head_sha}&event=pull_request&per_page={_RUN_PAGE}&page=1"
    try:
        _repository(_read(get, prefix), target)
        pull = _open_pull(_read(get, pull_path), target)
        commit = _object(_read(get, f"{prefix}/git/commits/{target.head_sha}"))
        _exact(_sha(commit.get("sha")) == target.head_sha
               and _sha(_object(commit.get("tree")).get("sha")) == target.tree_sha, "CI_COMMIT_TREE_CHANGED")
        strict = _branch_policy(_read(get, policy_path), required)
        latest = _latest_runs(_read(get, runs_path), target, pull, workflow_ids)
        workflows, observed_jobs = [], {}
        for workflow_id, run in sorted(latest.items()):
            jobs_path = (f"{prefix}/actions/runs/{run.run_id}/attempts/{run.run_attempt}/jobs"
                         f"?per_page={_JOB_PAGE}&page=1")
            jobs = _jobs(_read(get, jobs_path), target, run)
            observed_jobs[workflow_id] = jobs
            workflows.append({
                "workflow_id": workflow_id, "run_id": run.run_id, "run_attempt": run.run_attempt,
                "check_suite_id": run.check_suite_id, "state": run.state,
                "jobs": [{"job_id": identifier, "state": _state(job)} for identifier, job in sorted(jobs.items())],
            })
        checks = [
            _observe_check(get, prefix, target, pull, check, latest.get(check.workflow_id),
                           observed_jobs.get(check.workflow_id))
            for check in required
        ]
        _exact(_branch_policy(_read(get, policy_path), required) == strict, "CI_REQUIRED_POLICY_CHANGED")
        _exact(_latest_runs(_read(get, runs_path), target, pull, workflow_ids) == latest, "CI_WORKFLOW_RUN_CHANGED")
        _exact(_open_pull(_read(get, pull_path), target) == pull, "CI_PULL_CHANGED")
        status = _overall_state(workflows, checks)
        reason = _STATUS_REASONS[status]
    except _ReadDenied as denied:
        status, reason = denied.status, denied.reason
        workflows, checks = [], [_required_observation(check, status) for check in required]
    return {
        "schema": "aioa.github-ci-observation.v1", "status": status, "reason": reason,
        "target": asdict(target), "required_checks": checks, "workflows": workflows,
        "recommendations": _recommendations(status, checks),
    }
