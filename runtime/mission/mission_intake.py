"""Bounded coding mission proposals for review by the existing Core."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import asdict, dataclass, field
from types import MappingProxyType
from typing import ClassVar

from runtime.mcp_bridge.github_ci import _REPOSITORY
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.mission.contracts import bounded_int, logical_id
from runtime.mission.git_publish import GitSourceSnapshot, GitTreeSnapshot, git_object
from runtime.mission.patchset import _protected_change, normalize_patch_relative_path
from runtime.mission.project_recipe import PythonRepositoryRecipe
from runtime.mission.worker import Task
from runtime.secret_redaction import contains_sensitive_material

MISSION_REQUEST_SCHEMA = "aioa.coding-mission-request.v1"
MISSION_PROPOSAL_SCHEMA = "aioa.coding-mission-proposal.v1"
MISSION_ID_PREFIX = "mission-"
MISSION_TASK_PREFIX = "mission-task-"
MISSION_RUN_PREFIX = "mission-run-"
MISSION_PROVIDER_ID = "offline"
MISSION_MODEL_ID = "aioa/offline-host-worker-v1"
MISSION_DELIVERABLES = MappingProxyType({
    "CODING": "VALIDATED_PATCH",
    "CPL_REVIEW": "CPL_REVIEW_RECEIPT",
    "GITHUB_CI": "CI_OBSERVATION",
    "GITHUB_COLLABORATION": "COLLABORATION_RECEIPT",
    "GITHUB_PUBLICATION": "GITHUB_PUBLICATION_RECEIPT",
})
MISSION_CAPABILITIES = tuple(MISSION_DELIVERABLES)
MISSION_CAPABILITY_PREREQUISITES = MappingProxyType({
    "CPL_REVIEW": "CODING",
    "GITHUB_PUBLICATION": "CPL_REVIEW",
    "GITHUB_CI": "GITHUB_PUBLICATION",
    "GITHUB_COLLABORATION": "GITHUB_CI",
})

_SOURCE_FIELDS = ("repository_id", "repository_slug", "workspace_id", "source_base_sha", "git_tree_sha")
_REGISTRATION_FIELDS = (*_SOURCE_FIELDS, "source_snapshot_digest", "recipe_digest")
_REQUEST_ATTRIBUTES = ("prompt", *_SOURCE_FIELDS, "requested_capabilities", "editable_paths", "provider_id", "model_id",
                       "budget", "deadline_at", "expected_deliverables")
_PROPOSAL_ATTRIBUTES = (*_REQUEST_ATTRIBUTES, "source_snapshot_digest", "recipe_digest")
_REQUEST_FIELDS = frozenset(("schema", *_REQUEST_ATTRIBUTES))
_PROPOSAL_FIELDS = frozenset(("schema", *_PROPOSAL_ATTRIBUTES, "approval_required", "mission_id", "task_id", "run_id"))
_BUDGET_LIMITS = MappingProxyType({
    "max_cost_nano_usd": (0, 0), "max_wall_seconds": (1, 180),
    "max_events": (3, 64), "max_output_tokens": (1, 4096),
})
_SHA1 = re.compile(r"[a-f0-9]{40}")
_SHA256 = re.compile(r"[a-f0-9]{64}")
_RECIPE_PATH = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./-]{0,191}")
_MAX_PROMPT_BYTES = 8192


class CodingMissionIntakeError(ValueError):
    """Stable boundary error without caller content."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise CodingMissionIntakeError(code)


def _closed_payload(payload, fields, code: str) -> dict:
    _require(type(payload) is dict and len(payload) == len(fields), code)
    payload = payload.copy()
    _require(all(type(key) is str for key in payload) and payload.keys() == fields, code)
    return payload


def _normalize_prompt(prompt) -> str:
    code = "CODING_MISSION_PROMPT_DENIED"
    _require(type(prompt) is str and 1 <= len(prompt) <= _MAX_PROMPT_BYTES, code)
    try:
        _require(len(prompt.encode("utf-8")) <= _MAX_PROMPT_BYTES, code)
    except UnicodeEncodeError:
        raise CodingMissionIntakeError(code) from None
    prompt = unicodedata.normalize("NFC", prompt.replace("\r\n", "\n").replace("\r", "\n"))
    _require(all(char in "\n\t" or not unicodedata.category(char).startswith("C") for char in prompt), code)
    prompt = prompt.strip()
    _require(1 <= len(prompt.encode("utf-8")) <= _MAX_PROMPT_BYTES and not contains_sensitive_material(prompt), code)
    return prompt


def _sorted_strings(values, *, maximum: int, code: str) -> tuple[str, ...]:
    _require(type(values) in (list, tuple) and 1 <= len(values) <= maximum, code)
    items = tuple(values)
    _require(all(type(item) is str and 1 <= len(item) <= 192 for item in items), code)
    _require(len(set(items)) == len(items), code)
    return tuple(sorted(items))


def _validate_editable_paths(paths: tuple[str, ...]) -> None:
    code = "CODING_MISSION_EDITABLE_PATHS"
    _require(type(paths) is tuple and paths == _sorted_strings(paths, maximum=3, code=code), code)
    folded = tuple(path.casefold() for path in paths)
    _require(len(set(folded)) == len(folded) and not any(
        path.startswith(other + "/") for path in folded for other in folded
    ), code)
    for path in paths:
        _require(_RECIPE_PATH.fullmatch(path) is not None, code)
        try:
            normalize_patch_relative_path(path)
            _protected_change(path)
        except ValueError:
            raise CodingMissionIntakeError(code) from None


def _validate_slug(slug, code: str) -> None:
    _require(type(slug) is str and _REPOSITORY.fullmatch(slug) is not None
             and slug.split("/", 1)[1] not in (".", "..") and not contains_sensitive_material(slug), code)


def _validate_ids(repository_id, workspace_id, code: str) -> None:
    try:
        logical_id(repository_id)
        logical_id(workspace_id)
    except ValueError:
        raise CodingMissionIntakeError(code) from None
    _require(not contains_sensitive_material(repository_id) and not contains_sensitive_material(workspace_id), code)


@dataclass(frozen=True, slots=True, repr=False)
class CodingMissionRegistration:
    """Locally enrolled source and recipe. Only their identities cross intake."""

    repository_slug: str
    source: GitSourceSnapshot
    recipe: PythonRepositoryRecipe

    def __post_init__(self) -> None:
        code = "CODING_MISSION_REGISTRATION_DENIED"
        _validate_slug(self.repository_slug, code)
        _require(type(self.source) is GitSourceSnapshot and type(self.recipe) is PythonRepositoryRecipe, code)
        _validate_ids(self.source.repository_id, self.source.workspace_id, code)
        _require((self.source.repository_id, self.source.source_base_sha)
                 == (self.recipe.repository_id, self.recipe.source_base_sha), code)
        _validate_editable_paths(self.recipe.allowed_paths)
        try:
            tree = GitTreeSnapshot.from_regular_blobs({path: git_object("blob", data) for path, data in self.source.files})
        except ValueError:
            raise CodingMissionIntakeError(code) from None
        _require(tree.sha == self.source.git_tree_sha, code)

    def to_dict(self) -> dict:
        return {
            "repository_id": self.source.repository_id,
            "repository_slug": self.repository_slug,
            "workspace_id": self.source.workspace_id,
            "source_base_sha": self.source.source_base_sha,
            "git_tree_sha": self.source.git_tree_sha,
            "source_snapshot_digest": self.source.digest,
            "recipe_digest": self.recipe.digest,
            "editable_paths": list(self.recipe.allowed_paths),
        }


@dataclass(frozen=True, slots=True, kw_only=True)
class MissionFixtureBudget:
    max_cost_nano_usd: int
    max_wall_seconds: int
    max_events: int
    max_output_tokens: int

    def __post_init__(self) -> None:
        try:
            for name, (minimum, maximum) in _BUDGET_LIMITS.items():
                bounded_int(getattr(self, name), minimum, maximum)
        except ValueError:
            raise CodingMissionIntakeError("CODING_MISSION_BUDGET_DENIED") from None

    @classmethod
    def from_payload(cls, payload: dict) -> MissionFixtureBudget:
        return cls(**_closed_payload(payload, _BUDGET_LIMITS.keys(), "CODING_MISSION_BUDGET_DENIED"))

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True, slots=True, kw_only=True)
class CodingMissionProposal:
    """Canonical proposal data for a separate, exact administrator approval."""

    prompt: str = field(repr=False)
    repository_id: str
    repository_slug: str
    workspace_id: str
    source_base_sha: str
    git_tree_sha: str
    requested_capabilities: tuple[str, ...]
    editable_paths: tuple[str, ...]
    provider_id: str
    model_id: str
    budget: MissionFixtureBudget
    deadline_at: int
    expected_deliverables: tuple[str, ...]
    source_snapshot_digest: str
    recipe_digest: str
    approval_required: ClassVar[str] = "OWNER_APPROVAL"
    _identity_digest: str = field(init=False, repr=False)

    def __post_init__(self) -> None:
        _require(self.prompt == _normalize_prompt(self.prompt), "CODING_MISSION_PROMPT_DENIED")
        code = "CODING_MISSION_SOURCE_BINDING"
        _validate_ids(self.repository_id, self.workspace_id, code)
        _validate_slug(self.repository_slug, code)
        _require(all(type(value) is str and pattern.fullmatch(value) is not None for pattern, value in (
            (_SHA1, self.source_base_sha), (_SHA1, self.git_tree_sha),
            (_SHA256, self.source_snapshot_digest), (_SHA256, self.recipe_digest),
        )), code)
        _validate_editable_paths(self.editable_paths)
        capabilities = self.requested_capabilities
        code = "CODING_MISSION_CAPABILITIES"
        _require(type(capabilities) is tuple and capabilities == _sorted_strings(
            capabilities, maximum=len(MISSION_CAPABILITIES), code=code
        ) and "CODING" in capabilities and all(item in MISSION_DELIVERABLES for item in capabilities), code)
        _require(all(capability not in capabilities or prerequisite in capabilities
                     for capability, prerequisite in MISSION_CAPABILITY_PREREQUISITES.items()), code)
        wanted = tuple(sorted(MISSION_DELIVERABLES[item] for item in capabilities))
        deliverables = self.expected_deliverables
        _require(type(deliverables) is tuple and all(type(item) is str for item in deliverables)
                 and deliverables == wanted,
                 "CODING_MISSION_DELIVERABLES")
        _require(type(self.provider_id) is str and self.provider_id == MISSION_PROVIDER_ID
                 and type(self.model_id) is str and self.model_id == MISSION_MODEL_ID, "CODING_MISSION_MODEL_DENIED")
        _require(type(self.budget) is MissionFixtureBudget, "CODING_MISSION_BUDGET_DENIED")
        _require(type(self.deadline_at) is int and 1 <= self.deadline_at <= 2**53, "CODING_MISSION_DEADLINE_DENIED")
        # The same identity suffix joins the mission, task, and run records.
        object.__setattr__(self, "_identity_digest", canonical_sha256(self._body()))

    @classmethod
    def from_request(cls, payload: dict, *, registration: CodingMissionRegistration, now: int) -> CodingMissionProposal:
        """Normalize the submitted wording and match selections to the local source."""
        code = "CODING_MISSION_REQUEST_SCHEMA"
        payload = _closed_payload(payload, _REQUEST_FIELDS, code)
        _require(type(payload["schema"]) is str and payload["schema"] == MISSION_REQUEST_SCHEMA, code)
        _require(type(registration) is CodingMissionRegistration, "CODING_MISSION_REGISTRATION_DENIED")
        registered = registration.to_dict()
        _require(all(type(payload[key]) is str and payload[key] == registered[key] for key in _SOURCE_FIELDS),
                 "CODING_MISSION_SOURCE_BINDING")
        proposal = cls._from_wire({**payload, **{key: registered[key] for key in _REGISTRATION_FIELDS}})
        _require(proposal.editable_paths == registration.recipe.allowed_paths, "CODING_MISSION_EDITABLE_PATHS")
        proposal.require_live(now)
        return proposal

    @classmethod
    def from_payload(cls, payload: dict) -> CodingMissionProposal:
        """Decode canonical review data. The caller verifies its signed envelope."""
        code = "CODING_MISSION_PROPOSAL_SCHEMA"
        payload = _closed_payload(payload, _PROPOSAL_FIELDS, code)
        _require(all(type(payload[name]) is str for name in ("schema", "approval_required", "mission_id", "task_id", "run_id")), code)
        proposal = cls._from_wire(payload)
        _require(proposal.to_dict() == payload, code)
        return proposal

    @classmethod
    def _from_wire(cls, payload: dict) -> CodingMissionProposal:
        values = {name: payload[name] for name in _PROPOSAL_ATTRIBUTES}
        values["prompt"] = _normalize_prompt(values["prompt"])
        for name, maximum, code in (
            ("requested_capabilities", len(MISSION_CAPABILITIES), "CODING_MISSION_CAPABILITIES"),
            ("editable_paths", 3, "CODING_MISSION_EDITABLE_PATHS"),
            ("expected_deliverables", len(MISSION_CAPABILITIES), "CODING_MISSION_DELIVERABLES"),
        ):
            _require(type(values[name]) is list, code)
            values[name] = _sorted_strings(values[name], maximum=maximum, code=code)
        values["budget"] = MissionFixtureBudget.from_payload(values["budget"])
        return cls(**values)

    def _body(self) -> dict:
        body = {name: getattr(self, name) for name in _PROPOSAL_ATTRIBUTES}
        for name in ("requested_capabilities", "editable_paths", "expected_deliverables"):
            body[name] = list(body[name])
        return {"schema": MISSION_PROPOSAL_SCHEMA, **body, "budget": self.budget.to_dict(),
                "approval_required": self.approval_required}

    @property
    def mission_id(self) -> str:
        return MISSION_ID_PREFIX + self._identity_digest

    @property
    def task_id(self) -> str:
        return MISSION_TASK_PREFIX + self._identity_digest

    @property
    def run_id(self) -> str:
        return MISSION_RUN_PREFIX + self._identity_digest

    def to_dict(self) -> dict:
        return {**self._body(), "mission_id": self.mission_id, "task_id": self.task_id, "run_id": self.run_id}

    @property
    def digest(self) -> str:
        return canonical_sha256(self.to_dict())

    def require_registration(self, registration: CodingMissionRegistration) -> None:
        _require(type(registration) is CodingMissionRegistration, "CODING_MISSION_REGISTRATION_DENIED")
        registered = registration.to_dict()
        _require(all(getattr(self, key) == registered[key] for key in _REGISTRATION_FIELDS)
                 and self.editable_paths == registration.recipe.allowed_paths, "CODING_MISSION_SOURCE_BINDING")

    def require_live(self, now: int) -> None:
        _require(type(now) is int and 0 <= now < self.deadline_at <= now + self.budget.max_wall_seconds,
                 "CODING_MISSION_DEADLINE_DENIED")

    def to_task(self) -> Task:
        return Task(task_id=self.task_id, run_id=self.run_id, workspace_id=self.workspace_id,
                    repository_id=self.repository_id, source_base_sha=self.source_base_sha, instruction=self.prompt,
                    deadline_at=self.deadline_at, max_events=self.budget.max_events, max_output_tokens=self.budget.max_output_tokens)
