"""Private Coding UI binding to one host-enrolled Core TEST Git task."""
from pathlib import Path

from providers.exact import ExactCallError
from runtime.core_admission import Capability
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.mission.coding_local_git import CoreCodingLocalGit
from runtime.mission.git_publish import GitSourceSnapshot
from runtime.mission.git_selection import edit_context, review_selection
from runtime.mission.warrant import WarrantError
from runtime.mobile_gateway.wire import verify

EXACT_FIELDS = ('task_id', 'capsule_digest', 'operation_digest')


class ModularLocalGit:
    def __init__(self, core, scope, state, binding, task_id):
        from runtime.mission.contracts import logical_id

        root = state / 'local-git'
        if (type(binding) is not CoreCodingLocalGit or binding.tasks._local_git is not binding
                or binding.journal.ledger.core is not core or binding.tasks.scope != scope
                or not all(isinstance(path, Path) and path.is_relative_to(root)
                           and path.resolve(strict=True) == path
                           for path in (binding.source_repository, binding.target_repository))):
            raise ExactCallError('CODING_LOCAL_GIT_ENROLLMENT_INVALID')
        self.core, self.binding = core, binding
        self.task = {'task_id': logical_id(task_id)}

    def request(self, action, purpose, payload=None, *, principal=None):
        return self.binding.tasks.request(
            principal if principal is not None else self.core.local_operator(purpose),
            action, self.task if payload is None else payload,
        )

    def edit_context(self):
        return edit_context(self.binding.source, self.binding.recipe, self.task['task_id'])

    def review(self, files, *, selection=None):
        binding = self.binding
        reader = self.core.local_operator(Capability.READ)
        view = self.request('read_status', Capability.READ, principal=reader)
        if view['state'] not in ('REVIEW_REQUIRED', 'APPROVED'):
            raise ExactCallError('CODING_LOCAL_GIT_CPL_REVIEW_REQUIRED')
        route, warrant, _ = binding.prepare_effect(
            reader, Capability.READ, self.task['task_id'], view['capsule_digest'],
            action='review_effect', historical=False,
        )
        plan = route.plan
        selected = (review_selection(plan.source, binding.recipe, plan.preparation, selection)
                    if selection is not None else None)
        saved = {path: text.encode() for path, text in files.items()}
        changes = dict(plan.preparation.postimages)
        if selected is not None:
            base = dict(plan.source.files)
            for path in saved.keys() - changes.keys():
                if saved[path] != base.get(path):
                    raise ExactCallError('CODING_LOCAL_GIT_SAVED_CANDIDATE_MISMATCH')
                del saved[path]
        if changes != saved:
            raise ExactCallError('CODING_LOCAL_GIT_SAVED_CANDIDATE_MISMATCH')
        route.check()
        operation = route.operation(reader.actor_session_id, warrant.lease_epoch)
        return {
            **self.task, 'capsule_digest': view['capsule_digest'],
            'operation_digest': canonical_sha256(operation), 'operation': operation,
            'diff': plan.preparation.patchset.canonical_diff,
            'commit_message': plan.commit_data.split(b'\n\n', 1)[1].decode(),
            'repository': binding.target_repository.name,
            **({'selection': selected} if selected is not None else {}),
        }

    def readback(self):
        reader = self.core.local_operator(Capability.READ)
        view = self.request('read_status', Capability.READ, principal=reader)
        if view['state'] != 'VERIFIED':
            return {'state': view['state']}
        binding = self.binding
        route, warrant, _ = binding.prepare_effect(
            reader, Capability.READ, self.task['task_id'], view['capsule_digest'],
            action='readback', historical=True,
        )
        plan = route.plan
        result = route.result(reader)
        if result is None:
            raise ExactCallError('CODING_LOCAL_GIT_READBACK_REQUIRED')
        receipt = result['receipt']
        verify(route.identity.spki, result['signature'], receipt)
        observed = GitSourceSnapshot.capture(
            binding.target_repository, repository_id=plan.source.repository_id,
            workspace_id=plan.source.workspace_id, expected_sha=plan.commit_sha,
            ref=plan.ref, expected_target_identity=binding.target_identity,
        )
        if (receipt['plan_digest'] != plan.digest or receipt['warrant_digest'] != warrant.digest()
                or receipt['readback_digest'] != observed.digest or observed.files != plan.files
                or observed.git_tree_sha != plan.tree_sha):
            raise ExactCallError('CODING_LOCAL_GIT_READBACK_CHANGED')
        return {'state': 'VERIFIED', 'receipt': receipt}

    def stop(self):
        try:
            self.request('stop', Capability.MANAGE)
        except WarrantError as error:
            if str(error) != 'NATIVE_STOP_REQUIRED':
                raise

    def close(self):
        self.binding.tasks.close()
