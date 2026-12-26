"""Attest a governed OpenRouter draft for the existing Native publication route."""

from dataclasses import dataclass
import re
from threading import RLock
import time

from providers.exact import CancellationToken, ExactCallError
from providers.modular_openrouter import ModularOpenRouter
from runtime.core_admission import Capability
from runtime.memory_patch.persistence._guardian_native import native_producer
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.memory_patch.persistence.ports import RecordKind, StoredRecord
from runtime.mobile_gateway.service import plain
from runtime.mission.git_publish import AIOA_REPOSITORY_ID, git_object
from runtime.mission.modular_coding import source_view
from runtime.mission.warrant import require
from runtime.mobile_gateway.wire import verify

SCHEMA = 'aioa.openrouter-coding-artifact.v1'


@dataclass(frozen=True)
class _Artifact:
    session: str
    expires: float
    files: tuple
    cancel: CancellationToken
    packet: dict


class OpenRouterHandoff:
    def __init__(self, host, chat, workspace):
        require(type(chat.live) is ModularOpenRouter and chat.coding_effects.ledger is host.ledger,
                'CODING_NATIVE_COMPOSITION_REQUIRED')
        if host.foundation is None:
            require(workspace is not None and workspace.tasks.journal is host.intent_journal
                    and workspace.tasks.capsules.identity is host.identity, 'CODING_NATIVE_COMPOSITION_REQUIRED')
        else:
            host.foundation.require_bindings()
            require(host.foundation.spec.openrouter_coding and host.managed_python is not None
                    and chat.coding_effects.managed_host is host and workspace is None,
                    'CODING_NATIVE_COMPOSITION_REQUIRED')
        self.host, self.chat = host, chat
        self.lock = RLock()
        self.artifacts = {}
        self.spark_report = None
        if host.foundation is not None and chat.connect.browser_broker is not None:
            from runtime.mission.spark_report_publication import SparkReportPublication

            self.spark_report = SparkReportPublication(self)

    @property
    def workspace(self):
        return self.chat.coding_effects.enrolled

    def _check(self, expires, cancel):
        self.host._require_qualified_operator()
        require(not self.chat.closed and not cancel.cancelled and time.monotonic() < expires,
                'GITHUB_CODING_SOURCE_EXPIRED')
        self.chat.coding_effects.check_enrollment()

    @native_producer
    def retain(self, session, expires, turn_id, files, record, request_digest, reply_digest, cancel, *, cpl=None):
        """Called only after the actual provider turn and successful Core test dispatch."""
        from runtime.meta_hackathon.github_write import _run

        require(self.host.foundation is not None and self.host.foundation.spec.openrouter_coding,
                'FORMAL_CPL_BINDING_REQUIRED')
        require(type(self.chat.live) is ModularOpenRouter
                and re.fullmatch('[a-f0-9]{32}', turn_id) and record['state'] == 'LIVE'
                and record['finish_reason'] == 'stop' and record['generations']
                and all(type(row['generation_sha256']) is str and re.fullmatch('[a-f0-9]{64}', row['generation_sha256'])
                        and row['cost_usd'] is not None and row['usage'] is not None for row in record['generations'])
                and len({row['generation_sha256'] for row in record['generations']}) == len(record['generations'])
                and record['coding']['files'] == source_view(files),
                'GITHUB_OPENROUTER_RECEIPT_REQUIRED')
        evidence = self.workspace.publication_evidence(files, check=lambda: self._check(expires, cancel))
        require(evidence['candidate_sha256'] == record['coding']['terminal']['candidate_sha256']
                and evidence['repository_id'] == str(AIOA_REPOSITORY_ID)
                and evidence['source_ref'] == 'refs/heads/main',
                'GITHUB_CODING_SOURCE_CHANGED')
        from runtime.mission.openrouter_cpl import OpenRouterCodingCPL

        formal = self.chat.coding_effects.formal_cpl
        require(type(formal) is OpenRouterCodingCPL and formal.host is self.host and cpl is not None,
                'FORMAL_CPL_BINDING_REQUIRED')
        formal.verify(self.workspace, cpl, evidence, canonical_sha256(record))
        statement = {
            'schema': SCHEMA, 'provider': 'openrouter', 'transport': 'LIVE',
            'model': record['model'], 'provider_fingerprint': record['provider_fingerprint'],
            'generations': record['generations'], 'cost_usd': record['cost_usd'],
            'request_sha256': request_digest, 'reply_sha256': reply_digest,
            'turn_id': turn_id, 'session_sha256': session, 'core_instance_id': self.host.instance_id,
            'source_sha': self.host.source[0], 'source_capsule_sha256': self.host.source[1],
            'files': source_view(files), 'evidence': evidence, 'authority': 'NONE',
            'formal_cpl': cpl, 'coding_turn_sha256': canonical_sha256(record),
        }
        packet = {'statement': statement, 'signature': self.host.identity.sign(statement)}
        key = 'openrouter-coding-artifact-' + turn_id

        def save(tx):
            tx.insert(StoredRecord(RecordKind.OPERATION, key, self.host.ledger.scope, 1, packet))

        with self.lock:
            self._check(expires, cancel)
            _run(self.host, Capability.COMMIT, save)
            self.artifacts[turn_id] = _Artifact(session, expires, tuple(sorted(files.items())), cancel, packet)
        return canonical_sha256(statement)

    def invalidate(self, session):
        with self.lock:
            for turn_id, artifact in tuple(self.artifacts.items()):
                if artifact.session == session:
                    artifact.cancel.cancel()
                    del self.artifacts[turn_id]

    def resolve(self, turn_id):
        """Recheck the signed Core record and current candidate before every write."""
        from runtime.meta_hackathon.github_write import _run

        with self.lock:
            artifact = self.artifacts.get(turn_id)
            require(artifact is not None, 'GITHUB_CODING_ARTIFACT_REQUIRED')
            files = dict(artifact.files)
            statement = artifact.packet['statement']
            verify(self.host.identity.spki, artifact.packet['signature'], statement)
            try:
                evidence = self.workspace.publication_evidence(
                    files, check=lambda: self._check(artifact.expires, artifact.cancel))
            except ExactCallError as error:
                raise ValueError(error.code) from None
            row = _run(self.host, Capability.READ, lambda tx: tx.get(
                RecordKind.OPERATION, 'openrouter-coding-artifact-' + turn_id))
            require(row is not None and row.revision == 1 and row.scope == self.host.ledger.scope,
                    'GITHUB_CODING_ARTIFACT_REQUIRED')
            row.verify()
            require(plain(row.payload) == artifact.packet
                    and statement['evidence'] == evidence and statement['files'] == source_view(files),
                    'GITHUB_CODING_ARTIFACT_CHANGED')
            if self.host.foundation is not None:
                formal = self.chat.coding_effects.formal_cpl
                require(formal is not None and 'formal_cpl' in statement, 'FORMAL_CPL_BINDING_REQUIRED')
                formal.verify(self.workspace, statement['formal_cpl'], evidence, statement['coding_turn_sha256'])
            return statement, files

    def verify_preimage(self, statement, base_sha, base):
        evidence = statement['evidence']
        source = self.workspace.run.producer.materializer.source_snapshot
        require(base_sha == evidence['base_sha'] and base.sha == evidence['base_tree_sha']
                and all(base.entries.get(path) == ('100644', 'blob', git_object('blob', data))
                        for path, data in source.files),
                'GITHUB_CODING_PREIMAGE_CHANGED')
        targets = {row['path'] for row in statement['files']}
        if source.selected_paths:
            absent = targets - dict(source.files).keys()
            require(targets == set(source.selected_paths) and 'selected_patch' in evidence
                    and absent.isdisjoint(base.entries),
                    'GITHUB_CODING_PREIMAGE_CHANGED')
        else:
            require('selected_patch' not in evidence and targets.isdisjoint(base.entries),
                    'GITHUB_CODING_PREIMAGE_CHANGED')

    def selected_preparation(self, statement, files, context):
        from runtime.mission.git_recipe import sha256
        from runtime.mission.patchset import PatchSet
        from runtime.mission.selected_publication import selection_rows, verified_selection

        source = self.workspace.run.producer.materializer.source_snapshot
        recipe = self.workspace.profile
        evidence = statement['evidence']
        data = context['data']
        require(context['operation'] == 'github.code_context'
                and data.get('selection_sha256') == source.digest == evidence['source_snapshot_sha256']
                and data['files'] == selection_rows(source) and evidence['selected_recipe_sha256'] == recipe.digest
                and (data['commit_sha'], data['tree_sha']) == (source.source_base_sha, source.git_tree_sha),
                'GITHUB_SELECTION_READ_CHANGED')
        record = evidence['signed_candidate']['receipt']
        patch = PatchSet.from_record(evidence['selected_patch'])
        require(patch.patchset_sha256 == evidence['patchset_sha256'] == record['capsule']['patchset_sha256']
                and sha256(patch.canonical_diff.encode()) == evidence['diff_sha256'], 'GITHUB_SELECTION_DIFF_CHANGED')
        return verified_selection(source, recipe, patch, record['capsule_digest'], files)
