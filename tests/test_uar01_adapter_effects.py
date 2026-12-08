"""Adapter manifest rotation fences fresh GitHub writes and preserves readback."""

from contextlib import contextmanager
import json
import unittest
from unittest.mock import patch

import test_acr02_coding_publication as publication_fixture
import test_acr04_github_collaboration as collaboration_fixture

from lab.archaioa.warrant import EffectWarrant
from runtime.core_admission import Capability
from runtime.mcp_bridge.github_remote import GitHubAppCredentialSource
from runtime.memory_patch.contracts.serialization import canonical_json_bytes, canonical_sha256
from runtime.memory_patch.persistence.ports import RecordKind
from runtime.mission import mission_capabilities
from runtime.mission.github_collaboration import APPROVAL_SCHEMA as COLLABORATION_APPROVAL_SCHEMA
from runtime.mobile_gateway.wire import verify


class GitHubAdapterEffectTests(unittest.TestCase):
    def _fixture(self, factory):
        fixture = factory()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        return fixture

    def _signed_record(self, fixture, key, field, signer):
        def read(tx):
            row = tx.get(RecordKind.OPERATION, key)
            self.assertIsNotNone(row)
            row.verify()
            return json.loads(canonical_json_bytes(row.payload))

        packet = fixture.journal._run(fixture.p(Capability.READ), Capability.READ, read)
        proof = packet[field]
        verify(signer.spki, packet["signature"], proof)
        return proof

    @contextmanager
    def _revised_adapter(self, adapter_id, approved_digest):
        catalog = mission_capabilities.project(None)["github_adapter_manifests"]
        manifests = {entry["adapter_id"]: entry for entry in catalog["adapters"]}
        revised = manifests[adapter_id]
        self.assertEqual(approved_digest, revised.pop("manifest_sha256"))
        revised["audit"].append("REVIEWED_AUDIT_REVISION")
        revised["manifest_sha256"] = canonical_sha256(revised)
        self.assertNotEqual(approved_digest, revised["manifest_sha256"])
        builtins = dict(mission_capabilities._ADAPTER_MANIFESTS)
        builtins[adapter_id] = canonical_json_bytes(revised)
        with patch.object(mission_capabilities, "_ADAPTER_MANIFESTS", builtins):
            self.assertEqual(catalog, mission_capabilities.validate_adapter_manifests(canonical_json_bytes(catalog)))
            yield

    @contextmanager
    def _no_credential_mint(self):
        with patch.object(GitHubAppCredentialSource, "mint", autospec=True,
                          side_effect=AssertionError("Unexpected credential mint")) as mint:
            yield
            mint.assert_not_called()

    @contextmanager
    def _legacy_collaboration_approvals(self, fixture):
        sign = fixture.route._signed

        def signed(schema, state, **proof):
            if schema == COLLABORATION_APPROVAL_SCHEMA:
                binding = proof.pop("adapter_binding")
                proof["adapter_manifest_sha256"] = binding["manifest_sha256"]
            return sign(schema, state, **proof)

        with patch.object(fixture.route, "_signed", side_effect=signed):
            yield

    def _assert_unstarted(self, fixture, proof, warrant_digest):
        warrant = EffectWarrant.from_dict(proof["warrant"])
        self.assertEqual(warrant_digest, warrant.digest())
        journal = fixture.journal

        def read(tx):
            self.assertEqual((None, None), journal._load(tx, warrant))
            self.assertIsNone(tx.get(RecordKind.OUTBOX, journal._key(warrant)))
            self.assertNotIn(warrant.risk_reservation_id, journal.governor._load(tx)["reservations"])
            self.assertIsNone(journal.ledger._load(tx, warrant)[1]["consumption"])

        journal._run(fixture.p(Capability.READ), Capability.READ, read)

    def _assert_unapproved(self, fixture, key):
        row = fixture.journal._run(
            fixture.p(Capability.READ), Capability.READ, lambda tx: tx.get(RecordKind.OPERATION, key),
        )
        self.assertIsNone(row)

    def _assert_signed_review(self, plan, preview, proof):
        binding = proof["adapter_binding"]
        self.assertEqual(preview["adapter_binding"], binding)
        self.assertEqual(set(binding), {"adapter_id", "adapter_version", "manifest_sha256", "implementation_sha256"})
        self.assertEqual(preview["adapter_review_digest"], mission_capabilities.adapter_review_digest(plan.digest, binding))
        self.assertEqual(proof["reviewed_digest"], plan.digest)
        self.assertNotIn("adapter_binding", proof["operation"]["payload"])

    def test_publication_stale_approval_denies_before_any_request_or_start(self):
        fixture = self._fixture(publication_fixture.PublicationTests)
        plan = fixture.prepare()
        preview = fixture.publication_review
        key = fixture.publication._key(plan.operation_id)
        adapter = preview["adapter_binding"]
        with self._revised_adapter(adapter["adapter_id"], adapter["manifest_sha256"]), self._no_credential_mint():
            with self.assertRaisesRegex(ValueError, "GITHUB_EXACT_REVIEW_REQUIRED"):
                fixture.approve(plan)
            self._assert_unapproved(fixture, key)

        warrant_digest = fixture.approve(plan)
        proof = self._signed_record(fixture, key, "approval", fixture.case.identity)
        self._assert_signed_review(plan, preview, proof)

        with self._revised_adapter(adapter["adapter_id"], adapter["manifest_sha256"]), self._no_credential_mint():
            with self.assertRaisesRegex(ValueError, "GITHUB_ADAPTER_AUTHORIZATION_STALE"):
                fixture.dispatch(plan)
            self._assert_unstarted(fixture, proof, warrant_digest)
            self.assertIsNone(fixture.packet(plan))

        self.assertEqual([], fixture.calls)
        self.assertEqual([], fixture.app.calls)
        self.assertIsNone(fixture.created_pull)

    def test_collaboration_stale_approval_denies_before_any_request_or_start(self):
        fixture = self._fixture(collaboration_fixture.CoreGitHubCollaborationTests)
        plan = fixture.plan()
        preview = fixture.prepare(plan)
        reviewed = preview["adapter_review_digest"]
        key = fixture.route._key("approval", plan.operation_id)
        adapter = preview["adapter_binding"]
        with self._revised_adapter(adapter["adapter_id"], adapter["manifest_sha256"]), self._no_credential_mint():
            with self.assertRaisesRegex(ValueError, "GITHUB_COLLABORATION_EXACT_REVIEW_REQUIRED"):
                fixture.approve(plan, reviewed_digest=reviewed)
            self._assert_unapproved(fixture, key)

        warrant_digest = fixture.approve(plan, reviewed_digest=reviewed)
        proof = self._signed_record(fixture, key, "proof", fixture.identity)
        self._assert_signed_review(plan, preview, proof)

        with self._revised_adapter(adapter["adapter_id"], adapter["manifest_sha256"]), self._no_credential_mint():
            with self.assertRaisesRegex(ValueError, "GITHUB_ADAPTER_AUTHORIZATION_STALE"):
                fixture.dispatch(plan)
            self._assert_unstarted(fixture, proof, warrant_digest)
            self.assertEqual("APPROVED", fixture.inspect(plan)["status"])

        self.assertEqual([], fixture.calls)
        self.assertEqual([], fixture.app.calls)
        self.assertIsNone(fixture.mutation)

    def test_pre_upgrade_collaboration_approval_can_stop_but_cannot_start(self):
        fixture = self._fixture(collaboration_fixture.CoreGitHubCollaborationTests)
        plan = fixture.plan()
        with self._legacy_collaboration_approvals(fixture):
            warrant_digest = fixture.approve(plan)
        proof = self._signed_record(fixture, fixture.route._key("approval", plan.operation_id),
                                    "proof", fixture.identity)
        self.assertNotIn("adapter_binding", proof)
        self.assertEqual("APPROVED", fixture.inspect(plan)["status"])
        with self._no_credential_mint(), self.assertRaisesRegex(ValueError, "GITHUB_ADAPTER_AUTHORIZATION_STALE"):
            fixture.dispatch(plan)
        self._assert_unstarted(fixture, proof, warrant_digest)
        fixture.route.stop(fixture.p(Capability.OWNER_APPROVAL), plan.operation_id)
        self.assertTrue(fixture.inspect(plan)["stop_requested"])
        self.assertEqual([], fixture.calls)

    def test_publication_original_warrant_reconciles_using_get_after_rotation_and_stop(self):
        fixture = self._fixture(publication_fixture.PublicationTests)
        plan = fixture.prepare()
        warrant_digest = fixture.approve(plan)
        proof = self._signed_record(fixture, fixture.publication._key(plan.operation_id),
                                    "approval", fixture.case.identity)
        fixture.lost_after = "pulls"
        with self.assertRaisesRegex(ValueError, "UNKNOWN_NO_RETRY"):
            fixture.dispatch(plan)
        fixture.held(plan)
        self.assertIsNotNone(fixture.created_pull)

        with self._revised_adapter(mission_capabilities.GITHUB_PUBLICATION_ADAPTER,
                                   proof["adapter_binding"]["manifest_sha256"]), self._no_credential_mint():
            calls_before_readback = len(fixture.calls)
            fixture.publication.stop(fixture.p(Capability.OWNER_APPROVAL), plan.operation_id)
            fixture.restart()
            fixture.held(plan)
            _, warrant, _ = fixture.publication._restore(
                fixture.p(Capability.READ), Capability.READ, plan.operation_id,
            )
            revoked = fixture.journal._run(
                fixture.p(Capability.READ), Capability.READ,
                lambda tx: tx.get(RecordKind.APPROVAL, fixture.journal.ledger._key(warrant)).payload["revoked"],
            )
            self.assertTrue(revoked)
            self.assertEqual(calls_before_readback, len(fixture.calls))
            self.assertEqual("Applied", fixture.reconcile(plan)["outcome"]["contract_type"])
            reads = fixture.calls[calls_before_readback:]
            self.assertIn(("independent", "GET", fixture.prefix + "/pulls/7", None), reads)
            self.assertTrue(all(call[:2] == ("independent", "GET") for call in reads))
            packet = fixture.packet(plan)
            self.assertEqual(warrant_digest, packet["receipt"]["warrant_digest"])
            self.assertFalse(packet["receipt"]["live_verified"])

            before = list(fixture.calls)
            self.assertFalse(fixture.dispatch(plan)["remote_step_now"])
            self.assertEqual(before, fixture.calls)

    def test_collaboration_retained_ack_reconciles_using_get_after_rotation_and_stop(self):
        fixture = self._fixture(collaboration_fixture.CoreGitHubCollaborationTests)
        plan = fixture.plan()
        with self._legacy_collaboration_approvals(fixture):
            warrant_digest = fixture.approve(plan)
        proof = self._signed_record(fixture, fixture.route._key("approval", plan.operation_id),
                                    "proof", fixture.identity)
        self.assertNotIn("adapter_binding", proof)
        fixture.hide_readback = True

        def legacy_check(adapter_id, binding, *, scope):
            self.assertIsNone(binding)
            mission_capabilities.require_current_adapter(adapter_id, proof["adapter_manifest_sha256"], scope=scope)

        # Stage a historic attempt under the pre-upgrade check, then use the real
        # current read/STOP/reconciliation paths with its original signed records.
        with patch.object(mission_capabilities, "require_current_adapter_binding", side_effect=legacy_check):
            self.assertEqual("Unknown", fixture.dispatch(plan)["outcome"]["contract_type"])
        fixture.retained(plan, attempted=True)
        ack = self._signed_record(fixture, fixture.route._key("ack", plan.operation_id),
                                  "proof", fixture.identity)
        self.assertEqual(fixture.mutation["id"], ack["ack"]["mutation_id"])

        with self._revised_adapter(mission_capabilities.GITHUB_COLLABORATION_ADAPTER,
                                   proof["adapter_manifest_sha256"]), self._no_credential_mint():
            calls_before_readback = len(fixture.calls)
            self.assertEqual("UNKNOWN", fixture.inspect(plan)["status"])
            fixture.route.stop(fixture.p(Capability.OWNER_APPROVAL), plan.operation_id)
            fixture.restart()
            self.assertTrue(fixture.inspect(plan)["stop_requested"])
            self.assertEqual(calls_before_readback, len(fixture.calls))
            fixture.hide_readback = False
            self.assertEqual("Applied", fixture.reconcile(plan)["outcome"]["contract_type"])
            prefix = collaboration_fixture.PREFIX
            self.assertEqual([
                ("independent", "GET", prefix, None),
                ("independent", "GET", f"{prefix}/issues/{plan.number}", None),
                ("independent", "GET", f"{prefix}/issues/comments/{fixture.mutation['id']}", None),
            ], fixture.calls[calls_before_readback:])
            packet = fixture.result(plan)
            self.assertEqual(warrant_digest, packet["receipt"]["warrant_digest"])
            self.assertFalse(packet["receipt"]["live_verified"])

            before = list(fixture.calls)
            self.assertEqual("Applied", fixture.dispatch(plan)["outcome"]["contract_type"])
            self.assertEqual(before, fixture.calls)


if __name__ == "__main__":
    unittest.main()
