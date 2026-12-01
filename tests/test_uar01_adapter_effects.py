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
        builtins = {name: canonical_json_bytes(manifest) for name, manifest in manifests.items()}
        with patch.object(mission_capabilities, "_GITHUB_MANIFESTS", builtins):
            self.assertEqual(catalog, mission_capabilities.validate_adapter_manifests(canonical_json_bytes(catalog)))
            yield

    @contextmanager
    def _no_credential_mint(self):
        with patch.object(GitHubAppCredentialSource, "mint", autospec=True,
                          side_effect=AssertionError("Unexpected credential mint")) as mint:
            yield
            mint.assert_not_called()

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

    def test_publication_stale_approval_denies_before_any_request_or_start(self):
        fixture = self._fixture(publication_fixture.PublicationTests)
        plan = fixture.prepare()
        warrant_digest = fixture.approve(plan)
        proof = self._signed_record(fixture, fixture.publication._key(plan.operation_id),
                                    "approval", fixture.case.identity)

        with self._revised_adapter(mission_capabilities.GITHUB_PUBLICATION_ADAPTER,
                                   proof["adapter_manifest_sha256"]), self._no_credential_mint():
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
        warrant_digest = fixture.approve(plan)
        proof = self._signed_record(fixture, fixture.route._key("approval", plan.operation_id),
                                    "proof", fixture.identity)

        with self._revised_adapter(mission_capabilities.GITHUB_COLLABORATION_ADAPTER,
                                   proof["adapter_manifest_sha256"]), self._no_credential_mint():
            with self.assertRaisesRegex(ValueError, "GITHUB_ADAPTER_AUTHORIZATION_STALE"):
                fixture.dispatch(plan)
            self._assert_unstarted(fixture, proof, warrant_digest)
            self.assertEqual("APPROVED", fixture.inspect(plan)["status"])

        self.assertEqual([], fixture.calls)
        self.assertEqual([], fixture.app.calls)
        self.assertIsNone(fixture.mutation)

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
                                   proof["adapter_manifest_sha256"]), self._no_credential_mint():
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
        warrant_digest = fixture.approve(plan)
        proof = self._signed_record(fixture, fixture.route._key("approval", plan.operation_id),
                                    "proof", fixture.identity)
        fixture.hide_readback = True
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
