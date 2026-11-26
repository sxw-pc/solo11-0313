"""Cross-subsystem recovery cases for retention and erasure."""
import json

from .case import Compaction


class VerticalCases(Compaction):
    def test_equal_horizon_blocks_until_reader_crosses_boundary(self):
        manifest = self.seed()
        self.archive(manifest)
        self.admit("reader", self.reader, start=1)
        blocked = self.issue("retirement_blocked")
        self.assertEqual(blocked["readers"], [{"grant_id": "shift-duty", "next_offset": 1}])
        sample = self.decide("live_slice_available", "read-live", start=1, limit=1, **self.reader)
        self.assertIsNone(sample["records"][0]["value"])
        self.sequence += 1
        probe = self.cli("advance", "restart-reader", json.dumps({**self.reader, "next_offset": 2}))
        self.assertEqual(probe["decision"], "horizon_advanced")
        seal = self.issue()["seal"]
        receipt = self.erase(seal)["receipt"]
        self.reconcile(receipt)
        denied = self.decide("live_range_unavailable", "read-live", start=1, **self.reader)
        self.assertEqual(denied["minimum"], 2)
        history = self.decide("history_available", "history", segment="old", **self.historian)
        self.assertEqual([row["value"] for row in history["records"]], ["online", None])
        rebuilt = self.decide("live_keys_reconstructed", "reconstruct", **self.reader)
        self.assertEqual(rebuilt["keys"], {"pump": "online"})
        self.decide("reader_fenced", "reconstruct", **self.historian)
        self.assert_replay()

    def test_archiving_does_not_satisfy_reassigned_replica(self):
        manifest = self.seed()
        self.admit("replica", self.replica)
        self.archive(manifest)
        self.decide("replica_manifest_mismatch", "acknowledge", segment="old", manifest="stale", **self.replica)
        self.decide("replica_acknowledged", "acknowledge", segment="old", manifest=manifest, **self.replica)
        self.decide("grant_revoked", "revoke", role="replica", **self.replica)
        successor = {**self.replica, "holder": "new-vault", "epoch": 2}
        self.assertEqual(self.admit("replica", successor)["epoch"], 2)
        self.decide("replica_fenced", "acknowledge", segment="old", manifest=manifest, **self.replica)
        result = self.issue("retirement_blocked")
        self.assertEqual(result["missing_exports"], [])
        self.assertEqual(result["replicas"], [{"grant_id": "backup-duty", "segment": "old"}])
        self.sequence += 1
        result = self.cli("acknowledge", "restart-replica", json.dumps({**successor, "segment": "old", "manifest": manifest}))
        self.assertEqual(result["decision"], "replica_acknowledged")
        seal = self.issue()["seal"]
        self.reconcile(self.erase(seal)["receipt"])
        self.assertEqual(len(self.state()["replica_proofs"]), 2)
        self.assert_replay()

    def test_apply_crash_reuses_receipt_and_fences_new_admission(self):
        self.archive(self.seed())
        seal = self.issue()["seal"]
        self.reconcile("guess", "deletion_receipt_pending")
        self.decide("deletion_still_issued", "recover", ticket="retire-1", **self.custodian)
        receipt = self.erase(seal)["receipt"]
        self.assertEqual(self.state()["streams"][0]["live_floor"], 0)
        self.assertEqual(len(self.state()["log_records"]), 1)
        self.decide("reader_start_unavailable", "grant", stream=self.stream, role="reader", start=1,
                    grant_id="new-reader", holder="night-shift")
        self.decide("replica_needs_bootstrap", "grant", stream=self.stream, role="replica", start=2,
                    grant_id="new-replica", holder="other-vault")
        self.decide("erasure_irreversible", "cancel", ticket="retire-1", **self.custodian)
        self.sequence += 1
        recovered = self.cli("recover", "restart-device", json.dumps({"ticket": "retire-1", **self.custodian}))
        self.assertEqual(recovered, {"decision": "receipt_recovered", "receipt": receipt})
        self.assertEqual(self.erase(seal, "erasure_already_applied")["receipt"], receipt)
        self.reconcile("forged", "deletion_receipt_mismatch")
        self.assertEqual(self.reconcile(receipt)["floor"], 2)
        self.reconcile(receipt, "retirement_already_committed")
        self.assert_replay()
