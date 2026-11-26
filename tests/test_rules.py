"""Boundary behavior and tamper detection for compaction."""
from .case import Compaction


class CompactionRules(Compaction):
    def test_writer_fences_open_ranges_and_pins_current_values(self):
        self.decide("value_appended", "append", stream=self.stream, segment="old", expected_offset=0,
                    key="probe", value="online")
        self.decide("offset_fenced", "append", stream=self.stream, segment="old", expected_offset=0,
                    key="probe", value="new")
        self.decide("prior_segment_open", "append", stream=self.stream, segment="new", expected_offset=1,
                    key="probe", value=None)
        self.decide("seal_range_changed", "seal", stream=self.stream, segment="old", expected_last=1)
        first = self.decide("sealed", "seal", stream=self.stream, segment="old", expected_last=0)
        again = self.decide("already_sealed", "seal", stream=self.stream, segment="old", expected_last=0)
        self.assertEqual(first["manifest"], again["manifest"])
        self.decide("segment_immutable", "append", stream=self.stream, segment="old", expected_offset=1,
                    key="probe", value=None)
        blocked = self.decide("retirement_blocked", "inspect-prefix", stream=self.stream, through=0)
        self.assertEqual(blocked["live_keys"], ["probe"])
        self.decide("tombstone_appended", "append", stream=self.stream, segment="new", expected_offset=1,
                    key="probe", value=None)
        after = self.decide("retirement_blocked", "inspect-prefix", stream=self.stream, through=0)
        self.assertEqual(after["live_keys"], [])
        self.assertEqual(after["missing_exports"], ["old"])
        self.decide("prefix_not_sealed", "inspect-prefix", stream=self.stream, through=1)
        self.assert_replay()

    def test_pre_apply_cancel_unfences_and_cannot_be_reused(self):
        self.archive(self.seed())
        seal = self.issue()["seal"]
        self.decide("custodian_fenced", "cancel", ticket="retire-1", authority="custodian", holder="other")
        self.decide("retirement_canceled", "cancel", ticket="retire-1", **self.custodian)
        self.erase(seal, "erasure_not_issued")
        self.admit("reader", self.reader, start=0)
        self.issue("ticket_bound")
        self.issue("retirement_blocked", ticket="retry")
        self.decide("horizon_out_of_range", "advance", **self.reader, next_offset=4)
        self.decide("horizon_advanced", "advance", **self.reader, next_offset=2)
        self.decide("horizon_out_of_range", "advance", **self.reader, next_offset=1)
        self.issue(ticket="retry")
        self.assert_replay()

    def test_grants_distinguish_history_and_live_and_check_exact_manifest(self):
        manifest = self.seed()
        self.admit("reader", self.reader, start=0)
        self.decide("archive_manifest_mismatch", "archive", segment="old", manifest="wrong", **self.historian)
        self.decide("historian_fenced", "archive", segment="old", manifest=manifest, **self.reader)
        self.decide("archive_unavailable", "history", segment="old", **self.historian)
        self.archive(manifest)
        self.decide("history_available", "history", segment="old", **self.historian)
        self.decide("reader_fenced", "read-live", start=0, **self.historian)
        self.decide("live_slice_available", "read-live", start=0, **self.reader)
        self.decide("historian_fenced", "history", segment="old", **self.reader)
        self.assert_replay()

    def test_replay_detects_business_and_journal_mutations(self):
        self.archive(self.seed())
        seal = self.issue()["seal"]
        self.reconcile(self.erase(seal)["receipt"])
        self.assert_tamper("row.sqlite", "DELETE FROM exports", "business_state_mismatch")
        self.assert_tamper("outcome.sqlite", "UPDATE command_journal SET outcome='{}' WHERE sequence=1", "decision_mismatch")
        self.assert_tamper("command.sqlite", "UPDATE command_journal SET operation='unknown' WHERE sequence=1", "replay_mismatch")
        self.assert_tamper("tail.sqlite", "DELETE FROM command_journal WHERE sequence=(SELECT MAX(sequence) FROM command_journal)",
                           "business_state_mismatch")
