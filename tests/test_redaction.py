"""Limited-scope payload redaction after a completed prefix retirement.

The recording matches the decommissioning brief: offset 0 carries the beacon
payload, offset 1 is a real null tombstone for the same key, and offset 2 is a
different key in another segment. After sealing, archiving, erasing and
reconciling the first two records, compliance redacts only that retired
payload. Every test uses synthetic values and exercises the ordinary query,
resend and reopen-audit paths while proving the hidden value can never return
through a routine entrypoint.
"""
import json
from contextlib import closing

from broker_compaction.state import digest, encode
from broker_compaction.store import Invalid, audit, connect, snapshot, submit

from .support import Workbench

HIDDEN = "notice-one"
OTHER = "notice-two"
AFTER = "notice-three"


class Redaction(Workbench):
    stream = "buoys"
    historian = {"grant_id": "lib", "holder": "hist", "epoch": 1}
    reader = {"grant_id": "rdr", "holder": "shift", "epoch": 1}
    replica = {"grant_id": "rep", "holder": "vault", "epoch": 1}
    reviewer = {"grant_id": "rvw", "holder": "counsel", "epoch": 1}
    custodian = {"authority": "port", "holder": "mgr"}
    device = {"authority": "drive", "holder": "disk"}
    compliance = {"authority": "legal", "holder": "officer"}
    ticket = "t1"
    order = "order-1"

    def retire_with_archive(self):
        first = self.apply("append", request="write-0", stream=self.stream, segment="jan",
                           expected_offset=0, key="beacon", value=HIDDEN)
        self.assertEqual(first["decision"], "value_appended")
        self.original_confirmation = first
        self.decide("tombstone_appended", "append", stream=self.stream, segment="jan",
                    expected_offset=1, key="beacon", value=None)
        seal = self.decide("sealed", "seal", stream=self.stream, segment="jan",
                           expected_last=1)
        self.decide("value_appended", "append", stream=self.stream, segment="feb",
                    expected_offset=2, key="beacon2", value=OTHER)
        self.decide("custodian_appointed", "appoint", stream=self.stream, role="custodian",
                    **self.custodian)
        self.decide("device_appointed", "appoint", stream=self.stream, role="device",
                    **self.device)
        self.decide("compliance_appointed", "appoint", stream=self.stream, role="compliance",
                    **self.compliance)
        self.grant("historian", self.historian)
        self.grant("reader", self.reader, start=2)
        self.grant("replica", self.replica)
        self.decide("archive_preserved", "archive", segment="jan",
                    manifest=seal["manifest"], **self.historian)
        self.decide("replica_acknowledged", "acknowledge", segment="jan",
                    manifest=seal["manifest"], **self.replica)
        issued = self.decide("deletion_issued", "issue", stream=self.stream,
                             through=1, ticket=self.ticket, **self.custodian)
        erased = self.decide("erasure_applied", "erase", ticket=self.ticket,
                             seal=issued["seal"], **self.device)
        self.decide("retirement_committed", "reconcile", ticket=self.ticket,
                    receipt=erased["receipt"], **self.custodian)
        return seal

    def grant(self, role, party, start=0):
        return self.decide(f"{role}_granted", "grant", stream=self.stream, role=role,
                           start=start, grant_id=party["grant_id"], holder=party["holder"])

    def pre_redaction_history(self, request_id="hist-before"):
        return self.apply("history", request=request_id, segment="jan", **self.historian)

    def redact_payload(self, commitment="legal-hold"):
        self.decide("redaction_ordered", "withhold", order_id=self.order, stream=self.stream,
                    ticket=self.ticket, commitment=commitment, **self.compliance)
        return self.decide("redaction_applied", "redact", order_id=self.order,
                           **self.compliance)

    def open(self):
        return closing(connect(self.database))


class RedactionFlow(Redaction):
    def test_redaction_masks_all_three_carriers_without_moving_boundary(self):
        self.retire_with_archive()
        before = self.pre_redaction_history()
        self.assertEqual([row["value"] for row in before["records"]], [HIDDEN, None])
        floor_before = self.state()["streams"][0]["live_floor"]
        result = self.redact_payload()
        self.assertEqual(result["withheld_values"], 1)
        self.assertEqual(result["tombstones_retained"], 1)
        self.assertEqual(result["history_outcomes"], 1)
        self.assertEqual(result["export_bundles"], 1)
        state = self.state()
        # Physical retirement boundary is untouched by redaction.
        self.assertEqual(state["streams"][0]["live_floor"], floor_before)
        self.assertEqual(state["streams"][0]["live_floor"], 2)
        self.assertEqual(len(state["log_records"]), 1)
        # The ordinary snapshot must never carry the hidden payload or the hold table.
        raw = json.dumps(state, ensure_ascii=False)
        self.assertNotIn(HIDDEN, raw)
        self.assertNotIn("legal_hold_material", raw)
        self.assertIn(OTHER, raw)
        # The surviving log row is the other key's real value.
        self.assertEqual(state["log_records"][0]["offset"], 2)
        self.assertEqual(state["log_records"][0]["value"], OTHER)

    def test_history_distinguishes_placeholder_tombstone_and_other_value(self):
        self.retire_with_archive()
        self.pre_redaction_history()
        self.redact_payload()
        # Re-sending the fixed pre-redaction request ID returns the masked receipt.
        resent = self.apply("history", request="hist-before", segment="jan", **self.historian)
        fresh = self.apply("history", request="hist-after", segment="jan", **self.historian)
        for response in (resent, fresh):
            self.assertEqual(response["decision"], "history_redacted")
            records = response["records"]
            placeholder, tombstone = records
            self.assertEqual(placeholder["offset"], 0)
            self.assertEqual(placeholder["key"], "beacon")
            self.assertTrue(placeholder["value"]["withheld"])
            self.assertIsInstance(placeholder["value"]["digest"], str)
            self.assertNotIn(HIDDEN, json.dumps(response))
            self.assertEqual(tombstone["offset"], 1)
            self.assertIsNone(tombstone["value"])
            self.assertEqual(response["redaction"]["withheld_offsets"], [0])
            self.assertEqual(response["redaction"]["tombstone_offsets"], [1])
        # The other segment's live value is independently readable.
        live = self.decide("live_slice_available", "read-live", start=2, **self.reader)
        self.assertEqual(live["records"][0]["value"], OTHER)

    def test_append_resend_returns_original_confirmation_but_forgery_is_refused(self):
        self.retire_with_archive()
        self.redact_payload()
        baseline = self.sequence
        # Re-sending the exact original append returns the original confirmation.
        again = self.apply("append", request="write-0", stream=self.stream, segment="jan",
                           expected_offset=0, key="beacon", value=HIDDEN)
        self.assertEqual(again, self.original_confirmation)
        self.assertEqual(again["decision"], "value_appended")
        # A different value riding the old request ID is refused.
        with self.assertRaises(Invalid):
            self.apply("append", request="write-0", stream=self.stream, segment="jan",
                       expected_offset=0, key="beacon", value="notice-FORGED")
        with self.open() as db:
            rows = db.execute("SELECT COUNT(*) AS n FROM command_journal").fetchone()
        # Neither the accepted replay nor the refused forgery writes a journal row.
        self.assertEqual(rows["n"], baseline)

    def test_audit_classifies_authorized_invisibility_not_tampering(self):
        self.retire_with_archive()
        self.pre_redaction_history()
        self.redact_payload()
        report = self.cli("audit")
        self.assertTrue(report["verified"], report)
        self.assertEqual(report["differences"], [])
        self.assertEqual(len(report["redactions"]), 1)
        summary = report["redactions"][0]
        self.assertEqual(summary["withheld_values"], 1)
        self.assertEqual(summary["tombstones_retained"], 1)
        self.assertEqual(summary["independent_replay"], "complete-with-legal-hold")
        # The original per-row checksums are retained: the chain still links.
        with self.open() as db:
            checksums = [row["checksum"] for row in db.execute(
                "SELECT checksum FROM command_journal ORDER BY sequence")]
            previous = "genesis"
            for row in db.execute("SELECT * FROM command_journal ORDER BY sequence"):
                self.assertEqual(row["previous"], previous)
                previous = row["checksum"]
        self.assertEqual(len(checksums), self.sequence)

    def test_reopen_append_and_second_audit_remain_consistent(self):
        self.retire_with_archive()
        self.pre_redaction_history()
        self.redact_payload()
        # Simulate reopening the database in a later operational session.
        with self.open() as db:
            appended = submit(db, "later-1", "append", {
                "stream": self.stream, "segment": "feb", "expected_offset": 3,
                "key": "beacon3", "value": AFTER})
        self.sequence += 1
        self.assertEqual(appended["decision"], "value_appended")
        with self.open() as db:
            key = submit(db, "later-2", "key-state", {"stream": self.stream, "key": "beacon2"})
        self.sequence += 1
        self.assertEqual(key, {"decision": "key_present", "offset": 2, "value": OTHER})
        report = self.cli("audit")
        self.assertTrue(report["verified"], report)
        self.assertEqual(report["commands"], self.sequence)
        self.assertNotIn(HIDDEN, json.dumps(self.state()))

    def test_drill_copy_tamper_on_unprocessed_payload_is_a_real_difference(self):
        self.retire_with_archive()
        self.pre_redaction_history()
        self.redact_payload()
        # Mutate a record outside the authorized redaction scope.
        target = self.copy("drill-tail.sqlite",
                           "UPDATE log_records SET value=? WHERE stream=? AND offset=?",
                           ("TAMPERED", self.stream, 2))
        report = self.cli("audit", database=target, code=1)
        self.assertFalse(report["verified"])
        self.assertIn("business_state_mismatch", [d["kind"] for d in report["differences"]])
        # The authorized redaction is still reported separately, not blamed.
        self.assertEqual(len(report["redactions"]), 1)
        self.assertTrue(audit(self.database)["verified"])

    def test_drill_copy_marker_tamper_is_caught_but_kept_distinct(self):
        self.retire_with_archive()
        self.pre_redaction_history()
        self.redact_payload()
        forged = encode({"expected_offset": 0, "key": "beacon", "segment": "jan",
                         "stream": self.stream,
                         "value": {"withheld": True, "digest": "deadbeef"}})
        target = self.copy("drill-marker.sqlite",
                           "UPDATE command_journal SET inputs=? WHERE sequence=1", (forged,))
        report = self.cli("audit", database=target, code=1)
        self.assertFalse(report["verified"])
        kinds = [d["kind"] for d in report["differences"]]
        self.assertIn("redaction_state_mismatch", kinds)
        self.assertNotIn("journal_mismatch", kinds)
        self.assertTrue(audit(self.database)["verified"])

    def test_legal_hold_review_replays_original_under_dual_credentials(self):
        self.retire_with_archive()
        self.redact_payload()
        self.grant("reviewer", self.reviewer)
        inputs = {"order_id": self.order, **self.compliance,
                  "grant_id": self.reviewer["grant_id"],
                  "reviewer": self.reviewer["holder"], "epoch": self.reviewer["epoch"]}
        review = self.cli("legal-hold-read", json.dumps(inputs))
        self.assertEqual(review["decision"], "legal_hold_review")
        offset_zero = [m for m in review["material"]
                       if m["kind"] == "journal-inputs" and m["offset"] == 0][0]
        self.assertEqual(offset_zero["plaintext"]["value"], HIDDEN)
        self.assertTrue(offset_zero["digest_verified"])
        # The evidence read is never journaled and absent from the snapshot.
        self.assertNotIn("legal_hold_review", json.dumps(self.state()))
        with self.open() as db:
            count = db.execute("SELECT COUNT(*) AS n FROM command_journal").fetchone()["n"]
        self.assertEqual(count, self.sequence)
        # A historian grant cannot open the legal hold.
        wrong = {"order_id": self.order, **self.compliance,
                 "grant_id": self.historian["grant_id"],
                 "reviewer": self.historian["holder"], "epoch": self.historian["epoch"]}
        self.assertEqual(self.cli("legal-hold-read", json.dumps(wrong))["decision"],
                         "review_fenced")
        # Routine compliance credentials alone are insufficient.
        no_review = {"order_id": self.order, **self.compliance,
                     "grant_id": "rvw", "reviewer": "nobody", "epoch": 1}
        self.assertEqual(self.cli("legal-hold-read", json.dumps(no_review))["decision"],
                         "review_fenced")

    def test_legal_hold_read_cannot_be_recorded_in_journal(self):
        self.retire_with_archive()
        self.redact_payload()
        with self.assertRaises(Invalid):
            with self.open() as db:
                submit(db, "forbidden-1", "legal-hold-read",
                       {"order_id": self.order, **self.compliance,
                        "grant_id": self.reviewer["grant_id"],
                        "reviewer": self.reviewer["holder"], "epoch": self.reviewer["epoch"]})

    def test_no_retention_commitment_reports_incomplete_replay_scope(self):
        self.retire_with_archive()
        self.pre_redaction_history()
        result = self.redact_payload(commitment="no-retention")
        self.assertFalse(result["replay_complete"])
        self.grant("reviewer", self.reviewer)
        review = self.cli("legal-hold-read", json.dumps(
            {"order_id": self.order, **self.compliance,
             "grant_id": self.reviewer["grant_id"],
             "reviewer": self.reviewer["holder"], "epoch": self.reviewer["epoch"]}))
        self.assertEqual(review["decision"], "legal_hold_unavailable")
        self.assertEqual(review["unverifiable_offsets"], [0])
        report = self.cli("audit")
        self.assertTrue(report["verified"], report)
        summary = report["redactions"][0]
        self.assertEqual(summary["independent_replay"], "incomplete-by-design")
        self.assertEqual(summary["unverifiable_offsets"], [0])
        self.assertNotIn(HIDDEN, json.dumps(self.state()))

    def test_both_commitments_agree_on_what_independent_review_can_prove(self):
        conclusions = {}
        for commitment in ("legal-hold", "no-retention"):
            self.setUp()
            self.retire_with_archive()
            self.pre_redaction_history()
            self.redact_payload(commitment=commitment)
            self.grant("reviewer", self.reviewer)
            review = self.cli("legal-hold-read", json.dumps(
                {"order_id": self.order, **self.compliance,
                 "grant_id": self.reviewer["grant_id"],
                 "reviewer": self.reviewer["holder"], "epoch": self.reviewer["epoch"]}))
            if review["decision"] == "legal_hold_review":
                proven = any(m["kind"] == "journal-inputs" and m["offset"] == 0
                             and m["plaintext"]["value"] == HIDDEN and m["digest_verified"]
                             for m in review["material"])
            else:
                proven = False
            conclusions[commitment] = proven
            self.assertTrue(audit(self.database)["verified"])
        self.assertEqual(conclusions, {"legal-hold": True, "no-retention": False})

    def test_legal_hold_tampering_is_detected_separately_from_redaction_scope(self):
        self.retire_with_archive()
        self.pre_redaction_history()
        self.redact_payload()
        deleted = self.copy("drill-hold-delete.sqlite",
                            "DELETE FROM legal_hold_material WHERE target_id=1")
        report = self.cli("audit", database=deleted, code=1)
        self.assertIn("legal_hold_mismatch", [d["kind"] for d in report["differences"]])
        altered = self.copy("drill-hold-alter.sqlite",
                            "UPDATE legal_hold_material SET plaintext='tampered' WHERE target_id=1")
        report = self.cli("audit", database=altered, code=1)
        self.assertIn("legal_hold_mismatch", [d["kind"] for d in report["differences"]])
        self.assertTrue(audit(self.database)["verified"])

    def test_redaction_requires_committed_retirement_and_compliance_role(self):
        self.retire_with_archive()
        self.decide("compliance_fenced", "withhold", order_id="blocked", stream=self.stream,
                    ticket=self.ticket, commitment="legal-hold", **self.custodian)
        # An unknown ticket cannot anchor a redaction order.
        self.decide("unknown_retirement", "withhold", order_id="blocked-2", stream=self.stream,
                    ticket="missing", commitment="legal-hold", **self.compliance)
        self.assertEqual(self.state().get("redaction_orders", []), [])

    def test_redacted_state_is_idempotent_and_bound_to_one_ticket(self):
        self.retire_with_archive()
        self.redact_payload()
        again = self.decide("redaction_already_applied", "redact", order_id=self.order,
                            **self.compliance)
        self.assertIn("redacted_digest", again)
        self.decide("redaction_order_bound", "withhold", order_id=self.order, stream=self.stream,
                    ticket=self.ticket, commitment="legal-hold", **self.compliance)

    def test_marker_evidence_round_trips_through_record_digest(self):
        self.retire_with_archive()
        self.redact_payload()
        with self.open() as db:
            target = db.execute(
                "SELECT * FROM redaction_targets WHERE retained_offset=0 AND tombstone=0"
            ).fetchone()
            journal = db.execute(
                "SELECT inputs FROM command_journal WHERE sequence=?", (target["sequence"],)
            ).fetchone()
        inputs = json.loads(journal["inputs"])
        self.assertTrue(inputs["value"]["withheld"])
        record = {"offset": 0, "key": "beacon", "value": HIDDEN}
        self.assertEqual(inputs["value"]["digest"], digest(record))
        self.assertEqual(inputs["value"]["digest"], target["record_digest"])
