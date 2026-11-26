"""Cross-process domain races and independent application fences."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import subprocess
import sys
import threading

from broker_compaction.store import Invalid, connect, submit

from .case import Compaction


class Races(Compaction):
    def race(self, commands):
        start = threading.Barrier(len(commands))

        def execute(command):
            op, request, inputs = command
            with closing(connect(self.database)) as connection:
                start.wait(timeout=5)
                return submit(connection, request, op, inputs)

        with ThreadPoolExecutor(max_workers=len(commands)) as pool:
            return list(pool.map(execute, commands))

    def test_reader_admission_and_issue_cannot_both_succeed_at_boundary(self):
        self.archive(self.seed())
        results = self.race([
            ("issue", "concurrent-issue", {"stream": self.stream, "ticket": "race", "through": 1, **self.custodian}),
            ("grant", "concurrent-grant", {"stream": self.stream, "grant_id": "arrival", "holder": "shift",
                                          "role": "reader", "start": 1}),
        ])
        self.assertIn(tuple(item["decision"] for item in results), {
            ("deletion_issued", "reader_start_unavailable"), ("retirement_blocked", "reader_granted")
        })
        self.sequence += 2
        self.assert_replay()

    def test_erasure_and_cancellation_are_exclusive(self):
        self.archive(self.seed())
        seal = self.issue()["seal"]
        results = self.race([
            ("erase", "device-erase", {"ticket": "retire-1", "seal": seal, **self.device}),
            ("cancel", "operator-cancel", {"ticket": "retire-1", **self.custodian}),
        ])
        outcome = tuple(item["decision"] for item in results)
        self.assertIn(outcome, {("erasure_applied", "erasure_irreversible"),
                                ("erasure_not_issued", "retirement_canceled")})
        state = self.state()
        self.assertEqual(len(state["deletion_receipts"]), outcome[0] == "erasure_applied")
        self.assertEqual(len(state["log_records"]), 1 if outcome[0] == "erasure_applied" else 3)
        self.sequence += 2
        self.assert_replay()

    def test_request_replay_and_collisions_do_not_write_another_journal_row(self):
        command = {"stream": self.stream, "segment": "one", "expected_offset": 0, "key": "p", "value": "ready"}
        first = self.apply("append", request="same", **command)
        with closing(connect(self.database)) as connection:
            self.assertEqual(submit(connection, "same", "append", dict(reversed(list(command.items())))), first)
            with self.assertRaises(Invalid):
                submit(connection, "same", "append", {**command, "value": "changed"})
        self.assert_replay()

    def test_cli_rejects_malformed_operation_without_a_partial_business_write(self):
        result = self.cli("append", "malformed", json.dumps({"stream": "only"}), code=2)
        self.assertIn("required argument", result["error"])
        self.assertEqual(self.state()["streams"], [])
        self.assertFalse(self.cli("audit", code=1)["verified"])

    def test_cli_fixture_restart_does_not_repeat_the_recording(self):
        result = self.cli("demo")
        before = self.cli("snapshot")
        self.assertEqual(self.cli("demo"), result)
        self.assertEqual(self.cli("snapshot"), before)
        self.assertEqual(self.cli("audit")["commands"], len(result["results"]))

    def test_unclean_writer_exit_rolls_back_uncommitted_erase(self):
        self.archive(self.seed())
        seal = self.issue()["seal"]
        script = """
import os, sys
from broker_compaction.retirement import erase
from broker_compaction.store import connect
with connect(sys.argv[1]) as db:
    db.execute('BEGIN IMMEDIATE')
    assert erase(db, 'retire-1', sys.argv[2], 'eraser', 'disk-7')['decision'] == 'erasure_applied'
    os._exit(17)
"""
        result = subprocess.run([sys.executable, "-B", "-c", script, str(self.database), seal], check=False)
        self.assertEqual(result.returncode, 17)
        self.assertEqual(len(self.state()["log_records"]), 3)
        self.assertEqual(self.state()["deletion_receipts"], [])
        self.reconcile(self.erase(seal)["receipt"])
        self.assert_replay()
