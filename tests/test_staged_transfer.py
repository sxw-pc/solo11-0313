"""Staged large-segment transfers across custodian changes."""
from contextlib import closing
import json
import sqlite3
import subprocess
import sys
from unittest.mock import patch

from broker_compaction import archive_vault as vault
from broker_compaction.state import encode, rows
from broker_compaction.store import connect

from .support import Workbench


class StagedTransfer(Workbench):
    def setUp(self):
        super().setUp()
        self.root = self.workdir / "vault"
        self.client_winter = self.workdir / "client-winter.sqlite"
        self.client_spring = self.workdir / "client-spring.sqlite"
        self.reads = []

    def append_records(self, stream, segment, records, start):
        for index, (key, value) in enumerate(records):
            self.decide("value_appended" if value is not None else "tombstone_appended", "append",
                        stream=stream, segment=segment, expected_offset=start + index,
                        key=key, value=value)
        return self.decide("sealed", "seal", stream=stream, segment=segment,
                           expected_last=start + len(records) - 1)["manifest"]

    def seed_broker(self):
        self.winter_manifest = self.append_records(
            "breakwater", "winter",
            [("light", "lit"), ("light", "dim"), ("bell", "ring"),
             ("light", None), ("bell", "mute"), ("light", "bright")], 0)
        self.spring_manifest = self.append_records("breakwater", "spring",
                                                   [("fog", "dense"), ("fog", None)], 6)
        self.decide("historian_granted", "grant", stream="breakwater", grant_id="archive-duty",
                    holder="records", role="historian")
        self.decide("archive_preserved", "archive", grant_id="archive-duty", holder="records",
                    epoch=1, segment="winter", manifest=self.winter_manifest)
        self.decide("archive_preserved", "archive", grant_id="archive-duty", holder="records",
                    epoch=1, segment="spring", manifest=self.spring_manifest)

    def change_custodian(self):
        """Two real journaled custodian commands on their own connections."""
        self.decide("grant_revoked", "revoke", grant_id="archive-duty", holder="records",
                    epoch=1, role="historian")
        granted = self.decide("historian_granted", "grant", stream="breakwater",
                              grant_id="archive-duty", holder="records-next", role="historian")
        self.assertEqual(granted["epoch"], 2)
        self.decide("historian_fenced", "history", grant_id="archive-duty", holder="records",
                    epoch=1, segment="winter")

    def count_reads(self):
        real = vault.history_slice

        def counted(*args, **kwargs):
            outcome = real(*args, **kwargs)
            self.reads.append(outcome)
            return outcome

        return patch.object(vault, "history_slice", counted)

    def read_offsets(self):
        return [record["offset"] for outcome in self.reads
                if outcome["decision"] == "history_slice_available"
                for record in outcome["records"]]

    def native_records(self, stream, segment):
        with closing(connect(self.database, existing=True)) as broker:
            broker.execute("BEGIN")
            return rows(broker, "SELECT offset,key,value FROM log_records "
                        "WHERE stream=? AND segment=? ORDER BY offset", (stream, segment))

    def vault_query(self, query, parameters=()):
        with closing(sqlite3.connect(self.root / "vault.sqlite")) as database:
            return database.execute(query, parameters).fetchall()

    def client_rows(self, path):
        with closing(sqlite3.connect(path)) as client:
            return client.execute("SELECT offset,key,value FROM restored_rows ORDER BY offset").fetchall()

    def expected_rows(self, segment):
        return [(item["offset"], item["key"], item["value"])
                for item in self.native_records("breakwater", segment)]

    def restore(self, package, publisher, ticket, client_path):
        vault.issue(self.root, package, publisher, ticket, "storage", "warehouse")
        applied = vault.apply(self.root, client_path, ticket, "storage", "warehouse")
        confirmed = vault.confirm(self.root, client_path, ticket, "storage", applied["receipt"])
        self.assertEqual(confirmed["decision"], "restore_confirmed")

    def test_delegation_carries_paused_transfer_through_custodian_change(self):
        self.seed_broker()
        started = vault.begin(self.database, self.root, "archive-duty", "records", 1, "winter")
        self.assertEqual(started["decision"], "transfer_started")
        self.assertEqual((started["staged"], started["next_offset"]), (0, 0))
        transfer, package = started["transfer"], started["package"]
        staging = self.root / "staging" / f"{package}.part"
        self.assertEqual(staging.read_bytes(), b"[")
        # operations grant this transfer a dedicated, durable, non-rebindable delegation
        self.decide("delegation_granted", "delegate", grant_id="archive-duty", holder="records",
                    epoch=1, segment="winter", manifest=self.winter_manifest, transfer=transfer,
                    delegation="winter-seal-duty")
        self.decide("delegation_bound", "delegate", grant_id="archive-duty", holder="records",
                    epoch=1, segment="winter", manifest=self.winter_manifest,
                    transfer="another-transfer", delegation="winter-seal-duty")
        with self.count_reads():
            first = vault.step(self.database, self.root, transfer, limit=2)
        self.assertEqual(first["offsets"], [0, 1])
        self.assertEqual(self.read_offsets(), [0, 1])
        # paused: two records genuinely read and durably staged, no official archive yet
        records = self.native_records("breakwater", "winter")
        self.assertEqual(staging.read_bytes(),
                         ("[" + ",".join(encode(item) for item in records[:2])).encode("utf-8"))
        self.assertFalse((self.root / "objects" / f"{package}.json").exists())
        self.assertEqual([path.name for path in (self.root / "staging").iterdir()], [staging.name])
        self.assertEqual(self.vault_query("SELECT transfer,staged,next_offset FROM transfers "
                                          "WHERE phase='open'"), [(transfer, 2, 2)])
        self.assertEqual({row[0] for row in self.vault_query(
            "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'")},
            {"packages", "restore_tickets", "transfers"})
        # an idempotent re-begin neither resets nor duplicates the paused transfer
        again = vault.begin(self.database, self.root, "archive-duty", "records", 1, "winter")
        self.assertEqual((again["transfer"], again["staged"]), (transfer, 2))
        # the custodian changes on another connection while the transfer is paused
        self.change_custodian()
        # the old holder can neither query again nor mint another delegation
        self.decide("historian_fenced", "delegate", grant_id="archive-duty", holder="records",
                    epoch=1, segment="spring", manifest=self.spring_manifest,
                    transfer="other-transfer", delegation="other-seal-duty")
        # the successor publishes the unrelated spring through the normal whole-segment path
        published = vault.publish(self.database, self.root, "archive-duty", "records-next", 2, "spring")
        self.assertEqual(published["records"], 2)
        self.restore(published["package"], "records-next", "spring-ticket", self.client_spring)
        self.assertEqual(self.client_rows(self.client_spring), [(6, "fog", "dense"), (7, "fog", None)])
        # the successor cannot take over while the delegation keeps the old transfer authorized
        with self.assertRaisesRegex(vault.VaultError, "still authorized"):
            vault.begin(self.database, self.root, "archive-duty", "records-next", 2, "winter")
        # the durable delegation alone finishes the remaining four records
        with self.count_reads():
            second = vault.step(self.database, self.root, transfer, limit=2)
            third = vault.step(self.database, self.root, transfer, limit=2)
        self.assertEqual(second["offsets"] + third["offsets"], [2, 3, 4, 5])
        self.assertEqual(self.read_offsets(), [0, 1, 2, 3, 4, 5])
        done = vault.finalize(self.database, self.root, transfer)
        self.assertEqual(done, {"decision": "vault_archived", "package": package,
                                "records": 6, "transfer": transfer})
        self.assertEqual((self.root / "objects" / f"{package}.json").read_bytes(),
                         encode(records).encode("utf-8"))
        self.assertFalse(staging.exists())
        self.assertEqual(vault.finalize(self.database, self.root, transfer), done)
        self.restore(package, "records", "winter-ticket", self.client_winter)
        self.assertEqual(self.client_rows(self.client_winter), self.expected_rows("winter"))
        self.assert_replay()

    def test_successor_adopts_the_persisted_checkpoint_without_rereading(self):
        self.seed_broker()
        started = vault.begin(self.database, self.root, "archive-duty", "records", 1, "winter")
        transfer, package = started["transfer"], started["package"]
        with self.count_reads():
            first = vault.step(self.database, self.root, transfer, limit=2)
        self.assertEqual(first["offsets"], [0, 1])
        self.change_custodian()
        # the old process must stop: no live grant and no delegation remain
        with self.assertRaisesRegex(vault.VaultError, "historian_fenced"):
            vault.step(self.database, self.root, transfer, limit=2)
        # the unrelated spring still publishes under the successor's scope
        published = vault.publish(self.database, self.root, "archive-duty", "records-next", 2, "spring")
        self.assertEqual(published["records"], 2)
        # the successor adopts the exact persisted checkpoint and reads nothing to do so
        with self.count_reads():
            adopted = vault.begin(self.database, self.root, "archive-duty", "records-next", 2, "winter")
        self.assertEqual(adopted["decision"], "transfer_adopted")
        self.assertNotEqual(adopted["transfer"], transfer)
        self.assertEqual((adopted["staged"], adopted["next_offset"]), (2, 2))
        self.assertEqual(adopted["checkpoint"], first["checkpoint"])
        self.assertEqual(self.read_offsets(), [0, 1])
        with self.assertRaisesRegex(vault.VaultError, "not open"):
            vault.step(self.database, self.root, transfer, limit=2)
        with self.count_reads():
            second = vault.step(self.database, self.root, adopted["transfer"], limit=2)
            third = vault.step(self.database, self.root, adopted["transfer"], limit=2)
        self.assertEqual(second["offsets"] + third["offsets"], [2, 3, 4, 5])
        self.assertEqual(self.read_offsets(), [0, 1, 2, 3, 4, 5])
        done = vault.finalize(self.database, self.root, adopted["transfer"])
        self.assertEqual(done["records"], 6)
        self.assertEqual((self.root / "objects" / f"{package}.json").read_bytes(),
                         encode(self.native_records("breakwater", "winter")).encode("utf-8"))
        self.restore(package, "records-next", "winter-ticket", self.client_winter)
        self.assertEqual(self.client_rows(self.client_winter), self.expected_rows("winter"))
        self.assert_replay()

    def test_lookalike_prefix_without_provenance_never_counts_and_packages_stay_bound(self):
        self.seed_broker()
        # an independent stream whose other manifest covers the same offsets, keys and values
        twin_manifest = self.append_records("meridian", "twin",
                                            [("light", "lit"), ("light", "dim")], 0)
        self.decide("historian_granted", "grant", stream="meridian", grant_id="copy-duty",
                    holder="scribe", role="historian")
        self.decide("archive_preserved", "archive", grant_id="copy-duty", holder="scribe",
                    epoch=1, segment="twin", manifest=twin_manifest)
        started = vault.begin(self.database, self.root, "archive-duty", "records", 1, "winter")
        transfer, package = started["transfer"], started["package"]
        with self.count_reads():
            first = vault.step(self.database, self.root, transfer, limit=2)
        # the control stages its own first two records under its own normal authorization
        control = vault.begin(self.database, self.root, "copy-duty", "scribe", 1, "twin")
        with self.count_reads():
            twin_first = vault.step(self.database, self.root, control["transfer"], limit=2)
        winter_staging = self.root / "staging" / f"{package}.part"
        twin_staging = self.root / "staging" / f"{control['package']}.part"
        # identical staged bytes, but the checkpoints bind different streams and manifests
        self.assertEqual(winter_staging.read_bytes(), twin_staging.read_bytes())
        self.assertNotEqual(first["checkpoint"], twin_first["checkpoint"])
        self.assertNotEqual(package, control["package"])
        twin_done = vault.finalize(self.database, self.root, control["transfer"])
        self.assertEqual(twin_done["records"], 2)
        # the lookalike file cannot cross winter's first two records: abort discards the
        # checkpointed staging, and a fresh begin discards even the lookalike bytes dropped
        # at winter's staging path instead of treating them as a verified prefix
        vault.abort(self.root, transfer)
        self.assertFalse(winter_staging.exists())
        winter_staging.write_bytes((self.root / "objects" / f"{control['package']}.json").read_bytes())
        restarted = vault.begin(self.database, self.root, "archive-duty", "records", 1, "winter")
        self.assertEqual(restarted["decision"], "transfer_started")
        self.assertEqual((restarted["staged"], restarted["next_offset"]), (0, 0))
        self.assertEqual(winter_staging.read_bytes(), b"[")
        self.reads.clear()
        with self.count_reads():
            offsets = []
            for _ in range(4):
                progress = vault.step(self.database, self.root, restarted["transfer"], limit=2)
                if progress["decision"] == "transfer_drained":
                    break
                offsets.extend(progress["offsets"])
            done = vault.finalize(self.database, self.root, restarted["transfer"])
        self.assertEqual(offsets, [0, 1, 2, 3, 4, 5])
        self.assertEqual(self.read_offsets(), [0, 1, 2, 3, 4, 5])
        self.assertEqual(done["records"], 6)
        # after a real restart, winter and the completed spring restore to their own clients
        published = vault.publish(self.database, self.root, "archive-duty", "records", 1, "spring")
        self.restore(done["package"], "records", "winter-ticket", self.client_winter)
        self.restore(published["package"], "records", "spring-ticket", self.client_spring)
        self.assertEqual(self.client_rows(self.client_winter), self.expected_rows("winter"))
        self.assertEqual(self.client_rows(self.client_spring), [(6, "fog", "dense"), (7, "fog", None)])
        # retries cannot move the completed package to another segment or receiver
        self.assertEqual(vault.finalize(self.database, self.root, restarted["transfer"]), done)
        with self.assertRaisesRegex(vault.VaultError, "publisher"):
            vault.issue(self.root, done["package"], "records-next", "sneak", "storage", "warehouse")
        with self.assertRaisesRegex(vault.VaultError, "not bound"):
            vault.apply(self.root, self.client_winter, "winter-ticket", "intruder", "warehouse")
        with self.assertRaisesRegex(vault.VaultError, "another client"):
            vault.apply(self.root, self.client_winter, "winter-ticket", "storage", "attic")
        self.assertEqual(set(self.vault_query("SELECT package,stream,segment,publisher FROM packages")),
                         {(done["package"], "breakwater", "winter", "records"),
                          (published["package"], "breakwater", "spring", "records"),
                          (twin_done["package"], "meridian", "twin", "scribe")})
        self.assert_replay()

    def test_staging_tamper_is_detected_and_restart_rereads_everything(self):
        self.seed_broker()
        started = vault.begin(self.database, self.root, "archive-duty", "records", 1, "winter")
        transfer, package = started["transfer"], started["package"]
        with self.count_reads():
            vault.step(self.database, self.root, transfer, limit=2)
        staging = self.root / "staging" / f"{package}.part"
        payload = bytearray(staging.read_bytes())
        payload[1] = ord("X") if payload[1] != ord("X") else ord("Y")
        staging.write_bytes(bytes(payload))
        with self.assertRaisesRegex(vault.VaultError, "checkpoint"):
            vault.step(self.database, self.root, transfer, limit=2)
        vault.abort(self.root, transfer)
        self.reads.clear()
        with self.count_reads():
            again = vault.begin(self.database, self.root, "archive-duty", "records", 1, "winter")
            for _ in range(3):
                vault.step(self.database, self.root, again["transfer"], limit=2)
            done = vault.finalize(self.database, self.root, again["transfer"])
        self.assertEqual(done["records"], 6)
        self.assertEqual(self.read_offsets(), [0, 1, 2, 3, 4, 5])
        self.assert_replay()

    def test_cli_transfer_survives_process_restarts(self):
        self.seed_broker()

        def cli(*args):
            command = [sys.executable, "-B", "-m", "broker_compaction.archive_cli",
                       "--vault", str(self.root), *args]
            outcome = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertEqual(outcome.returncode, 0, (command, outcome.stderr))
            return json.loads(outcome.stdout)

        started = cli("begin", "--broker", str(self.database), "archive-duty", "records", "1", "winter")
        self.assertEqual(started["decision"], "transfer_started")
        transfer = started["transfer"]
        for expected in (2, 4, 6):
            progress = cli("step", "--broker", str(self.database), transfer, "--limit", "2")
            self.assertEqual(progress["staged"], expected)
        status = cli("transfer", transfer)
        self.assertEqual((status["staged"], status["next_offset"]), (6, 6))
        done = cli("finalize", "--broker", str(self.database), transfer)
        self.assertEqual(done["records"], 6)
        cli("issue", done["package"], "records", "winter-ticket", "storage", "warehouse")
        applied = cli("apply", "--client-path", str(self.client_winter),
                      "winter-ticket", "storage", "warehouse")
        confirmed = cli("confirm", "--client-path", str(self.client_winter),
                        "winter-ticket", "storage", applied["receipt"])
        self.assertEqual(confirmed["decision"], "restore_confirmed")
        self.assertEqual(self.client_rows(self.client_winter), self.expected_rows("winter"))
        self.assert_replay()
