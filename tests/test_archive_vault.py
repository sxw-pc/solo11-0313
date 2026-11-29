"""Cross-store coverage for the native archive vault and restore client."""
from contextlib import closing
from pathlib import Path
import sqlite3
import subprocess
import sys

from broker_compaction import archive_vault as vault
from broker_compaction.__main__ import apply_file
from broker_compaction.store import audit, connect

from .support import Workbench


FIXTURE = Path(__file__).resolve().parents[1] / "broker_compaction" / "fixtures" / "vault-native.jsonl"


class ArchiveVaultTests(Workbench):
    def setUp(self):
        super().setUp()
        self.root = self.workdir / "vault"
        self.client = self.workdir / "warehouse.sqlite"
        with closing(connect(self.database)) as connection:
            result = apply_file(connection, FIXTURE)
        self.assertEqual(result["results"][-1]["decision"], "archive_preserved")

    def stage(self):
        package = vault.publish(self.database, self.root, "archive-duty", "records", 1, "winter")
        grant = vault.issue(self.root, package["package"], "records", "request", "storage", "warehouse")
        self.assertEqual(grant["package"], package["package"])
        return package

    def apply_restore(self):
        return vault.apply(self.root, self.client, "request", "storage", "warehouse")

    def test_client_materialization_precedes_vault_confirmation(self):
        previous = self.database.read_bytes()
        package = self.stage()
        self.assertEqual(package["records"], 2)
        path = self.root / "objects" / (package["package"] + ".json")
        self.assertTrue(path.is_file())
        result = self.apply_restore()
        self.assertIsNone(vault.status(self.root, "request", "storage")["receipt"])
        with closing(sqlite3.connect(self.client)) as client:
            actual = client.execute("SELECT offset,key,value FROM restored_rows ORDER BY offset").fetchall()
        self.assertEqual(actual, [(0, "light", "lit"), (1, "light", None)])
        confirmed = vault.confirm(self.root, self.client, "request", "storage", result["receipt"])
        self.assertEqual(confirmed["decision"], "restore_confirmed")
        self.assertEqual(vault.status(self.root, "request", "storage")["receipt"], result["receipt"])
        self.assertEqual(self.database.read_bytes(), previous)
        self.assertTrue(audit(self.database)["verified"])

    def test_retry_reopens_both_stores_without_duplicating_rows(self):
        package = self.stage()
        applied = self.apply_restore()
        self.assertEqual(self.stage(), package)
        self.assertEqual(self.apply_restore(), applied)
        first = vault.confirm(self.root, self.client, "request", "storage", applied["receipt"])
        self.assertEqual(vault.confirm(self.root, self.client, "request", "storage", applied["receipt"]), first)
        with closing(sqlite3.connect(self.client)) as client:
            self.assertEqual(client.execute("SELECT COUNT(*) FROM restored_rows").fetchone()[0], 2)

    def test_wrong_actor_and_unrelated_sqlite_paths_do_not_apply(self):
        package = self.stage()
        with self.assertRaisesRegex(vault.VaultError, "publisher"):
            vault.issue(self.root, package["package"], "observer", "other", "storage", "warehouse")
        with self.assertRaisesRegex(vault.VaultError, "not bound"):
            vault.apply(self.root, self.client, "request", "observer", "warehouse")
        with self.assertRaisesRegex(vault.VaultError, "another client"):
            vault.apply(self.root, self.client, "request", "storage", "other")
        with self.assertRaisesRegex(vault.VaultError, "another application"):
            vault.apply(self.root, self.database, "request", "storage", "warehouse")
        self.assertFalse(self.client.exists())
        self.assertTrue(audit(self.database)["verified"])

    def test_tampered_bundle_and_missing_client_rows_do_not_confirm(self):
        package = self.stage()
        path = self.root / "objects" / (package["package"] + ".json")
        original = path.read_bytes()
        path.write_bytes(b"[]")
        with self.assertRaisesRegex(vault.VaultError, "does not match"):
            self.apply_restore()
        path.write_bytes(original)
        restored = self.apply_restore()
        with closing(sqlite3.connect(self.client)) as client, client:
            client.execute("DELETE FROM restored_rows WHERE offset=1")
        with self.assertRaisesRegex(vault.VaultError, "does not match"):
            vault.confirm(self.root, self.client, "request", "storage", restored["receipt"])
        self.assertIsNone(vault.status(self.root, "request", "storage")["receipt"])

    def test_cli_demo_runs_again_after_all_three_databases_exist(self):
        root = self.workdir / "separate-cli-vault"
        broker = self.workdir / "separate-cli-broker.sqlite"
        receiver = self.workdir / "separate-cli-client.sqlite"
        command = [
            sys.executable, "-B", "-m", "broker_compaction.archive_cli", "--vault", str(root),
            "demo", "--broker", str(broker), "--client-path", str(receiver),
        ]
        first = subprocess.run(command, capture_output=True, text=True, check=True)
        second = subprocess.run(command, capture_output=True, text=True, check=True)
        self.assertEqual(first.stdout, second.stdout)
        self.assertIn('"restore_confirmed"', second.stdout)
        self.assertTrue((root / "vault.sqlite").is_file())
        self.assertTrue(receiver.is_file())
