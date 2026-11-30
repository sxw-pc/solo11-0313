# 压缩日志墓碑保留台

A local workbench for retiring a compacted log prefix after equipment is withdrawn. If a follower still needs a tombstone, deleting that prefix may leave a stale value alive downstream. Operations, replication and historical records have separate evidence and permissions.

## Run offline

Use Python 3.11 or newer from this directory. The repository uses the standard library and SQLite. Start with a fresh database for each recording.

```powershell
python -B -m broker_compaction --db demo.sqlite demo
python -B -m broker_compaction --db demo.sqlite audit
python -B -m broker_compaction --db demo.sqlite snapshot
python -B -m unittest discover -s tests -t . -v
```

`demo --fixture writer-fencing` exercises the log independently. `demo --fixture export-v-replica` shows why preserving history leaves a follower obligation outstanding. `demo` follows the full retirement. Use `--help` to list individual operations or `play ./commands.jsonl` to submit an external recording. Business results use exit 0. A failed audit uses exit 1. Malformed input or CLI/database errors use exit 2.

## Operate each subsystem

```powershell
python -B -m broker_compaction --db ops.sqlite append write-1 '{"stream":"buoys","segment":"jan","expected_offset":0,"key":"signal","value":null}'
python -B -m broker_compaction --db ops.sqlite seal seal-1 '{"stream":"buoys","segment":"jan","expected_last":0}'
python -B -m broker_compaction --db ops.sqlite grant grant-1 '{"stream":"buoys","grant_id":"shift","holder":"ops-a","role":"reader","start":0}'
python -B -m broker_compaction --db ops.sqlite read-live read-1 '{"grant_id":"shift","holder":"ops-a","epoch":1,"start":0}'
python -B -m broker_compaction --db ops.sqlite inspect-prefix inspect-1 '{"stream":"buoys","through":0}'
```

| Subsystem | Commands and data |
| --- | --- |
| Segment catalog | `append` fences expected offset and admits one open segment. `seal` binds the exact range and ordered values. `key-state` reports the current operational key. Offsets start at zero. A JSON `null` is a tombstone. |
| Retention obligations | `grant`, `revoke`, `delegate`, `advance`, `read-live`, `reconstruct`, `acknowledge`, `archive`, `history`. The reader's horizon is its **next required** offset. Replica evidence binds the active grant epoch and exact segment digest. An exporter must preserve the exact ordered rows. |
| Physical retirement | `appoint`, `inspect-prefix`, `issue`, `erase`, `recover`, `reconcile`, `cancel`. The operator and device have separately scoped credentials. Issue freezes a complete sealed prefix. Erase stores its durable receipt atomically with record deletion. Reconcile advances the live floor using that receipt. |

Every operation takes `request_id` followed by a JSON object. In a JSONL recording each line has `id`, `op` and `inputs`. Request IDs are database-wide. Submitting the same operation and payload with the same ID returns its original decision. Submit a new request ID when reevaluating after an obligation changes. The CLI commits each recording line individually. When interrupted, repeat the original recording against the same database.

A prefix may include older values only when removing it preserves each current live key. It must end at a sealed segment boundary. Readers at or below that boundary pin it. Every active replica owes the exact manifest for every selected segment, and each chosen segment needs a verified historical export. An issued ticket fences admission below its cutoff. A new replica after the floor advances needs a bootstrap mechanism outside this workbench. Cancel requires intact contents and a missing receipt. Device application and coordinator reconciliation can run in separate processes.

The final demo leaves the withdrawn beacon absent in live state, admits live reads from offset 2 and preserves the old value plus its tombstone for the authorized historian. `reconstruct` independently folds the complete retained suffix, checks it has no holes, and returns the current live key map. A reader whose own horizon exceeds the suffix start cannot reconstruct from that grant. SQLite models the device and hot log. Erasure acts on modeled rows. Roles are synthetic local identifiers and input recordings remain private operational evidence in the audit database.

The audit rebuilds an empty schema from journal inputs and compares every stored outcome and every materialized business row, including archive contents, receipts and the live floor. It reads a single database snapshot. Its checksum chain detects accidental journal edits. The workbench assumes a trusted local operator and has no external signed checkpoint.

## File vault and an independent restore client

An authorized historian can publish a verified native segment to a local file vault. The vault keeps the immutable bundle as a file and the package and ticket catalog in its own SQLite database. A restore ticket names one receiver and one client. Applying the ticket materializes the original rows in the separate client database and records a receipt in the same client transaction. The vault records confirmation only after it checks the receipt and the client's actual rows against the native segment manifest.

```powershell
python -B -m broker_compaction.archive_cli --vault ./vault-demo demo --broker ./vault-broker.sqlite --client-path ./vault-client.sqlite
```

The demo applies the bundled `vault-native` recording, publishes the segment, issues the ticket, restores the value and tombstone, then confirms the client receipt. Use `python -B -m broker_compaction.archive_cli --vault ./vault-demo --help` for the individual `publish`, `issue`, `apply`, `confirm`, and `status` commands. After `apply`, the client may already hold restored rows while the vault reports a pending confirmation. Repeating the same demo with the same paths reuses the ticket, rows, and receipt.

A large sealed segment can instead move into the vault as a staged transfer that reads and writes incrementally. `begin` opens one transfer per segment under a live historian grant, `step` appends one bounded native slice to the segment's single staging file, and `finalize` verifies the staged bytes against the native segment manifest before installing the immutable bundle and binding the package. Every step commits on its own, so a paused transfer holds no native read transaction or vault write transaction, and the duty staff can revoke the old custodian, grant the next epoch, and publish another archive in between. The persisted checkpoint binds the staged prefix to its exact stream, segment, manifest, and fetch authorization; a lookalike staging file without that checkpoint is discarded rather than adopted. If the custodian changes mid-transfer, operations either grant the old transfer a dedicated, durable, non-rebindable `delegate` delegation that may only finish reading that one segment, or let the next grant epoch adopt the verified checkpoint and complete the archive under its own scope. `abort` discards an open transfer and its staging file, and `transfer` reports staged progress.

This is a local restore service under the workbench's trusted identities. Native broker archiving and physical retirement keep their existing responsibilities. The native `audit` continues to cover the broker journal and business tables. The vault independently checks stored bundle and client bytes when it handles a restore.
