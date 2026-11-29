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
| Retention obligations | `grant`, `revoke`, `advance`, `read-live`, `reconstruct`, `acknowledge`, `archive`, `history`. The reader's horizon is its **next required** offset. Replica evidence binds the active grant epoch and exact segment digest. An exporter must preserve the exact ordered rows. |
| Physical retirement | `appoint`, `inspect-prefix`, `issue`, `erase`, `recover`, `reconcile`, `cancel`. The operator and device have separately scoped credentials. Issue freezes a complete sealed prefix. Erase stores its durable receipt atomically with record deletion. Reconcile advances the live floor using that receipt. |
| Limited redaction | `withhold`, `redact`, `legal-hold-read`. After a retirement is committed, a separately appointed compliance holder can remove routine access to a retired payload without moving the physical floor. The order binds per-field evidence of every carrier that still held the original value. |

### Limited redaction after retirement

When equipment is withdrawn, compliance may revoke routine access to an old payload while the duty operator must still see that the original write and its tombstone happened. `withhold order-id` freezes evidence for one committed retirement ticket and `redact order-id` applies the rewrite. Three carriers are masked together so a saved receipt cannot leak what the live path hides:

* the original `append` request in `command_journal.inputs`,
* any `history` response already saved in `command_journal.outcome`,
* the verified `exports.bundle` for each retired segment.

A redacted value becomes the placeholder `{"withheld": true, "digest": ...}`. Its digest binds the original offset/key/value record, so the placeholder stays distinct from a real JSON `null` tombstone and from another key's live value. The journal checksum chain is **not** rehashed: each masked row keeps its original checksum, and the audit classifies that documented break as authorized invisibility (`redaction_state_mismatch` only fires when a masked field no longer matches its order). Re-hashing the whole masked log and claiming the old history was re-verified would be a false positive, so the audit never does that.

Two operational commitments are selectable per order:

* `legal-hold` keeps the originals in a separate `legal_hold_material` table that never appears in a snapshot. `legal-hold-read` replays them only under dual credentials — the compliance appointment **and** a `reviewer` grant — and re-proves each item against its bound digest. The audit summary then reports `complete-with-legal-hold`.
* `no-retention` keeps no original value. The audit still verifies every intact record independently but reports `incomplete-by-design` with the explicit `unverifiable_offsets`, an evidence-backed but deliberately incomplete replay scope.

Re-sending the original `append` request under its old request ID returns the original confirmation; a different value riding that ID is refused. `history` answers a masked segment with `history_redacted` and never returns the hidden payload. `legal-hold-read` is evidence-only: it is not a journaled command and cannot be submitted through `play` or `submit`. A tamper drill on a database copy that changes an unprocessed record still produces a real `business_state_mismatch`, kept separate from the authorized redaction.

Every operation takes `request_id` followed by a JSON object. In a JSONL recording each line has `id`, `op` and `inputs`. Request IDs are database-wide. Submitting the same operation and payload with the same ID returns its original decision. Submit a new request ID when reevaluating after an obligation changes. The CLI commits each recording line individually. When interrupted, repeat the original recording against the same database.

A prefix may include older values only when removing it preserves each current live key. It must end at a sealed segment boundary. Readers at or below that boundary pin it. Every active replica owes the exact manifest for every selected segment, and each chosen segment needs a verified historical export. An issued ticket fences admission below its cutoff. A new replica after the floor advances needs a bootstrap mechanism outside this workbench. Cancel requires intact contents and a missing receipt. Device application and coordinator reconciliation can run in separate processes.

The final demo leaves the withdrawn beacon absent in live state, admits live reads from offset 2 and preserves the old value plus its tombstone for the authorized historian. `reconstruct` independently folds the complete retained suffix, checks it has no holes, and returns the current live key map. A reader whose own horizon exceeds the suffix start cannot reconstruct from that grant. SQLite models the device and hot log. Erasure acts on modeled rows. Roles are synthetic local identifiers and input recordings remain private operational evidence in the audit database.

The audit rebuilds an empty schema from journal inputs and compares every stored outcome and every materialized business row, including archive contents, receipts and the live floor. It reads a single database snapshot. Its checksum chain detects accidental journal edits. The workbench assumes a trusted local operator and has no external signed checkpoint.
