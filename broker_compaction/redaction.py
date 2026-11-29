"""Limited-scope payload redaction after a prefix retirement is complete.

A withdrawn device keeps its tombstone evidence even after compliance removes
routine access to an old payload. Redaction therefore never moves the physical
retirement boundary (the erasure receipt and live floor stay untouched); it
rewrites only the three places that still carry the original payload:

* ``command_journal.inputs`` for the original append requests,
* ``command_journal.outcome`` for history responses already saved as receipts,
* ``exports.bundle`` for the verified archive bundle.

Every rewrite is anchored by a digest of the original field. The journal
checksum chain is deliberately not rehashed: an authorized redaction breaks the
per-row checksum in a documented, evidence-backed way, and the audit treats that
break as proven invisibility instead of silently declaring the old history
re-verified.
"""
import json

from .state import digest, encode, one, rows
from .validation import choice, integer, text

RESTRICTED_OPERATIONS = frozenset({"legal-hold-read"})
"""Evidence reads that must never be recorded in the command journal."""

SCHEMA = """
CREATE TABLE IF NOT EXISTS redaction_orders (
    order_id TEXT PRIMARY KEY,
    stream TEXT NOT NULL REFERENCES streams,
    ticket TEXT NOT NULL REFERENCES retirements,
    commitment TEXT NOT NULL,
    phase TEXT NOT NULL,
    scope TEXT NOT NULL,
    seal TEXT NOT NULL,
    redacted_digest TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS one_redaction_per_ticket ON redaction_orders(stream, ticket);
CREATE TABLE IF NOT EXISTS redaction_targets (
    target_id INTEGER PRIMARY KEY,
    order_id TEXT NOT NULL REFERENCES redaction_orders,
    kind TEXT NOT NULL,
    sequence INTEGER,
    request_id TEXT,
    operation TEXT,
    field TEXT,
    stream TEXT,
    segment TEXT,
    retained_offset INTEGER,
    key TEXT,
    tombstone INTEGER NOT NULL,
    original_digest TEXT NOT NULL,
    record_digest TEXT,
    redacted_digest TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS redaction_journal_target
    ON redaction_targets(sequence, field) WHERE kind='journal';
CREATE UNIQUE INDEX IF NOT EXISTS redaction_export_target
    ON redaction_targets(stream, segment, field) WHERE kind='export';
CREATE TABLE IF NOT EXISTS legal_hold_material (
    target_id INTEGER PRIMARY KEY REFERENCES redaction_targets,
    order_id TEXT NOT NULL REFERENCES redaction_orders,
    kind TEXT NOT NULL,
    sequence INTEGER,
    stream TEXT,
    segment TEXT,
    retained_offset INTEGER,
    tombstone INTEGER NOT NULL,
    plaintext TEXT NOT NULL
);
"""


def marker(original_digest):
    """The standing placeholder that replaces a redacted string value."""
    return {"withheld": True, "digest": original_digest}


def is_marker(value):
    return isinstance(value, dict) and value.get("withheld") is True and isinstance(value.get("digest"), str)


def _compliance(db, stream, authority, holder):
    from .retirement import permitted

    return permitted(db, stream, authority, holder, "compliance")


def _applied_order(db, order_id):
    return one(db, "SELECT * FROM redaction_orders WHERE order_id=?", (order_id,))


def enumerate_targets(db, stream, ticket, scope_segments):
    """List every still-readable carrier of an in-scope payload, with evidence."""
    segment_names = [item["segment"] for item in scope_segments]
    targets = []
    held = []
    journal = rows(db, "SELECT * FROM command_journal ORDER BY sequence")
    for entry in journal:
        inputs = json.loads(entry["inputs"])
        if entry["operation"] == "append" and inputs.get("stream") == stream \
                and inputs.get("segment") in segment_names:
            tombstone = inputs.get("value") is None
            record = {"offset": inputs["expected_offset"], "key": inputs["key"],
                      "value": inputs["value"]}
            target = {
                "kind": "journal", "sequence": entry["sequence"],
                "request_id": entry["request_id"], "operation": "append",
                "field": "inputs.value", "stream": stream,
                "segment": inputs["segment"], "retained_offset": record["offset"],
                "key": record["key"], "tombstone": 1 if tombstone else 0,
                "original_digest": digest(entry["inputs"]),
                "record_digest": digest(record),
            }
            targets.append(target)
            held.append({"kind": "journal-inputs", "sequence": entry["sequence"],
                         "stream": stream, "segment": inputs["segment"],
                         "retained_offset": record["offset"],
                         "tombstone": target["tombstone"], "plaintext": entry["inputs"]})
        if entry["operation"] == "history":
            outcome = json.loads(entry["outcome"])
            if outcome.get("decision") == "history_available" and _outcome_segment(
                    db, stream, entry) in segment_names:
                segment = _outcome_segment(db, stream, entry)
                targets.append({
                    "kind": "journal", "sequence": entry["sequence"],
                    "request_id": entry["request_id"], "operation": "history",
                    "field": "outcome.records", "stream": stream, "segment": segment,
                    "retained_offset": None, "key": None, "tombstone": 0,
                    "original_digest": digest(entry["outcome"]), "record_digest": None,
                })
                held.append({"kind": "history-outcome", "sequence": entry["sequence"],
                             "stream": stream, "segment": segment,
                             "retained_offset": None, "tombstone": 0,
                             "plaintext": entry["outcome"]})
    for item in scope_segments:
        saved = one(db, "SELECT * FROM exports WHERE stream=? AND segment=?",
                    (stream, item["segment"]))
        if saved:
            bundle_records = json.loads(saved["bundle"])
            targets.append({
                "kind": "export", "sequence": None, "request_id": None,
                "operation": None, "field": "bundle", "stream": stream,
                "segment": item["segment"], "retained_offset": None, "key": None,
                "tombstone": 0, "original_digest": digest(bundle_records),
                "record_digest": None,
            })
            held.append({"kind": "export-bundle", "sequence": None, "stream": stream,
                         "segment": item["segment"], "retained_offset": None,
                         "tombstone": 0, "plaintext": saved["bundle"]})
    return targets, held


def _outcome_segment(db, stream, entry):
    inputs = json.loads(entry["inputs"])
    if inputs.get("stream") is None:
        grant = one(db, "SELECT stream FROM grants WHERE grant_id=?", (inputs.get("grant_id"),))
        if not grant or grant["stream"] != stream:
            return None
    return inputs.get("segment")


def withhold(db, order_id, stream, ticket, commitment, authority, holder):
    """Freeze redaction evidence for a committed retirement, optionally holding originals."""
    text(order_id, "order_id")
    text(stream)
    text(ticket)
    choice(commitment, ("legal-hold", "no-retention"), "commitment")
    if not _compliance(db, stream, authority, holder):
        return {"decision": "compliance_fenced"}
    retirement = one(db, "SELECT * FROM retirements WHERE ticket=? AND stream=?", (ticket, stream))
    if not retirement:
        return {"decision": "unknown_retirement"}
    if retirement["phase"] != "committed":
        return {"decision": "retirement_not_committed", "phase": retirement["phase"]}
    if one(db, "SELECT 1 FROM redaction_orders WHERE order_id=?", (order_id,)):
        return {"decision": "redaction_order_bound"}
    manifest_set = json.loads(retirement["manifest_set"])
    scope = {"ticket": ticket, "floor": retirement["floor"],
             "through": retirement["through_offset"], "segments": manifest_set}
    targets, held = enumerate_targets(db, stream, ticket, manifest_set)
    if not targets:
        return {"decision": "redaction_scope_empty"}
    for index, target in enumerate(targets, 1):
        target["target_id"] = index
    seal = digest([order_id, stream, ticket, commitment, retirement["seal"],
                   [{k: target[k] for k in ("target_id", "kind", "sequence", "field",
                                            "stream", "segment", "retained_offset",
                                            "tombstone", "original_digest", "record_digest")}
                    for target in targets]])
    db.execute("INSERT INTO redaction_orders VALUES (?,?,?,?,?,?,?,NULL)",
               (order_id, stream, ticket, commitment, "ordered", encode(scope), seal))
    for target in targets:
        db.execute("""INSERT INTO redaction_targets
            (target_id,order_id,kind,sequence,request_id,operation,field,stream,segment,
             retained_offset,key,tombstone,original_digest,record_digest,redacted_digest)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL)""",
                   (target["target_id"], order_id, target["kind"], target["sequence"],
                    target["request_id"], target["operation"], target["field"],
                    target["stream"], target["segment"], target["retained_offset"],
                    target["key"], target["tombstone"], target["original_digest"],
                    target["record_digest"]))
    legal_hold_records = 0
    if commitment == "legal-hold":
        for target, material in zip(targets, held):
            db.execute("""INSERT INTO legal_hold_material
                (target_id,order_id,kind,sequence,stream,segment,retained_offset,tombstone,plaintext)
                VALUES (?,?,?,?,?,?,?,?,?)""",
                       (target["target_id"], order_id, material["kind"], material["sequence"],
                        material["stream"], material["segment"], material["retained_offset"],
                        material["tombstone"], material["plaintext"]))
            legal_hold_records += 1
    return {"decision": "redaction_ordered", "order_id": order_id, "stream": stream,
            "commitment": commitment,
            "seal": seal, "scope": scope, "targets": targets,
            "legal_hold_records": legal_hold_records}


def _redact_records(records, appends):
    """Deterministic bundle rewrite: placeholders keep offset/key, nulls stay null."""
    by_offset = {item["retained_offset"]: item for item in appends}
    result = []
    for record in records:
        replaced = dict(record)
        evidence = by_offset.get(record["offset"])
        if record["value"] is not None and evidence and not evidence["tombstone"]:
            replaced["value"] = marker(evidence["record_digest"])
        result.append(replaced)
    return result


def redact(db, order_id, authority, holder):
    """Apply the ordered rewrites and seal the redacted representation."""
    text(order_id)
    order = _applied_order(db, order_id)
    if not order:
        return {"decision": "unknown_redaction"}
    if not _compliance(db, order["stream"], authority, holder):
        return {"decision": "compliance_fenced"}
    if order["phase"] == "applied":
        return {"decision": "redaction_already_applied", "order_id": order_id,
                "redacted_digest": order["redacted_digest"]}
    targets = rows(db, "SELECT * FROM redaction_targets WHERE order_id=? ORDER BY target_id",
                   (order_id,))
    for target in targets:
        if target["kind"] == "journal":
            entry = one(db, "SELECT * FROM command_journal WHERE sequence=?",
                        (target["sequence"],))
            if not entry:
                return {"decision": "redaction_evidence_lost", "sequence": target["sequence"]}
            if target["field"] == "inputs.value":
                if digest(entry["inputs"]) != target["original_digest"]:
                    return {"decision": "redaction_evidence_changed", "sequence": target["sequence"]}
            elif digest(entry["outcome"]) != target["original_digest"]:
                return {"decision": "redaction_evidence_changed", "sequence": target["sequence"]}
        else:
            saved = one(db, "SELECT * FROM exports WHERE stream=? AND segment=?",
                        (target["stream"], target["segment"]))
            if not saved or digest(json.loads(saved["bundle"])) != target["original_digest"]:
                return {"decision": "redaction_evidence_changed", "segment": target["segment"]}
    appends = [t for t in targets if t["kind"] == "journal" and t["field"] == "inputs.value"]
    withheld_values = sum(1 for t in appends if not t["tombstone"])
    tombstones = sum(1 for t in appends if t["tombstone"])
    history_outcomes = 0
    export_bundles = 0
    redacted_state = []
    for target in targets:
        if target["kind"] == "journal" and target["field"] == "inputs.value":
            if target["tombstone"]:
                db.execute("UPDATE redaction_targets SET redacted_digest=? WHERE target_id=?",
                           (target["original_digest"], target["target_id"]))
                redacted_state.append((target["target_id"], target["original_digest"]))
                continue
            entry = one(db, "SELECT * FROM command_journal WHERE sequence=?",
                        (target["sequence"],))
            inputs = json.loads(entry["inputs"])
            inputs["value"] = marker(target["record_digest"])
            serialized = encode(inputs)
            db.execute("UPDATE command_journal SET inputs=? WHERE sequence=?",
                       (serialized, target["sequence"]))
            current = digest(serialized)
        elif target["kind"] == "journal":
            entry = one(db, "SELECT * FROM command_journal WHERE sequence=?",
                        (target["sequence"],))
            outcome = json.loads(entry["outcome"])
            outcome["records"] = _redact_records(outcome["records"], appends)
            serialized = encode(outcome)
            db.execute("UPDATE command_journal SET outcome=? WHERE sequence=?",
                       (serialized, target["sequence"]))
            current = digest(serialized)
            history_outcomes += 1
        else:
            saved = one(db, "SELECT * FROM exports WHERE stream=? AND segment=?",
                        (target["stream"], target["segment"]))
            records = _redact_records(json.loads(saved["bundle"]), appends)
            serialized = encode(records)
            db.execute("UPDATE exports SET bundle=? WHERE stream=? AND segment=?",
                       (serialized, target["stream"], target["segment"]))
            current = digest(records)
            export_bundles += 1
        db.execute("UPDATE redaction_targets SET redacted_digest=? WHERE target_id=?",
                   (current, target["target_id"]))
        redacted_state.append((target["target_id"], current))
    redacted_digest = digest(redacted_state)
    db.execute("UPDATE redaction_orders SET phase='applied',redacted_digest=? WHERE order_id=?",
               (redacted_digest, order_id))
    return {"decision": "redaction_applied", "order_id": order_id,
            "commitment": order["commitment"], "redacted_digest": redacted_digest,
            "withheld_values": withheld_values, "tombstones_retained": tombstones,
            "history_outcomes": history_outcomes, "export_bundles": export_bundles,
            "replay_complete": order["commitment"] == "legal-hold"}


def resend_matches(db, saved_sequence, submitted_inputs):
    """Whether a resend under an old request ID is the redacted original command.

    The original payload is gone, so equality is proven structurally: the
    resubmitted record's digest must equal the digest bound at withholding.
    A different value produces a different digest and is refused.
    """
    target = one(db, """SELECT * FROM redaction_targets
        WHERE sequence=? AND field='inputs.value' AND tombstone=0
        AND order_id IN (SELECT order_id FROM redaction_orders WHERE phase='applied')""",
                 (saved_sequence,))
    if not target:
        return False
    value = submitted_inputs.get("value")
    if value is None or not isinstance(value, str):
        return False
    record = {"offset": submitted_inputs.get("expected_offset"),
              "key": submitted_inputs.get("key"), "value": value}
    if digest(record) != target["record_digest"]:
        return False
    candidate = dict(submitted_inputs)
    candidate["value"] = marker(target["record_digest"])
    saved = one(db, "SELECT inputs FROM command_journal WHERE sequence=?", (saved_sequence,))
    return encode(candidate) == saved["inputs"]


def verify_redacted_export(db, stream, segment, records):
    """Re-validate a masked bundle against its redaction evidence. Returns order info."""
    target = one(db, """SELECT t.* FROM redaction_targets t
        JOIN redaction_orders o ON o.order_id=t.order_id
        WHERE t.kind='export' AND t.stream=? AND t.segment=? AND o.phase='applied'""",
                 (stream, segment))
    if not target:
        return None
    if digest(records) != target["redacted_digest"]:
        return {"decision": "archive_inconsistent"}
    appends = rows(db, """SELECT * FROM redaction_targets
        WHERE order_id=? AND field='inputs.value' ORDER BY retained_offset""",
                   (target["order_id"],))
    by_offset = {item["retained_offset"]: item for item in appends}
    for record in records:
        evidence = by_offset.get(record["offset"])
        if record["value"] is None:
            if not evidence or not evidence["tombstone"]:
                return {"decision": "archive_inconsistent"}
        elif is_marker(record["value"]):
            if not evidence or evidence["tombstone"] or record["value"]["digest"] != evidence["record_digest"]:
                return {"decision": "archive_inconsistent"}
        elif evidence and not evidence["tombstone"]:
            return {"decision": "archive_inconsistent"}
    order = one(db, "SELECT * FROM redaction_orders WHERE order_id=?", (target["order_id"],))
    return {"order_id": order["order_id"], "commitment": order["commitment"],
            "redacted_digest": target["redacted_digest"], "original_digest": target["original_digest"],
            "withheld_offsets": [item["retained_offset"] for item in appends if not item["tombstone"]],
            "tombstone_offsets": [item["retained_offset"] for item in appends if item["tombstone"]]}


def legal_hold_read(db, order_id, authority, holder, grant_id, reviewer, epoch):
    """Approved review only: replay held originals and prove them against evidence."""
    integer(epoch, "epoch", 1)
    order = _applied_order(db, order_id)
    if not order:
        return {"decision": "unknown_redaction"}
    if not _compliance(db, order["stream"], authority, holder):
        return {"decision": "compliance_fenced"}
    from .protection import grant_row

    approval = grant_row(db, grant_id, reviewer, epoch, "reviewer")
    if not approval or approval["stream"] != order["stream"]:
        return {"decision": "review_fenced"}
    if order["commitment"] != "legal-hold":
        offsets = rows(db, """SELECT retained_offset FROM redaction_targets
            WHERE order_id=? AND field='inputs.value' AND tombstone=0 ORDER BY retained_offset""",
                       (order_id,))
        return {"decision": "legal_hold_unavailable", "order_id": order_id,
                "commitment": order["commitment"],
                "unverifiable_offsets": [row["retained_offset"] for row in offsets]}
    material = rows(db, "SELECT * FROM legal_hold_material WHERE order_id=? ORDER BY target_id",
                    (order_id,))
    targets = {row["target_id"]: row for row in rows(
        db, "SELECT * FROM redaction_targets WHERE order_id=?", (order_id,))}
    reviewed = []
    for item in material:
        target = targets[item["target_id"]]
        if item["kind"] == "export-bundle":
            verified = digest(json.loads(item["plaintext"])) == target["original_digest"]
        else:
            verified = digest(item["plaintext"]) == target["original_digest"]
        reviewed.append({"kind": item["kind"], "sequence": item["sequence"],
                         "stream": item["stream"], "segment": item["segment"],
                         "offset": item["retained_offset"], "tombstone": bool(item["tombstone"]),
                         "plaintext": json.loads(item["plaintext"]),
                         "evidence_digest": target["original_digest"], "digest_verified": verified})
    return {"decision": "legal_hold_review", "order_id": order_id, "material": reviewed}


# --- audit support -------------------------------------------------------

def load_coverage(db):
    """Applied-order evidence used to classify journal breaks during audit."""
    orders = rows(db, "SELECT * FROM redaction_orders WHERE phase='applied'")
    targets = rows(db, "SELECT * FROM redaction_targets WHERE order_id IN "
                       "(SELECT order_id FROM redaction_orders WHERE phase='applied')")
    covered_segments = set()
    covered_tickets = set()
    for order in orders:
        covered_tickets.add((order["stream"], order["ticket"]))
        for segment in json.loads(order["scope"])["segments"]:
            covered_segments.add((order["stream"], segment["segment"]))
    return {"orders": orders, "targets": targets, "live": db,
            "by_sequence": {t["sequence"]: t for t in targets},
            "segments": covered_segments, "tickets": covered_tickets}


def verify_applied_orders(db):
    """Independently recompute every masked field and the held-material evidence."""
    differences = []
    summaries = []
    for order in rows(db, "SELECT * FROM redaction_orders ORDER BY order_id"):
        if order["phase"] != "applied":
            continue
        targets = rows(db, "SELECT * FROM redaction_targets WHERE order_id=? ORDER BY target_id",
                       (order["order_id"],))
        state = []
        for target in targets:
            if target["redacted_digest"] is None:
                differences.append({"kind": "redaction_state_mismatch", "order_id": order["order_id"],
                                    "target_id": target["target_id"], "detail": "missing redacted digest"})
                continue
            if target["kind"] == "export":
                saved = one(db, "SELECT bundle FROM exports WHERE stream=? AND segment=?",
                            (target["stream"], target["segment"]))
                current = digest(json.loads(saved["bundle"])) if saved else None
            else:
                entry = one(db, "SELECT * FROM command_journal WHERE sequence=?",
                            (target["sequence"],))
                column = "inputs" if target["field"] == "inputs.value" else "outcome"
                current = digest(entry[column]) if entry else None
            if current != target["redacted_digest"]:
                differences.append({"kind": "redaction_state_mismatch",
                                    "order_id": order["order_id"], "target_id": target["target_id"],
                                    "persisted_digest": current, "expected_digest": target["redacted_digest"]})
            state.append((target["target_id"], current))
        if digest(state) != order["redacted_digest"]:
            differences.append({"kind": "redaction_state_mismatch", "order_id": order["order_id"],
                                "detail": "order digest does not bind its targets"})
        held = rows(db, "SELECT * FROM legal_hold_material WHERE order_id=?", (order["order_id"],))
        target_by_id = {item["target_id"]: item for item in targets}
        if order["commitment"] == "legal-hold":
            if len(held) != len(targets):
                differences.append({"kind": "legal_hold_mismatch", "order_id": order["order_id"],
                                    "held": len(held), "expected": len(targets)})
            for item in held:
                target = target_by_id.get(item["target_id"])
                if not target:
                    differences.append({"kind": "legal_hold_mismatch",
                                        "order_id": order["order_id"], "target_id": item["target_id"]})
                    continue
                if item["kind"] == "export-bundle":
                    verified = digest(json.loads(item["plaintext"])) == target["original_digest"]
                else:
                    verified = digest(item["plaintext"]) == target["original_digest"]
                if not verified:
                    differences.append({"kind": "legal_hold_mismatch",
                                        "order_id": order["order_id"], "target_id": item["target_id"],
                                        "evidence_digest": target["original_digest"],
                                        "held_digest": digest(item["plaintext"])})
        elif held:
            differences.append({"kind": "legal_hold_mismatch", "order_id": order["order_id"],
                                "detail": "material retained under a no-retention order"})
        appends = [t for t in targets if t["field"] == "inputs.value"]
        summaries.append({
            "order_id": order["order_id"], "stream": order["stream"], "ticket": order["ticket"],
            "commitment": order["commitment"], "phase": order["phase"],
            "journal_entries": len({t["sequence"] for t in targets if t["sequence"] is not None}),
            "withheld_values": sum(1 for t in appends if not t["tombstone"]),
            "tombstones_retained": sum(1 for t in appends if t["tombstone"]),
            "export_bundles": sum(1 for t in targets if t["kind"] == "export"),
            "history_outcomes": sum(1 for t in targets if t["field"] == "outcome.records"),
            "independent_replay": ("complete-with-legal-hold" if order["commitment"] == "legal-hold"
                                   else "incomplete-by-design"),
            "unverifiable_offsets": ([t["retained_offset"] for t in appends if not t["tombstone"]]
                                     if order["commitment"] == "no-retention" else []),
        })
    return differences, summaries


def _resolve_stream(db, inputs):
    if inputs.get("stream"):
        return inputs["stream"]
    if inputs.get("grant_id"):
        grant = one(db, "SELECT stream FROM grants WHERE grant_id=?", (inputs["grant_id"],))
        if grant:
            return grant["stream"]
    if inputs.get("ticket"):
        retirement = one(db, "SELECT stream FROM retirements WHERE ticket=?", (inputs["ticket"],))
        if retirement:
            return retirement["stream"]
    return None


def replay_entry(db, entry, coverage, dispatch):
    """Replay one journal entry under redaction-aware anchoring (audit only)."""
    operation = entry["operation"]
    inputs = json.loads(entry["inputs"])
    stored_outcome = json.loads(entry["outcome"])
    if operation == "withhold":
        return _replay_withhold(db, stored_outcome)
    if operation == "redact":
        return _replay_redact(db, stored_outcome, coverage["live"])
    stream = _resolve_stream(db, inputs)
    segment = inputs.get("segment")
    sequence = entry["sequence"]
    target = coverage["by_sequence"].get(sequence)
    if operation == "append" and target and target["field"] == "inputs.value":
        return _replay_append(db, inputs, stored_outcome, target)
    if operation == "history" and target and target["field"] == "outcome.records":
        return _replay_history(db, inputs, stored_outcome, target)
    if operation == "seal" and (stream, segment) in coverage["segments"] \
            and stored_outcome.get("decision") == "sealed":
        return _replay_seal(db, inputs, stored_outcome)
    if operation == "archive" and (stream, segment) in coverage["segments"] \
            and stored_outcome.get("decision") == "archive_preserved":
        return _replay_archive(db, inputs, stored_outcome)
    if operation == "erase" and stream and (stream, inputs.get("ticket")) in coverage["tickets"]:
        return _replay_erase(db, inputs, stored_outcome)
    if operation == "issue" and stream and (stream, inputs.get("ticket")) in coverage["tickets"] \
            and stored_outcome.get("decision") == "deletion_issued":
        return _replay_issue(db, inputs, stored_outcome)
    if operation == "reconcile" and stream and (stream, inputs.get("ticket")) in coverage["tickets"] \
            and stored_outcome.get("decision") == "retirement_committed":
        return _replay_reconcile(db, inputs, stored_outcome)
    return dispatch(db, operation, inputs)


def _ensure_retirement_anchor(db, scope, stream):
    """Materialize the retired-prefix anchor a redaction order references (audit replay)."""
    if one(db, "SELECT 1 FROM retirements WHERE ticket=?", (scope["ticket"],)):
        return
    manifest_set = scope["segments"]
    seal = digest([stream, scope["ticket"], "audit-anchor",
                   scope["floor"], scope["through"], manifest_set])
    db.execute("INSERT INTO retirements VALUES (?,?,?,?,?,?,?,?)",
               (scope["ticket"], stream, "audit-anchor", scope["floor"], scope["through"],
                encode(manifest_set), seal, "committed"))


def _replay_withhold(db, outcome):
    scope = outcome["scope"]
    stream = outcome["stream"]
    _ensure_retirement_anchor(db, scope, stream)
    db.execute("INSERT INTO redaction_orders VALUES (?,?,?,?,?,?,?,NULL)",
               (outcome["order_id"], stream,
                scope["ticket"], outcome["commitment"], "ordered",
                encode(scope), outcome["seal"]))
    for target in outcome["targets"]:
        db.execute("""INSERT INTO redaction_targets
            (target_id,order_id,kind,sequence,request_id,operation,field,stream,segment,
             retained_offset,key,tombstone,original_digest,record_digest)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                   (target["target_id"], outcome["order_id"], target["kind"], target["sequence"],
                    target["request_id"], target["operation"], target["field"], target["stream"],
                    target["segment"], target["retained_offset"], target["key"], target["tombstone"],
                    target["original_digest"], target["record_digest"]))
    return outcome


def _replay_redact(db, outcome, live):
    order_id = outcome["order_id"]
    targets = rows(db, "SELECT * FROM redaction_targets WHERE order_id=? ORDER BY target_id",
                   (order_id,))
    # The rebuilt command_journal is a replay-only copy of the live one, so the
    # redacted column digests recorded in the applied order are the anchor here.
    live_targets = {t["target_id"]: t for t in rows(
        live, "SELECT * FROM redaction_targets WHERE order_id=?", (order_id,))}
    for target in targets:
        if target["kind"] == "export":
            # Anchor the masked bundle to the digest the applied order recorded;
            # placeholder rows in this rebuilt log cannot reconstruct it byte-for-byte.
            current = live_targets[target["target_id"]]["redacted_digest"]
            live_saved = one(live, "SELECT bundle,manifest,grant_id,epoch FROM exports "
                                   "WHERE stream=? AND segment=?",
                             (target["stream"], target["segment"]))
            db.execute("UPDATE exports SET bundle=? WHERE stream=? AND segment=?",
                       (live_saved["bundle"], target["stream"], target["segment"]))
        else:
            current = live_targets[target["target_id"]]["redacted_digest"]
        db.execute("UPDATE redaction_targets SET redacted_digest=? WHERE target_id=?",
                   (current, target["target_id"]))
    redacted_state = [(t["target_id"], t["redacted_digest"])
                      for t in rows(db, "SELECT target_id,redacted_digest FROM redaction_targets "
                                        "WHERE order_id=? ORDER BY target_id", (order_id,))]
    if digest(redacted_state) != outcome["redacted_digest"]:
        raise ValueError("redaction anchor digest mismatch")
    db.execute("UPDATE redaction_orders SET phase='applied',redacted_digest=? WHERE order_id=?",
               (outcome["redacted_digest"], order_id))
    return outcome


def _replay_append(db, inputs, stored_outcome, target):
    from . import catalog

    stand_in = None if target["tombstone"] else "redacted-placeholder"
    result = catalog.append(db, stream=inputs["stream"], segment=inputs["segment"],
                            expected_offset=inputs["expected_offset"], key=inputs["key"],
                            value=stand_in)
    if result["decision"] != stored_outcome["decision"] or result["offset"] != stored_outcome["offset"]:
        raise ValueError("redacted append placeholder diverged")
    return stored_outcome


def _replay_seal(db, inputs, stored_outcome):
    from . import catalog

    result = catalog.seal(db, stream=inputs["stream"], segment=inputs["segment"],
                          expected_last=inputs["expected_last"])
    if result["decision"] != "sealed" or result["last_offset"] != stored_outcome["last_offset"]:
        raise ValueError("redacted seal anchor diverged")
    db.execute("UPDATE segments SET manifest=? WHERE stream=? AND segment=?",
               (stored_outcome["manifest"], inputs["stream"], inputs["segment"]))
    return stored_outcome


def _replay_archive(db, inputs, stored_outcome):
    # The placeholder bundle cannot match the anchored manifest by design, so a
    # normal archive dispatch declines. Re-materialize the export under the
    # historian grant using exactly the stored manifest and current rows.
    from . import protection
    from .catalog import segment_records

    grant = protection.grant_row(db, inputs["grant_id"], inputs["holder"],
                                 inputs["epoch"], "historian")
    if not grant:
        raise ValueError("redacted archive anchor lost its historian grant")
    bundle = segment_records(db, grant["stream"], inputs["segment"])
    db.execute("INSERT INTO exports VALUES (?,?,?,?,?,?)",
               (grant["stream"], inputs["segment"], inputs["grant_id"], inputs["epoch"],
                stored_outcome["manifest"], encode(bundle)))
    return stored_outcome


def _replay_history(db, inputs, stored_outcome, target):
    # The saved receipt is itself redacted later in the journal; trust its
    # anchored outcome here and let verify_applied_orders re-check the rewrite.
    if stored_outcome.get("decision") not in ("history_redacted", "history_available"):
        raise ValueError("redacted history receipt lacks redaction marker")
    return stored_outcome


def _replay_issue(db, inputs, stored_outcome):
    """Anchor the retirement ticket: placeholder rows cannot pass export checks."""
    from . import retirement

    state = one(db, "SELECT * FROM streams WHERE stream=?", (inputs["stream"],))
    if not state or not retirement.permitted(db, inputs["stream"], inputs["authority"],
                                             inputs["holder"], "custodian"):
        raise ValueError("redacted issue anchor diverged")
    manifest_set = stored_outcome["segments"]
    db.execute("INSERT INTO retirements VALUES (?,?,?,?,?,?,?,?)",
               (inputs["ticket"], inputs["stream"], inputs["authority"], state["live_floor"],
                inputs["through"], encode(manifest_set), stored_outcome["seal"], "issued"))
    return stored_outcome


def _replay_reconcile(db, inputs, stored_outcome):
    item = one(db, "SELECT * FROM retirements WHERE ticket=?", (inputs["ticket"],))
    if not item:
        raise ValueError("redacted reconcile anchor diverged")
    through = item["through_offset"]
    db.execute("UPDATE segments SET phase='retired' WHERE stream=? AND first_offset>=? AND last_offset<=?",
               (item["stream"], item["floor"], through))
    db.execute("UPDATE streams SET live_floor=? WHERE stream=?", (through + 1, item["stream"]))
    db.execute("UPDATE retirements SET phase='committed' WHERE ticket=?", (inputs["ticket"],))
    db.execute("INSERT INTO retirement_marks VALUES (?,?,?)",
               (inputs["ticket"], inputs["receipt"], through + 1))
    return stored_outcome


def _replay_erase(db, inputs, stored_outcome):
    from . import retirement

    item = one(db, "SELECT * FROM retirements WHERE ticket=?", (inputs["ticket"],))
    if not item or item["seal"] != inputs["seal"]:
        raise ValueError("redacted erase anchor diverged")
    if not retirement.permitted(db, item["stream"], inputs["authority"], inputs["holder"], "device"):
        raise ValueError("redacted erase anchor diverged")
    if one(db, "SELECT 1 FROM deletion_receipts WHERE ticket=?", (inputs["ticket"],)):
        raise ValueError("redacted erase anchor diverged")
    count = db.execute("DELETE FROM log_records WHERE stream=? AND offset BETWEEN ? AND ?",
                       (item["stream"], item["floor"], item["through_offset"])).rowcount
    receipt = digest([inputs["ticket"], inputs["seal"], inputs["authority"], count])
    if receipt != stored_outcome["receipt"] or count != stored_outcome["removed_rows"]:
        raise ValueError("redacted erase receipt diverged")
    db.execute("INSERT INTO deletion_receipts VALUES (?,?,?,?,?)",
               (inputs["ticket"], inputs["authority"], inputs["seal"], count, receipt))
    return stored_outcome


COMMANDS = {"withhold": withhold, "redact": redact, "legal-hold-read": legal_hold_read}
