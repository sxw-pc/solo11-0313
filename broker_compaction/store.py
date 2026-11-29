"""Transactional command recording and independent materialization checks."""
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from .domain import COMMANDS, SCHEMA
from .state import digest, encode, rows


class Invalid(ValueError):
    """An input could not be interpreted as a domain command."""


def connect(path, *, existing=False):
    if existing:
        uri = Path(path).resolve().as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True)
    else:
        connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize(connection):
    connection.executescript("""
    CREATE TABLE IF NOT EXISTS command_journal (
        sequence INTEGER PRIMARY KEY,
        request_id TEXT NOT NULL UNIQUE,
        operation TEXT NOT NULL,
        inputs TEXT NOT NULL,
        outcome TEXT NOT NULL,
        previous TEXT NOT NULL,
        checksum TEXT NOT NULL
    );
    """ + SCHEMA)


def contract(operation, inputs):
    if not isinstance(operation, str) or operation not in COMMANDS:
        raise Invalid(f"unknown operation: {operation!r}")
    if not isinstance(inputs, dict):
        raise Invalid("inputs must be a JSON object")
    handler = COMMANDS[operation]
    from inspect import signature

    try:
        signature(handler).bind(None, **inputs)
        encode(inputs)
    except (TypeError, ValueError) as error:
        raise Invalid(str(error)) from error
    return handler


def dispatch(connection, operation, inputs):
    handler = contract(operation, inputs)
    try:
        return handler(connection, **inputs)
    except (TypeError, ValueError) as error:
        raise Invalid(str(error)) from error


def submit(connection, request_id, operation, inputs):
    if not isinstance(request_id, str) or not request_id.strip():
        raise Invalid("a nonempty request ID is required")
    from . import redaction

    if operation in redaction.RESTRICTED_OPERATIONS:
        raise Invalid(f"operation {operation!r} is evidence-only and cannot be journaled")
    contract(operation, inputs)
    serialized = encode(inputs)
    with connection:
        connection.execute("BEGIN IMMEDIATE")
        saved = connection.execute(
            "SELECT * FROM command_journal WHERE request_id=?", (request_id,)
        ).fetchone()
        if saved:
            if saved["operation"] != operation:
                raise Invalid(f"request ID already bound to another command: {request_id}")
            replay = json.loads(saved["outcome"])
            if saved["inputs"] != serialized:
                if not redaction.resend_matches(connection, saved["sequence"], inputs):
                    raise Invalid(f"request ID already bound to another command: {request_id}")
                # A retired write is re-sent with its original payload: return the
                # stored confirmation without re-admitting anything below the floor.
                if saved["operation"] == "append":
                    return replay
            if operation == "history" and replay.get("decision") == "history_available":
                current = dispatch(connection, operation, inputs)
                if current["decision"] == "history_redacted":
                    return current
            return replay
        last = connection.execute(
            "SELECT sequence, checksum FROM command_journal ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        sequence = last["sequence"] + 1 if last else 1
        previous = last["checksum"] if last else "genesis"
        result = dispatch(connection, operation, inputs)
        outcome = encode(result)
        checksum = digest([sequence, request_id, operation, serialized, outcome, previous])
        connection.execute("INSERT INTO command_journal VALUES (?,?,?,?,?,?,?)",
                           (sequence, request_id, operation, serialized, outcome, previous, checksum))
        return result


EVIDENCE_ONLY_TABLES = frozenset({"legal_hold_material"})


def snapshot(connection):
    tables = connection.execute("""
        SELECT name FROM sqlite_schema
        WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name!='command_journal'
        ORDER BY name
    """)
    result = {}
    for (name,) in tables:
        if name in EVIDENCE_ONLY_TABLES:
            continue
        quoted = '"' + name.replace('"', '""') + '"'
        result[name] = sorted(rows(connection, f"SELECT * FROM {quoted}"), key=encode)
    return result


def compare_state(current, rebuilt):
    differences = []
    for table in sorted(current.keys() | rebuilt.keys()):
        actual = current.get(table)
        expected = rebuilt.get(table)
        if actual != expected:
            differences.append({"kind": "business_state_mismatch", "table": table,
                                "persisted": len(actual) if actual is not None else None,
                                "rebuilt": len(expected) if expected is not None else None,
                                "persisted_digest": digest(actual), "rebuilt_digest": digest(expected)})
    return differences


def audit(source):
    """Compare both decisions and the complete business state under one read view.

    Authorized redactions break per-row checksums in an evidence-backed way.
    Those breaks are classified as proven invisibility rather than tampering;
    the masked fields are re-verified separately, and any break outside an
    applied redaction order remains a real mismatch.
    """
    from . import redaction

    differences = []
    count = 0
    redaction_differences = []
    redaction_report = []
    try:
        with closing(connect(source, existing=True)) as live, closing(connect(":memory:")) as rebuilt:
            live.execute("BEGIN")
            initialize(rebuilt)
            coverage = redaction.load_coverage(live)
            target_by_sequence = {target["sequence"]: target for target in coverage["targets"]}
            previous = "genesis"
            entries = live.execute("SELECT * FROM command_journal ORDER BY sequence")
            for entry in entries:
                count += 1
                fields = [entry[name] for name in ("sequence", "request_id", "operation", "inputs",
                                                   "outcome", "previous")]
                checksum_valid = digest(fields) == entry["checksum"]
                target = target_by_sequence.get(entry["sequence"])
                if entry["sequence"] != count or entry["previous"] != previous or (
                        not checksum_valid and target is None):
                    differences.append({"kind": "journal_mismatch", "sequence": entry["sequence"]})
                if not checksum_valid and target is not None:
                    if digest(entry["inputs"]) != target["redacted_digest"] \
                            and digest(entry["outcome"]) != target["redacted_digest"]:
                        differences.append({"kind": "redaction_state_mismatch",
                                            "sequence": entry["sequence"],
                                            "order_id": target["order_id"]})
                previous = entry["checksum"]
                try:
                    with rebuilt:
                        decision = redaction.replay_entry(
                            rebuilt, entry, coverage,
                            lambda db, op, payload: dispatch(db, op, payload))
                    if target is None and encode(decision) != entry["outcome"]:
                        differences.append({"kind": "decision_mismatch", "sequence": entry["sequence"],
                                            "request_id": entry["request_id"], "rebuilt": decision})
                    if target is not None and encode(decision) != entry["outcome"]:
                        differences.append({"kind": "redaction_replay_mismatch",
                                            "sequence": entry["sequence"],
                                            "order_id": target["order_id"]})
                except (ValueError, sqlite3.Error) as error:
                    differences.append({"kind": "replay_mismatch", "sequence": entry["sequence"],
                                        "detail": str(error)})
            state = snapshot(live)
            differences.extend(compare_state(state, snapshot(rebuilt)))
            redaction_differences, redaction_report = redaction.verify_applied_orders(live)
            differences.extend(redaction_differences)
            if not count:
                differences.append({"kind": "no_recorded_inputs"})
    except (sqlite3.Error, OSError) as error:
        differences.append({"kind": "database_mismatch", "detail": str(error)})
    return {"verified": not differences, "commands": count, "differences": differences,
            "redactions": redaction_report}
