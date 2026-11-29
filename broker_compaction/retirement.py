"""Prefix authorization, physical deletion receipts, and reconciliation."""
import json

from .catalog import live_keys_lost, segment_records, stream_state
from .protection import blocking_readers, unacknowledged, verified_archive
from .state import digest, encode, one, rows
from .validation import integer, text

SCHEMA = """
CREATE TABLE IF NOT EXISTS retirements (
    ticket TEXT PRIMARY KEY, stream TEXT NOT NULL REFERENCES streams, operator TEXT NOT NULL,
    floor INTEGER NOT NULL, through_offset INTEGER NOT NULL, manifest_set TEXT NOT NULL,
    seal TEXT NOT NULL, phase TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS one_inflight_retirement ON retirements(stream) WHERE phase='issued';
CREATE TABLE IF NOT EXISTS deletion_receipts (
    ticket TEXT PRIMARY KEY REFERENCES retirements, device TEXT NOT NULL,
    request_seal TEXT NOT NULL, removed_rows INTEGER NOT NULL, receipt TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS retirement_marks (
    ticket TEXT PRIMARY KEY REFERENCES retirements, receipt TEXT NOT NULL, new_floor INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS operators (
    stream TEXT REFERENCES streams, authority TEXT, holder TEXT NOT NULL, role TEXT NOT NULL,
    PRIMARY KEY(stream, authority)
);
"""


def appoint(db, stream, authority, holder, role):
    """Install a scoped custodian or erasure device in the local trust roster."""
    text(stream)
    text(authority)
    text(holder)
    if role not in ("custodian", "device", "compliance"):
        raise ValueError("role must be custodian, device or compliance")
    if not stream_state(db, stream):
        return {"decision": "unknown_stream"}
    existing = one(db, "SELECT * FROM operators WHERE stream=? AND authority=?", (stream, authority))
    if existing:
        return {"decision": "authority_already_bound"}
    db.execute("INSERT INTO operators VALUES (?,?,?,?)", (stream, authority, holder, role))
    return {"decision": f"{role}_appointed"}


def permitted(db, stream, authority, holder, role):
    return one(db, "SELECT 1 FROM operators WHERE stream=? AND authority=? AND holder=? AND role=?",
               (stream, text(authority), text(holder), role)) is not None


def assess(db, stream, state, through):
    prefix = rows(db, """SELECT * FROM segments WHERE stream=? AND first_offset>=? AND last_offset<=?
        ORDER BY first_offset""", (stream, state["live_floor"], through))
    if not prefix or prefix[-1]["last_offset"] != through or any(x["phase"] != "sealed" for x in prefix):
        return {"decision": "prefix_not_sealed"}, []
    boundary = state["live_floor"]
    for segment in prefix:
        if boundary != segment["first_offset"]:
            return {"decision": "prefix_has_gap", "offset": boundary}, []
        boundary = segment["last_offset"] + 1
    lost = live_keys_lost(db, stream, through)
    readers = blocking_readers(db, stream, through)
    replicas = unacknowledged(db, stream, prefix)
    exports = [x["segment"] for x in prefix
               if not verified_archive(db, stream, x["segment"], x["manifest"])]
    blockers = {"live_keys": lost, "readers": readers, "replicas": replicas, "missing_exports": exports}
    return {"decision": "retirement_blocked" if any(blockers.values()) else "retirement_eligible", **blockers}, prefix


def inspect(db, stream, through):
    """Evaluate the current obligations for a whole sealed prefix."""
    text(stream)
    integer(through, "through")
    state = stream_state(db, stream)
    if not state:
        return {"decision": "unknown_stream"}
    return assess(db, stream, state, through)[0]


def issue(db, stream, ticket, through, authority, holder):
    """Fence an eligible prefix against admission and issue an erasure seal."""
    text(stream)
    text(ticket)
    integer(through, "through")
    if not permitted(db, stream, authority, holder, "custodian"):
        return {"decision": "custodian_fenced"}
    if one(db, "SELECT 1 FROM retirements WHERE ticket=?", (ticket,)):
        return {"decision": "ticket_bound"}
    if one(db, "SELECT 1 FROM retirements WHERE stream=? AND phase='issued'", (stream,)):
        return {"decision": "retirement_in_flight"}
    stream_info = stream_state(db, stream)
    result, prefix = assess(db, stream, stream_info, through)
    if result["decision"] != "retirement_eligible":
        return result
    manifest_set = [{k: segment[k] for k in ("segment", "manifest", "first_offset", "last_offset")}
                    for segment in prefix]
    seal = digest([stream, ticket, authority, stream_info["live_floor"], through, manifest_set])
    db.execute("INSERT INTO retirements VALUES (?,?,?,?,?,?,?,'issued')",
               (ticket, stream, authority, stream_info["live_floor"], through, encode(manifest_set), seal))
    return {"decision": "deletion_issued", "seal": seal, "segments": manifest_set}


def erase(db, ticket, seal, authority, holder):
    """Apply an exact issued deletion and durably write the device receipt."""
    text(ticket)
    text(seal)
    item = one(db, "SELECT * FROM retirements WHERE ticket=?", (ticket,))
    if not item or item["seal"] != seal:
        return {"decision": "erasure_seal_mismatch"}
    if not permitted(db, item["stream"], authority, holder, "device"):
        return {"decision": "device_fenced"}
    saved = one(db, "SELECT * FROM deletion_receipts WHERE ticket=?", (ticket,))
    if saved:
        if saved["device"] != authority:
            return {"decision": "receipt_device_bound"}
        return {"decision": "erasure_already_applied", "receipt": saved["receipt"], "removed_rows": saved["removed_rows"]}
    if item["phase"] != "issued":
        return {"decision": "erasure_not_issued"}
    stream = item["stream"]
    expected = json.loads(item["manifest_set"])
    for segment in expected:
        name = segment["segment"]
        if digest([stream, name, segment_records(db, stream, name)]) != segment["manifest"]:
            return {"decision": "erasure_material_mismatch", "segment": name}
    count = db.execute("DELETE FROM log_records WHERE stream=? AND offset BETWEEN ? AND ?",
                       (stream, item["floor"], item["through_offset"])).rowcount
    receipt = digest([ticket, seal, authority, count])
    db.execute("INSERT INTO deletion_receipts VALUES (?,?,?,?,?)", (ticket, authority, seal, count, receipt))
    return {"decision": "erasure_applied", "receipt": receipt, "removed_rows": count}


def reconcile(db, ticket, receipt, authority, holder):
    """Advance the operational floor using the exact persisted device receipt."""
    text(ticket)
    text(receipt)
    item = one(db, "SELECT * FROM retirements WHERE ticket=?", (ticket,))
    if not item or item["operator"] != authority or not permitted(db, item["stream"], authority, holder, "custodian"):
        return {"decision": "custodian_fenced"}
    saved = one(db, "SELECT * FROM deletion_receipts WHERE ticket=?", (ticket,))
    if not saved:
        return {"decision": "deletion_receipt_pending"}
    if saved["receipt"] != receipt or saved["request_seal"] != item["seal"]:
        return {"decision": "deletion_receipt_mismatch"}
    if item["phase"] == "committed":
        return {"decision": "retirement_already_committed", "floor": item["through_offset"] + 1}
    stream = item["stream"]
    through = item["through_offset"]
    if stream_state(db, stream)["live_floor"] != item["floor"] or one(db, """
        SELECT 1 FROM log_records WHERE stream=? AND offset BETWEEN ? AND ?""", (stream, item["floor"], through)):
        return {"decision": "erasure_state_mismatch"}
    db.execute("UPDATE segments SET phase='retired' WHERE stream=? AND first_offset>=? AND last_offset<=?",
               (stream, item["floor"], through))
    db.execute("UPDATE streams SET live_floor=? WHERE stream=?", (through + 1, stream))
    db.execute("UPDATE retirements SET phase='committed' WHERE ticket=?", (ticket,))
    db.execute("INSERT INTO retirement_marks VALUES (?,?,?)", (ticket, receipt, through + 1))
    return {"decision": "retirement_committed", "floor": through + 1}


def recover(db, ticket, authority, holder):
    """Observe the durable erasure boundary after an interrupted operation."""
    text(ticket)
    item = one(db, "SELECT * FROM retirements WHERE ticket=?", (ticket,))
    if not item or item["operator"] != authority or not permitted(db, item["stream"], authority, holder, "custodian"):
        return {"decision": "custodian_fenced"}
    saved = one(db, "SELECT receipt FROM deletion_receipts WHERE ticket=?", (ticket,))
    if item["phase"] == "committed":
        return {"decision": "retirement_already_committed", "floor": item["through_offset"] + 1}
    if item["phase"] == "canceled":
        return {"decision": "retirement_already_canceled"}
    if saved:
        return {"decision": "receipt_recovered", **saved}
    return {"decision": "deletion_still_issued", "seal": item["seal"]}


def cancel(db, ticket, authority, holder):
    """Release an issued fence only while the physical records remain intact."""
    text(ticket)
    item = one(db, "SELECT * FROM retirements WHERE ticket=?", (ticket,))
    if not item or item["operator"] != authority or not permitted(db, item["stream"], authority, holder, "custodian"):
        return {"decision": "custodian_fenced"}
    if item["phase"] == "canceled":
        return {"decision": "retirement_already_canceled"}
    if one(db, "SELECT 1 FROM deletion_receipts WHERE ticket=?", (ticket,)):
        return {"decision": "erasure_irreversible"}
    for segment in json.loads(item["manifest_set"]):
        name = segment["segment"]
        if digest([item["stream"], name, segment_records(db, item["stream"], name)]) != segment["manifest"]:
            return {"decision": "erasure_state_mismatch"}
    db.execute("UPDATE retirements SET phase='canceled' WHERE ticket=?", (ticket,))
    return {"decision": "retirement_canceled"}


COMMANDS = {"appoint": appoint, "inspect-prefix": inspect, "issue": issue, "erase": erase,
            "reconcile": reconcile, "recover": recover, "cancel": cancel}
