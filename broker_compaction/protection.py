"""Independent operational horizons, archives, and replica acknowledgments."""
import json

from .catalog import segment_records, segment_state, stream_state
from .state import digest, encode, one, rows
from .validation import choice, integer, text

SCHEMA = """
CREATE TABLE IF NOT EXISTS grants (
    grant_id TEXT PRIMARY KEY, stream TEXT NOT NULL REFERENCES streams,
    holder TEXT NOT NULL, role TEXT NOT NULL, epoch INTEGER NOT NULL, active INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS horizons (
    grant_id TEXT PRIMARY KEY REFERENCES grants, next_offset INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS replica_proofs (
    grant_id TEXT REFERENCES grants, epoch INTEGER, segment TEXT, manifest TEXT NOT NULL,
    PRIMARY KEY(grant_id, epoch, segment)
);
CREATE TABLE IF NOT EXISTS exports (
    stream TEXT, segment TEXT, grant_id TEXT REFERENCES grants, epoch INTEGER NOT NULL,
    manifest TEXT NOT NULL, bundle TEXT NOT NULL, PRIMARY KEY(stream, segment),
    FOREIGN KEY(stream, segment) REFERENCES segments
);
CREATE TABLE IF NOT EXISTS delegations (
    delegation TEXT PRIMARY KEY, transfer TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants, holder TEXT NOT NULL, epoch INTEGER NOT NULL,
    stream TEXT NOT NULL, segment TEXT NOT NULL, manifest TEXT NOT NULL, active INTEGER NOT NULL
);
"""


def grant_row(db, grant_id, holder, epoch, role):
    text(grant_id)
    text(holder)
    integer(epoch, "epoch", 1)
    row = one(db, "SELECT * FROM grants WHERE grant_id=?", (grant_id,))
    if row and row["active"] and (row["holder"], row["epoch"], row["role"]) == (holder, epoch, role):
        return row
    return None


def fenced_through(db, stream):
    row = one(db, "SELECT MAX(through_offset) AS cutoff FROM retirements WHERE stream=? AND phase='issued'",
              (stream,))
    return row["cutoff"]


def grant(db, stream, grant_id, holder, role, start=0):
    """Admit an operational reader, follower replica, or historical exporter."""
    text(stream)
    text(grant_id)
    text(holder)
    choice(role, ("reader", "replica", "historian"), "role")
    integer(start, "start")
    current = stream_state(db, stream)
    if not current:
        return {"decision": "unknown_stream"}
    existing = one(db, "SELECT * FROM grants WHERE grant_id=?", (grant_id,))
    if existing and (existing["stream"] != stream or existing["role"] != role or existing["active"]):
        return {"decision": "grant_id_bound"}
    fence = fenced_through(db, stream)
    floor = max(current["live_floor"], fence + 1 if fence is not None else 0)
    if role == "reader" and not floor <= start <= current["next_offset"]:
        return {"decision": "reader_start_unavailable", "minimum": floor, "maximum": current["next_offset"]}
    if role == "replica" and (fence is not None or current["live_floor"]):
        return {"decision": "replica_needs_bootstrap", "minimum": floor}
    epoch = existing["epoch"] + 1 if existing else 1
    db.execute("INSERT INTO grants VALUES (?,?,?,?,?,1) ON CONFLICT(grant_id) DO UPDATE "
               "SET holder=excluded.holder,epoch=excluded.epoch,active=1", (grant_id, stream, holder, role, epoch))
    if role == "reader":
        db.execute("INSERT OR REPLACE INTO horizons VALUES (?,?)", (grant_id, start))
    return {"decision": f"{role}_granted", "epoch": epoch}


def revoke(db, grant_id, holder, epoch, role):
    """Release a current grant without transferring its proofs to a new holder."""
    row = grant_row(db, grant_id, holder, epoch, role)
    if not row:
        return {"decision": "grant_fenced"}
    db.execute("UPDATE grants SET active=0 WHERE grant_id=?", (grant_id,))
    return {"decision": "grant_revoked", "role": role}


def delegate(db, grant_id, holder, epoch, segment, manifest, transfer, delegation):
    """Grant one vault transfer a durable, single-segment history read delegation."""
    text(segment)
    text(manifest)
    text(transfer, "transfer")
    text(delegation, "delegation")
    row = grant_row(db, grant_id, holder, epoch, "historian")
    if not row:
        return {"decision": "historian_fenced"}
    stream = row["stream"]
    target = segment_state(db, stream, segment)
    if not target or target["phase"] != "sealed" or target["manifest"] != manifest:
        return {"decision": "delegation_manifest_mismatch"}
    saved = one(db, "SELECT * FROM delegations WHERE delegation=?", (delegation,))
    if saved:
        bound = (saved["transfer"], saved["grant_id"], saved["holder"], saved["epoch"],
                 saved["stream"], saved["segment"], saved["manifest"])
        if bound != (transfer, grant_id, holder, epoch, stream, segment, manifest):
            return {"decision": "delegation_bound"}
        return {"decision": "delegation_granted", "delegation": delegation}
    db.execute("INSERT INTO delegations VALUES (?,?,?,?,?,?,?,?,1)",
               (delegation, transfer, grant_id, holder, epoch, stream, segment, manifest))
    return {"decision": "delegation_granted", "delegation": delegation}


def advance(db, grant_id, holder, epoch, next_offset):
    """Advance the protected reader's next needed offset."""
    integer(next_offset, "next_offset")
    row = grant_row(db, grant_id, holder, epoch, "reader")
    if not row:
        return {"decision": "reader_fenced"}
    current = one(db, "SELECT next_offset FROM horizons WHERE grant_id=?", (grant_id,))["next_offset"]
    tail = stream_state(db, row["stream"])["next_offset"]
    if not current <= next_offset <= tail:
        return {"decision": "horizon_out_of_range", "minimum": current, "maximum": tail}
    db.execute("UPDATE horizons SET next_offset=? WHERE grant_id=?", (next_offset, grant_id))
    return {"decision": "horizon_advanced", "next_offset": next_offset}


def acknowledge(db, grant_id, holder, epoch, segment, manifest):
    """Record an active replica's exact manifest acknowledgment."""
    text(segment)
    text(manifest)
    row = grant_row(db, grant_id, holder, epoch, "replica")
    if not row:
        return {"decision": "replica_fenced"}
    target = segment_state(db, row["stream"], segment)
    if not target or target["phase"] != "sealed" or target["manifest"] != manifest:
        return {"decision": "replica_manifest_mismatch"}
    db.execute("INSERT OR IGNORE INTO replica_proofs VALUES (?,?,?,?)", (grant_id, epoch, segment, manifest))
    return {"decision": "replica_acknowledged", "segment": segment}


def archive(db, grant_id, holder, epoch, segment, manifest):
    """Preserve exact historical rows under a separate export grant."""
    text(segment)
    text(manifest)
    row = grant_row(db, grant_id, holder, epoch, "historian")
    if not row:
        return {"decision": "historian_fenced"}
    stream = row["stream"]
    target = segment_state(db, stream, segment)
    if not target or target["manifest"] != manifest:
        return {"decision": "archive_manifest_mismatch"}
    saved = one(db, "SELECT manifest FROM exports WHERE stream=? AND segment=?", (stream, segment))
    if saved:
        return {"decision": "archive_already_preserved", **saved}
    bundle = segment_records(db, stream, segment)
    if target["phase"] != "sealed" or digest([stream, segment, bundle]) != manifest:
        return {"decision": "archive_source_unavailable"}
    db.execute("INSERT INTO exports VALUES (?,?,?,?,?,?)", (stream, segment, grant_id, epoch, manifest, encode(bundle)))
    return {"decision": "archive_preserved", "records": len(bundle), "manifest": manifest}


def history(db, grant_id, holder, epoch, segment):
    """Read historical evidence from a verified export, even after retirement."""
    text(segment)
    grant = grant_row(db, grant_id, holder, epoch, "historian")
    if not grant:
        return {"decision": "historian_fenced"}
    stream = grant["stream"]
    saved = one(db, "SELECT * FROM exports WHERE stream=? AND segment=?", (stream, segment))
    if not saved:
        return {"decision": "archive_unavailable"}
    records = json.loads(saved["bundle"])
    current = segment_state(db, stream, segment)
    if current["manifest"] != saved["manifest"] or digest([stream, segment, records]) != saved["manifest"]:
        return {"decision": "archive_inconsistent"}
    return {"decision": "history_available", "manifest": saved["manifest"], "records": records}


def delegation_for(db, transfer, grant_id, holder, epoch, segment):
    return one(db, """SELECT * FROM delegations
        WHERE transfer=? AND grant_id=? AND holder=? AND epoch=? AND segment=? AND active=1""",
               (transfer, grant_id, holder, epoch, segment))


def history_slice(db, grant_id, holder, epoch, segment, start, limit, transfer=None):
    """Read one bounded slice of a sealed segment under live or delegated authority."""
    text(segment)
    integer(start, "start")
    integer(limit, "limit", 1)
    if limit > 100:
        raise ValueError("limit must not exceed 100")
    grant = grant_row(db, grant_id, holder, epoch, "historian")
    delegated = None
    if grant:
        stream = grant["stream"]
    else:
        if transfer is None:
            return {"decision": "historian_fenced"}
        text(transfer, "transfer")
        delegated = delegation_for(db, transfer, grant_id, holder, epoch, segment)
        if not delegated:
            return {"decision": "historian_fenced"}
        stream = delegated["stream"]
    target = segment_state(db, stream, segment)
    if not target or target["manifest"] is None:
        return {"decision": "segment_not_sealed"}
    if delegated and delegated["manifest"] != target["manifest"]:
        return {"decision": "delegation_manifest_mismatch"}
    first, last = target["first_offset"], target["last_offset"]
    if not first <= start <= last + 1:
        return {"decision": "slice_range_unavailable", "minimum": first, "maximum": last + 1}
    records = rows(db, """SELECT offset,key,value FROM log_records
        WHERE stream=? AND segment=? AND offset>=? ORDER BY offset LIMIT ?""",
                   (stream, segment, start, limit))
    if len(records) != min(limit, last + 1 - start) or any(
            record["offset"] != start + index for index, record in enumerate(records)):
        return {"decision": "slice_inconsistent", "start": start}
    return {"decision": "history_slice_available", "stream": stream, "segment": segment,
            "manifest": target["manifest"], "first_offset": first, "last_offset": last,
            "records": records, "next_offset": start + len(records)}


def blocking_readers(db, stream, through):
    return rows(db, """SELECT grants.grant_id, horizons.next_offset FROM grants JOIN horizons USING(grant_id)
        WHERE grants.stream=? AND grants.role='reader' AND active=1 AND next_offset<=? ORDER BY grants.grant_id
    """, (stream, through))


def unacknowledged(db, stream, segments):
    replicas = rows(db, "SELECT grant_id,epoch FROM grants WHERE stream=? AND role='replica' AND active=1 ORDER BY grant_id",
                    (stream,))
    return [{"grant_id": replica["grant_id"], "segment": segment["segment"]}
            for replica in replicas for segment in segments
            if not one(db, "SELECT 1 FROM replica_proofs WHERE grant_id=? AND epoch=? AND segment=? AND manifest=?",
                       (replica["grant_id"], replica["epoch"], segment["segment"], segment["manifest"]))]


def read_live(db, grant_id, holder, epoch, start, limit=50):
    """Read an authorized operational slice without advancing its protection."""
    integer(start, "start")
    integer(limit, "limit", 1)
    if limit > 1000:
        raise ValueError("limit must not exceed 1000")
    grant = grant_row(db, grant_id, holder, epoch, "reader")
    if not grant:
        return {"decision": "reader_fenced"}
    stream = grant["stream"]
    state = stream_state(db, stream)
    horizon = one(db, "SELECT next_offset FROM horizons WHERE grant_id=?", (grant_id,))["next_offset"]
    fence = fenced_through(db, stream)
    floor = max(state["live_floor"], horizon, fence + 1 if fence is not None else 0)
    if not floor <= start <= state["next_offset"]:
        return {"decision": "live_range_unavailable", "minimum": floor, "maximum": state["next_offset"]}
    records = rows(db, "SELECT offset,key,value FROM log_records WHERE stream=? AND offset>=? ORDER BY offset LIMIT ?",
                   (stream, start, limit))
    if any(record["offset"] != start + index for index, record in enumerate(records)) or (
            len(records) != min(limit, state["next_offset"] - start)):
        return {"decision": "live_range_inconsistent", "start": start}
    return {"decision": "live_slice_available", "records": records, "next_offset": start + len(records)}


def reconstruct(db, grant_id, holder, epoch):
    """Fold the whole effective live prefix for a reader authorized to start there."""
    grant = grant_row(db, grant_id, holder, epoch, "reader")
    if not grant:
        return {"decision": "reader_fenced"}
    stream = grant["stream"]
    current = stream_state(db, stream)
    pending = fenced_through(db, stream)
    start = max(current["live_floor"], pending + 1 if pending is not None else 0)
    horizon = one(db, "SELECT next_offset FROM horizons WHERE grant_id=?", (grant_id,))["next_offset"]
    if horizon > start:
        return {"decision": "reconstruction_prefix_unprotected", "floor": start, "horizon": horizon}
    source = rows(db, "SELECT offset,key,value FROM log_records WHERE stream=? AND offset>=? ORDER BY offset",
                  (stream, start))
    if len(source) != current["next_offset"] - start or any(row["offset"] != start + index
                                                            for index, row in enumerate(source)):
        return {"decision": "live_range_inconsistent", "start": start}
    keys = {}
    for row in source:
        if row["value"] is None:
            keys.pop(row["key"], None)
        else:
            keys[row["key"]] = row["value"]
    return {"decision": "live_keys_reconstructed", "floor": start, "next_offset": current["next_offset"], "keys": keys}


def verified_archive(db, stream, segment, manifest):
    archive = one(db, "SELECT manifest,bundle FROM exports WHERE stream=? AND segment=?", (stream, segment))
    if not archive or archive["manifest"] != manifest:
        return False
    try:
        return digest([stream, segment, json.loads(archive["bundle"])]) == manifest
    except ValueError:
        return False


COMMANDS = {"grant": grant, "revoke": revoke, "delegate": delegate, "advance": advance,
            "acknowledge": acknowledge, "archive": archive, "history": history,
            "read-live": read_live, "reconstruct": reconstruct}
