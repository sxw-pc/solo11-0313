"""Log writers, immutable segment manifests, and retirement floor."""
from .state import digest, one, rows
from .validation import integer, text

SCHEMA = """
CREATE TABLE IF NOT EXISTS streams (
    stream TEXT PRIMARY KEY, next_offset INTEGER NOT NULL, live_floor INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS segments (
    stream TEXT REFERENCES streams, segment TEXT, first_offset INTEGER NOT NULL,
    last_offset INTEGER NOT NULL, phase TEXT NOT NULL, manifest TEXT,
    PRIMARY KEY(stream, segment), UNIQUE(stream, first_offset)
);
CREATE TABLE IF NOT EXISTS log_records (
    stream TEXT, offset INTEGER, segment TEXT NOT NULL, key TEXT NOT NULL, value TEXT,
    PRIMARY KEY(stream, offset), FOREIGN KEY(stream, segment) REFERENCES segments
);
CREATE INDEX IF NOT EXISTS key_history ON log_records(stream, key, offset);
"""


def stream_state(db, stream):
    return one(db, "SELECT * FROM streams WHERE stream=?", (stream,))


def segment_state(db, stream, segment):
    return one(db, "SELECT * FROM segments WHERE stream=? AND segment=?", (stream, segment))


def append(db, stream, segment, expected_offset, key, value):
    """Append a value or tombstone at a fenced next offset."""
    text(stream)
    text(segment)
    text(key, "key")
    integer(expected_offset, "expected_offset")
    if value is not None and not isinstance(value, str):
        raise ValueError("value must be a string or null")
    current = stream_state(db, stream)
    next_offset = current["next_offset"] if current else 0
    if next_offset != expected_offset:
        return {"decision": "offset_fenced", "next_offset": next_offset}
    target = segment_state(db, stream, segment)
    if target and target["phase"] != "open":
        return {"decision": "segment_immutable", "segment": segment}
    opened = one(db, "SELECT segment FROM segments WHERE stream=? AND phase='open'", (stream,))
    if opened and opened["segment"] != segment:
        return {"decision": "prior_segment_open", **opened}
    if not current:
        db.execute("INSERT INTO streams VALUES (?,0,0)", (stream,))
    if not target:
        db.execute("INSERT INTO segments VALUES (?,?,?,?,'open',NULL)",
                   (stream, segment, next_offset, next_offset))
    db.execute("INSERT INTO log_records VALUES (?,?,?,?,?)", (stream, next_offset, segment, key, value))
    db.execute("UPDATE segments SET last_offset=? WHERE stream=? AND segment=?", (next_offset, stream, segment))
    db.execute("UPDATE streams SET next_offset=? WHERE stream=?", (next_offset + 1, stream))
    return {"decision": "tombstone_appended" if value is None else "value_appended", "offset": next_offset}


def segment_records(db, stream, segment):
    return rows(db, "SELECT offset,key,value FROM log_records WHERE stream=? AND segment=? ORDER BY offset",
                (stream, segment))


def seal(db, stream, segment, expected_last):
    """Seal the observed segment range and return its immutable manifest."""
    text(stream)
    text(segment)
    integer(expected_last, "expected_last")
    target = segment_state(db, stream, segment)
    if not target or target["last_offset"] != expected_last:
        return {"decision": "seal_range_changed", "actual": target["last_offset"] if target else None}
    if target["manifest"] is not None:
        return {"decision": "already_sealed", "manifest": target["manifest"]}
    manifest = digest([stream, segment, segment_records(db, stream, segment)])
    db.execute("UPDATE segments SET phase='sealed',manifest=? WHERE stream=? AND segment=?",
               (manifest, stream, segment))
    return {"decision": "sealed", "manifest": manifest, "last_offset": expected_last}


def live_keys_lost(db, stream, through):
    return [row["key"] for row in rows(db, """
        SELECT item.key FROM log_records item
        JOIN (SELECT key, MAX(offset) AS offset FROM log_records WHERE stream=? GROUP BY key) latest
          ON latest.key=item.key AND latest.offset=item.offset
        WHERE item.stream=? AND item.offset<=? AND item.value IS NOT NULL ORDER BY item.key
    """, (stream, stream, through))]


def key_state(db, stream, key):
    """Report the operational value after applying the current log prefix."""
    text(stream)
    text(key)
    row = one(db, "SELECT offset,value FROM log_records WHERE stream=? AND key=? ORDER BY offset DESC LIMIT 1",
              (stream, key))
    if not row or row["value"] is None:
        return {"decision": "key_absent", "tombstone_offset": row["offset"] if row else None}
    return {"decision": "key_present", **row}


COMMANDS = {"append": append, "seal": seal, "key-state": key_state}
