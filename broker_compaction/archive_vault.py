"""A local immutable archive vault with a separate restore receipt ledger."""
from contextlib import closing
from hashlib import sha256
import json
import os
import sqlite3
from pathlib import Path
import tempfile

from .catalog import segment_state
from .protection import grant_row, history, history_slice
from .state import digest, encode, one, rows
from .store import connect
from .validation import integer, text


VAULT_SCHEMA = """
CREATE TABLE IF NOT EXISTS packages (
    package TEXT PRIMARY KEY,
    stream TEXT NOT NULL,
    segment TEXT NOT NULL,
    manifest TEXT NOT NULL,
    publisher TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS restore_tickets (
    ticket TEXT PRIMARY KEY,
    package TEXT NOT NULL REFERENCES packages,
    holder TEXT NOT NULL,
    client TEXT NOT NULL,
    receipt TEXT
);
CREATE TABLE IF NOT EXISTS transfers (
    transfer TEXT PRIMARY KEY,
    package TEXT NOT NULL,
    stream TEXT NOT NULL,
    segment TEXT NOT NULL,
    manifest TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    holder TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    first_offset INTEGER NOT NULL,
    last_offset INTEGER NOT NULL,
    staged INTEGER NOT NULL,
    staged_bytes INTEGER NOT NULL,
    next_offset INTEGER NOT NULL,
    checkpoint TEXT NOT NULL,
    phase TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS one_open_transfer ON transfers(package) WHERE phase='open';
"""

VAULT_TABLES = {"packages", "restore_tickets", "transfers"}

CLIENT_SCHEMA = """
CREATE TABLE IF NOT EXISTS client_identity (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    name TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS imports (
    ticket TEXT PRIMARY KEY,
    package TEXT NOT NULL,
    holder TEXT NOT NULL,
    receipt TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS restored_rows (
    ticket TEXT NOT NULL REFERENCES imports,
    offset INTEGER NOT NULL,
    key TEXT NOT NULL,
    value TEXT,
    PRIMARY KEY(ticket, offset)
);
"""


class VaultError(ValueError):
    """The requested archive or restore operation cannot be verified."""


def check_database(database, permitted_tables):
    existing = {entry[0] for entry in database.execute(
        "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'"
    )}
    if existing - permitted_tables:
        raise VaultError("the selected database serves another application")
    return existing


def open_vault(root):
    root.mkdir(parents=True, exist_ok=True)
    database = connect(root / "vault.sqlite")
    try:
        check_database(database, VAULT_TABLES)
        database.executescript(VAULT_SCHEMA)
    except (VaultError, sqlite3.Error):
        database.close()
        raise
    return database


def read_verified(path, package):
    try:
        bundle = json.loads(path.read_bytes())
    except (FileNotFoundError, UnicodeError, ValueError) as error:
        raise VaultError("vault bundle cannot be read") from error
    if not isinstance(bundle, list):
        raise VaultError("vault bundle must contain a record list")
    if digest([package["stream"], package["segment"], bundle]) != package["manifest"]:
        raise VaultError("vault bundle does not match its native segment manifest")
    return bundle


def install(path, bundle):
    payload = encode(bundle).encode("utf-8")
    if path.exists():
        if path.read_bytes() != payload:
            raise VaultError("an existing archive file has different bytes")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as staged:
        name = Path(staged.name)
        try:
            staged.write(payload)
            staged.flush()
            os.fsync(staged.fileno())
            staged.close()
            os.replace(name, path)
        finally:
            name.unlink(missing_ok=True)


def file_for(root, package_id):
    return root / "objects" / f"{package_id}.json"


def staging_for(root, package_id):
    return root / "staging" / f"{package_id}.part"


def transfer_header(stream, segment):
    return b"[" + encode(stream).encode("utf-8") + b"," + encode(segment).encode("utf-8") + b","


def update_from_file(hasher, path):
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher


def digest_file(path):
    return update_from_file(sha256(), path).hexdigest()


def verify_staging(root, entry):
    """Bind the staging file to its persisted checkpoint, discarding any torn tail."""
    path = staging_for(root, entry["package"])
    if not path.is_file():
        raise VaultError("the transfer staging file is missing")
    if path.stat().st_size < entry["staged_bytes"]:
        raise VaultError("the transfer staging file is shorter than its checkpoint")
    os.truncate(path, entry["staged_bytes"])
    hasher = update_from_file(sha256(transfer_header(entry["stream"], entry["segment"])), path)
    if hasher.hexdigest() != entry["checkpoint"]:
        raise VaultError("the staging file does not match its transfer checkpoint")
    return hasher, path


def transfer_state(entry, decision):
    return {"decision": decision, "transfer": entry["transfer"], "package": entry["package"],
            "stream": entry["stream"], "segment": entry["segment"], "manifest": entry["manifest"],
            "staged": entry["staged"], "next_offset": entry["next_offset"],
            "checkpoint": entry["checkpoint"]}


def begin(broker, root, grant_id, holder, epoch, segment):
    """Open a staged transfer for one sealed segment under a live historian grant."""
    text(segment)
    integer(epoch, "epoch", 1)
    with closing(connect(broker, existing=True)) as source, closing(open_vault(root)) as vault, vault:
        source.execute("BEGIN")
        grant = grant_row(source, grant_id, holder, epoch, "historian")
        if not grant:
            raise VaultError("the archive publisher needs a current historian grant")
        stream = grant["stream"]
        target = segment_state(source, stream, segment)
        if not target or target["manifest"] is None:
            raise VaultError("the native segment is not sealed")
        manifest = target["manifest"]
        package = digest([stream, segment, manifest])
        transfer = digest(["vault-transfer", stream, segment, manifest, grant_id, holder, epoch])
        vault.execute("BEGIN IMMEDIATE")
        current = one(vault, "SELECT * FROM transfers WHERE transfer=?", (transfer,))
        if current and current["phase"] == "open":
            return transfer_state(current, "transfer_started")
        if current:
            raise VaultError(f"the transfer is already {current['phase']}")
        prior = one(vault, "SELECT * FROM transfers WHERE package=? AND phase='open'", (package,))
        path = staging_for(root, package)
        if prior:
            authorized = grant_row(source, prior["grant_id"], prior["holder"], prior["epoch"],
                                   "historian") or one(
                source, "SELECT 1 FROM delegations WHERE transfer=? AND active=1", (prior["transfer"],))
            if authorized:
                raise VaultError("the earlier transfer for this segment is still authorized")
            verify_staging(root, prior)
            vault.execute("UPDATE transfers SET phase='superseded' WHERE transfer=?", (prior["transfer"],))
            entry = {**prior, "transfer": transfer, "grant_id": grant_id, "holder": holder, "epoch": epoch}
            decision = "transfer_adopted"
        else:
            if path.exists():
                path.unlink()  # an orphaned staging file has no fetch provenance
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("wb") as staged:
                staged.write(b"[")
                staged.flush()
                os.fsync(staged.fileno())
            entry = {"transfer": transfer, "package": package, "stream": stream, "segment": segment,
                     "manifest": manifest, "grant_id": grant_id, "holder": holder, "epoch": epoch,
                     "first_offset": target["first_offset"], "last_offset": target["last_offset"],
                     "staged": 0, "staged_bytes": 1, "next_offset": target["first_offset"],
                     "checkpoint": sha256(transfer_header(stream, segment) + b"[").hexdigest()}
            decision = "transfer_started"
        vault.execute("INSERT INTO transfers VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (transfer, package, stream, segment, manifest, grant_id, holder, epoch,
                       target["first_offset"], target["last_offset"], entry["staged"],
                       entry["staged_bytes"], entry["next_offset"], entry["checkpoint"], "open"))
        return transfer_state(entry, decision)


def step(broker, root, transfer, limit=2):
    """Read one bounded native slice and append it to the transfer's staging file."""
    text(transfer, "transfer")
    integer(limit, "limit", 1)
    with closing(open_vault(root)) as vault, vault:
        vault.execute("BEGIN IMMEDIATE")
        entry = one(vault, "SELECT * FROM transfers WHERE transfer=?", (transfer,))
        if not entry or entry["phase"] != "open":
            raise VaultError("the transfer is not open")
        if entry["next_offset"] > entry["last_offset"]:
            return {"decision": "transfer_drained", "transfer": transfer, "staged": entry["staged"]}
        hasher, path = verify_staging(root, entry)
        with closing(connect(broker, existing=True)) as source:
            source.execute("BEGIN")
            result = history_slice(source, entry["grant_id"], entry["holder"], entry["epoch"],
                                   entry["segment"], entry["next_offset"], limit, transfer=transfer)
        if result["decision"] != "history_slice_available":
            raise VaultError(result["decision"])
        if result["manifest"] != entry["manifest"]:
            raise VaultError("the native segment manifest changed during the transfer")
        staged = entry["staged"]
        blobs = []
        for record in result["records"]:
            blob = (b"," if staged else b"") + encode(record).encode("utf-8")
            blobs.append(blob)
            hasher.update(blob)
            staged += 1
        with path.open("ab") as handle:
            for blob in blobs:
                handle.write(blob)
            handle.flush()
            os.fsync(handle.fileno())
        checkpoint = hasher.hexdigest()
        staged_bytes = entry["staged_bytes"] + sum(len(blob) for blob in blobs)
        vault.execute("UPDATE transfers SET staged=?,staged_bytes=?,next_offset=?,checkpoint=? "
                      "WHERE transfer=?",
                      (staged, staged_bytes, result["next_offset"], checkpoint, transfer))
    return {"decision": "transfer_staged", "transfer": transfer, "staged": staged,
            "next_offset": result["next_offset"], "read": len(result["records"]),
            "offsets": [record["offset"] for record in result["records"]], "checkpoint": checkpoint}


def finalize(broker, root, transfer):
    """Verify a fully staged transfer against its native manifest and install the package."""
    text(transfer, "transfer")
    with closing(open_vault(root)) as vault, vault:
        vault.execute("BEGIN IMMEDIATE")
        entry = one(vault, "SELECT * FROM transfers WHERE transfer=?", (transfer,))
        if not entry or entry["phase"] == "superseded":
            raise VaultError("the transfer is not open")
        if entry["phase"] == "done":
            return {"decision": "vault_archived", "package": entry["package"],
                    "records": entry["staged"], "transfer": transfer}
        if entry["staged"] != entry["last_offset"] - entry["first_offset"] + 1 or (
                entry["next_offset"] != entry["last_offset"] + 1):
            raise VaultError("the transfer has not staged the whole segment")
        with closing(connect(broker, existing=True)) as source:
            source.execute("BEGIN")
            target = segment_state(source, entry["stream"], entry["segment"])
        if not target or target["manifest"] != entry["manifest"]:
            raise VaultError("the native segment manifest no longer matches the transfer")
        path = staging_for(root, entry["package"])
        object_path = file_for(root, entry["package"])
        if path.exists():
            verify_staging(root, entry)
            with path.open("ab") as handle:
                handle.write(b"]")
                handle.flush()
                os.fsync(handle.fileno())
            hasher = update_from_file(sha256(transfer_header(entry["stream"], entry["segment"])),
                                      path)
            hasher.update(b"]")
            if hasher.hexdigest() != entry["manifest"]:
                raise VaultError("the staged records do not match the native segment manifest")
            if object_path.exists():
                if digest_file(object_path) != digest_file(path):
                    raise VaultError("an existing archive file has different bytes")
                path.unlink()
            else:
                object_path.parent.mkdir(parents=True, exist_ok=True)
                os.replace(path, object_path)
        elif object_path.exists():
            hasher = update_from_file(sha256(transfer_header(entry["stream"], entry["segment"])),
                                      object_path)
            hasher.update(b"]")
            if hasher.hexdigest() != entry["manifest"]:
                raise VaultError("an existing archive file has different bytes")
        else:
            raise VaultError("the transfer staging file is missing")
        saved = one(vault, "SELECT * FROM packages WHERE package=?", (entry["package"],))
        if saved:
            if saved["publisher"] != entry["holder"]:
                raise VaultError("the archive package is already bound to another publisher")
        else:
            vault.execute("INSERT INTO packages VALUES (?,?,?,?,?)",
                          (entry["package"], entry["stream"], entry["segment"],
                           entry["manifest"], entry["holder"]))
        vault.execute("UPDATE transfers SET phase='done' WHERE transfer=?", (transfer,))
    return {"decision": "vault_archived", "package": entry["package"],
            "records": entry["staged"], "transfer": transfer}


def abort(root, transfer):
    """Discard an open transfer and its single staging file."""
    text(transfer, "transfer")
    with closing(open_vault(root)) as vault, vault:
        vault.execute("BEGIN IMMEDIATE")
        entry = one(vault, "SELECT * FROM transfers WHERE transfer=?", (transfer,))
        if not entry or entry["phase"] != "open":
            raise VaultError("the transfer is not open")
        vault.execute("DELETE FROM transfers WHERE transfer=?", (transfer,))
        staging_for(root, entry["package"]).unlink(missing_ok=True)
    return {"decision": "transfer_aborted", "transfer": transfer}


def transfer_status(root, transfer):
    """Report one transfer's persisted staged progress."""
    text(transfer, "transfer")
    with closing(open_vault(root)) as vault:
        entry = one(vault, "SELECT * FROM transfers WHERE transfer=?", (transfer,))
    if not entry:
        raise VaultError("the transfer is unknown")
    return {"decision": "transfer_status", **entry}


def publish(broker, root, grant_id, holder, epoch, segment):
    """Copy one already archived native segment into verified local custody."""
    text(segment)
    integer(epoch, "epoch", 1)
    with closing(connect(broker, existing=True)) as source:
        source.execute("BEGIN")
        grant = grant_row(source, grant_id, holder, epoch, "historian")
        if not grant:
            raise VaultError("the archive publisher needs a current historian grant")
        result = history(source, grant_id, holder, epoch, segment)
        if result["decision"] != "history_available":
            raise VaultError(result["decision"])
    stream = grant["stream"]
    key = digest([stream, segment, result["manifest"]])
    with closing(open_vault(root)) as vault, vault:
        vault.execute("BEGIN IMMEDIATE")
        entry = one(vault, "SELECT * FROM packages WHERE package=?", (key,))
        if entry and entry["publisher"] != holder:
            raise VaultError("the archive package is already bound to another publisher")
        install(file_for(root, key), result["records"])
        if not entry:
            vault.execute("INSERT INTO packages VALUES (?,?,?,?,?)",
                          (key, stream, segment, result["manifest"], holder))
    return {"decision": "vault_archived", "package": key, "records": len(result["records"])}


def issue(root, package, publisher, ticket, holder, client):
    """Bind an archive restore to an explicit receiver and client identity."""
    text(package)
    text(publisher)
    text(ticket)
    text(holder)
    text(client)
    with closing(open_vault(root)) as vault, vault:
        vault.execute("BEGIN IMMEDIATE")
        entry = one(vault, "SELECT * FROM packages WHERE package=?", (package,))
        if not entry or entry["publisher"] != publisher:
            raise VaultError("the archive package publisher must issue the ticket")
        read_verified(file_for(root, package), entry)
        saved = one(vault, "SELECT * FROM restore_tickets WHERE ticket=?", (ticket,))
        if saved:
            if (saved["package"], saved["holder"], saved["client"]) != (package, holder, client):
                raise VaultError("the restore ticket is already bound to another request")
        else:
            vault.execute("INSERT INTO restore_tickets VALUES (?,?,?,?,NULL)",
                          (ticket, package, holder, client))
    return {"decision": "restore_issued", "ticket": ticket, "package": package, "client": client}


def ticket_for(vault, ticket, holder):
    text(ticket)
    text(holder)
    entry = one(vault, """SELECT restore_tickets.*, packages.stream, packages.segment, packages.manifest
        FROM restore_tickets JOIN packages USING(package) WHERE ticket=?""", (ticket,))
    if not entry or entry["holder"] != holder:
        raise VaultError("the receiver is not bound to the restore ticket")
    return entry


def client_name(client):
    identity = one(client, "SELECT name FROM client_identity WHERE singleton=1")
    return identity["name"] if identity else None


def receipt_for(entry):
    return digest([entry["ticket"], entry["package"], entry["holder"], entry["client"], entry["manifest"]])


def check_restored(client, entry):
    saved = one(client, "SELECT * FROM imports WHERE ticket=?", (entry["ticket"],))
    if not saved:
        return None
    recovered = rows(client, """SELECT offset,key,value FROM restored_rows
        WHERE ticket=? ORDER BY offset""", (entry["ticket"],))
    if (saved["package"], saved["holder"], saved["receipt"]) != (
        entry["package"], entry["holder"], receipt_for(entry)
    ) or digest([entry["stream"], entry["segment"], recovered]) != entry["manifest"]:
        raise VaultError("client restore does not match the ticket and native manifest")
    return {"decision": "restore_applied", "ticket": entry["ticket"],
            "receipt": saved["receipt"], "records": len(recovered)}


def apply(root, client_path, ticket, holder, client):
    """Materialize the verified archive in the independent client database."""
    text(client)
    if client_path.resolve() == (root / "vault.sqlite").resolve():
        raise VaultError("the client and vault must be separate databases")
    with closing(open_vault(root)) as vault:
        entry = ticket_for(vault, ticket, holder)
    if entry["client"] != client:
        raise VaultError("the restore ticket was issued for another client")
    with closing(connect(client_path)) as receiver:
        check_database(receiver, {"client_identity", "imports", "restored_rows"})
        receiver.executescript(CLIENT_SCHEMA)
        with receiver:
            receiver.execute("BEGIN IMMEDIATE")
            identity = client_name(receiver)
            if identity and identity != client:
                raise VaultError("the client database belongs to another receiver")
            if not identity:
                receiver.execute("INSERT INTO client_identity VALUES (1,?)", (client,))
            existing = check_restored(receiver, entry)
            if existing:
                return existing
            bundle = read_verified(file_for(root, entry["package"]), entry)
            token = receipt_for(entry)
            receiver.execute("INSERT INTO imports VALUES (?,?,?,?)",
                             (ticket, entry["package"], holder, token))
            receiver.executemany("INSERT INTO restored_rows VALUES (?,?,?,?)",
                                 ((ticket, item["offset"], item["key"], item["value"]) for item in bundle))
    return {"decision": "restore_applied", "ticket": ticket, "receipt": token, "records": len(bundle)}


def confirm(root, client_path, ticket, holder, receipt):
    """Acknowledge a receipt only when the named client has materialized its rows."""
    text(receipt)
    with closing(open_vault(root)) as vault, vault:
        vault.execute("BEGIN IMMEDIATE")
        entry = ticket_for(vault, ticket, holder)
        if not client_path.is_file():
            raise VaultError("the independent client has not applied this restore")
        with closing(connect(client_path, existing=True)) as client:
            client.execute("BEGIN")
            if check_database(client, {"client_identity", "imports", "restored_rows"}) != {
                "client_identity", "imports", "restored_rows"
            }:
                raise VaultError("the independent client has not applied this restore")
            if client_name(client) != entry["client"]:
                raise VaultError("the receipt came from another client")
            result = check_restored(client, entry)
        if not result or result["receipt"] != receipt:
            raise VaultError("the client receipt cannot be verified")
        vault.execute("UPDATE restore_tickets SET receipt=? WHERE ticket=?", (receipt, ticket))
    return {"decision": "restore_confirmed", "ticket": ticket, "receipt": receipt}


def status(root, ticket, holder):
    with closing(open_vault(root)) as vault:
        entry = ticket_for(vault, ticket, holder)
    return {"decision": "restore_status", "ticket": ticket, "package": entry["package"],
            "client": entry["client"], "receipt": entry["receipt"]}
