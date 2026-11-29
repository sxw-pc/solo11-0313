"""A local immutable archive vault with a separate restore receipt ledger."""
from contextlib import closing
import json
import os
import sqlite3
from pathlib import Path
import tempfile

from .protection import grant_row, history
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
"""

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
        check_database(database, {"packages", "restore_tickets"})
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
