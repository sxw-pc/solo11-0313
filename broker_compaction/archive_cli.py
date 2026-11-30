"""Commands to publish, receive, and confirm offline archive restores."""
import argparse
from contextlib import closing
from pathlib import Path
import sqlite3
import sys

from . import archive_vault as vault
from .__main__ import apply_file, emit
from .store import connect, initialize


def options(argv):
    parser = argparse.ArgumentParser(description="Local archive vault and independent restore client")
    parser.add_argument("--vault", type=Path, required=True, help="vault directory")
    commands = parser.add_subparsers(dest="command", required=True)

    demo = commands.add_parser("demo", help="run the synthetic native archive and restore recording")
    demo.add_argument("--broker", type=Path, required=True)
    demo.add_argument("--client-path", type=Path, required=True)

    publish = commands.add_parser("publish", help="copy a native archive into the file vault")
    publish.add_argument("--broker", type=Path, required=True)
    publish.add_argument("grant_id")
    publish.add_argument("holder")
    publish.add_argument("epoch", type=int)
    publish.add_argument("segment")

    begin = commands.add_parser("begin", help="open a staged transfer for one sealed segment")
    begin.add_argument("--broker", type=Path, required=True)
    begin.add_argument("grant_id")
    begin.add_argument("holder")
    begin.add_argument("epoch", type=int)
    begin.add_argument("segment")

    step = commands.add_parser("step", help="stage one bounded native slice of an open transfer")
    step.add_argument("--broker", type=Path, required=True)
    step.add_argument("transfer")
    step.add_argument("--limit", type=int, default=2)

    finalize = commands.add_parser("finalize", help="verify and install a fully staged transfer")
    finalize.add_argument("--broker", type=Path, required=True)
    finalize.add_argument("transfer")

    abort = commands.add_parser("abort", help="discard an open transfer and its staging file")
    abort.add_argument("transfer")

    transfer = commands.add_parser("transfer", help="read one transfer's staged progress")
    transfer.add_argument("transfer")

    issue = commands.add_parser("issue", help="issue a restore ticket")
    for name in ("package", "publisher", "ticket", "holder", "client"):
        issue.add_argument(name)

    apply = commands.add_parser("apply", help="materialize one ticket on the restore client")
    apply.add_argument("--client-path", type=Path, required=True)
    for name in ("ticket", "holder", "client"):
        apply.add_argument(name)

    confirm = commands.add_parser("confirm", help="verify and record a client receipt")
    confirm.add_argument("--client-path", type=Path, required=True)
    for name in ("ticket", "holder", "receipt"):
        confirm.add_argument(name)

    status = commands.add_parser("status", help="read the vault's ticket status")
    status.add_argument("ticket")
    status.add_argument("holder")
    return parser.parse_args(argv)


def demo(root, broker_path, client_path):
    if broker_path.resolve() in (client_path.resolve(), (root / "vault.sqlite").resolve()):
        raise vault.VaultError("the broker, client, and vault need separate databases")
    fixture = Path(__file__).with_name("fixtures") / "vault-native.jsonl"
    with closing(connect(broker_path)) as broker:
        initialize(broker)
        native = apply_file(broker, fixture)
    if native["results"][-1]["decision"] != "archive_preserved":
        raise vault.VaultError("the broker did not preserve the demo archive")
    archive = vault.publish(broker_path, root, "archive-duty", "records", 1, "winter")
    grant = vault.issue(root, archive["package"], "records", "warehouse-restore", "storage", "warehouse")
    applied = vault.apply(root, client_path, "warehouse-restore", "storage", "warehouse")
    confirmation = vault.confirm(root, client_path, "warehouse-restore", "storage", applied["receipt"])
    return {"archive": archive, "grant": grant, "client": applied, "vault": confirmation}


def main(argv=None):
    arguments = vars(options(argv))
    command = arguments.pop("command")
    arguments["root"] = arguments.pop("vault")
    if command == "demo":
        arguments["broker_path"] = arguments.pop("broker")
    actions = {"demo": demo, "publish": vault.publish, "issue": vault.issue, "apply": vault.apply,
               "confirm": vault.confirm, "status": vault.status, "begin": vault.begin,
               "step": vault.step, "finalize": vault.finalize, "abort": vault.abort,
               "transfer": vault.transfer_status}
    try:
        emit(actions[command](**arguments))
    except (ValueError, sqlite3.Error, OSError) as error:
        emit({"error": str(error)})
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
