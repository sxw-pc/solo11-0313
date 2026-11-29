"""Compaction operations and initial schema in dependency order."""
from . import catalog, redaction, protection, retirement

SCHEMA = catalog.SCHEMA + redaction.SCHEMA + protection.SCHEMA + retirement.SCHEMA
COMMANDS = {**catalog.COMMANDS, **redaction.COMMANDS, **protection.COMMANDS,
            **retirement.COMMANDS}
