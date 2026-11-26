"""Compaction operations and initial schema in dependency order."""
from . import catalog, protection, retirement

SCHEMA = catalog.SCHEMA + protection.SCHEMA + retirement.SCHEMA
COMMANDS = {**catalog.COMMANDS, **protection.COMMANDS, **retirement.COMMANDS}
