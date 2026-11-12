# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Jigokuraku01
# Additional author attribution terms: see ATTRIBUTION.md.
"""Command validation and the transactional jobs-schema migration."""

from __future__ import annotations

import json
import sqlite3

from ..amnezia_actions import HELPER as AMNEZIA_MARKER, is_amnezia_command
from ..container_actions import MARKER as CONTAINER_ACTION_MARKER, is_container_action_command
from ..container_log_actions import MARKER as CONTAINER_LOG_MARKER
from ..journal_actions import MARKER as JOURNAL_MARKER
from ..process_actions import MARKER as PROCESS_MARKER
from ..service_actions import HELPER as SERVICE_MARKER, is_service_command
from ..vpn_actions import HELPER as VPN_MARKER, is_vpn_command
from .constants import MAX_COMMAND_BYTES


def validate_command(command: object, *, allow_journal_marker: bool = False,
                     allow_process_marker: bool = False,
                     allow_container_log_marker: bool = False,
                     allow_container_action_marker: bool = False,
                     allow_service_marker: bool = False,
                     allow_vpn_marker: bool = False,
                     allow_amnezia_marker: bool = False) -> str:
    """Keep every remote-command entry point within the agent's input bound."""
    if not isinstance(command, str):
        raise ValueError("Command must be a string")
    command = command.strip()
    if not command or "\x00" in command or len(command.encode("utf-8")) > MAX_COMMAND_BYTES:
        raise ValueError("Command must contain 1–2048 UTF-8 bytes and no NUL")
    if JOURNAL_MARKER in command and not allow_journal_marker:
        raise ValueError("Journal requests require the dedicated endpoint")
    if PROCESS_MARKER in command and not allow_process_marker:
        raise ValueError("Process inventory requires the dedicated endpoint")
    if CONTAINER_LOG_MARKER in command and not allow_container_log_marker:
        raise ValueError("Container logs require the dedicated endpoint")
    if CONTAINER_ACTION_MARKER.rsplit("/", 1)[-1] in command and not allow_container_action_marker:
        raise ValueError("Container actions require the dedicated endpoint")
    if SERVICE_MARKER.rsplit("/", 1)[-1] in command and not allow_service_marker:
        raise ValueError("Service control requires the dedicated endpoint")
    if VPN_MARKER.rsplit("/", 1)[-1] in command and not allow_vpn_marker:
        raise ValueError("VPN control requires the dedicated endpoint")
    if AMNEZIA_MARKER.rsplit("/", 1)[-1] in command and not allow_amnezia_marker:
        raise ValueError("Amnezia control requires the dedicated endpoint")
    return command


def _control_kind_matches(command: str, kind: str) -> bool:
    """Keep queued legacy generic jobs out of newly privileged Agent routes."""
    marked = {name for name, marker in (("vpn", VPN_MARKER), ("amnezia", AMNEZIA_MARKER),
                                       ("service", SERVICE_MARKER),
                                       ("container", CONTAINER_ACTION_MARKER))
              if marker.rsplit("/", 1)[-1] in command}
    if kind == "generic":
        return not marked
    if marked != {kind}:
        return False
    return (is_vpn_command(command) if kind == "vpn" else
            is_amnezia_command(command) if kind == "amnezia" else
            is_service_command(command) if kind == "service" else
            is_container_action_command(command) if kind == "container" else False)


def _job_list_output(output: str | None, control_kind: str) -> str | None:
    """Keep one-use AWG3 confirmations out of the general job history."""
    if not isinstance(output, str) or not output:
        return output
    # Also cover malformed/legacy results and ordinary command output that
    # contains this field. A false positive is safer than leaking a handle.
    if "confirmation_id" in output:
        return ""
    try:
        value = json.loads(output)
    except (ValueError, RecursionError):
        return output
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            if "confirmation_id" in item:
                return ""
            if control_kind == "amnezia" and item.get("action") == "settings_intent":
                return ""
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return output


_JOB_COLUMNS = ("id", "server_id", "actor_user_id", "chat_id", "source",
                "session_token_hash", "idempotency_key", "command_sha256",
                "control_kind", "command", "state", "created_at", "delivered_at",
                "completed_at", "exit_code", "output")


def _migrate_container_control_jobs(db: sqlite3.Connection) -> None:
    """Rebuild the old CHECK transactionally while preserving job rowids.

    SQLite cannot widen a column CHECK with ALTER TABLE. No table has a foreign
    key to jobs; only the two known indexes may be dropped/recreated here.
    Unknown schema extensions abort the migration without touching old rows.
    """
    row = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='jobs'").fetchone()
    if row is None:
        raise RuntimeError("Jobs table is missing")
    if "'container'" not in row["sql"]:
        columns = {item["name"] for item in db.execute("PRAGMA table_info(jobs)")}
        if columns != set(_JOB_COLUMNS):
            raise RuntimeError("Unrecognized jobs table schema")
        indexes = {item["name"] for item in db.execute(
            "SELECT name FROM sqlite_master WHERE tbl_name='jobs' AND type IN ('index','trigger')"
        ) if not item["name"].startswith("sqlite_autoindex_")}
        if indexes - {"jobs_server_state", "web_job_request_key"}:
            raise RuntimeError("Unknown jobs index or trigger")
        db.execute("""CREATE TABLE jobs_container_new (
            id TEXT PRIMARY KEY, server_id TEXT NOT NULL REFERENCES servers(id),
            actor_user_id INTEGER NOT NULL, chat_id INTEGER NOT NULL,
            source TEXT NOT NULL DEFAULT 'telegram' CHECK(source IN ('telegram','web')),
            session_token_hash TEXT, idempotency_key TEXT, command_sha256 TEXT,
            control_kind TEXT NOT NULL DEFAULT 'generic'
                CHECK(control_kind IN ('generic','vpn','amnezia','service','container')),
            command TEXT NOT NULL, state TEXT NOT NULL, created_at INTEGER NOT NULL,
            delivered_at INTEGER, completed_at INTEGER, exit_code INTEGER, output TEXT
        )""")
        columns_sql = ",".join(_JOB_COLUMNS)
        db.execute(f"INSERT INTO jobs_container_new(rowid,{columns_sql}) "
                   f"SELECT rowid,{columns_sql} FROM jobs")
        before = db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
        copied = db.execute("SELECT COUNT(*) FROM jobs_container_new").fetchone()[0]
        if copied != before:
            raise RuntimeError("Jobs migration row count changed")
        db.execute("DROP TABLE jobs")
        db.execute("ALTER TABLE jobs_container_new RENAME TO jobs")
        db.execute("CREATE INDEX jobs_server_state ON jobs(server_id, state, created_at)")
        db.execute("""CREATE UNIQUE INDEX web_job_request_key
                   ON jobs(session_token_hash, idempotency_key)
                   WHERE idempotency_key IS NOT NULL""")
    db.execute("""CREATE TABLE IF NOT EXISTS container_control_jobs (
        job_id TEXT PRIMARY KEY REFERENCES jobs(id) ON DELETE CASCADE,
        engine TEXT NOT NULL CHECK(engine='docker'),
        action TEXT NOT NULL CHECK(action IN ('status','start','stop','restart')),
        container_id TEXT NOT NULL CHECK(length(container_id)=64)
    )""")
    if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise RuntimeError("Jobs migration violates foreign keys")
