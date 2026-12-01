# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Compare-and-swap relay permissions for an already enrolled remote Agent."""
from __future__ import annotations

import sqlite3
import hmac
import re
import time
from typing import cast

from .auth import AuthenticationError
from .enrollment import EnrollmentError, enrollment_id
from .persistence.context import StoreContext
from .agent_types import (ManagementFields, ManagementInfo, ManagementChange, ManagementServers, ManagementRequest, PermissionInfo, PermissionChange, TerminalAccess)

MAX_REVISION = 2**63 - 1
MAX_MANAGEMENT_SERVERS = 256


def migrate_agent_management(db: sqlite3.Connection) -> None:
    columns = {row["name"] for row in db.execute("PRAGMA table_info(servers)")}
    if columns and "management_revision" not in columns:
        db.execute("ALTER TABLE servers ADD COLUMN management_revision INTEGER NOT NULL DEFAULT 0")
    if columns and "terminal_enabled" not in columns:
        db.execute("ALTER TABLE servers ADD COLUMN terminal_enabled INTEGER CHECK(terminal_enabled IN (0,1))")


def terminal_access_policy(server: sqlite3.Row | ManagementFields) -> TerminalAccess:
    terminal_enabled = server["terminal_enabled"]
    if terminal_enabled is None:
        return {"enabled": server["remote_commands_enabled"] == 1, "mode": "legacy"}
    return {"enabled": terminal_enabled == 1, "mode": "explicit"}


def management_payload(payload: object, *, gates: tuple[str, ...]=("enabled",)) -> None:
    if not isinstance(payload, dict) or set(payload) != {
            "enrollment_id", "agent_token_sha256", "expected_revision", *gates}:
        raise ValueError("Invalid Agent management fields")
    enrollment_id(payload["enrollment_id"])
    digest = payload["agent_token_sha256"]
    if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        raise ValueError("Invalid Agent credential digest")
    if type(payload["expected_revision"]) is not int or not 0 <= payload["expected_revision"] <= MAX_REVISION:
        raise ValueError("Agent management revision must be a nonnegative 64-bit integer")
    for gate in gates:
        if type(payload[gate]) is not bool:
            raise ValueError(f"Expected boolean {gate}")


class AgentManagementStore(StoreContext):
    """Uses Store's authorization, audit and serialized SQLite transactions."""

    @staticmethod
    def _management_row(db: sqlite3.Connection, server_id: str) -> tuple[sqlite3.Row, sqlite3.Row]:
        server = db.execute("SELECT * FROM servers WHERE id=?", (server_id,)).fetchone()
        if server is None:
            raise EnrollmentError(404, "Server not found")
        registered = db.execute("SELECT * FROM agent_enrollments WHERE server_id=?", (server_id,)).fetchone()
        if registered is None:
            raise EnrollmentError(404, "Remote Agent enrollment not found")
        if registered["cancelled_at"] is not None or server["last_seen"] is None:
            raise EnrollmentError(409, "Remote Agent enrollment is not active")
        if (not isinstance(server["agent_token_hash"], str)
                or re.fullmatch(r"[0-9a-f]{64}", server["agent_token_hash"]) is None
                or not isinstance(registered["registered_token_hash"], str)
                or re.fullmatch(r"[0-9a-f]{64}", registered["registered_token_hash"]) is None
                or not hmac.compare_digest(server["agent_token_hash"], registered["registered_token_hash"])):
            raise EnrollmentError(409, "Agent enrollment credentials changed")
        if (server["remote_commands_enabled"] not in (0, 1)
                or server["terminal_enabled"] not in (None, 0, 1)
                or type(server["management_revision"]) is not int
                or not 0 <= server["management_revision"] <= MAX_REVISION):
            raise EnrollmentError(409, "Agent management state is invalid")
        return server, registered

    @staticmethod
    def _public_management(server: sqlite3.Row, registered: sqlite3.Row) -> ManagementInfo:
        return {"server_id": server["id"], "enrollment_id": registered["id"],
                "agent_token_sha256": registered["registered_token_hash"],
                "enabled": bool(server["remote_commands_enabled"]), "revision": server["management_revision"]}

    @staticmethod
    def _public_management_permissions(server: sqlite3.Row | ManagementFields, registered: sqlite3.Row) -> PermissionInfo:
        return {"server_id": server["id"], "enrollment_id": registered["id"],
                "agent_token_sha256": registered["registered_token_hash"],
                "commands_enabled": bool(server["remote_commands_enabled"]),
                "revision": server["management_revision"], "terminal_access": terminal_access_policy(server)}

    def agent_management_servers(self, *, session_token: str | None=None) -> ManagementServers:
        with self.connection() as db:
            db.execute("BEGIN")
            identity = self._require_admin_session(db, session_token)
            visible = self._visible_server_ids(db, identity=identity, role="admin")
            if visible is not None and not visible:
                return {"servers": [], "truncated": False}
            query = """SELECT s.id,s.name FROM servers s
                JOIN agent_enrollments e ON e.server_id=s.id
                WHERE e.cancelled_at IS NULL AND s.last_seen IS NOT NULL
                  AND e.registered_token_hash=s.agent_token_hash"""
            args = []
            if visible is not None:
                query += " AND s.id IN (" + ",".join("?" for _ in visible) + ")"
                args.extend(sorted(visible))
            rows = db.execute(query + " ORDER BY s.name,s.id LIMIT ?", (*args, MAX_MANAGEMENT_SERVERS + 1)).fetchall()
            return {"servers": [{"id": row["id"], "name": row["name"]} for row in rows[:MAX_MANAGEMENT_SERVERS]],
                    "truncated": len(rows) > MAX_MANAGEMENT_SERVERS}

    def agent_management(self, server_id: str, *, session_token: str | None=None) -> ManagementInfo:
        enrollment_id(server_id)
        with self.connection() as db:
            db.execute("BEGIN")
            self._require_server_session(db, session_token, server_id, "admin")
            return self._public_management(*self._management_row(db, server_id))

    def agent_management_permissions(self, server_id: str, *, session_token: str) -> PermissionInfo:
        enrollment_id(server_id)
        if session_token is None:
            raise AuthenticationError("Hub login required")
        with self.connection() as db:
            db.execute("BEGIN")
            self._require_unrestricted_admin(db, session_token)
            return self._public_management_permissions(*self._management_row(db, server_id))

    @staticmethod
    def _check_management_preconditions(server: sqlite3.Row, registered: sqlite3.Row, payload: ManagementRequest) -> None:
        if (registered["id"] != payload["enrollment_id"]
                or not hmac.compare_digest(registered["registered_token_hash"], payload["agent_token_sha256"])):
            raise EnrollmentError(409, "Agent management identity changed")
        if server["management_revision"] != payload["expected_revision"]:
            raise EnrollmentError(409, "Agent management revision changed")

    def _write_management_permissions(self, db: sqlite3.Connection, server: sqlite3.Row, commands_enabled: bool, identity: sqlite3.Row | None, *,
                                      enrollment: str | None=None, terminal_enabled: bool | None=None) -> tuple[int, bool]:
        """Update both permissions under one revision in a BEGIN IMMEDIATE transaction."""
        commands_changed = bool(server["remote_commands_enabled"]) != commands_enabled
        terminal_changed = terminal_enabled is not None and server["terminal_enabled"] != terminal_enabled
        changed = commands_changed or terminal_changed
        revision = server["management_revision"]
        if changed:
            if revision >= MAX_REVISION:
                raise EnrollmentError(409, "Agent management revision limit reached")
            revision += 1
            db.execute("""UPDATE servers SET remote_commands_enabled=?,
                       terminal_enabled=COALESCE(?,terminal_enabled),management_revision=? WHERE id=?""",
                       (int(commands_enabled), terminal_enabled, revision, server["id"]))
        if commands_changed or terminal_enabled is None:
            if not commands_enabled:
                db.execute("UPDATE jobs SET state='cancelled',command='',completed_at=? WHERE server_id=? AND state='queued'",
                           (int(time.time()), server["id"]))
                db.execute("DELETE FROM pending_commands WHERE server_id=?", (server["id"],))
            action = "remote_commands_enabled" if commands_enabled else "remote_commands_disabled"
            self._audit_account(db, identity, action, server["id"], enrollment,
                                {"enabled": commands_enabled, "changed": commands_changed, "revision": revision})
        if terminal_changed:
            action = "terminal_enabled" if terminal_enabled else "terminal_disabled"
            self._audit_account(db, identity, action, server["id"], enrollment,
                                {"enabled": terminal_enabled, "revision": revision})
        return revision, changed

    def save_agent_management(self, server_id: str, payload: object, *, session_token: str | None=None) -> ManagementChange:
        enrollment_id(server_id)
        management_payload(payload)
        payload = cast(ManagementRequest, payload)
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_server_session(db, session_token, server_id, "admin")
            server, registered = self._management_row(db, server_id)
            self._check_management_preconditions(server, registered, payload)
            if server["terminal_enabled"] is not None:
                raise EnrollmentError(409, "Agent management requires separate terminal permission support")
            revision, changed = self._write_management_permissions(
                db, server, payload["enabled"], identity, enrollment=registered["id"])
            return {**self._public_management(server, registered), "enabled": payload["enabled"],
                    "revision": revision, "changed": changed}

    def save_agent_management_permissions(self, server_id: str, payload: object, *, session_token: str) -> PermissionChange:
        enrollment_id(server_id)
        if session_token is None:
            raise AuthenticationError("Hub login required")
        management_payload(payload, gates=("commands_enabled", "terminal_enabled"))
        payload = cast(ManagementRequest, payload)
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_unrestricted_admin(db, session_token)
            server, registered = self._management_row(db, server_id)
            self._check_management_preconditions(server, registered, payload)
            revision, changed = self._write_management_permissions(
                db, server, payload["commands_enabled"], identity,
                enrollment=registered["id"], terminal_enabled=payload["terminal_enabled"])
            current = cast(ManagementFields, {**dict(server), "remote_commands_enabled": payload["commands_enabled"],
                       "terminal_enabled": payload["terminal_enabled"], "management_revision": revision})
            return {**self._public_management_permissions(current, registered), "changed": changed}
