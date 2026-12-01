# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Per-server notification maintenance windows."""

from __future__ import annotations

import time
import sqlite3
from typing import Mapping, cast
import uuid

from .constants import MAINTENANCE_MAX_SECONDS, MAINTENANCE_MIN_SECONDS
from .errors import MaintenanceConflict
from .context import StoreContext


class MaintenanceStore(StoreContext):
    """Per-server notification maintenance windows.

    Composed by Store; uses its connection and authorization helpers.
    Methods keep their write transactions local to the owning operation.
    """

    @staticmethod
    def _maintenance_status(row: sqlite3.Row | Mapping[str, object], now: int) -> dict[str, object]:
        result = dict(row)
        result["status"] = ("cancelled" if row["cancelled_at"] is not None else
                            "active" if cast(int, row["starts_at"]) <= now < cast(int, row["ends_at"]) else "ended")
        return result

    def maintenance_windows(self, server_id: str, now: int | None = None, *, session_token: str | None = None) -> list[dict[str, object]] | None:
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            db.execute("BEGIN")
            self._require_server_session(db, session_token, server_id, "viewer")
            if db.execute("SELECT 1 FROM servers WHERE id=?", (server_id,)).fetchone() is None:
                return None
            rows = db.execute("""SELECT id, server_id, starts_at, ends_at, reason, cancelled_at
                                 FROM maintenance_windows WHERE server_id=?
                                 ORDER BY starts_at DESC, id DESC LIMIT 100""", (server_id,)).fetchall()
            return [self._maintenance_status(row, now) for row in rows]

    def create_maintenance(self, server_id: str, payload: object, now: int | None = None, *, session_token: str | None = None) -> dict[str, object]:
        now = int(time.time()) if now is None else now
        if not isinstance(payload, dict) or set(payload) != {"ends_at", "reason"}:
            raise ValueError("Expected ends_at and reason")
        ends_at, reason = payload["ends_at"], payload["reason"]
        if type(ends_at) is not int or not now + MAINTENANCE_MIN_SECONDS <= ends_at <= now + MAINTENANCE_MAX_SECONDS:
            raise ValueError("ends_at must be 1 minute to 7 days in the future")
        if not isinstance(reason, str):
            raise ValueError("reason must be printable text")
        reason = reason.strip()
        if not 1 <= len(reason) <= 200 or not reason.isprintable() or len(reason.encode("utf-8")) > 512:
            raise ValueError("reason must contain 1–200 printable characters and at most 512 UTF-8 bytes")
        window_id = str(uuid.uuid4())
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_server_session(db, session_token, server_id, "admin")
            if db.execute("SELECT 1 FROM servers WHERE id=?", (server_id,)).fetchone() is None:
                raise KeyError("Unknown server")
            active = db.execute("""SELECT 1 FROM maintenance_windows WHERE server_id=?
                                   AND cancelled_at IS NULL AND starts_at<=? AND ends_at>?""",
                                (server_id, now, now)).fetchone()
            if active is not None:
                raise MaintenanceConflict("An active maintenance window already exists")
            db.execute("""INSERT INTO maintenance_windows
                          (id, server_id, starts_at, ends_at, reason) VALUES (?, ?, ?, ?, ?)""",
                       (window_id, server_id, now, ends_at, reason))
            # Existing incidents receive a single reminder if they survive the window.
            db.execute("""INSERT OR IGNORE INTO maintenance_deferred (incident_id, server_id, created_at)
                          SELECT id, server_id, ? FROM incidents
                          WHERE server_id=? AND state='firing'""", (now, server_id))
            # A pre-window notification still waiting for Telegram must not
            # arrive during maintenance or after a newer reminder.
            db.execute("""UPDATE incident_outbox SET dropped_at=?, lease_until=NULL
                          WHERE incident_id IN (SELECT id FROM incidents WHERE server_id=?)
                            AND delivered_at IS NULL AND dropped_at IS NULL""", (now, server_id))
            self._audit_account(db, identity, "maintenance_started", server_id, window_id,
                        {"ends_at": ends_at, "reason": reason}, now=now)
            return {"id": window_id, "server_id": server_id, "starts_at": now,
                    "ends_at": ends_at, "reason": reason, "cancelled_at": None, "status": "active"}

    def cancel_maintenance(self, server_id: str, window_id: str, now: int | None = None, *, session_token: str | None = None) -> tuple[dict[str, object], list[dict[str, object]]] | None:
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_server_session(db, session_token, server_id, "admin")
            row = db.execute("""SELECT id, server_id, starts_at, ends_at, reason, cancelled_at
                                FROM maintenance_windows WHERE id=? AND server_id=?""",
                             (window_id, server_id)).fetchone()
            if row is None:
                return None
            if row["cancelled_at"] is not None or not cast(int, row["starts_at"]) <= now < cast(int, row["ends_at"]):
                raise MaintenanceConflict("Maintenance window is no longer active")
            db.execute("UPDATE maintenance_windows SET cancelled_at=? WHERE id=?", (now, window_id))
            self._audit_account(db, identity, "maintenance_cancelled", server_id, window_id, now=now)
            events = self._maintenance_notifications(db, [], now)
            return (self._maintenance_status({**dict(row), "cancelled_at": now}, now), events)
