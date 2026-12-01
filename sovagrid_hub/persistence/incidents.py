# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Incident state transitions and durable notification delivery."""

from __future__ import annotations

import sqlite3
from typing import cast
from ..notice_types import IncidentRecord, IncidentDelivery
import time
import uuid

from ..auth import AuthorizationError
from .constants import OUTBOX_LEASE_SECONDS, OUTBOX_RETRY_MAX_SECONDS, ROOT_INODE_ALERT_KIND
from .context import StoreContext


class IncidentStore(StoreContext):
    """Incident state transitions and durable notification delivery.

    Composed by Store; uses its connection and authorization helpers.
    Methods keep their write transactions local to the owning operation.
    """

    @staticmethod
    def _clear_incident_candidate(db: sqlite3.Connection, server_id: str, kind: str) -> None:
        db.execute("DELETE FROM incident_candidates WHERE server_id=? AND kind=?", (server_id, kind))

    def _set_incident(self, db: sqlite3.Connection, server_id: str, kind: str, active: bool, now: int,
                      value: float | None = None, threshold: float | None = None,
                      trigger_seconds: int = 0, first_seen: int | None = None,
                      subject: str | None = None) -> dict[str, object] | None:
        old = db.execute("SELECT * FROM incidents WHERE server_id=? AND kind=? AND state='firing'", (server_id, kind)).fetchone()
        if active and old is None:
            opened_at = now
            if trigger_seconds:
                candidate = db.execute("""SELECT first_seen, threshold FROM incident_candidates
                                          WHERE server_id=? AND kind=?""", (server_id, kind)).fetchone()
                # A changed threshold starts a fresh hold period. Previously
                # observed samples cannot prove a breach of the new rule.
                if candidate is None or candidate["threshold"] != threshold:
                    opened_at = now if candidate is not None else (first_seen if first_seen is not None else now)
                    db.execute("""INSERT INTO incident_candidates
                                  (server_id, kind, first_seen, last_seen, current_value, threshold)
                                  VALUES (?, ?, ?, ?, ?, ?)
                                  ON CONFLICT(server_id, kind) DO UPDATE SET
                                  first_seen=excluded.first_seen, last_seen=excluded.last_seen,
                                  current_value=excluded.current_value, threshold=excluded.threshold""",
                               (server_id, kind, opened_at, now, value, threshold))
                else:
                    opened_at = candidate["first_seen"]
                    db.execute("""UPDATE incident_candidates SET last_seen=?, current_value=?
                                  WHERE server_id=? AND kind=?""", (now, value, server_id, kind))
                if now - opened_at < trigger_seconds:
                    return None
            self._clear_incident_candidate(db, server_id, kind)
            incident_id = str(uuid.uuid4())
            db.execute("""INSERT INTO incidents
                          (id, server_id, kind, state, opened_at, updated_at, current_value, threshold, subject)
                          VALUES (?, ?, ?, 'firing', ?, ?, ?, ?, ?)""",
                       (incident_id, server_id, kind, opened_at, now, value, threshold, subject))
            return {"id": incident_id, "server_id": server_id, "kind": kind, "state": "firing", "at": now,
                    "opened_at": opened_at,
                    "value": value, "threshold": threshold}
        if active and old is not None:
            db.execute("""UPDATE incidents SET updated_at=?, current_value=?, threshold=?,
                          subject=COALESCE(?,subject) WHERE id=?""",
                       (now, value, threshold, subject, old["id"]))
        if not active:
            self._clear_incident_candidate(db, server_id, kind)
        if not active and old is not None:
            db.execute("""UPDATE incidents SET state='resolved', updated_at=?, resolved_at=?,
                          subject=COALESCE(?,subject) WHERE id=?""", (now, now, subject, old["id"]))
            return {"id": old["id"], "server_id": server_id, "kind": kind, "state": "resolved", "at": now,
                    "opened_at": old["opened_at"],
                    "value": value, "threshold": threshold}
        return None

    def _retire_root_inode_alert(self, db: sqlite3.Connection, server_id: str, now: int) -> None:
        self._retire_incident(db, server_id, ROOT_INODE_ALERT_KIND, now)

    def _retire_incident(self, db: sqlite3.Connection, server_id: str, kind: str, now: int,
                         *, subject: str | None = None) -> None:
        """Close an old rule and discard its undelivered alerts."""
        event = self._set_incident(db, server_id, kind, False, now, subject=subject)
        if event is None:
            return
        db.execute("DELETE FROM maintenance_deferred WHERE incident_id=?", (event["id"],))
        db.execute("""UPDATE incident_outbox SET dropped_at=?, lease_until=NULL
                      WHERE incident_id=? AND delivered_at IS NULL AND dropped_at IS NULL""",
                   (now, event["id"]))

    def _maintenance_notifications(self, db: sqlite3.Connection, events: list[dict[str, object]], now: int) -> list[dict[str, object]]:
        """Choose alerts in the same write transaction as incident/window changes.

        The pending row means a firing incident needs one reminder once no window
        covers its server. A recovery consumes that row without a false alert.
        """
        active_servers = {row["server_id"] for row in db.execute(
            """SELECT server_id FROM maintenance_windows
               WHERE cancelled_at IS NULL AND starts_at<=? AND ends_at>?""", (now, now))}
        notifications = []
        for event in events:
            incident_id = event["id"]
            if event["server_id"] in active_servers:
                if event["state"] == "firing":
                    db.execute("""INSERT OR IGNORE INTO maintenance_deferred
                                  (incident_id, server_id, created_at) VALUES (?, ?, ?)""",
                               (incident_id, event["server_id"], now))
                else:
                    db.execute("DELETE FROM maintenance_deferred WHERE incident_id=?", (incident_id,))
                continue
            db.execute("DELETE FROM maintenance_deferred WHERE incident_id=?", (incident_id,))
            if event["state"] == "firing":
                db.execute("UPDATE incidents SET alerted_at=? WHERE id=?", (now, incident_id))
                notifications.append(event)
            elif db.execute("SELECT alerted_at FROM incidents WHERE id=?", (incident_id,)).fetchone()["alerted_at"] is not None:
                # Recovery follows an alert that escaped maintenance, even if
                # a new window began and ended before this recovery sample.
                notifications.append(event)

        pending_rows = db.execute("""SELECT d.incident_id, d.server_id, i.kind, i.state,
                                           i.current_value, i.threshold, i.opened_at
                                    FROM maintenance_deferred AS d
                                    JOIN incidents AS i ON i.id=d.incident_id
                                    ORDER BY d.created_at, d.incident_id""").fetchall()
        for row in pending_rows:
            if row["server_id"] in active_servers:
                continue
            db.execute("DELETE FROM maintenance_deferred WHERE incident_id=?", (row["incident_id"],))
            if row["state"] == "firing":
                db.execute("UPDATE incidents SET alerted_at=? WHERE id=?", (now, row["incident_id"]))
                window = db.execute("""SELECT id FROM maintenance_windows WHERE server_id=?
                                       AND starts_at<=? ORDER BY starts_at DESC, rowid DESC LIMIT 1""",
                                    (row["server_id"], now)).fetchone()
                notifications.append({"id": row["incident_id"], "server_id": row["server_id"],
                                      "kind": row["kind"], "state": "firing", "at": now,
                                      "opened_at": row["opened_at"],
                                      "value": row["current_value"], "threshold": row["threshold"],
                                      "maintenance_reminder": True,
                                      "maintenance_window_id": window["id"] if window else None})
        self._queue_incident_notifications(db, notifications, now)
        return notifications

    @staticmethod
    def _queue_incident_notifications(db: sqlite3.Connection, events: list[dict[str, object]], now: int) -> None:
        """Persist one event per currently bound private chat in the incident transaction."""
        for event in events:
            event_type = ("recovery" if event["state"] == "resolved" else
                          "reminder" if event.get("maintenance_reminder") else "firing")
            if event_type == "recovery":
                # Someone approved after the original alert must not receive
                # a recovery without the corresponding firing message.
                chats = db.execute("""SELECT DISTINCT b.chat_id FROM bot_users AS b
                    JOIN incident_outbox AS o ON o.chat_id=b.chat_id AND o.incident_id=?
                    WHERE o.event_type IN ('firing','reminder') AND o.dropped_at IS NULL
                    ORDER BY b.chat_id""",
                                   (event["id"],)).fetchall()
            else:
                chats = db.execute("SELECT DISTINCT chat_id FROM bot_users ORDER BY chat_id").fetchall()
            source_window_id = (event.get("maintenance_window_id") or "") if event_type == "reminder" else ""
            for chat in chats:
                db.execute("""INSERT OR IGNORE INTO incident_outbox
                    (incident_id, chat_id, event_type, source_window_id, event_at, value, next_attempt_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (event["id"], chat["chat_id"], event_type, source_window_id,
                     event["at"], event["value"], now))

    @staticmethod
    def _alert_delivery_allowed(db: sqlite3.Connection, event: dict[str, object], now: int) -> bool:
        at = event["at"]
        active = db.execute("""SELECT 1 FROM maintenance_windows WHERE server_id=?
                                   AND cancelled_at IS NULL AND starts_at<=? AND ends_at>?""",
                            (event["server_id"], now, now)).fetchone()
        if active is not None:
            return False
        # A queued pre-window alert must not arrive after a post-window
        # reminder. The reminder itself is exempt for its original window.
        exempt_window = event.get("maintenance_window_id") if event.get("maintenance_reminder") else None
        stale = db.execute("""SELECT 1 FROM maintenance_windows WHERE server_id=?
                                  AND starts_at<=? AND (? IS NULL OR id<>?) AND (
                                    starts_at>=? OR
                                    (?=0 AND ? < COALESCE(cancelled_at, ends_at)))
                                  LIMIT 1""", (event["server_id"], now,
                                           exempt_window, exempt_window, at,
                                           int(bool(event.get("maintenance_reminder"))), at)).fetchone()
        if stale is not None:
            return False
        if event.get("maintenance_reminder"):
            current = db.execute("SELECT state FROM incidents WHERE id=?", (event["id"],)).fetchone()
            return current is not None and current["state"] == "firing"
        return True

    def alert_delivery_allowed(self, event: dict[str, object], now: int | None = None) -> bool:
        """Drop alerts still queued when maintenance starts before Telegram sends them."""
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            return self._alert_delivery_allowed(db, event, now)

    @staticmethod
    def _outbox_event(row: sqlite3.Row) -> dict[str, object]:
        reminder = row["event_type"] == "reminder"
        return {"id": row["incident_id"], "server_id": row["server_id"],
                "at": row["event_at"], "state": "resolved" if row["event_type"] == "recovery" else "firing",
                "maintenance_reminder": reminder,
                "maintenance_window_id": row["source_window_id"] if reminder else None}

    @staticmethod
    def _drop_outbox_chain(db: sqlite3.Connection, row: sqlite3.Row, now: int) -> None:
        # A recovery without its predecessor is misleading. Cancel all later
        # pending transitions for this incident and private chat as well.
        db.execute("""UPDATE incident_outbox SET dropped_at=?, lease_until=NULL
                      WHERE incident_id=? AND chat_id=? AND id>=?
                        AND delivered_at IS NULL AND dropped_at IS NULL""",
                   (now, row["incident_id"], row["chat_id"], row["id"]))

    @staticmethod
    def _drop_disallowed_outbox_event(db: sqlite3.Connection, row: sqlite3.Row, now: int) -> None:
        # A reminder becomes unnecessary when the incident recovers before it
        # is sent. A chat that already received an alert still needs recovery;
        # a chat with no delivered predecessor must remain silent.
        delivered_alert = row["event_type"] == "reminder" and db.execute("""
            SELECT 1 FROM incidents AS i
            WHERE i.id=? AND i.state='resolved' AND EXISTS (
                SELECT 1 FROM incident_outbox AS previous
                WHERE previous.incident_id=i.id AND previous.chat_id=?
                  AND previous.id<? AND previous.event_type IN ('firing','reminder')
                  AND previous.delivered_at IS NOT NULL AND previous.dropped_at IS NULL)
            """, (row["incident_id"], row["chat_id"], row["id"])).fetchone() is not None
        if delivered_alert:
            db.execute("""UPDATE incident_outbox SET dropped_at=?, lease_until=NULL
                          WHERE id=? AND delivered_at IS NULL AND dropped_at IS NULL""",
                       (now, row["id"]))
        else:
            IncidentStore._drop_outbox_chain(db, row, now)

    def claim_incident_outbox(self, now: int | None = None) -> IncidentDelivery | None:
        """Lease the oldest due transition whose predecessor has finished."""
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            for _ in range(100):
                row = db.execute("""SELECT o.*, i.server_id, i.kind, i.opened_at,
                                           s.name AS server_name, b.role
                    FROM incident_outbox AS o
                    JOIN incidents AS i ON i.id=o.incident_id
                    JOIN servers AS s ON s.id=i.server_id
                    LEFT JOIN bot_users AS b ON b.chat_id=o.chat_id AND b.user_id=o.chat_id
                    WHERE o.delivered_at IS NULL AND o.dropped_at IS NULL
                      AND o.next_attempt_at<=? AND (o.lease_until IS NULL OR o.lease_until<=?)
                      AND NOT EXISTS (
                        SELECT 1 FROM incident_outbox AS prior
                        WHERE prior.incident_id=o.incident_id AND prior.chat_id=o.chat_id
                          AND prior.id<o.id AND prior.delivered_at IS NULL AND prior.dropped_at IS NULL)
                    ORDER BY o.id LIMIT 1""", (now, now)).fetchone()
                if row is None:
                    return None
                if row["role"] not in ("viewer", "operator", "admin") or not self._bot_allowed(db, row["chat_id"], row["chat_id"], row["server_id"]):
                    self._drop_outbox_chain(db, row, now)
                    continue
                if not self._alert_delivery_allowed(db, self._outbox_event(row), now):
                    self._drop_disallowed_outbox_event(db, row, now)
                    continue
                lease_generation = row["lease_generation"] + 1
                db.execute("UPDATE incident_outbox SET lease_generation=?, lease_until=? WHERE id=?",
                           (lease_generation, now + OUTBOX_LEASE_SECONDS, row["id"]))
                return cast(IncidentDelivery, {**dict(row), "lease_generation": lease_generation, "lease_until": now + OUTBOX_LEASE_SECONDS})
            return None

    def incident_outbox_send_allowed(self, row_id: int, lease_generation: int, now: int | None = None) -> bool:
        """Recheck binding and maintenance immediately before Telegram HTTP."""
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT o.*, i.server_id, b.role FROM incident_outbox AS o
                JOIN incidents AS i ON i.id=o.incident_id
                LEFT JOIN bot_users AS b ON b.chat_id=o.chat_id AND b.user_id=o.chat_id
                WHERE o.id=? AND o.lease_generation=? AND o.delivered_at IS NULL AND o.dropped_at IS NULL""",
                             (row_id, lease_generation)).fetchone()
            if row is None:
                return False
            if row["role"] not in ("viewer", "operator", "admin") or not self._bot_allowed(db, row["chat_id"], row["chat_id"], row["server_id"]):
                self._drop_outbox_chain(db, row, now)
                return False
            if not self._alert_delivery_allowed(db, self._outbox_event(row), now):
                self._drop_disallowed_outbox_event(db, row, now)
                return False
            return True

    def complete_incident_outbox(self, row_id: int, lease_generation: int, now: int | None = None) -> bool:
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            cursor = db.execute("""UPDATE incident_outbox SET delivered_at=?, lease_until=NULL
                WHERE id=? AND lease_generation=? AND delivered_at IS NULL AND dropped_at IS NULL""",
                                (now, row_id, lease_generation))
            return cursor.rowcount == 1

    def retry_incident_outbox(self, row_id: int, lease_generation: int, *, permanent: bool = False,
                              now: int | None = None, retry_after: int | None = None) -> bool:
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT * FROM incident_outbox WHERE id=? AND lease_generation=?
                                AND delivered_at IS NULL AND dropped_at IS NULL""",
                             (row_id, lease_generation)).fetchone()
            if row is None:
                return False
            if permanent:
                self._drop_outbox_chain(db, row, now)
            else:
                attempts = min(row["attempts"] + 1, 1000000)
                delay = min(OUTBOX_RETRY_MAX_SECONDS, 5 * (2 ** min(attempts - 1, 10)))
                # The exponential backoff is capped; Telegram's explicit
                # flood-control floor must still be respected when longer.
                if type(retry_after) is int and 0 <= retry_after <= 2**31 - 1:
                    delay = max(delay, retry_after)
                db.execute("""UPDATE incident_outbox SET attempts=?, next_attempt_at=?,
                              lease_until=NULL WHERE id=?""",
                           (attempts, now + delay, row_id))
            return True

    def incident_outbox_pending_count(self) -> int:
        with self.connection() as db:
            return int(db.execute("""SELECT COUNT(*) FROM incident_outbox
                WHERE delivered_at IS NULL AND dropped_at IS NULL""").fetchone()[0])

    def prune_incident_outbox(self, now: int | None = None, retention_days: int = 30) -> int:
        now = int(time.time()) if now is None else now
        cutoff = now - retention_days * 86400
        with self.connection() as db:
            return db.execute("""DELETE FROM incident_outbox WHERE id IN (
                SELECT o.id FROM incident_outbox AS o JOIN incidents AS i ON i.id=o.incident_id
                WHERE i.state='resolved' AND (o.delivered_at<? OR o.dropped_at<?))""",
                              (cutoff, cutoff)).rowcount

    def sweep_offline(self, now: int | None = None) -> list[dict[str, object]]:
        now = int(time.time()) if now is None else now
        events = []
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            settings = self._monitoring_settings(db)
            offline_seconds = settings["offline_seconds"]
            rows = db.execute("SELECT id, last_seen FROM servers WHERE last_seen IS NOT NULL").fetchall()
            for row in rows:
                elapsed = now - row["last_seen"]
                event = self._set_incident(db, row["id"], "offline", elapsed > offline_seconds,
                                           now, elapsed, offline_seconds,
                                           settings["trigger_minutes"] * 60,
                                           row["last_seen"] + offline_seconds + 1)
                if event:
                    events.append(event)
            return self._maintenance_notifications(db, events, now)

    def incidents(self, limit: int = 100, state: str | None = None, *, session_token: str | None = None, bot: tuple[int, int] | None = None) -> list[IncidentRecord]:
        query = "SELECT i.*, s.name AS server_name FROM incidents i JOIN servers s ON s.id=i.server_id"
        args: list[str | int] = []
        if state is not None:
            query += " WHERE i.state=?"
            args.append(state)
        with self.connection() as db:
            identity = self._require_role_session(db, session_token, "viewer") if session_token is not None else None
            visible = self._visible_server_ids(db, identity=identity, bot=bot)
            if visible is not None:
                if not visible:
                    return []
                query += " AND " if state is not None else " WHERE "
                query += "i.server_id IN (" + ",".join("?" for _ in visible) + ")"
                args.extend(sorted(visible))
            query += " ORDER BY i.updated_at DESC, i.id DESC LIMIT ?"
            args.append(limit)
            rows = db.execute(query, args).fetchall()
        return [cast(IncidentRecord, dict(row)) for row in rows]

    def acknowledge(self, incident_id: str, now: int | None = None, actor: str = "local-cli", *, session_token: str | None = None, bot: tuple[int, int] | None = None) -> dict[str, object] | None:
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_role_session(db, session_token, "operator")
            target = db.execute("SELECT server_id FROM incidents WHERE id=?", (incident_id,)).fetchone()
            if target is None:
                return None
            if (not self._user_allowed(db, identity, target["server_id"], "operator") or
                    (bot is not None and not self._bot_allowed(db, *bot, target["server_id"], "operator"))):
                raise AuthorizationError("Server access denied")
            db.execute("UPDATE incidents SET acknowledged_at=? WHERE id=? AND state='firing'", (now, incident_id))
            row = db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
            if row is not None:
                if identity is not None:
                    self._audit_account(db, identity, "incident_acknowledged", row["server_id"], incident_id, now=now)
                else:
                    self._audit(db, actor, "incident_acknowledged", row["server_id"], incident_id, now=now)
            return dict(row) if row else None
