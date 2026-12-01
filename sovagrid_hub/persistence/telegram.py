# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Telegram identities, pairing, token metadata and update cursors."""

from __future__ import annotations

import sqlite3
from typing import cast
from ..auth_types import AccountIdentity
import hashlib
import hmac
import re
import time

from .constants import (
    BOT_PAIRING_LIMIT,
    BOT_PAIRING_REJECT_SECONDS,
    BOT_PAIRING_TTL_SECONDS,
    BOT_UPDATE_CURSOR_IDLE_SECONDS,
)
from .context import StoreContext


class TelegramStore(StoreContext):
    """Telegram identities, pairing, token metadata and update cursors.

    Composed by Store; uses its connection and authorization helpers.
    Methods keep their write transactions local to the owning operation.
    """

    def add_bot_user(self, user_id: int, chat_id: int, role: str, *, actor: str | None = None,
                     session_token: str | None = None) -> None:
        if (type(user_id) is not int or type(chat_id) is not int or
                not 0 < user_id <= 2**63 - 1 or not 0 < chat_id <= 2**63 - 1 or
                user_id != chat_id):
            raise ValueError("Telegram user_id and private chat_id must be positive integers")
        if role not in ("viewer", "operator", "admin"):
            raise ValueError("Invalid bot role")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_unrestricted_admin(db, session_token)
            previous = db.execute("SELECT role FROM bot_users WHERE user_id=? AND chat_id=?",
                                  (user_id, chat_id)).fetchone()
            if previous and previous["role"] == "admin" and role != "admin":
                self._cancel_bot_commands(db, user_id, chat_id, identity)
            db.execute("INSERT INTO bot_users(user_id, chat_id, role) VALUES (?, ?, ?) ON CONFLICT(user_id, chat_id) DO UPDATE SET role=excluded.role",
                       (user_id, chat_id, role))
            db.execute("DELETE FROM bot_pairing_requests WHERE user_id=? AND chat_id=?", (user_id, chat_id))
            self._audit_account(db, identity, "bot_binding_upsert",
                        details={"user_id": user_id, "chat_id": chat_id, "role": role})

    def bot_bindings(self) -> list[dict[str, object]]:
        with self.connection() as db:
            rows = db.execute("""SELECT user_id, chat_id, role, first_name, last_name, username
                              FROM bot_users ORDER BY user_id, chat_id""").fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def _bot_pairing_identity(first_name: object, last_name: object, username: object) -> tuple[str, str, str]:
        def clean(value: object) -> str:
            return "".join(char for char in value if char.isprintable())[:80] if isinstance(value, str) else ""

        user = username if isinstance(username, str) and re.fullmatch(r"[A-Za-z0-9_]{1,32}", username) else ""
        return clean(first_name), clean(last_name), user

    @staticmethod
    def _prune_bot_pairings(db: sqlite3.Connection, now: int) -> None:
        db.execute("""DELETE FROM bot_pairing_requests
                   WHERE (state='pending' AND requested_at < ?)
                      OR (state='rejected' AND rejected_at < ?)""",
                   (now - BOT_PAIRING_TTL_SECONDS, now - BOT_PAIRING_REJECT_SECONDS))

    def request_bot_pairing(self, user_id: int, chat_id: int, first_name: object="", last_name: object="",
                            username: object="", now: int | None = None) -> str:
        if (type(user_id) is not int or type(chat_id) is not int or
                not 0 < user_id <= 2**63 - 1 or user_id != chat_id):
            raise ValueError("Telegram pairing requires a private chat")
        now = int(time.time()) if now is None else now
        first_name, last_name, username = self._bot_pairing_identity(first_name, last_name, username)
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            self._prune_bot_pairings(db, now)
            if db.execute("SELECT 1 FROM bot_users WHERE user_id=? AND chat_id=?",
                          (user_id, chat_id)).fetchone():
                return "bound"
            existing = db.execute("SELECT state FROM bot_pairing_requests WHERE user_id=?",
                                  (user_id,)).fetchone()
            if existing:
                return cast(str, existing["state"])
            count = db.execute("SELECT COUNT(*) FROM bot_pairing_requests WHERE state='pending'").fetchone()[0]
            if count >= BOT_PAIRING_LIMIT:
                return "full"
            db.execute("""INSERT INTO bot_pairing_requests
                       (user_id, chat_id, first_name, last_name, username, requested_at, state)
                       VALUES (?, ?, ?, ?, ?, ?, 'pending')""",
                       (user_id, chat_id, first_name, last_name, username, now))
            self._audit(db, f"telegram:{user_id}", "bot_pairing_requested",
                        details={"user_id": user_id, "chat_id": chat_id}, now=now)
            return "created"

    def pending_bot_pairings(self, now: int | None = None) -> list[dict[str, object]]:
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            self._prune_bot_pairings(db, now)
            rows = db.execute("""SELECT user_id, chat_id, first_name, last_name, username, requested_at
                              FROM bot_pairing_requests WHERE state='pending'
                              ORDER BY requested_at, user_id LIMIT ?""", (BOT_PAIRING_LIMIT,)).fetchall()
        return [dict(row) for row in rows]

    def approve_bot_pairing(self, user_id: int, chat_id: int, role: str,
                            now: int | None = None, *, session_token: str | None = None) -> dict[str, object] | None:
        if (type(user_id) is not int or type(chat_id) is not int or
                not 0 < user_id <= 2**63 - 1 or user_id != chat_id):
            raise ValueError("Telegram pairing requires a private chat")
        if role not in ("viewer", "operator", "admin"):
            raise ValueError("Invalid bot role")
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_unrestricted_admin(db, session_token)
            self._prune_bot_pairings(db, now)
            row = db.execute("""SELECT first_name, last_name, username, requested_at FROM bot_pairing_requests
                              WHERE user_id=? AND chat_id=? AND state='pending'""",
                             (user_id, chat_id)).fetchone()
            if row is None:
                return None
            db.execute("""INSERT INTO bot_users
                       (user_id, chat_id, role, first_name, last_name, username)
                       VALUES (?, ?, ?, ?, ?, ?)
                       ON CONFLICT(user_id, chat_id) DO UPDATE SET
                       role=excluded.role, first_name=excluded.first_name,
                       last_name=excluded.last_name, username=excluded.username""",
                       (user_id, chat_id, role, row["first_name"], row["last_name"], row["username"]))
            db.execute("DELETE FROM bot_pairing_requests WHERE user_id=?", (user_id,))
            self._audit_account(db, identity, "bot_pairing_approved",
                        details={"user_id": user_id, "chat_id": chat_id, "role": role}, now=now)
            self._queue_telegram_notice(db, kind="pairing_approved",
                source_id=f"{user_id}:{row['requested_at']}", user_id=user_id,
                chat_id=chat_id, role=role, pairing_requested_at=row["requested_at"], now=now)
            return {"user_id": user_id, "chat_id": chat_id, "role": role,
                    "first_name": row["first_name"], "last_name": row["last_name"],
                    "username": row["username"]}

    def reject_bot_pairing(self, user_id: int, chat_id: int, now: int | None = None,
                           *, session_token: str | None = None) -> bool:
        if (type(user_id) is not int or type(chat_id) is not int or
                not 0 < user_id <= 2**63 - 1 or user_id != chat_id):
            raise ValueError("Telegram pairing requires a private chat")
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_unrestricted_admin(db, session_token)
            self._prune_bot_pairings(db, now)
            pending = db.execute("""SELECT requested_at FROM bot_pairing_requests
                WHERE user_id=? AND chat_id=? AND state='pending'""",
                (user_id, chat_id)).fetchone()
            changed = db.execute("""UPDATE bot_pairing_requests
                                 SET state='rejected', rejected_at=?
                                 WHERE user_id=? AND chat_id=? AND state='pending'""",
                                 (now, user_id, chat_id)).rowcount > 0
            if changed:
                self._audit_account(db, identity, "bot_pairing_rejected",
                            details={"user_id": user_id, "chat_id": chat_id}, now=now)
                self._queue_telegram_notice(db, kind="pairing_rejected",
                    source_id=f"{user_id}:{pending['requested_at']}", user_id=user_id,
                    chat_id=chat_id, pairing_requested_at=pending["requested_at"], now=now)
            return changed

    def set_telegram_bot_info(self, token: str, username: str | None) -> None:
        username = (username if isinstance(username, str) and
                    re.fullmatch(r"[A-Za-z0-9_]{5,32}", username) else None)
        with self.connection() as db:
            db.execute("""INSERT INTO telegram_bot_info(singleton, token_hash, username)
                       VALUES (1, ?, ?) ON CONFLICT(singleton) DO UPDATE SET
                       token_hash=excluded.token_hash, username=excluded.username""",
                       (hashlib.sha256(token.encode("ascii")).hexdigest(), username))

    def telegram_bot_username(self, token: str) -> str | None:
        with self.connection() as db:
            row = db.execute("SELECT token_hash, username FROM telegram_bot_info WHERE singleton=1").fetchone()
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        return row["username"] if row and hmac.compare_digest(digest, row["token_hash"]) else None

    def clear_telegram_bot_info(self) -> None:
        with self.connection() as db:
            db.execute("DELETE FROM telegram_bot_info WHERE singleton=1")

    def telegram_update_offset(self, token: str, now: int | None = None) -> int:
        now = int(time.time()) if now is None else now
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        with self.connection() as db:
            row = db.execute("SELECT next_offset, updated_at FROM telegram_update_cursors WHERE token_hash=?",
                             (digest,)).fetchone()
        age = now - row["updated_at"] if row else -1
        return row["next_offset"] if 0 <= age <= BOT_UPDATE_CURSOR_IDLE_SECONDS else 0

    def claim_telegram_update(self, token: str, update_id: int, now: int | None = None) -> bool:
        if type(update_id) is not int or not 0 <= update_id < 2**63 - 1:
            return False
        now = int(time.time()) if now is None else now
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT next_offset, updated_at FROM telegram_update_cursors WHERE token_hash=?",
                             (digest,)).fetchone()
            age = now - row["updated_at"] if row else -1
            if 0 <= age <= BOT_UPDATE_CURSOR_IDLE_SECONDS and update_id < row["next_offset"]:
                return False
            db.execute("""INSERT INTO telegram_update_cursors(token_hash, next_offset, updated_at)
                       VALUES (?, ?, ?) ON CONFLICT(token_hash) DO UPDATE SET
                       next_offset=excluded.next_offset, updated_at=excluded.updated_at""",
                       (digest, update_id + 1, now))
            return True

    def bot_role(self, user_id: int, chat_id: int) -> str | None:
        with self.connection() as db:
            row = db.execute("SELECT role FROM bot_users WHERE user_id=? AND chat_id=?", (user_id, chat_id)).fetchone()
            return row["role"] if row else None

    def bot_chats(self) -> set[int]:
        with self.connection() as db:
            return {row["chat_id"] for row in db.execute("SELECT DISTINCT chat_id FROM bot_users")}

    def remove_bot_user(self, user_id: int, chat_id: int, *, actor: str | None = None,
                        session_token: str | None = None) -> bool:
        if (type(user_id) is not int or type(chat_id) is not int or
                not 0 < user_id <= 2**63 - 1 or not 0 < chat_id <= 2**63 - 1 or
                user_id != chat_id):
            raise ValueError("Telegram user_id and private chat_id must be positive integers")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_unrestricted_admin(db, session_token)
            self._cancel_bot_commands(db, user_id, chat_id, identity)
            removed = db.execute("DELETE FROM bot_users WHERE user_id=? AND chat_id=?",
                                 (user_id, chat_id)).rowcount != 0
            if removed:
                db.execute("""UPDATE incident_outbox SET dropped_at=?, lease_until=NULL
                              WHERE chat_id=? AND delivered_at IS NULL AND dropped_at IS NULL""",
                           (int(time.time()), chat_id))
                db.execute("""UPDATE telegram_notice_outbox SET dropped_at=?, lease_until=NULL
                              WHERE chat_id=? AND delivered_at IS NULL AND dropped_at IS NULL""",
                           (int(time.time()), chat_id))
                self._audit_account(db, identity, "bot_binding_removed",
                            details={"user_id": user_id, "chat_id": chat_id})
            return removed

    def audit_telegram_token(self, action: str, *, identity: AccountIdentity | None = None) -> None:
        if action not in ("telegram_token_saved", "telegram_token_removed"):
            raise ValueError("Invalid Telegram token audit action")
        with self.connection() as db:
            self._audit_account(db, identity, action, details={"mode": "managed"})

    def _cancel_bot_commands(self, db: sqlite3.Connection, user_id: int, chat_id: int, identity: AccountIdentity | None = None) -> None:
        pending = db.execute("DELETE FROM pending_commands WHERE actor_user_id=? AND chat_id=?",
                             (user_id, chat_id)).rowcount
        queued = db.execute("UPDATE jobs SET state='cancelled', command='', completed_at=? WHERE actor_user_id=? AND chat_id=? AND state='queued'",
                            (int(time.time()), user_id, chat_id)).rowcount
        if pending or queued:
            self._audit_account(db, identity, "bot_commands_cancelled",
                        details={"user_id": user_id, "chat_id": chat_id,
                                 "pending": pending, "queued": queued})
