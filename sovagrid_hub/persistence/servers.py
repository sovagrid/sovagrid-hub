# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Server identities, Agent credentials and inventory projections."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from ..server_types import ServerSummary
import uuid

from ..agent_management import terminal_access_policy
from ..vpn_status import empty_vpn_status, project_vpn_status
from .context import StoreContext


class ServerStore(StoreContext):
    """Server identities, Agent credentials and inventory projections.

    Composed by Store; uses its connection and authorization helpers.
    Methods keep their write transactions local to the owning operation.
    """

    def server_commands_enabled(self, server_id: str) -> bool | None:
        with self.connection() as db:
            row = db.execute("SELECT remote_commands_enabled FROM servers WHERE id=?",
                             (server_id,)).fetchone()
        return bool(row["remote_commands_enabled"]) if row else None

    def server_terminal_enabled(self, server_id: str) -> bool | None:
        with self.connection() as db:
            row = db.execute("SELECT remote_commands_enabled,terminal_enabled FROM servers WHERE id=?",
                             (server_id,)).fetchone()
        return terminal_access_policy(row)["enabled"] if row else None

    def terminal_access_valid(self, token_hash: str, server_id: str,
                              now: int | None = None) -> bool:
        return self._relay_access_valid(token_hash, server_id, now, terminal=True)

    def file_access_valid(self, token_hash: str, server_id: str,
                          now: int | None = None) -> bool:
        return self._relay_access_valid(token_hash, server_id, now, terminal=False)

    def _relay_access_valid(self, token_hash: str, server_id: str, now: int | None, *, terminal: bool) -> bool:
        """Check the login and server opt-in in one SQLite read snapshot."""
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            db.execute("BEGIN")
            row = db.execute("""SELECT u.*,v.remote_commands_enabled,v.terminal_enabled
                FROM sessions AS s JOIN hub_users AS u ON u.id=s.user_id
                JOIN servers AS v ON v.id=? WHERE s.token_hash=? AND s.expires_at>?
                AND u.enabled=1 AND u.role='admin'""",
                (server_id, token_hash, now)).fetchone()
            if row is None:
                return False
            enabled = terminal_access_policy(row)["enabled"] if terminal else row["remote_commands_enabled"] == 1
            return enabled and self._user_allowed(db, row, server_id, "admin")

    def create_server(self, name: object, now: int | None = None, *, session_token: str | None = None) -> dict[str, object]:
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 80 or not name.isprintable():
            raise ValueError("Server name must contain 1–80 printable characters")
        now = int(time.time()) if now is None else now
        server_id = str(uuid.uuid4())
        token = secrets.token_urlsafe(32)
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_unrestricted_admin(db, session_token)
            db.execute("INSERT INTO servers (id, name, agent_token_hash, created_at, last_seen) VALUES (?, ?, ?, ?, NULL)",
                       (server_id, name.strip(), hashlib.sha256(token.encode()).hexdigest(), now))
            self._audit_account(db, identity, "server_created", server_id, now=now)
        return {"id": server_id, "name": name.strip(), "created_at": now, "agent_token": token}

    def rotate_agent_token(self, server_id: str, *, session_token: str | None = None) -> str | None:
        token = secrets.token_urlsafe(32)
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_server_session(db, session_token, server_id, "admin")
            self._reject_agent_maintenance(db, server_id, int(time.time()))
            cursor = db.execute("UPDATE servers SET agent_token_hash=? WHERE id=?",
                                (hashlib.sha256(token.encode()).hexdigest(), server_id))
            if cursor.rowcount:
                db.execute("""UPDATE server_checks SET lease_id=NULL,lease_revision=NULL,
                    lease_until=NULL,lease_token_hash=NULL WHERE server_id=?""", (server_id,))
                self._audit_account(db, identity, "agent_token_rotated", server_id)
            return token if cursor.rowcount else None

    def agent_valid(self, server_id: str, token: str) -> bool:
        if not token or len(token) > 256:
            return False
        with self.connection() as db:
            row = db.execute("SELECT agent_token_hash FROM servers WHERE id=?", (server_id,)).fetchone()
        return row is not None and hmac.compare_digest(row["agent_token_hash"], hashlib.sha256(token.encode()).hexdigest())

    def put_vpn_inventory(self, server_id: str, snapshot: object, *, agent_token: str,
                          now: int | None = None) -> int:
        """Persist only the public projector output, never Agent-supplied JSON."""
        if (type(snapshot) is not dict or type(snapshot.get("schema_version")) is not int or
                snapshot["schema_version"] != 1 or type(snapshot.get("collected_at")) is not int or
                snapshot["collected_at"] < 0 or snapshot.get("source") != "docker_cli" or
                snapshot.get("source_status") not in ("ok", "error") or
                type(snapshot.get("services")) is not list):
            raise ValueError("Invalid VPN inventory")
        try:
            payload_size = len(json.dumps(snapshot, ensure_ascii=False, allow_nan=False,
                                          separators=(",", ":")).encode("utf-8"))
        except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
            raise ValueError("Invalid VPN inventory") from exc
        if payload_size > 65536:
            raise ValueError("Oversized VPN inventory")
        # Agent freshness was checked on its own host. Hub must use receipt
        # time, because clocks in different countries can differ or drift.
        projection = project_vpn_status(snapshot, now=snapshot["collected_at"])
        serialized = json.dumps(projection, ensure_ascii=False, separators=(",", ":"))
        if len(serialized.encode("utf-8")) > 65536:
            raise ValueError("Oversized projected VPN inventory")
        received_at = int(time.time()) if now is None else now
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            self._check_agent(db, server_id, agent_token)
            db.execute("""INSERT INTO vpn_inventory(server_id,received_at,projection_json)
                          VALUES(?,?,?) ON CONFLICT(server_id) DO UPDATE SET
                          received_at=excluded.received_at,projection_json=excluded.projection_json""",
                       (server_id, received_at, serialized))
        return received_at

    def remote_vpn_inventory(self, server_id: str, *, session_token: str,
                             now: int | None = None) -> dict[str, object]:
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            self._require_server_session(db, session_token, server_id, "viewer")
            row = db.execute("SELECT received_at,projection_json FROM vpn_inventory WHERE server_id=?",
                             (server_id,)).fetchone()
        if row is None:
            return {"server_id": server_id, "received_at": None,
                    "freshness": "unavailable", "vpn": empty_vpn_status()}
        projection = json.loads(row["projection_json"])
        received_at = row["received_at"]
        fresh = 0 <= now - received_at <= 90
        if not fresh:
            for source in (projection, projection["managed"], projection["amnezia_details"]):
                if source["source_status"] == "ok":
                    source["source_status"] = "stale"
        return {"server_id": server_id, "received_at": received_at,
                "freshness": "ok" if fresh else "stale", "vpn": projection}

    def servers(self, now: int | None = None, *, session_token: str | None = None, bot: tuple[int, int] | None = None) -> list[ServerSummary]:
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            db.execute("BEGIN")
            identity = self._require_role_session(db, session_token, "viewer") if session_token is not None else None
            visible = self._visible_server_ids(db, identity=identity, bot=bot)
            offline_seconds = self._monitoring_settings(db)["offline_seconds"]
            maintenance = {row["server_id"]: dict(row) for row in db.execute(
                """SELECT id, server_id, starts_at, ends_at, reason FROM maintenance_windows
                   WHERE cancelled_at IS NULL AND starts_at<=? AND ends_at>?""", (now, now))}
            rows = db.execute("""SELECT id,name,created_at,last_seen,remote_commands_enabled,terminal_enabled
                FROM servers ORDER BY name,id""").fetchall()
            result: list[ServerSummary] = []
            for row in rows:
                if visible is not None and row["id"] not in visible:
                    continue
                access_role = (self._effective_bot_role(db, *bot, row["id"]) if bot is not None
                               else self._effective_user_role(db, identity, row["id"]))
                latest = db.execute("SELECT * FROM metrics WHERE server_id=? ORDER BY collected_at DESC, id DESC LIMIT 1", (row["id"],)).fetchone()
                online = row["last_seen"] is not None and now - row["last_seen"] <= offline_seconds
                sample = self._metric_from_row(latest)
                if sample is not None:
                    with self._processes_lock:
                        cached = self._latest_processes.get(row["id"])
                        container_cached = self._latest_containers.get(row["id"])
                    if online and cached is not None and (cached[0], cached[1]) == (latest["collected_at"], latest["id"]) and cached[2] is not None:
                        sample["details"]["top_processes"] = cached[2]
                    if container_cached is not None and (container_cached[0], container_cached[1]) == (latest["collected_at"], latest["id"]) and container_cached[2] is not None:
                        sample["details"]["containers"] = container_cached[2]
                result.append({"id": row["id"], "name": row["name"], "created_at": row["created_at"],
                               "last_seen": row["last_seen"], "online": online,
                               "access_role": access_role,
                               "maintenance": maintenance.get(row["id"]),
                               "remote_commands_enabled": bool(row["remote_commands_enabled"]),
                               "terminal_access": terminal_access_policy(row),
                               "latest": sample})
            return result

    def server_exists(self, server_id: str) -> bool:
        with self.connection() as db:
            return db.execute("SELECT 1 FROM servers WHERE id=?", (server_id,)).fetchone() is not None

    def set_remote_commands(self, server_id: str, enabled: bool, *, session_token: str | None = None) -> bool:
        if type(enabled) is not bool:
            raise ValueError("Expected boolean enabled")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_server_session(db, session_token, server_id, "admin")
            server = db.execute("""SELECT id,remote_commands_enabled,terminal_enabled,management_revision
                FROM servers WHERE id=?""", (server_id,)).fetchone()
            if server is None:
                return False
            self._write_management_permissions(db, server, enabled, identity)
            return True
