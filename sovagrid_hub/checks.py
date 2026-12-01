# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Opt-in network checks: bounded configuration, token-bound leases and history.

The Hub never connects to targets. Only an authenticated Agent receives targets;
viewer/operator summaries contain fixed typed results rather than remote text.
"""
from __future__ import annotations

import sqlite3
import hashlib
import hmac
import json
import time
import uuid
from typing import cast, overload

from .auth import AuthenticationError
from .check_protocol import (
    ERROR_CODES as ERROR_CODES,
    MAX_AGENT_RESPONSE as MAX_AGENT_RESPONSE,
    MAX_CA_CERT_DER as MAX_CA_CERT_DER,
    MAX_CHECKS as MAX_CHECKS,
    RESULT_FIELDS as RESULT_FIELDS,
    _integer,
    _validate_lease_size,
    build_agent_lease,
    canonical_uuid as canonical_uuid,
    http_target as http_target,
    validate_ca_certificate as validate_ca_certificate,
    validate_config as validate_config,
    validate_definition as validate_definition,
    validate_dns_target as validate_dns_target,
    validate_host as validate_host,
    validate_result as validate_result,
)
from .persistence.check_incidents import evaluate_check_incidents
from .persistence.context import StoreContext
from .check_types import (
    CheckAccepted, CheckConfig, CheckDefinition, CheckHistory, ChecksSummary, CheckSummary,
    HttpCheck, LeaseEnvelope, ReceivedCheckResult, ScheduledCheck,
)

HISTORY_LIMIT = 60
LEASE_SECONDS = 90


class CheckError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def migrate_checks(db: sqlite3.Connection) -> None:
    """Use the caller's transaction; executescript would commit its DDL early."""
    db.execute("""CREATE TABLE IF NOT EXISTS server_check_configs (
        server_id TEXT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
        revision INTEGER NOT NULL DEFAULT 0, worker_seen_at INTEGER)""")
    db.execute("""CREATE TABLE IF NOT EXISTS server_checks (
        server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
        check_id TEXT NOT NULL, position INTEGER NOT NULL, definition_json TEXT NOT NULL,
        next_due_at INTEGER NOT NULL, manual_requested_at INTEGER,
        lease_id TEXT, lease_revision INTEGER, lease_until INTEGER, lease_token_hash TEXT,
        PRIMARY KEY(server_id,check_id))""")
    db.execute("""CREATE TABLE IF NOT EXISTS check_results (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        server_id TEXT NOT NULL, check_id TEXT NOT NULL,
        lease_id TEXT NOT NULL, config_revision INTEGER NOT NULL,
        lease_until INTEGER NOT NULL, agent_token_hash TEXT NOT NULL,
        received_at INTEGER NOT NULL, result_json TEXT NOT NULL,
        FOREIGN KEY(server_id,check_id) REFERENCES server_checks(server_id,check_id) ON DELETE CASCADE,
        UNIQUE(server_id,check_id,lease_id))""")
    db.execute("CREATE INDEX IF NOT EXISTS check_results_recent ON check_results(server_id,check_id,id DESC)")


class CheckStore(StoreContext):
    """Mixin using Store.connection, account authorization and audit helpers."""

    @staticmethod
    def _check_server(db: sqlite3.Connection, server_id: str) -> None:
        if db.execute("SELECT 1 FROM servers WHERE id=?", (server_id,)).fetchone() is None:
            raise CheckError(404, "Server not found")

    @staticmethod
    def _check_agent(db: sqlite3.Connection, server_id: str, token: str) -> str:
        if not isinstance(token, str) or not token or len(token) > 256:
            raise AuthenticationError("Unauthorized")
        row = db.execute("SELECT agent_token_hash FROM servers WHERE id=?", (server_id,)).fetchone()
        digest = hashlib.sha256(token.encode()).hexdigest()
        if row is None or not hmac.compare_digest(row[0], digest):
            raise AuthenticationError("Unauthorized")
        return digest

    @staticmethod
    def _check_config(db: sqlite3.Connection, server_id: str) -> tuple[int, int | None]:
        row = db.execute("SELECT revision,worker_seen_at FROM server_check_configs WHERE server_id=?", (server_id,)).fetchone()
        return (row["revision"], row["worker_seen_at"]) if row else (0, None)

    @staticmethod
    def _check_definitions(db: sqlite3.Connection, server_id: str) -> list[CheckDefinition]:
        return [cast(CheckDefinition, json.loads(row[0])) for row in db.execute(
            "SELECT definition_json FROM server_checks WHERE server_id=? ORDER BY position,check_id", (server_id,))]

    def _retire_check_alert(self, db: sqlite3.Connection, server_id: str, check_id: str,
                            now: int, name: str, *, tls_only: bool=False) -> None:
        """An administrative change ends the old target without claiming recovery."""
        if not tls_only:
            self._retire_incident(db, server_id, f"check:{check_id}", now, subject=name)
        self._retire_incident(db, server_id, f"tls:{check_id}", now, subject=name)

    def check_config(self, server_id: str, *, session_token: str | None=None) -> CheckConfig:
        with self.connection() as db:
            db.execute("BEGIN")
            self._require_server_session(db, session_token, server_id, "admin")
            self._check_server(db, server_id)
            revision, _ = self._check_config(db, server_id)
            return {"server_id": server_id, "revision": revision, "checks": self._check_definitions(db, server_id)}

    def save_check_config(self, server_id: str, payload: object, *, session_token: str | None=None,
                          now: int | None=None) -> CheckConfig:
        revision, checks = validate_config(payload)
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_server_session(db, session_token, server_id, "admin")
            self._check_server(db, server_id)
            current, _ = self._check_config(db, server_id)
            if current != revision:
                raise CheckError(409, "Check configuration changed; reload before saving")
            old = {row["check_id"]: row for row in db.execute("SELECT * FROM server_checks WHERE server_id=?", (server_id,))}
            ids = {item["id"] for item in checks}
            for check_id in old.keys() - ids:
                previous = json.loads(old[check_id]["definition_json"])
                self._retire_check_alert(db, server_id, check_id, now, previous["name"])
                db.execute("DELETE FROM server_checks WHERE server_id=? AND check_id=?", (server_id, check_id))
            for position, item in enumerate(checks):
                previous = json.loads(old[item["id"]]["definition_json"]) if item["id"] in old else None
                endpoint_keys = {"kind", "url", "host", "port", "record_type", "expected_ip"}
                changed_endpoint = previous is not None and any(previous.get(key) != item.get(key) for key in endpoint_keys)
                # Older clients do not know this Hub-only rule. An omitted field
                # keeps it for the same target; explicit null disables it.
                if previous is not None and not changed_endpoint and item["kind"] == "http":
                    for key in ("tls_alert_days", "ca_cert_der_b64"):
                        if key not in item and key in previous:
                            item = cast(HttpCheck, dict(item, **{key: previous[key]}))
                    checks[position] = item
                    _validate_lease_size(item)
                changed_target = changed_endpoint or (previous is not None and
                    previous.get("ca_cert_der_b64") != item.get("ca_cert_der_b64"))
                if previous is not None:
                    if changed_target or (previous["enabled"] and not item["enabled"]):
                        self._retire_check_alert(db, server_id, item["id"], now, previous["name"])
                    elif previous.get("tls_alert_days") != item.get("tls_alert_days"):
                        self._retire_check_alert(db, server_id, item["id"], now, previous["name"], tls_only=True)
                    if previous["name"] != item["name"]:
                        db.execute("""UPDATE incidents SET subject=? WHERE server_id=? AND kind=?
                                      AND state='firing'""",
                                   (item["name"], server_id, "check:" + item["id"]))
                        db.execute("""UPDATE incidents SET subject=? WHERE server_id=? AND kind=?
                                      AND state='firing'""",
                                   (item["name"], server_id, "tls:" + item["id"]))
                if changed_target:
                    db.execute("DELETE FROM check_results WHERE server_id=? AND check_id=?", (server_id, item["id"]))
                reschedule = previous is None or changed_target or previous["enabled"] != item["enabled"] or previous["interval_seconds"] != item["interval_seconds"]
                due = now if reschedule else old[item["id"]]["next_due_at"]
                db.execute("""INSERT INTO server_checks (server_id,check_id,position,definition_json,next_due_at)
                    VALUES (?,?,?,?,?) ON CONFLICT(server_id,check_id) DO UPDATE SET
                    position=excluded.position,definition_json=excluded.definition_json,next_due_at=excluded.next_due_at,
                    lease_id=NULL,lease_revision=NULL,lease_until=NULL,lease_token_hash=NULL""",
                    (server_id, item["id"], position, json.dumps(item, separators=(",", ":"), ensure_ascii=False), due))
            db.execute("""INSERT INTO server_check_configs (server_id,revision) VALUES (?,?)
                ON CONFLICT(server_id) DO UPDATE SET revision=excluded.revision""", (server_id, revision + 1))
            self._audit_account(db, identity, "checks_config_changed", server_id, details={
                "revision": revision + 1, "checks": [{key: item[key] for key in
                    ("id", "kind", "enabled", "interval_seconds", "timeout_seconds")} for item in checks]}, now=now)
            return {"server_id": server_id, "revision": revision + 1, "checks": checks}

    def run_check(self, server_id: str, check_id: str, payload: object, *, session_token: str | None=None,
                  now: int | None=None) -> ScheduledCheck:
        canonical_uuid(check_id)
        if not isinstance(payload, dict) or set(payload) != {"revision"} or not _integer(payload["revision"], 0, 2**63 - 1):
            raise ValueError("Expected check configuration revision")
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_server_session(db, session_token, server_id, "admin")
            self._check_server(db, server_id)
            if self._check_config(db, server_id)[0] != payload["revision"]:
                raise CheckError(409, "Check configuration changed; reload before running")
            row = db.execute("SELECT * FROM server_checks WHERE server_id=? AND check_id=?", (server_id,check_id)).fetchone()
            if row is None:
                raise CheckError(404, "Check not found")
            if not json.loads(row["definition_json"])["enabled"]:
                raise CheckError(409, "Enable this check before running it")
            if row["lease_until"] is not None and row["lease_until"] > now:
                raise CheckError(409, "Check is already running")
            if row["manual_requested_at"] is not None and now - row["manual_requested_at"] < 10:
                raise CheckError(429, "Wait ten seconds before running this check again")
            db.execute("UPDATE server_checks SET next_due_at=?,manual_requested_at=? WHERE server_id=? AND check_id=?", (now,now,server_id,check_id))
            self._audit_account(db, identity, "check_run_requested", server_id, check_id, now=now)
            return {"server_id": server_id, "check_id": check_id, "scheduled": True}

    @overload
    @staticmethod
    def _public_check_result(row: sqlite3.Row) -> ReceivedCheckResult: ...

    @overload
    @staticmethod
    def _public_check_result(row: None) -> None: ...

    @staticmethod
    def _public_check_result(row: sqlite3.Row | None) -> ReceivedCheckResult | None:
        return cast(ReceivedCheckResult, dict(json.loads(row["result_json"]), received_at=row["received_at"])) if row else None

    def checks_summary(self, server_id: str, *, session_token: str | None=None,
                       bot: tuple[int, int] | None=None, now: int | None=None) -> ChecksSummary:
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            db.execute("BEGIN")
            self._require_server_session(db, session_token, server_id, "viewer")
            if bot is not None and not self._bot_allowed(db, *bot, server_id):
                raise PermissionError("Server access denied")
            self._check_server(db, server_id)
            revision, seen = self._check_config(db, server_id)
            offline = self._monitoring_settings(db)["offline_seconds"]
            result: list[CheckSummary] = []
            for item in self._check_definitions(db, server_id):
                latest = self._public_check_result(db.execute("SELECT * FROM check_results WHERE server_id=? AND check_id=? ORDER BY id DESC LIMIT 1", (server_id,item["id"])).fetchone())
                if not item["enabled"]:
                    state = "disabled"
                elif latest is None:
                    state = "waiting"
                elif (now - latest["received_at"] > max(90, 2 * item["interval_seconds"])
                      or seen is None or now - seen > max(90, offline)):
                    state = "stale"
                else:
                    state = latest["status"]
                result.append(cast(CheckSummary, {**{key: item[key] for key in ("id", "name", "kind", "enabled", "interval_seconds", "timeout_seconds")},
                               "tls_alert_days": item.get("tls_alert_days"), "latest": latest, "state": state}))
            return {"server_id": server_id, "revision": revision, "worker_seen_at": seen, "checks": result}

    def check_history(self, server_id: str, check_id: str, limit: int=60, *,
                       session_token: str | None=None) -> CheckHistory:
        canonical_uuid(check_id)
        if not _integer(limit, 1, HISTORY_LIMIT):
            raise ValueError("Check history limit must be between 1 and 60")
        with self.connection() as db:
            db.execute("BEGIN")
            self._require_server_session(db, session_token, server_id, "viewer")
            self._check_server(db, server_id)
            if db.execute("SELECT 1 FROM server_checks WHERE server_id=? AND check_id=?", (server_id,check_id)).fetchone() is None:
                raise CheckError(404, "Check not found")
            rows = db.execute("SELECT * FROM check_results WHERE server_id=? AND check_id=? ORDER BY id DESC LIMIT ?", (server_id,check_id,limit))
            return {"server_id": server_id, "check_id": check_id, "results": [self._public_check_result(row) for row in rows]}

    def claim_check(self, server_id: str, token: str, payload: object, *,
                    now: int | None=None) -> LeaseEnvelope:
        if not isinstance(payload, dict) or set(payload) != {"protocol"} or type(payload["protocol"]) is not int or payload["protocol"] != 1:
            raise ValueError("Expected check protocol 1")
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            digest = self._check_agent(db, server_id, token)
            db.execute("""INSERT INTO server_check_configs(server_id,revision,worker_seen_at) VALUES (?,0,?)
                ON CONFLICT(server_id) DO UPDATE SET worker_seen_at=excluded.worker_seen_at""", (server_id,now))
            revision, _ = self._check_config(db, server_id)
            active = db.execute("SELECT COUNT(*) FROM server_checks WHERE server_id=? AND lease_until>?", (server_id,now)).fetchone()[0]
            if active >= 2:
                return {"lease": None}
            rows = db.execute("""SELECT * FROM server_checks WHERE server_id=? AND next_due_at<=?
                AND (lease_until IS NULL OR lease_until<=?) ORDER BY next_due_at,position,check_id""", (server_id,now,now))
            for row in rows:
                definition = json.loads(row["definition_json"])
                if not definition["enabled"]:
                    continue
                lease_id = str(uuid.uuid4())
                db.execute("""UPDATE server_checks SET lease_id=?,lease_revision=?,lease_until=?,lease_token_hash=?
                    WHERE server_id=? AND check_id=?""", (lease_id,revision,now+LEASE_SECONDS,digest,server_id,row["check_id"]))
                return build_agent_lease(
                    definition, lease_id=lease_id, check_id=row["check_id"],
                    config_revision=revision, expires_at=now + LEASE_SECONDS,
                )
            return {"lease": None}

    def record_check_result(self, server_id: str, check_id: str, token: str, payload: object, *,
                            now: int | None=None) -> CheckAccepted:
        canonical_uuid(check_id)
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            digest = self._check_agent(db, server_id, token)
            row = db.execute("SELECT * FROM server_checks WHERE server_id=? AND check_id=?", (server_id,check_id)).fetchone()
            if row is None:
                raise CheckError(409, "Check or lease is no longer current")
            if not isinstance(payload, dict) or not _integer(payload.get("config_revision"), 1, 2**63 - 1):
                raise ValueError("Invalid check configuration revision")
            if self._check_config(db, server_id)[0] != payload["config_revision"]:
                raise CheckError(409, "Check configuration changed")
            clean = validate_result(payload, json.loads(row["definition_json"]), now)
            encoded = json.dumps(clean, separators=(",", ":"), sort_keys=True)
            completed = db.execute("SELECT * FROM check_results WHERE server_id=? AND check_id=? AND lease_id=?", (server_id,check_id,payload["lease_id"])).fetchone()
            if completed is not None:
                if (completed["lease_until"] <= now or completed["config_revision"] != payload["config_revision"]
                        or not hmac.compare_digest(completed["agent_token_hash"], digest) or completed["result_json"] != encoded):
                    raise CheckError(409, "Check lease expired or result differs")
                return {"accepted": True}
            if (row["lease_id"] != payload["lease_id"] or row["lease_revision"] != payload["config_revision"]
                    or row["lease_until"] is None or row["lease_until"] <= now
                    or row["lease_token_hash"] is None or not hmac.compare_digest(row["lease_token_hash"], digest)):
                raise CheckError(409, "Check lease is no longer current")
            db.execute("""INSERT INTO check_results(server_id,check_id,lease_id,config_revision,lease_until,agent_token_hash,received_at,result_json)
                VALUES (?,?,?,?,?,?,?,?)""", (server_id,check_id,payload["lease_id"],payload["config_revision"],row["lease_until"],digest,now,encoded))
            definition = json.loads(row["definition_json"])
            db.execute("""UPDATE server_checks SET next_due_at=?,lease_id=NULL,lease_revision=NULL,lease_until=NULL,lease_token_hash=NULL
                WHERE server_id=? AND check_id=?""", (now+definition["interval_seconds"],server_id,check_id))
            # The result row is also the idempotency record; pruning it bounds
            # both history and duplicate metadata independently of UI reads.
            db.execute("""DELETE FROM check_results WHERE server_id=? AND check_id=? AND id NOT IN
                (SELECT id FROM check_results WHERE server_id=? AND check_id=? ORDER BY id DESC LIMIT 60)""", (server_id,check_id,server_id,check_id))
            events = evaluate_check_incidents(self, db, server_id, check_id, definition, clean, now=now)
            self._maintenance_notifications(db, events, now)
            return {"accepted": True}
