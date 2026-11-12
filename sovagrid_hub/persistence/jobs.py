# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Jigokuraku01
# Additional author attribution terms: see ATTRIBUTION.md.
"""Authorized command queues, broker evidence and transient job output."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
import uuid

from ..amnezia_actions import control_status, is_amnezia_command, status_command
from ..container_actions import (
    control_status as container_control_status,
    is_container_action_command,
    parse_command as parse_container_action_command,
    protected_inventory as protected_container_inventory,
    result as container_action_result,
)
from ..container_log_actions import (
    parse_command as parse_container_log_command,
    safe_output as safe_container_log_output,
)
from ..process_actions import validate_snapshot as validate_process_snapshot
from ..service_actions import (
    build_service_command,
    control_status as service_control_status,
    is_service_command,
    status_command as service_status_command,
)
from ..vpn_actions import is_vpn_command
from .commands import _control_kind_matches, _job_list_output, validate_command
from .constants import (
    JOURNAL_MIN_INTERVAL_SECONDS,
    JOURNAL_OUTPUT_LIMIT,
    JOURNAL_OUTPUT_TTL_SECONDS,
)
from .errors import (
    AmneziaControlUnavailable,
    ContainerControlUnavailable,
    IdempotencyConflict,
    JournalRateLimited,
    ServiceControlUnavailable,
)


class JobStore:
    """Authorized command queues, broker evidence and transient job output.

    Composed by Store; uses its connection and authorization helpers.
    Methods keep their write transactions local to the owning operation.
    """

    def _prune_journal_outputs(self):
        now = time.monotonic()
        self._journal_outputs = {key: value for key, value in self._journal_outputs.items()
                                 if value[0] > now}
        while len(self._journal_outputs) > JOURNAL_OUTPUT_LIMIT:
            oldest = min(self._journal_outputs, key=lambda key: self._journal_outputs[key][0])
            self._journal_outputs.pop(oldest, None)

    def prune_journal_outputs(self):
        """Run from Hub's ten-second maintenance sweep, including when idle."""
        with self._journal_lock:
            self._prune_journal_outputs()

    def journal_units(self, server_id: str, now: int | None = None) -> list[str] | None:
        """Advertised local allowlist from the latest authenticated, online Agent report."""
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            server = db.execute("SELECT last_seen FROM servers WHERE id=?", (server_id,)).fetchone()
            if server is None:
                return None
            offline_seconds = self._monitoring_settings(db)["offline_seconds"]
            if server["last_seen"] is None or now - server["last_seen"] > offline_seconds:
                return []
            row = db.execute("SELECT details_json FROM metrics WHERE server_id=? ORDER BY collected_at DESC, id DESC LIMIT 1",
                             (server_id,)).fetchone()
            return json.loads(row["details_json"]).get("journal_units", []) if row else []

    def latest_amnezia_control_job(self, server_id: str, target: str = "awg2",
                                   *, session_token=None) -> dict | None:
        """Return the latest exact status probe, never a generic command result."""
        command_hash = hashlib.sha256(status_command(target).encode()).hexdigest()
        with self.connection() as db:
            self._require_server_session(db, session_token, server_id, "viewer")
            row = db.execute("""SELECT state, exit_code, output, completed_at FROM jobs
                                WHERE server_id=? AND source='web' AND command_sha256=?
                                ORDER BY jobs.rowid DESC LIMIT 1""",
                             (server_id, command_hash)).fetchone()
        return dict(row) if row else None

    def latest_service_control_job(self, server_id: str, unit: str,
                                   *, session_token=None) -> dict | None:
        """Return a status only if no later or uncertain mutation can stale it."""
        with self.connection() as db:
            self._require_server_session(db, session_token, server_id, "viewer")
            return self._ready_service_status(db, server_id, unit, int(time.time()))

    def latest_container_control_job(self, server_id: str, ident: str,
                                     *, session_token=None) -> dict | None:
        with self.connection() as db:
            self._require_server_session(db, session_token, server_id, "viewer")
            return self._ready_container_status(db, server_id, ident, int(time.time()))

    @staticmethod
    def _ready_container_status(db, server_id: str, ident: str, now: int) -> dict | None:
        status = db.execute("""SELECT j.rowid AS job_rowid,j.state,j.exit_code,j.output,j.completed_at
                FROM jobs j JOIN container_control_jobs c ON c.job_id=j.id
                WHERE j.server_id=? AND j.source='web' AND j.control_kind='container'
                  AND c.engine='docker' AND c.action='status' AND c.container_id=?
                ORDER BY j.rowid DESC LIMIT 1""", (server_id, ident)).fetchone()
        if status is None or container_control_status(dict(status), now, ident)["source_status"] != "ok":
            return None
        stale = db.execute("""SELECT 1 FROM jobs j
                JOIN container_control_jobs c ON c.job_id=j.id
                WHERE j.server_id=? AND j.source='web' AND j.control_kind='container'
                  AND c.engine='docker' AND c.container_id=? AND c.action<>'status'
                  AND (j.rowid>=? OR j.state IN ('queued','delivered')
                       OR j.completed_at IS NULL OR j.completed_at>=?) LIMIT 1""",
                (server_id, ident, status["job_rowid"], status["completed_at"])).fetchone()
        return None if stale else dict(status)

    def _fresh_container_inventory(self, db, server_id: str, ident: str, now: int) -> dict:
        server = db.execute("SELECT last_seen FROM servers WHERE id=?", (server_id,)).fetchone()
        if server is None:
            raise KeyError("Server not found")
        if server["last_seen"] is None or not 0 <= now - server["last_seen"] <= 120:
            raise ContainerControlUnavailable("Current Docker inventory is unavailable")
        last_metric = db.execute("SELECT id FROM metrics WHERE server_id=? ORDER BY id DESC LIMIT 1",
                                 (server_id,)).fetchone()
        with self._processes_lock:
            cached = self._latest_containers.get(server_id)
        if (last_metric is None or cached is None or cached[1] != last_metric["id"] or
                cached[2] is None):
            raise ContainerControlUnavailable("Current Docker inventory is unavailable")
        engines = [engine for engine in cached[2]["engines"]
                   if engine["engine"] == "docker" and engine["source_status"] == "ok"
                   and not engine["truncated"]]
        if len(engines) != 1:
            raise ContainerControlUnavailable("Complete Docker inventory is unavailable")
        items = [item for item in engines[0]["containers"] if item["id"] == ident]
        if len(items) != 1:
            raise ContainerControlUnavailable("Container is not in the complete Docker inventory")
        item = items[0]
        if protected_container_inventory(item["name"], item["image"]):
            raise PermissionError("Protected container cannot be controlled")
        return item

    @staticmethod
    def _ready_service_status(db, server_id: str, unit: str, now: int) -> dict | None:
        """A new status must finish after every earlier mutation of this unit."""
        status_hash = hashlib.sha256(service_status_command(unit).encode()).hexdigest()
        status = db.execute("""SELECT jobs.rowid AS job_rowid,state,exit_code,output,completed_at
                               FROM jobs WHERE server_id=? AND source='web' AND command_sha256=?
                               ORDER BY jobs.rowid DESC LIMIT 1""",
                            (server_id, status_hash)).fetchone()
        if status is None or service_control_status(dict(status), now, unit)["source_status"] != "ok":
            return None
        mutation_hashes = tuple(hashlib.sha256(build_service_command(
            {"action": action, "unit": unit}).encode()).hexdigest()
            for action in ("start", "stop", "restart"))
        stale = db.execute("""SELECT 1 FROM jobs WHERE server_id=? AND source='web'
                              AND command_sha256 IN (?,?,?)
                              AND (jobs.rowid>=? OR state IN ('queued','delivered')
                                   OR completed_at IS NULL OR completed_at>=?) LIMIT 1""",
                           (server_id, *mutation_hashes, status["job_rowid"],
                            status["completed_at"])).fetchone()
        return None if stale else dict(status)

    def request_command(self, server_id: str, actor_user_id: int, chat_id: int, command: str,
                        now: int | None = None) -> str:
        now = int(time.time()) if now is None else now
        command = validate_command(command)
        code = secrets.token_urlsafe(12)
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            role = db.execute("SELECT role FROM bot_users WHERE user_id=? AND chat_id=?",
                              (actor_user_id, chat_id)).fetchone()
            if role is None or role["role"] != "admin":
                raise PermissionError("Telegram admin binding required")
            if not self._bot_allowed(db, actor_user_id, chat_id, server_id, "admin"):
                raise PermissionError("Telegram server access denied")
            row = db.execute("SELECT remote_commands_enabled FROM servers WHERE id=?", (server_id,)).fetchone()
            if row is None:
                raise KeyError("Server not found")
            if not row["remote_commands_enabled"]:
                raise PermissionError("Remote commands are disabled for this server")
            self._reject_agent_maintenance(db, server_id, now)
            db.execute("DELETE FROM pending_commands WHERE expires_at < ?", (now,))
            db.execute("INSERT INTO pending_commands VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (hashlib.sha256(code.encode()).hexdigest(), server_id, actor_user_id, chat_id,
                        command, now, now + 60))
            self._audit(db, f"telegram:{actor_user_id}", "command_requested", server_id,
                        details={"command_sha256": hashlib.sha256(command.encode()).hexdigest()}, now=now)
        return code

    def queue_web_job(self, server_id: str, session_token: str, command: str,
                      idempotency_key: str | None = None, now: int | None = None,
                      require_amnezia_ready: str | None = None, *, audit_action: str = "command_queued",
                      audit_details: dict | None = None,
                      require_service_ready: str | None = None,
                      require_container_ready: str | None = None,
                      allow_service_marker: bool = False,
                      allow_vpn_marker: bool = False,
                      allow_amnezia_marker: bool = False,
                      allow_container_action_marker: bool = False) -> tuple[dict, bool]:
        """Queue once per admin session and optional client-generated request key."""
        if audit_action not in ("command_queued", "journal_requested", "process_inventory_requested",
                                "container_logs_requested"):
            raise ValueError("Invalid audit action")
        if sum((allow_service_marker, allow_vpn_marker, allow_amnezia_marker,
                allow_container_action_marker)) > 1:
            raise ValueError("A job can use only one control protocol")
        control_kind = ("service" if allow_service_marker else "vpn" if allow_vpn_marker else
                        "amnezia" if allow_amnezia_marker else
                        "container" if allow_container_action_marker else "generic")
        command = validate_command(command,
                                   allow_journal_marker=audit_action == "journal_requested",
                                   allow_process_marker=audit_action == "process_inventory_requested",
                                   allow_container_log_marker=audit_action == "container_logs_requested",
                                   allow_container_action_marker=allow_container_action_marker,
                                   allow_service_marker=allow_service_marker,
                                   allow_vpn_marker=allow_vpn_marker,
                                   allow_amnezia_marker=allow_amnezia_marker)
        if control_kind != "generic" and not _control_kind_matches(command, control_kind):
            raise ValueError("Control requires an exact structured command")
        if control_kind == "service":
            _, action, unit = command.split(" ")
            if action != "status" and require_service_ready != unit:
                raise ValueError("Service mutation needs matching status preflight")
        if control_kind == "amnezia":
            _, action, target = command.split(" ", 3)[:3]
            if action != "status" and require_amnezia_ready != target:
                raise ValueError("Amnezia operation needs matching status preflight")
        container_action = (parse_container_action_command(command)
                            if control_kind == "container" else None)
        if container_action is not None:
            action, _engine, ident = container_action
            if action != "status" and require_container_ready != ident:
                raise ValueError("Container mutation needs matching status preflight")
            audit_details = {"container_action": action,
                             "container_id_sha256": hashlib.sha256(ident.encode()).hexdigest(),
                             "engine": "docker"}
        container_target = (parse_container_log_command(command)
                            if audit_action == "container_logs_requested" else None)
        if idempotency_key is not None:
            if not isinstance(idempotency_key, str):
                raise ValueError("Idempotency-Key must be a UUID")
            try:
                parsed = uuid.UUID(idempotency_key)
            except (ValueError, AttributeError) as exc:
                raise ValueError("Idempotency-Key must be a UUID") from exc
            if str(parsed) != idempotency_key:
                raise ValueError("Idempotency-Key must be a canonical UUID")
        now = int(time.time()) if now is None else now
        token_hash = hashlib.sha256(session_token.encode()).hexdigest()
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_server_session(db, session_token, server_id, "admin", now)
            self._reject_agent_maintenance(db, server_id, now)
            if idempotency_key is not None:
                previous = db.execute("""SELECT id, server_id, source, state, created_at,
                                             command_sha256, control_kind FROM jobs
                                        WHERE session_token_hash=? AND idempotency_key=?""",
                                      (token_hash, idempotency_key)).fetchone()
                if previous is not None:
                    if (previous["server_id"] != server_id or
                            previous["command_sha256"] != hashlib.sha256(command.encode()).hexdigest() or
                            previous["control_kind"] != control_kind):
                        raise IdempotencyConflict("Idempotency-Key was used for another command")
                    if container_action is not None:
                        sidecar = db.execute("""SELECT engine,action,container_id
                            FROM container_control_jobs WHERE job_id=?""",
                            (previous["id"],)).fetchone()
                        if (sidecar is None or tuple(sidecar) !=
                                (container_action[1], container_action[0], container_action[2])):
                            raise IdempotencyConflict("Container job provenance changed")
                    return ({key: previous[key] for key in ("id", "server_id", "source", "state", "created_at")}, False)
            server = db.execute("SELECT remote_commands_enabled, last_seen FROM servers WHERE id=?", (server_id,)).fetchone()
            if server is None:
                raise KeyError("Server not found")
            if not server["remote_commands_enabled"]:
                raise PermissionError("Remote commands are disabled for this server")
            if container_action is not None:
                self._fresh_container_inventory(db, server_id, container_action[2], now)
                if container_action[0] != "status" and self._ready_container_status(
                        db, server_id, container_action[2], now) is None:
                    raise ContainerControlUnavailable("Container control is unavailable; check status first")
            if container_target is not None:
                engine, ident, lines = container_target
                with self._processes_lock:
                    cached = self._latest_containers.get(server_id)
                if (server["last_seen"] is None or not 0 <= now - server["last_seen"] <= 120 or
                        cached is None or cached[2] is None):
                    raise PermissionError("Fresh container inventory is unavailable")
                sources = [source for source in cached[2]["engines"]
                           if source["engine"] == engine and source["source_status"] == "ok"
                           and not source["truncated"]]
                if len(sources) != 1 or not any(item["id"] == ident
                                                for item in sources[0]["containers"]):
                    raise PermissionError("Container is not in the complete inventory")
                # Audit identifiers, never log content or the raw command.
                audit_details = {"engine": engine,
                                 "container_id_sha256": hashlib.sha256(ident.encode()).hexdigest(),
                                 "lines": lines}
            if audit_action in ("journal_requested", "container_logs_requested"):
                recent = db.execute("""SELECT 1 FROM audit_events a
                    JOIN jobs j ON j.id=a.subject_id
                    WHERE a.at>? AND a.action=? AND a.server_id=?
                      AND j.server_id=? AND j.session_token_hash=? LIMIT 1""",
                                    (now - JOURNAL_MIN_INTERVAL_SECONDS, audit_action, server_id,
                                     server_id, token_hash)).fetchone()
                if recent is not None:
                    raise JournalRateLimited("Подождите 20 секунд перед следующим запросом диагностических данных")
            if require_amnezia_ready:
                status_hash = hashlib.sha256(status_command(require_amnezia_ready).encode()).hexdigest()
                status_row = db.execute("""SELECT state, exit_code, output, completed_at FROM jobs
                                          WHERE server_id=? AND source='web' AND command_sha256=?
                                          ORDER BY jobs.rowid DESC LIMIT 1""",
                                        (server_id, status_hash)).fetchone()
                control = control_status(dict(status_row) if status_row else None, now,
                                         require_amnezia_ready)
                if (control["source_status"] != "ok" or not control["enrolled"] or
                        control["recovery_required"]):
                    raise AmneziaControlUnavailable("Amnezia control is unavailable or requires recovery")
            if require_service_ready:
                if self._ready_service_status(db, server_id, require_service_ready, now) is None:
                    raise ServiceControlUnavailable("Service control is unavailable; check status first")
            job_id = str(uuid.uuid4())
            db.execute("""INSERT INTO jobs
                       (id, server_id, actor_user_id, chat_id, source, session_token_hash,
                        idempotency_key, command_sha256, control_kind, command, state, created_at)
                       VALUES (?, ?, 0, 0, 'web', ?, ?, ?, ?, ?, 'queued', ?)""",
                       (job_id, server_id, token_hash, idempotency_key,
                        hashlib.sha256(command.encode()).hexdigest(), control_kind,
                        command, now))
            if container_action is not None:
                db.execute("""INSERT INTO container_control_jobs
                    (job_id,engine,action,container_id) VALUES (?,?,?,?)""",
                    (job_id, container_action[1], container_action[0], container_action[2]))
            self._audit_account(db, identity, audit_action, server_id, job_id,
                        details={"source": "web", "command_sha256": hashlib.sha256(command.encode()).hexdigest(),
                                 **(audit_details or {})}, now=now)
        return ({"id": job_id, "server_id": server_id, "source": "web", "state": "queued", "created_at": now}, True)

    def confirm_command(self, code: str, actor_user_id: int, chat_id: int, now: int | None = None) -> dict | None:
        now = int(time.time()) if now is None else now
        if not code or len(code) > 100:
            return None
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            role = db.execute("SELECT role FROM bot_users WHERE user_id=? AND chat_id=?",
                              (actor_user_id, chat_id)).fetchone()
            if role is None or role["role"] != "admin":
                return None
            row = db.execute("SELECT p.*, s.remote_commands_enabled FROM pending_commands p JOIN servers s ON s.id=p.server_id WHERE code_hash=?",
                             (hashlib.sha256(code.encode()).hexdigest(),)).fetchone()
            if row is not None and self._agent_maintenance_active(db, row["server_id"], now):
                return None
            if row is None or row["expires_at"] < now or row["actor_user_id"] != actor_user_id or row["chat_id"] != chat_id or not row["remote_commands_enabled"] or not self._bot_allowed(db, actor_user_id, chat_id, row["server_id"], "admin"):
                return None
            db.execute("DELETE FROM pending_commands WHERE code_hash=?", (row["code_hash"],))
            try:
                validate_command(row["command"])
            except ValueError:
                self._audit(db, f"telegram:{actor_user_id}", "command_cancelled", row["server_id"],
                            details={"reason": "reserved_control_protocol"}, now=now)
                return None
            job_id = str(uuid.uuid4())
            db.execute("INSERT INTO jobs (id, server_id, actor_user_id, chat_id, command, state, created_at) VALUES (?, ?, ?, ?, ?, 'queued', ?)",
                       (job_id, row["server_id"], actor_user_id, chat_id, row["command"], now))
            self._audit(db, f"telegram:{actor_user_id}", "command_queued", row["server_id"], job_id, now=now)
            return {"id": job_id, "server_id": row["server_id"], "state": "queued"}

    def lease_job(self, server_id: str, now: int | None = None,
                  *, agent_token: str | None = None) -> dict | None:
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            # The HTTP handler's initial bearer check may have completed before
            # token rotation. Authorize again under the same write lock that
            # claims and clears a queued command.
            if agent_token is not None:
                if not agent_token or len(agent_token) > 256:
                    return None
                server = db.execute("SELECT agent_token_hash FROM servers WHERE id=?", (server_id,)).fetchone()
                if (server is None or not hmac.compare_digest(
                        server["agent_token_hash"], hashlib.sha256(agent_token.encode()).hexdigest())):
                    return None
            if self._agent_maintenance_active(db, server_id, now):
                return None
            revoked = 0
            rejected_protocol = 0
            for queued in db.execute("""SELECT id,source,session_token_hash,actor_user_id,chat_id,
                                              command,control_kind
                    FROM jobs WHERE server_id=? AND state='queued'""", (server_id,)).fetchall():
                valid_protocol = _control_kind_matches(queued["command"], queued["control_kind"])
                if valid_protocol and queued["control_kind"] == "container":
                    sidecar = db.execute("""SELECT engine,action,container_id
                        FROM container_control_jobs WHERE job_id=?""", (queued["id"],)).fetchone()
                    action, engine, ident = parse_container_action_command(queued["command"])
                    valid_protocol = sidecar is not None and tuple(sidecar) == (engine, action, ident)
                if ((queued["control_kind"] != "generic" and queued["source"] != "web") or
                        not valid_protocol):
                    db.execute("UPDATE jobs SET state='cancelled',command='',completed_at=? WHERE id=?",
                               (now, queued["id"]))
                    rejected_protocol += 1
                    continue
                if queued["source"] == "web":
                    identity = db.execute("""SELECT u.* FROM sessions s JOIN hub_users u ON u.id=s.user_id
                        WHERE s.token_hash=? AND s.expires_at>? AND u.enabled=1""",
                        (queued["session_token_hash"], now)).fetchone()
                    allowed = identity is not None and self._user_allowed(db, identity, server_id, "admin")
                else:
                    allowed = self._bot_allowed(db, queued["actor_user_id"], queued["chat_id"], server_id, "admin")
                if not allowed:
                    db.execute("UPDATE jobs SET state='cancelled',command='',completed_at=? WHERE id=?",
                               (now, queued["id"]))
                    revoked += 1
            if revoked:
                self._audit(db, "system", "queued_jobs_cancelled", server_id,
                            details={"count": revoked, "reason": "access_revoked"}, now=now)
            if rejected_protocol:
                self._audit(db, "system", "queued_jobs_cancelled", server_id,
                            details={"count": rejected_protocol,
                                     "reason": "reserved_control_protocol"}, now=now)
            server = db.execute("SELECT remote_commands_enabled FROM servers WHERE id=?", (server_id,)).fetchone()
            if server is None or not server["remote_commands_enabled"]:
                return None
            job = db.execute("""SELECT j.* FROM jobs j WHERE j.server_id=? AND j.state='queued'
                                ORDER BY j.created_at, j.id LIMIT 1""", (server_id,)).fetchone()
            if job is None:
                return None
            db.execute("UPDATE jobs SET state='delivered', command='', delivered_at=? WHERE id=?", (now, job["id"]))
            self._audit(db, f"agent:{server_id}", "command_delivered", server_id, job["id"], now=now)
            return {"id": job["id"], "command": job["command"],
                    "timeout_seconds": (135 if is_amnezia_command(job["command"]) else
                                        105 if is_vpn_command(job["command"]) else
                                        60 if is_service_command(job["command"]) else
                                        40 if is_container_action_command(job["command"]) else 15),
                    "output_limit_bytes": 8192}

    def cancel_undisclosed_job(self, server_id: str, job_id: str, now: int | None = None) -> None:
        """Record a revoked lease that was withheld from the HTTP response."""
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            cancelled = db.execute("""UPDATE jobs SET state='cancelled', completed_at=?
                WHERE id=? AND server_id=? AND state='delivered'""", (now, job_id, server_id)).rowcount
            if cancelled:
                self._audit(db, "system", "command_cancelled", server_id, job_id,
                            details={"reason": "agent_token_rotated_before_disclosure"}, now=now)

    def finish_job(self, server_id: str, job_id: str, state: str, exit_code: int | None,
                   output: str, now: int | None = None) -> dict | None:
        if state not in ("succeeded", "failed", "timed_out", "output_limited"):
            raise ValueError("Invalid job state")
        if not isinstance(output, str) or len(output.encode("utf-8")) > 8192:
            raise ValueError("Output exceeds 8192 bytes")
        if exit_code is not None and (isinstance(exit_code, bool) or not isinstance(exit_code, int)):
            raise ValueError("Invalid exit code")
        now = int(time.time()) if now is None else now
        with self._journal_lock:
            with self.connection() as db:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute("SELECT * FROM jobs WHERE id=? AND server_id=?", (job_id, server_id)).fetchone()
                if row is None:
                    return None
                special = db.execute("""SELECT action,details FROM audit_events
                    WHERE action IN ('journal_requested','process_inventory_requested',
                                     'container_logs_requested')
                      AND server_id=? AND subject_id=? LIMIT 1""",
                                     (server_id, job_id)).fetchone()
                transient = special is not None
                process_job = special is not None and special["action"] == "process_inventory_requested"
                container_log_job = special is not None and special["action"] == "container_logs_requested"
                just_completed = row["state"] == "delivered"
                if just_completed:
                    if process_job:
                        # A compromised or older Agent must not place arbitrary
                        # text in the transient process view. Fail closed.
                        try:
                            request = json.loads(special["details"])
                            if state != "succeeded" or exit_code != 0:
                                output = "Process inventory unavailable"
                            else:
                                output = validate_process_snapshot(output,
                                    request["after_pid"], request["limit"],
                                    request["filter_sha256"], now)
                        except (KeyError, TypeError, ValueError):
                            state, exit_code, output = "failed", None, "Process inventory response was invalid"
                    if container_log_job and (not safe_container_log_output(output) or
                                              (state == "succeeded" and exit_code != 0)):
                        state, exit_code, output = "failed", None, "Container log response was invalid"
                    if row["control_kind"] == "container":
                        target = db.execute("""SELECT engine,action,container_id
                            FROM container_control_jobs WHERE job_id=?""", (job_id,)).fetchone()
                        action = target["action"] if target is not None else None
                        try:
                            if target is None or target["engine"] != "docker":
                                raise ValueError("Missing container job provenance")
                            public = container_action_result(output, action, target["container_id"])
                            expected = ("succeeded", 0) if public["result"] == "ok" else (
                                ("timed_out", None) if public["result"] == "uncertain" else
                                ("failed", None))
                            if (state, exit_code) != expected:
                                raise ValueError("Container job result state mismatch")
                            output = json.dumps(public, separators=(",", ":"))
                        except ValueError:
                            # The POST may have happened even if the reply was
                            # lost or malformed. Never describe a mutation as
                            # a known failure that a user could blindly retry.
                            state = "failed" if action == "status" else "timed_out"
                            exit_code = None
                            output = ("Container status unavailable" if action == "status" else
                                      "Container action outcome uncertain")
                    db.execute("UPDATE jobs SET state=?, completed_at=?, exit_code=?, output=? WHERE id=?",
                               (state, now, exit_code, "" if transient else output, job_id))
                    self._audit(db, f"agent:{server_id}", "command_completed", server_id, job_id,
                                {"state": state, "exit_code": exit_code}, now=now)
                    if (row["source"] == "telegram" and
                            self._bot_allowed(db, row["actor_user_id"], row["chat_id"],
                                              server_id, "admin")):
                        self._queue_telegram_notice(db, kind="job_result", source_id=job_id,
                            user_id=row["actor_user_id"], chat_id=row["chat_id"],
                            server_id=server_id, now=now)
                updated = db.execute("SELECT id, server_id, actor_user_id, chat_id, source, state, created_at, delivered_at, completed_at, exit_code, output FROM jobs WHERE id=?", (job_id,)).fetchone()
                result = dict(updated) | {"just_completed": just_completed}
            if just_completed and transient:
                self._prune_journal_outputs()
                self._journal_outputs[job_id] = (time.monotonic() + JOURNAL_OUTPUT_TTL_SECONDS, output)
                self._prune_journal_outputs()
            return result

    def jobs(self, limit: int = 100, *, session_token=None) -> list[dict]:
        with self.connection() as db:
            identity = self._require_admin_session(db, session_token) if session_token is not None else None
            visible = self._visible_server_ids(db, identity=identity, role="admin")
            if visible is not None and not visible:
                return []
            query = "SELECT j.id, j.server_id, s.name AS server_name, j.actor_user_id, j.chat_id, j.source, j.state, j.created_at, j.delivered_at, j.completed_at, j.exit_code, j.output, j.control_kind FROM jobs j JOIN servers s ON s.id=j.server_id"
            args = []
            if visible is not None:
                query += " WHERE j.server_id IN (" + ",".join("?" for _ in visible) + ")"
                args.extend(sorted(visible))
            rows = db.execute(query + " ORDER BY j.created_at DESC, j.id DESC LIMIT ?", (*args, limit)).fetchall()
        summaries = []
        for row in rows:
            summary = dict(row)
            summary["output"] = _job_list_output(summary["output"], summary.pop("control_kind"))
            summaries.append(summary)
        return summaries

    def job(self, job_id: str, session_token: str | None = None) -> dict | None:
        with self._journal_lock:
            with self.connection() as db:
                row = db.execute("SELECT j.id, j.server_id, s.name AS server_name, j.actor_user_id, j.chat_id, j.source, j.session_token_hash, j.state, j.created_at, j.delivered_at, j.completed_at, j.exit_code, j.output FROM jobs j JOIN servers s ON s.id=j.server_id WHERE j.id=?", (job_id,)).fetchone()
                if row is None:
                    return None
                if session_token is not None:
                    self._require_server_session(db, session_token, row["server_id"], "admin")
                transient = db.execute("""SELECT 1 FROM audit_events
                    WHERE action IN ('journal_requested','process_inventory_requested',
                                     'container_logs_requested')
                      AND subject_id=? LIMIT 1""", (job_id,)).fetchone() is not None
            result = dict(row)
            if transient:
                if (not session_token or hashlib.sha256(session_token.encode()).hexdigest() !=
                        result["session_token_hash"]):
                    raise PermissionError("Transient result belongs to another session")
                self._prune_journal_outputs()
                cached = self._journal_outputs.get(job_id)
                result["transient_output"] = True
                result["output_expired"] = cached is None and result["state"] in (
                    "succeeded", "failed", "timed_out", "output_limited")
                result["output"] = cached[1] if cached is not None else ""
            result.pop("session_token_hash", None)
            return result

    def job_for_bot(self, job_id: str, actor_user_id: int, chat_id: int) -> dict | None:
        with self.connection() as db:
            row = db.execute("SELECT id, server_id, state, created_at, completed_at, exit_code, output FROM jobs WHERE id=? AND actor_user_id=? AND chat_id=?",
                             (job_id, actor_user_id, chat_id)).fetchone()
            if row is not None and not self._bot_allowed(db, actor_user_id, chat_id, row["server_id"], "admin"):
                return None
        return dict(row) if row else None
