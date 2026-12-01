# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Read broker status evidence in the caller's SQLite transaction."""

from __future__ import annotations

import sqlite3
from typing import cast
from ..job_types import JobSnapshot
import hashlib

from ..amnezia_actions import control_status as amnezia_control_status
from ..amnezia_actions import status_command as amnezia_status_command
from ..container_actions import control_status as container_control_status
from ..service_actions import build_service_command
from ..service_actions import control_status as service_control_status
from ..service_actions import status_command as service_status_command
from .errors import AmneziaControlUnavailable


def amnezia_status_hash(target: str) -> str:
    return hashlib.sha256(amnezia_status_command(target).encode()).hexdigest()


def latest_amnezia_status(db: sqlite3.Connection, server_id: str, command_hash: str) -> JobSnapshot | None:
    row = db.execute("""SELECT state, exit_code, output, completed_at FROM jobs
                                WHERE server_id=? AND source='web' AND command_sha256=?
                                ORDER BY jobs.rowid DESC LIMIT 1""",
                     (server_id, command_hash)).fetchone()
    return cast(JobSnapshot, dict(row)) if row else None


def require_amnezia_ready(db: sqlite3.Connection, server_id: str, target: str, now: int) -> None:
    status = latest_amnezia_status(db, server_id, amnezia_status_hash(target))
    control = amnezia_control_status(status, now, target)
    if (control["source_status"] != "ok" or not control["enrolled"] or
            control["recovery_required"]):
        raise AmneziaControlUnavailable("Amnezia control is unavailable or requires recovery")


def ready_container_status(db: sqlite3.Connection, server_id: str, ident: str, now: int) -> JobSnapshot | None:
    status = db.execute("""SELECT j.rowid AS job_rowid,j.state,j.exit_code,j.output,j.completed_at
                FROM jobs j JOIN container_control_jobs c ON c.job_id=j.id
                WHERE j.server_id=? AND j.source='web' AND j.control_kind='container'
                  AND c.engine='docker' AND c.action='status' AND c.container_id=?
                ORDER BY j.rowid DESC LIMIT 1""", (server_id, ident)).fetchone()
    if status is None or container_control_status(cast(JobSnapshot, dict(status)), now, ident)["source_status"] != "ok":
        return None

    stale = db.execute("""SELECT 1 FROM jobs j
                JOIN container_control_jobs c ON c.job_id=j.id
                WHERE j.server_id=? AND j.source='web' AND j.control_kind='container'
                  AND c.engine='docker' AND c.container_id=? AND c.action<>'status'
                  AND (j.rowid>=? OR j.state IN ('queued','delivered')
                       OR j.completed_at IS NULL OR j.completed_at>=?) LIMIT 1""",
                (server_id, ident, status["job_rowid"], status["completed_at"])).fetchone()
    return None if stale else cast(JobSnapshot, dict(status))


def ready_service_status(db: sqlite3.Connection, server_id: str, unit: str, now: int) -> JobSnapshot | None:
    """A new status must finish after every earlier mutation of this unit."""
    status_hash = hashlib.sha256(service_status_command(unit).encode()).hexdigest()
    status = db.execute("""SELECT jobs.rowid AS job_rowid,state,exit_code,output,completed_at
                               FROM jobs WHERE server_id=? AND source='web' AND command_sha256=?
                               ORDER BY jobs.rowid DESC LIMIT 1""",
                        (server_id, status_hash)).fetchone()
    if status is None or service_control_status(cast(JobSnapshot, dict(status)), now, unit)["source_status"] != "ok":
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
    return None if stale else cast(JobSnapshot, dict(status))
