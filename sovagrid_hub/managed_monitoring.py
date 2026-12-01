# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Private scrape exporter for the installation's dedicated Prometheus."""

from __future__ import annotations

import hashlib
import hmac
import os
from contextlib import closing
from pathlib import Path
import re
import sqlite3
import time
from typing import cast

from .detailed_monitoring import DetailedMonitoringError, METRIC_NAMES, valid_server_id
from .persistence.context import StoreContext
from .monitoring_types import ManagedMonitoringStatus

MANAGED_SOURCE_ID = "sovagrid-managed"
MANAGED_ORIGIN = "http://127.0.0.1:9090"
EXPORT_PATH = "/internal/metrics/prometheus"
DIGEST = re.compile(r"[0-9a-f]{64}")
SCRAPE_BEARER = re.compile(r"Bearer ([A-Za-z0-9_-]{43})")
FRESHNESS_SECONDS = 90
MAX_EXPORT_TARGETS = 1024


def require_host_monitoring_command() -> None:
    if os.getpid() != 1 or os.getuid() != 10001 or os.geteuid() != 10001:
        raise PermissionError("Managed monitoring requires a host-authorized one-shot Hub container")


def migrate_managed_monitoring(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS managed_monitoring(
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        revision INTEGER NOT NULL,
        exporter_token_sha256 TEXT CHECK(exporter_token_sha256 IS NULL OR length(exporter_token_sha256)=64))""")


def _managed_monitoring_row(db: sqlite3.Connection) -> sqlite3.Row | None:
    return cast(sqlite3.Row | None, db.execute("SELECT revision,exporter_token_sha256 FROM managed_monitoring WHERE singleton=1").fetchone())


def _status(row: sqlite3.Row | None) -> ManagedMonitoringStatus:
    return ({"enabled": row["exporter_token_sha256"] is not None, "revision": row["revision"]}
            if row is not None else {"enabled": False, "revision": 0})


def read_managed_monitoring_status(db_path: str | Path) -> ManagedMonitoringStatus:
    """Read live state without running migrations or opening a writable SQLite connection."""
    try:
        uri = Path(db_path).absolute().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=4)) as db:
            db.row_factory = sqlite3.Row
            return _status(_managed_monitoring_row(db))
    except sqlite3.Error:
        raise ValueError("Managed monitoring status unavailable") from None


class ManagedMonitoringStore(StoreContext):
    def managed_monitoring_status(self) -> ManagedMonitoringStatus:
        with self.connection() as db:
            return _status(_managed_monitoring_row(db))

    def set_managed_monitoring(self, revision: object, digest: object) -> ManagedMonitoringStatus:
        require_host_monitoring_command()
        if type(revision) is not int or not 0 <= revision <= 2**63 - 2:
            raise ValueError("Invalid managed monitoring revision")
        if digest is not None and (not isinstance(digest, str) or not DIGEST.fullmatch(digest)):
            raise ValueError("Expected a lowercase SHA-256 digest")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = _managed_monitoring_row(db)
            current_revision = row["revision"] if row is not None else 0
            old_digest = row["exporter_token_sha256"] if row is not None else None
            if current_revision != revision:
                raise ValueError("Managed monitoring revision changed")
            if old_digest != digest:
                current_revision += 1
                db.execute("""INSERT INTO managed_monitoring VALUES (1,?,?)
                    ON CONFLICT(singleton) DO UPDATE SET revision=excluded.revision,
                    exporter_token_sha256=excluded.exporter_token_sha256""", (current_revision, digest))
                self._audit_account(db, None, "managed_monitoring_changed",
                                    details={"enabled": digest is not None, "revision": current_revision})
            return {"enabled": digest is not None, "revision": current_revision}

    def _require_scrape_bearer(self, db: sqlite3.Connection, authorization: str) -> None:
        row = _managed_monitoring_row(db)
        digest = row["exporter_token_sha256"] if row is not None else None
        if digest is None:
            raise DetailedMonitoringError(404, "Not found")
        match = SCRAPE_BEARER.fullmatch(authorization)
        if match is None or not hmac.compare_digest(hashlib.sha256(match[1].encode("ascii")).hexdigest(), digest):
            raise DetailedMonitoringError(401, "Unauthorized")

    def scrape_managed_monitoring(self, authorization: str) -> bytes:
        now = int(time.time())
        cutoff = now - FRESHNESS_SECONDS
        with self.connection() as db:
            db.execute("BEGIN")
            self._require_scrape_bearer(db, authorization)
            rows = db.execute("""SELECT s.id,m.cpu_percent,m.memory_percent,m.disk_percent
                FROM servers AS s JOIN metrics AS m ON m.id=(
                    SELECT id FROM metrics WHERE server_id=s.id ORDER BY collected_at DESC,id DESC LIMIT 1)
                WHERE s.last_seen BETWEEN ? AND ? AND m.received_at BETWEEN ? AND ?
                ORDER BY s.id LIMIT ?""",
                              (cutoff, now, cutoff, now, MAX_EXPORT_TARGETS + 1)).fetchall()
        if len(rows) > MAX_EXPORT_TARGETS:
            raise DetailedMonitoringError(503, "Monitoring exporter capacity exceeded")
        lines = [f"# TYPE {metric} gauge" for metric in METRIC_NAMES]
        for row in rows:
            server_id = row["id"]
            if not valid_server_id(server_id):
                continue
            for metric, key in METRIC_NAMES.items():
                value = row[key]
                if type(value) in (int, float) and 0 <= value <= 100:
                    lines.append(f'{metric}{{server_id="{server_id}"}} {value:.12g}')
        with self.connection() as db:
            self._require_scrape_bearer(db, authorization)
        return ("\n".join(lines) + "\n").encode("ascii")
