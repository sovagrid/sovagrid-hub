# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Metric ingestion, transient diagnostics and historical samples."""

from __future__ import annotations

import json
import time
import sqlite3
from typing import cast, overload
from ..telemetry_types import Metric

from .constants import METRIC_FIELDS, OPTIONAL_FIELDS
from .metric_incidents import evaluate_metric_incidents
from .metrics import validate_metric
from .context import StoreContext


class TelemetryStore(StoreContext):
    """Metric ingestion, transient diagnostics and historical samples.

    Composed by Store; uses its connection and authorization helpers.
    Methods keep their write transactions local to the owning operation.
    """

    @overload
    @staticmethod
    def _metric_from_row(row: sqlite3.Row) -> Metric: ...

    @overload
    @staticmethod
    def _metric_from_row(row: None) -> None: ...

    @staticmethod
    def _metric_from_row(row: sqlite3.Row | None) -> Metric | None:
        if row is None:
            return None
        result = {field: row[field] for field in ("collected_at",) + METRIC_FIELDS + OPTIONAL_FIELDS}
        result["details"] = json.loads(row["details_json"]) if "details_json" in row.keys() else {}
        return cast(Metric, result)

    def history(self, server_id: str, limit: int = 60, *, session_token: str | None = None) -> list[Metric]:
        with self.connection() as db:
            self._require_server_session(db, session_token, server_id, "viewer")
            rows = db.execute("SELECT * FROM metrics WHERE server_id=? ORDER BY collected_at DESC, id DESC LIMIT ?", (server_id, limit)).fetchall()
        return [self._metric_from_row(row) for row in reversed(rows)]

    def prune_metrics(self, retention_days: int = 30, now: int | None = None) -> int:
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            return db.execute("DELETE FROM metrics WHERE received_at < ?", (now - retention_days * 86400,)).rowcount

    def ingest(self, server_id: str, payload: object, now: int | None = None,
               *, agent_token: str | None = None) -> list[dict[str, object]]:
        now = int(time.time()) if now is None else now
        data = validate_metric(payload, now)
        details = data.pop("details", {})
        top = details.pop("top_processes", None)
        containers = details.pop("containers", None)
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            # HTTP always supplies its bearer string. None remains reserved
            # for existing trusted local Store/CLI callers.
            if agent_token is not None:
                self._check_agent(db, server_id, agent_token)
            server = db.execute("SELECT last_seen FROM servers WHERE id=?", (server_id,)).fetchone()
            if server is None:
                raise KeyError("Unknown server")
            previous_metric = db.execute(
                "SELECT collected_at FROM metrics WHERE server_id=? ORDER BY collected_at DESC,id DESC LIMIT 1",
                (server_id,)).fetchone()
            fields = ("server_id", "received_at") + tuple(data.keys()) + ("details_json",)
            marks = ",".join("?" for _ in fields)
            metric_id = cast(int, db.execute(f"INSERT INTO metrics ({','.join(fields)}) VALUES ({marks})",
                                   (server_id, now, *data.values(), json.dumps(details, ensure_ascii=False, separators=(",", ":")))).lastrowid)
            db.execute("UPDATE servers SET last_seen=? WHERE id=?", (now, server_id))
            events = evaluate_metric_incidents(
                self, db, server_id, data, details, containers, last_seen=server["last_seen"],
                previous_collected_at=previous_metric["collected_at"] if previous_metric is not None else None,
                now=now)
            events = self._maintenance_notifications(db, events, now)
        with self._processes_lock:
            previous = self._latest_processes.get(server_id)
            if previous is None or (data["collected_at"], metric_id) > previous[:2]:
                self._latest_processes[server_id] = (data["collected_at"], metric_id, top)
                self._latest_containers[server_id] = (data["collected_at"], metric_id, containers)
        return events
