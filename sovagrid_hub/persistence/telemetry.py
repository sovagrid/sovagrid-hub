# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Jigokuraku01
# Additional author attribution terms: see ATTRIBUTION.md.
"""Metric ingestion, transient diagnostics and historical samples."""

from __future__ import annotations

import json
import time

from ..container_alerts import (
    evidence as container_alert_evidence,
    kind as container_alert_kind,
    observation as container_alert_observation,
)
from ..filesystem_alerts import (
    evidence as filesystem_alert_evidence,
    kind as filesystem_alert_kind,
    observation as filesystem_alert_observation,
)
from .constants import (
    ALERT_FIELDS,
    METRIC_FIELDS,
    OPTIONAL_FIELDS,
    PRESSURE_ALERT_FIELDS,
    ROOT_INODE_ALERT_KIND,
)
from .metrics import root_inode_percent, validate_metric


class TelemetryStore:
    """Metric ingestion, transient diagnostics and historical samples.

    Composed by Store; uses its connection and authorization helpers.
    Methods keep their write transactions local to the owning operation.
    """

    @staticmethod
    def _metric_from_row(row):
        if row is None:
            return None
        result = {field: row[field] for field in ("collected_at",) + METRIC_FIELDS + OPTIONAL_FIELDS}
        result["details"] = json.loads(row["details_json"]) if "details_json" in row.keys() else {}
        return result

    def history(self, server_id: str, limit: int = 60, *, session_token=None) -> list[dict]:
        with self.connection() as db:
            self._require_server_session(db, session_token, server_id, "viewer")
            rows = db.execute("SELECT * FROM metrics WHERE server_id=? ORDER BY collected_at DESC, id DESC LIMIT ?", (server_id, limit)).fetchall()
        return [self._metric_from_row(row) for row in reversed(rows)]

    def prune_metrics(self, retention_days: int = 30, now: int | None = None) -> int:
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            return db.execute("DELETE FROM metrics WHERE received_at < ?", (now - retention_days * 86400,)).rowcount

    def ingest(self, server_id: str, payload: object, now: int | None = None,
               *, agent_token: str | None = None) -> list[dict]:
        now = int(time.time()) if now is None else now
        data = validate_metric(payload, now)
        details = data.pop("details", {})
        top = details.pop("top_processes", None)
        containers = details.pop("containers", None)
        events = []
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            # HTTP always supplies its bearer string. None remains reserved
            # for existing trusted local Store/CLI callers.
            if agent_token is not None:
                self._check_agent(db, server_id, agent_token)
            settings = self._monitoring_settings(db)
            pressure_settings = self._pressure_settings(db)
            inode_settings = self._inode_settings(db)
            server = db.execute("SELECT last_seen FROM servers WHERE id=?", (server_id,)).fetchone()
            if server is None:
                raise KeyError("Unknown server")
            previous_metric = db.execute(
                "SELECT collected_at FROM metrics WHERE server_id=? ORDER BY collected_at DESC,id DESC LIMIT 1",
                (server_id,)).fetchone()
            # Missing telemetry cannot confirm a sustained resource breach.
            if server["last_seen"] is not None and now - server["last_seen"] > settings["offline_seconds"]:
                db.execute("""DELETE FROM incident_candidates WHERE server_id=? AND kind<>'offline'""", (server_id,))
            fields = ("server_id", "received_at") + tuple(data.keys()) + ("details_json",)
            marks = ",".join("?" for _ in fields)
            metric_id = db.execute(f"INSERT INTO metrics ({','.join(fields)}) VALUES ({marks})",
                                   (server_id, now, *data.values(), json.dumps(details, ensure_ascii=False, separators=(",", ":")))).lastrowid
            db.execute("UPDATE servers SET last_seen=? WHERE id=?", (now, server_id))
            event = self._set_incident(db, server_id, "offline", False, now)
            if event:
                events.append(event)
            for kind, field in ALERT_FIELDS.items():
                threshold = float(settings[kind])
                event = self._set_incident(db, server_id, kind, data[field] >= threshold, now,
                                           data[field], threshold, settings["trigger_minutes"] * 60)
                if event:
                    events.append(event)
            # Missing systemd inventory is unknown, not a recovery signal.
            if "services" in details:
                failed = details["services"]["failed_count"]
                event = self._set_incident(db, server_id, "failed_services", failed > 0,
                                           now, float(failed), 1.0, settings["trigger_minutes"] * 60)
                if event:
                    events.append(event)
            else:
                db.execute("DELETE FROM incident_candidates WHERE server_id=? AND kind='failed_services'", (server_id,))
            for kind, path in PRESSURE_ALERT_FIELDS.items():
                threshold = pressure_settings["thresholds"][kind]
                value = details
                for part in path:
                    value = value.get(part) if isinstance(value, dict) else None
                if threshold is None:
                    # Disabling a rule is a known recovery on the next sample.
                    event = self._set_incident(db, server_id, kind, False, now)
                elif value is None:
                    # An older Agent or absent kernel PSI is unknown, not a
                    # recovery. It cannot extend an unconfirmed hold period.
                    db.execute("DELETE FROM incident_candidates WHERE server_id=? AND kind=?",
                               (server_id, kind))
                    event = None
                else:
                    event = self._set_incident(
                        db, server_id, kind, value >= threshold, now, value,
                        threshold, pressure_settings["hold_seconds"])
                if event:
                    events.append(event)
            inode_threshold = inode_settings["threshold_percent"]
            if inode_threshold is None:
                # This is an administrative close, not a measured recovery.
                self._retire_root_inode_alert(db, server_id, now)
                event = None
            else:
                inode_percent = root_inode_percent(details)
                if inode_percent is None:
                    # Missing root mount, unsupported inode counts, or a
                    # contradictory percentage is unknown. Never infer a
                    # recovery or extend a pending hold from it.
                    db.execute("""DELETE FROM incident_candidates
                                  WHERE server_id=? AND kind=?""",
                               (server_id, ROOT_INODE_ALERT_KIND))
                    event = None
                else:
                    event = self._set_incident(
                        db, server_id, ROOT_INODE_ALERT_KIND,
                        inode_percent >= inode_threshold, now, inode_percent,
                        inode_threshold, inode_settings["hold_seconds"])
            if event:
                events.append(event)
            filesystem_settings = self._filesystem_alert_settings(db, server_id)
            if filesystem_settings["rules"] and (previous_metric is None or
                    data["collected_at"] >= previous_metric["collected_at"]):
                source = filesystem_alert_evidence(
                    details, observed_at=data["collected_at"], received_at=now, now=now)
                if (filesystem_settings["last_observed_at"] is None or
                        data["collected_at"] > filesystem_settings["last_observed_at"]):
                    for rule in filesystem_settings["rules"]:
                        alert_kind = filesystem_alert_kind(rule["mountpoint"], rule["metric"])
                        observed = filesystem_alert_observation(rule, source)
                        value = observed["used_percent"]
                        if value is None:
                            # A clipped list, absent mount, unsupported count or
                            # contradictory row cannot prove recovery or hold.
                            db.execute("DELETE FROM incident_candidates WHERE server_id=? AND kind=?",
                                       (server_id, alert_kind))
                            continue
                        event = self._set_incident(
                            db, server_id, alert_kind, value >= rule["threshold_percent"],
                            now, value, rule["threshold_percent"],
                            filesystem_settings["hold_seconds"], subject=rule["mountpoint"])
                        if event:
                            events.append(event)
                    if source["measurements"]:
                        db.execute("""UPDATE filesystem_alert_settings SET last_observed_at=?
                                      WHERE server_id=?""", (data["collected_at"], server_id))
            container_settings = self._container_alert_settings(db, server_id)
            if container_settings["rules"] and (previous_metric is None or
                    data["collected_at"] >= previous_metric["collected_at"]):
                source = container_alert_evidence(
                    containers, metric_collected_at=data["collected_at"],
                    received_at=now, now=now)
                if source["source_status"] != "ok":
                    # A missing, stale or clipped Engine view cannot prove a
                    # recovery, and must not extend an unconfirmed hold.
                    for rule in container_settings["rules"]:
                        db.execute("DELETE FROM incident_candidates WHERE server_id=? AND kind=?",
                                   (server_id, container_alert_kind(rule["name"])))
                elif (container_settings["last_observed_at"] is None or
                      source["observed_at"] > container_settings["last_observed_at"]):
                    for rule in container_settings["rules"]:
                        observed = container_alert_observation(rule, source)["status"]
                        kind = container_alert_kind(rule["name"])
                        if observed == "unknown":
                            db.execute("DELETE FROM incident_candidates WHERE server_id=? AND kind=?",
                                       (server_id, kind))
                            continue
                        event = self._set_incident(
                            db, server_id, kind, bool(rule.get(observed, False)), now,
                            trigger_seconds=container_settings["hold_seconds"],
                            subject=rule["name"])
                        if event:
                            events.append(event)
                    db.execute("""UPDATE container_alert_settings SET last_observed_at=?
                                  WHERE server_id=?""", (source["observed_at"], server_id))
            events = self._maintenance_notifications(db, events, now)
        with self._processes_lock:
            previous = self._latest_processes.get(server_id)
            if previous is None or (data["collected_at"], metric_id) > previous[:2]:
                self._latest_processes[server_id] = (data["collected_at"], metric_id, top)
                self._latest_containers[server_id] = (data["collected_at"], metric_id, containers)
        return events
