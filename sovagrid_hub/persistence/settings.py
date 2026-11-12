# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Jigokuraku01
# Additional author attribution terms: see ATTRIBUTION.md.
"""Monitoring thresholds and opt-in per-server alert rules."""

from __future__ import annotations

import hashlib
import json
import math
import time

from ..container_alerts import (
    ContainerAlertConflict,
    ContainerAlertInventoryUnavailable,
    DEFAULT_HOLD_SECONDS as CONTAINER_ALERT_DEFAULT_HOLD,
    evidence as container_alert_evidence,
    kind as container_alert_kind,
    observation as container_alert_observation,
    validate_settings as validate_container_alert_settings,
)
from ..filesystem_alerts import (
    DEFAULT_HOLD_SECONDS as FILESYSTEM_ALERT_DEFAULT_HOLD,
    FilesystemAlertConflict,
    FilesystemAlertInventoryUnavailable,
    evidence as filesystem_alert_evidence,
    kind as filesystem_alert_kind,
    observation as filesystem_alert_observation,
    validate_settings as validate_filesystem_alert_settings,
)
from .constants import (
    PRESSURE_ALERT_DEFAULT_HOLD_SECONDS,
    PRESSURE_ALERT_FIELDS,
    ROOT_INODE_ALERT_DEFAULT_HOLD_SECONDS,
    ROOT_INODE_ALERT_KIND,
)
from .errors import InodeSettingsConflict, MonitoringSettingsConflict, PressureSettingsConflict


class MonitoringSettingsStore:
    """Monitoring thresholds and opt-in per-server alert rules.

    Composed by Store; uses its connection and authorization helpers.
    Methods keep their write transactions local to the owning operation.
    """

    def _monitoring_settings(self, db) -> dict:
        row = db.execute("SELECT * FROM monitoring_settings WHERE singleton=1").fetchone()
        if row is not None:
            return {key: row[key] for key in ("high_cpu", "high_memory", "high_disk", "offline_seconds", "trigger_minutes", "revision")}
        # A missing row preserves command-line defaults until the first UI save.
        return {**self.thresholds, "offline_seconds": self.offline_seconds, "trigger_minutes": 0, "revision": 0}

    def monitoring_settings(self) -> dict:
        with self.connection() as db:
            return self._monitoring_settings(db)

    def save_monitoring_settings(self, payload: object, *, session_token: str | None = None) -> dict:
        fields = {"high_cpu", "high_memory", "high_disk", "offline_seconds", "trigger_minutes", "revision"}
        if not isinstance(payload, dict) or set(payload) not in (fields, fields - {"trigger_minutes"}):
            raise ValueError("Expected high_cpu, high_memory, high_disk, offline_seconds, optional trigger_minutes and revision")
        values = {}
        for key in ("high_cpu", "high_memory", "high_disk"):
            value = payload[key]
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not 1 <= value <= 100 or not math.isfinite(value):
                raise ValueError(f"{key} must be a number between 1 and 100 percent")
            values[key] = float(value)
        offline = payload["offline_seconds"]
        if isinstance(offline, bool) or not isinstance(offline, int) or not 10 <= offline <= 86400:
            raise ValueError("offline_seconds must be an integer between 10 and 86400")
        trigger = payload.get("trigger_minutes")
        if "trigger_minutes" in payload and (type(trigger) is not int or not 0 <= trigger <= 1440):
            raise ValueError("trigger_minutes must be an integer between 0 and 1440")
        revision = payload["revision"]
        if isinstance(revision, bool) or not isinstance(revision, int) or revision < 0:
            raise ValueError("revision must be a nonnegative integer")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_unrestricted_admin(db, session_token)
            current = self._monitoring_settings(db)
            if current["revision"] != revision:
                raise MonitoringSettingsConflict()
            if trigger is None:
                trigger = current["trigger_minutes"]
            next_revision = revision + 1
            db.execute("""INSERT INTO monitoring_settings
                (singleton, high_cpu, high_memory, high_disk, offline_seconds, trigger_minutes, revision)
                VALUES (1, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(singleton) DO UPDATE SET high_cpu=excluded.high_cpu,
                    high_memory=excluded.high_memory, high_disk=excluded.high_disk,
                    offline_seconds=excluded.offline_seconds, trigger_minutes=excluded.trigger_minutes,
                    revision=excluded.revision""",
                       (values["high_cpu"], values["high_memory"], values["high_disk"], offline, trigger, next_revision))
            result = {**values, "offline_seconds": offline, "trigger_minutes": trigger, "revision": next_revision}
            self._audit_account(db, identity, "monitoring_settings_changed", details={
                "previous": current, "current": result})
            return result

    @staticmethod
    def _pressure_settings(db) -> dict:
        row = db.execute("SELECT * FROM pressure_alert_settings WHERE singleton=1").fetchone()
        if row is None:
            return {"thresholds": {kind: None for kind in PRESSURE_ALERT_FIELDS},
                    "hold_seconds": PRESSURE_ALERT_DEFAULT_HOLD_SECONDS, "revision": 0}
        thresholds = json.loads(row["thresholds_json"])
        return {"thresholds": thresholds, "hold_seconds": row["hold_seconds"],
                "revision": row["revision"]}

    def pressure_settings(self) -> dict:
        with self.connection() as db:
            return self._pressure_settings(db)

    @staticmethod
    def _container_alert_settings(db, server_id: str) -> dict:
        row = db.execute("""SELECT rules_json,hold_seconds,revision,last_observed_at
                            FROM container_alert_settings WHERE server_id=?""",
                         (server_id,)).fetchone()
        if row is None:
            return {"revision": 0, "hold_seconds": CONTAINER_ALERT_DEFAULT_HOLD,
                    "rules": [], "last_observed_at": None}
        return {"revision": row["revision"], "hold_seconds": row["hold_seconds"],
                "rules": json.loads(row["rules_json"]),
                "last_observed_at": row["last_observed_at"]}

    def _container_alert_evidence(self, db, server_id: str, now: int) -> dict:
        server = db.execute("SELECT last_seen FROM servers WHERE id=?", (server_id,)).fetchone()
        if server is None:
            raise KeyError("Server not found")
        row = db.execute("SELECT id,collected_at FROM metrics WHERE server_id=? ORDER BY id DESC LIMIT 1",
                         (server_id,)).fetchone()
        with self._processes_lock:
            cached = self._latest_containers.get(server_id)
        snapshot = (cached[2] if row is not None and cached is not None and
                    cached[1] == row["id"] else None)
        return container_alert_evidence(
            snapshot, metric_collected_at=row["collected_at"] if row else 0,
            received_at=server["last_seen"] or 0, now=now)

    def _container_alert_public(self, db, server_id: str, now: int) -> dict:
        settings = self._container_alert_settings(db, server_id)
        source = self._container_alert_evidence(db, server_id, now)
        return {"revision": settings["revision"], "hold_seconds": settings["hold_seconds"],
                "rules": settings["rules"], "source_status": source["source_status"],
                "observed_at": source["observed_at"],
                "observations": [container_alert_observation(rule, source)
                                 for rule in settings["rules"]]}

    def container_alert_settings(self, server_id: str, *, session_token: str | None = None,
                                 now: int | None = None) -> dict:
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            self._require_server_session(db, session_token, server_id, "viewer")
            return self._container_alert_public(db, server_id, now)

    def _retire_container_alert(self, db, server_id: str, name: str, now: int) -> None:
        event = self._set_incident(db, server_id, container_alert_kind(name), False, now,
                                   subject=name)
        if event is None:
            return
        db.execute("DELETE FROM maintenance_deferred WHERE incident_id=?", (event["id"],))
        db.execute("""UPDATE incident_outbox SET dropped_at=?, lease_until=NULL
                      WHERE incident_id=? AND delivered_at IS NULL AND dropped_at IS NULL""",
                   (now, event["id"]))

    def save_container_alert_settings(self, server_id: str, payload: object, *,
                                      session_token: str | None = None,
                                      now: int | None = None) -> dict:
        revision, hold, rules = validate_container_alert_settings(payload)
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_server_session(db, session_token, server_id, "admin")
            if db.execute("SELECT 1 FROM servers WHERE id=?", (server_id,)).fetchone() is None:
                raise KeyError("Server not found")
            current = self._container_alert_settings(db, server_id)
            if current["revision"] != revision:
                raise ContainerAlertConflict()
            old_rules = {rule["name"]: rule for rule in current["rules"]}
            new_rules = {rule["name"]: rule for rule in rules}
            newly_selected = set(new_rules) - set(old_rules)
            if newly_selected:
                source = self._container_alert_evidence(db, server_id, now)
                if source["source_status"] != "ok" or not newly_selected <= source["names"]:
                    raise ContainerAlertInventoryUnavailable()
            changed = (rules != current["rules"] or hold != current["hold_seconds"])
            changed_names = {name for name, old in old_rules.items()
                             if name not in new_rules or old != new_rules[name] or
                             hold != current["hold_seconds"]}
            for name in changed_names:
                self._retire_container_alert(db, server_id, name, now)
            if changed:
                # A policy edit cannot reuse an old breach's hold interval.
                for name in set(old_rules) | set(new_rules):
                    db.execute("DELETE FROM incident_candidates WHERE server_id=? AND kind=?",
                               (server_id, container_alert_kind(name)))
            db.execute("""INSERT INTO container_alert_settings
                         (server_id,rules_json,hold_seconds,revision,last_observed_at)
                         VALUES (?,?,?,?,?) ON CONFLICT(server_id) DO UPDATE SET
                         rules_json=excluded.rules_json,hold_seconds=excluded.hold_seconds,
                         revision=excluded.revision,last_observed_at=excluded.last_observed_at""",
                       (server_id, json.dumps(rules, separators=(",", ":")), hold, revision + 1,
                        None if changed else current["last_observed_at"]))
            self._audit_account(db, identity, "container_alert_settings_changed", server_id,
                                details={"previous_revision": revision, "revision": revision + 1,
                                         "rule_count": len(rules),
                                         "names_sha256": hashlib.sha256(
                                             "\0".join(sorted(new_rules)).encode("ascii")).hexdigest()},
                                now=now)
            return self._container_alert_public(db, server_id, now)

    @staticmethod
    def _filesystem_alert_settings(db, server_id: str) -> dict:
        row = db.execute("""SELECT rules_json,hold_seconds,revision,last_observed_at
                            FROM filesystem_alert_settings WHERE server_id=?""",
                         (server_id,)).fetchone()
        if row is None:
            return {"revision": 0, "hold_seconds": FILESYSTEM_ALERT_DEFAULT_HOLD,
                    "rules": [], "last_observed_at": None}
        return {"revision": row["revision"], "hold_seconds": row["hold_seconds"],
                "rules": json.loads(row["rules_json"]),
                "last_observed_at": row["last_observed_at"]}

    @staticmethod
    def _filesystem_alert_evidence(db, server_id: str, now: int) -> dict:
        row = db.execute("""SELECT collected_at,received_at,details_json FROM metrics
                            WHERE server_id=? ORDER BY collected_at DESC,id DESC LIMIT 1""",
                         (server_id,)).fetchone()
        if row is None:
            return filesystem_alert_evidence(None, observed_at=None, received_at=0, now=now)
        return filesystem_alert_evidence(json.loads(row["details_json"]),
                                         observed_at=row["collected_at"],
                                         received_at=row["received_at"], now=now)

    def _filesystem_alert_public(self, db, server_id: str, now: int) -> dict:
        settings = self._filesystem_alert_settings(db, server_id)
        source = self._filesystem_alert_evidence(db, server_id, now)
        return {"server_id": server_id, "revision": settings["revision"], "hold_seconds": settings["hold_seconds"],
                "rules": settings["rules"], "source_status": source["source_status"],
                "observed_at": source["observed_at"],
                "filesystems": source["filesystems"],
                "observations": [filesystem_alert_observation(rule, source)
                                 for rule in settings["rules"]]}

    def filesystem_alert_settings(self, server_id: str, *, session_token: str | None = None,
                                  now: int | None = None) -> dict:
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            self._require_server_session(db, session_token, server_id, "viewer")
            if db.execute("SELECT 1 FROM servers WHERE id=?", (server_id,)).fetchone() is None:
                raise KeyError("Server not found")
            return self._filesystem_alert_public(db, server_id, now)

    def _retire_filesystem_alert(self, db, server_id: str, path: str,
                                 metric: str, now: int) -> None:
        event = self._set_incident(db, server_id, filesystem_alert_kind(path, metric), False,
                                   now, subject=path)
        if event is None:
            return
        db.execute("DELETE FROM maintenance_deferred WHERE incident_id=?", (event["id"],))
        db.execute("""UPDATE incident_outbox SET dropped_at=?, lease_until=NULL
                      WHERE incident_id=? AND delivered_at IS NULL AND dropped_at IS NULL""",
                   (now, event["id"]))

    def save_filesystem_alert_settings(self, server_id: str, payload: object, *,
                                       session_token: str | None = None,
                                       now: int | None = None) -> dict:
        revision, hold, rules = validate_filesystem_alert_settings(payload)
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_server_session(db, session_token, server_id, "admin")
            if db.execute("SELECT 1 FROM servers WHERE id=?", (server_id,)).fetchone() is None:
                raise KeyError("Server not found")
            current = self._filesystem_alert_settings(db, server_id)
            if current["revision"] != revision:
                raise FilesystemAlertConflict()
            key = lambda rule: (rule["mountpoint"], rule["metric"])
            old_rules = {key(rule): rule for rule in current["rules"]}
            new_rules = {key(rule): rule for rule in rules}
            newly_selected = set(new_rules) - set(old_rules)
            if newly_selected:
                source = self._filesystem_alert_evidence(db, server_id, now)
                if source["source_status"] != "ok" or any(
                        source["measurements"].get(selected) is None for selected in newly_selected):
                    raise FilesystemAlertInventoryUnavailable()
            changed = rules != current["rules"] or hold != current["hold_seconds"]
            changed_keys = {selected for selected, old in old_rules.items()
                            if selected not in new_rules or old != new_rules[selected] or
                            hold != current["hold_seconds"]}
            for path, metric in changed_keys:
                self._retire_filesystem_alert(db, server_id, path, metric, now)
            if changed:
                for path, metric in set(old_rules) | set(new_rules):
                    db.execute("DELETE FROM incident_candidates WHERE server_id=? AND kind=?",
                               (server_id, filesystem_alert_kind(path, metric)))
            db.execute("""INSERT INTO filesystem_alert_settings
                         (server_id,rules_json,hold_seconds,revision,last_observed_at)
                         VALUES (?,?,?,?,?) ON CONFLICT(server_id) DO UPDATE SET
                         rules_json=excluded.rules_json,hold_seconds=excluded.hold_seconds,
                         revision=excluded.revision,last_observed_at=excluded.last_observed_at""",
                       (server_id, json.dumps(rules, ensure_ascii=False, separators=(",", ":")),
                        hold, revision + 1, None if changed else current["last_observed_at"]))
            identities = "\0".join(sorted(f"{path}\0{metric}" for path, metric in new_rules))
            self._audit_account(db, identity, "filesystem_alert_settings_changed", server_id,
                                details={"previous_revision": revision, "revision": revision + 1,
                                         "rule_count": len(rules),
                                         "rules_sha256": hashlib.sha256(identities.encode("utf-8")).hexdigest()},
                                now=now)
            return self._filesystem_alert_public(db, server_id, now)

    def save_pressure_settings(self, payload: object, *, session_token: str | None = None) -> dict:
        """CAS policy for optional pressure alerts, separate from legacy rules."""
        if not isinstance(payload, dict) or set(payload) != {"thresholds", "hold_seconds", "revision"}:
            raise ValueError("Expected thresholds, hold_seconds and revision")
        supplied = payload["thresholds"]
        if not isinstance(supplied, dict) or set(supplied) != set(PRESSURE_ALERT_FIELDS):
            raise ValueError("Expected all supported pressure thresholds")
        thresholds = {}
        for kind, value in supplied.items():
            if value is None:
                thresholds[kind] = None
                continue
            if (isinstance(value, bool) or not isinstance(value, (int, float)) or
                    not 0 < value <= 100):
                raise ValueError(f"{kind} must be null or a percentage above 0 and at most 100")
            try:
                finite = math.isfinite(value)
            except OverflowError:
                finite = False
            if not finite:
                raise ValueError(f"{kind} must be a finite percentage")
            thresholds[kind] = float(value)
        hold = payload["hold_seconds"]
        if type(hold) is not int or not 30 <= hold <= 86400:
            raise ValueError("hold_seconds must be an integer between 30 and 86400")
        revision = payload["revision"]
        if type(revision) is not int or not 0 <= revision < 2**63 - 1:
            raise ValueError("revision must be a nonnegative 64-bit integer")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_unrestricted_admin(db, session_token)
            current = self._pressure_settings(db)
            if current["revision"] != revision:
                raise PressureSettingsConflict()
            result = {"thresholds": thresholds, "hold_seconds": hold,
                      "revision": revision + 1}
            db.execute("""INSERT INTO pressure_alert_settings
                          (singleton, thresholds_json, hold_seconds, revision)
                          VALUES (1, ?, ?, ?)
                          ON CONFLICT(singleton) DO UPDATE SET
                          thresholds_json=excluded.thresholds_json,
                          hold_seconds=excluded.hold_seconds, revision=excluded.revision""",
                       (json.dumps(thresholds, sort_keys=True, separators=(",", ":")),
                        hold, result["revision"]))
            changed = ([kind for kind in PRESSURE_ALERT_FIELDS
                        if current["thresholds"][kind] != thresholds[kind]]
                       if current["hold_seconds"] == hold else list(PRESSURE_ALERT_FIELDS))
            if changed:
                db.execute("DELETE FROM incident_candidates WHERE kind IN (" +
                           ",".join("?" for _ in changed) + ")", changed)
            disabled = [kind for kind in PRESSURE_ALERT_FIELDS
                        if current["thresholds"][kind] is not None and thresholds[kind] is None]
            if disabled:
                now = int(time.time())
                recoveries = []
                for kind in disabled:
                    servers = db.execute("""SELECT server_id FROM incidents
                                            WHERE kind=? AND state='firing'""", (kind,)).fetchall()
                    for server in servers:
                        event = self._set_incident(db, server["server_id"], kind, False, now)
                        if event:
                            recoveries.append(event)
                # Reuse the normal maintenance and durable per-recipient outbox
                # decision inside this same transaction, even without another
                # Agent sample. Never send a recovery for an unalerted breach.
                if recoveries:
                    self._maintenance_notifications(db, recoveries, now)
            self._audit_account(db, identity, "pressure_alert_settings_changed", details={
                "previous": current, "current": result})
            return result

    @staticmethod
    def _inode_settings(db) -> dict:
        row = db.execute("SELECT * FROM root_inode_alert_settings WHERE singleton=1").fetchone()
        if row is None:
            return {"threshold_percent": None,
                    "hold_seconds": ROOT_INODE_ALERT_DEFAULT_HOLD_SECONDS, "revision": 0}
        return {"threshold_percent": row["threshold_percent"],
                "hold_seconds": row["hold_seconds"], "revision": row["revision"]}

    def inode_settings(self) -> dict:
        with self.connection() as db:
            return self._inode_settings(db)

    def save_inode_settings(self, payload: object, *, session_token: str | None = None) -> dict:
        """Opt-in, CAS-protected rule independent of old monitoring clients."""
        if not isinstance(payload, dict) or set(payload) != {
                "threshold_percent", "hold_seconds", "revision"}:
            raise ValueError("Expected threshold_percent, hold_seconds and revision")
        threshold = payload["threshold_percent"]
        if threshold is not None:
            if (isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or
                    not 0 < threshold <= 100):
                raise ValueError("threshold_percent must be null or above 0 and at most 100")
            try:
                finite = math.isfinite(threshold)
            except OverflowError:
                finite = False
            if not finite:
                raise ValueError("threshold_percent must be finite")
            threshold = float(threshold)
        hold = payload["hold_seconds"]
        if type(hold) is not int or not 30 <= hold <= 86400:
            raise ValueError("hold_seconds must be an integer between 30 and 86400")
        revision = payload["revision"]
        if type(revision) is not int or not 0 <= revision < 2**63 - 1:
            raise ValueError("revision must be a nonnegative 64-bit integer")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_unrestricted_admin(db, session_token)
            current = self._inode_settings(db)
            if current["revision"] != revision:
                raise InodeSettingsConflict()
            result = {"threshold_percent": threshold, "hold_seconds": hold,
                      "revision": revision + 1}
            db.execute("""INSERT INTO root_inode_alert_settings
                          (singleton, threshold_percent, hold_seconds, revision)
                          VALUES (1, ?, ?, ?)
                          ON CONFLICT(singleton) DO UPDATE SET
                          threshold_percent=excluded.threshold_percent,
                          hold_seconds=excluded.hold_seconds, revision=excluded.revision""",
                       (threshold, hold, result["revision"]))
            changed = (current["threshold_percent"] != threshold or
                       current["hold_seconds"] != hold)
            if changed:
                db.execute("DELETE FROM incident_candidates WHERE kind=?",
                           (ROOT_INODE_ALERT_KIND,))
                # The old incident described an old policy. End it as an
                # administrative retirement: no fabricated recovery, and no
                # queued notification from that old policy may be sent later.
                now = int(time.time())
                servers = db.execute("""SELECT server_id FROM incidents
                                        WHERE kind=? AND state='firing'""",
                                     (ROOT_INODE_ALERT_KIND,)).fetchall()
                for server in servers:
                    self._retire_root_inode_alert(db, server["server_id"], now)
            self._audit_account(db, identity, "root_inode_alert_settings_changed",
                                details={"previous": current, "current": result})
            return result
