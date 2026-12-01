# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Evaluate incident rules from a metric inside the caller's SQLite transaction."""

from __future__ import annotations

import sqlite3
from typing import Mapping, cast
from ..telemetry_types import Metric, MetricDetails, ContainersSnapshot
from ..alert_types import FilesystemSettings, ContainerSettings
from .context import StoreContext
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
from .constants import ALERT_FIELDS, PRESSURE_ALERT_FIELDS, ROOT_INODE_ALERT_KIND
from .metrics import root_inode_percent


def evaluate_metric_incidents(store: StoreContext, db: sqlite3.Connection, server_id: str, data: Metric, details: MetricDetails,
                              containers: ContainersSnapshot | None, *, last_seen: int | None,
                              previous_collected_at: int | None, now: int) -> list[dict[str, object]]:
    """Return ordered transitions for maintenance and notification processing."""
    settings = store._monitoring_settings(db)
    pressure_settings = store._pressure_settings(db)
    inode_settings = store._inode_settings(db)

    # A telemetry gap cannot confirm a sustained resource breach.
    if last_seen is not None and now - last_seen > settings["offline_seconds"]:
        db.execute("DELETE FROM incident_candidates WHERE server_id=? AND kind<>'offline'",
                   (server_id,))

    hold_seconds = settings["trigger_minutes"] * 60
    events = [store._set_incident(db, server_id, "offline", False, now)]
    for kind, field in ALERT_FIELDS.items():
        threshold = float(cast(float, cast(Mapping[str, object], settings)[kind]))
        events.append(store._set_incident(db, server_id, kind, cast(float, cast(Mapping[str, object], data)[field]) >= threshold,
                                         now, cast(float, cast(Mapping[str, object], data)[field]), threshold, hold_seconds))

    if "services" in details:
        failed = details["services"]["failed_count"]
        events.append(store._set_incident(db, server_id, "failed_services", failed > 0,
                                         now, float(failed), 1.0, hold_seconds))
    else:
        # Missing systemd inventory cannot confirm recovery or a continued hold.
        store._clear_incident_candidate(db, server_id, "failed_services")

    pressure_threshold: float | None
    for kind, path in PRESSURE_ALERT_FIELDS.items():
        pressure_threshold = pressure_settings["thresholds"][kind]
        value: object = details
        for part in path:
            value = value.get(part) if isinstance(value, dict) else None
        if pressure_threshold is None:
            # Disabling a PSI rule is a known recovery on the next sample.
            events.append(store._set_incident(db, server_id, kind, False, now))
        elif value is None:
            store._clear_incident_candidate(db, server_id, kind)
        else:
            events.append(store._set_incident(db, server_id, kind, cast(float, value) >= pressure_threshold,
                                             now, cast(float, value), pressure_threshold, pressure_settings["hold_seconds"]))

    inode_threshold = inode_settings["threshold_percent"]
    if inode_threshold is None:
        store._retire_root_inode_alert(db, server_id, now)
    else:
        inode_percent = root_inode_percent(details)
        if inode_percent is None:
            store._clear_incident_candidate(db, server_id, ROOT_INODE_ALERT_KIND)
        else:
            events.append(store._set_incident(
                db, server_id, ROOT_INODE_ALERT_KIND, inode_percent >= inode_threshold,
                now, inode_percent, inode_threshold, inode_settings["hold_seconds"]))

    collected_at = data["collected_at"]
    sample_is_latest = previous_collected_at is None or collected_at >= previous_collected_at
    filesystem_settings = store._filesystem_alert_settings(db, server_id)
    if filesystem_settings["rules"] and sample_is_latest:
        events.extend(_evaluate_filesystem_alerts(
            store, db, server_id, details, filesystem_settings, collected_at, now))

    container_settings = store._container_alert_settings(db, server_id)
    if container_settings["rules"] and sample_is_latest:
        events.extend(_evaluate_container_alerts(
            store, db, server_id, containers, container_settings, collected_at, now))

    return [event for event in events if event is not None]


def _evaluate_filesystem_alerts(store: StoreContext, db: sqlite3.Connection, server_id: str, details: MetricDetails, settings: FilesystemSettings, collected_at: int, now: int) -> list[dict[str, object] | None]:
    source = filesystem_alert_evidence(details, observed_at=collected_at, received_at=now, now=now)
    last_observed_at = settings["last_observed_at"]
    if last_observed_at is not None and collected_at <= last_observed_at:
        return []

    events = []
    for rule in settings["rules"]:
        mountpoint = rule["mountpoint"]
        kind = filesystem_alert_kind(mountpoint, rule["metric"])
        value = filesystem_alert_observation(rule, source)["used_percent"]
        if value is None:
            # A clipped list, absent mount, or invalid count cannot prove recovery or hold.
            store._clear_incident_candidate(db, server_id, kind)
            continue
        threshold = rule["threshold_percent"]
        events.append(store._set_incident(db, server_id, kind, value >= threshold, now,
                                         value, threshold, settings["hold_seconds"], subject=mountpoint))
    if source["measurements"]:
        db.execute("UPDATE filesystem_alert_settings SET last_observed_at=? WHERE server_id=?",
                   (collected_at, server_id))
    return events


def _evaluate_container_alerts(store: StoreContext, db: sqlite3.Connection, server_id: str, containers: ContainersSnapshot | None, settings: ContainerSettings, collected_at: int, now: int) -> list[dict[str, object] | None]:
    source = container_alert_evidence(
        containers, metric_collected_at=collected_at, received_at=now, now=now)
    if source["source_status"] != "ok":
        # Missing, stale or clipped Engine inventory cannot confirm recovery or hold.
        for rule in settings["rules"]:
            store._clear_incident_candidate(db, server_id, container_alert_kind(rule["name"]))
        return []

    observed_at = cast(int, source["observed_at"])
    last_observed_at = settings["last_observed_at"]
    if last_observed_at is not None and observed_at <= last_observed_at:
        return []

    events = []
    for rule in settings["rules"]:
        name = rule["name"]
        kind = container_alert_kind(name)
        observed = container_alert_observation(rule, source)["status"]
        if observed == "unknown":
            store._clear_incident_candidate(db, server_id, kind)
            continue
        events.append(store._set_incident(
            db, server_id, kind, bool(rule.get(observed, False)), now,
            trigger_seconds=settings["hold_seconds"], subject=name))
    db.execute("UPDATE container_alert_settings SET last_observed_at=? WHERE server_id=?",
               (observed_at, server_id))
    return events
