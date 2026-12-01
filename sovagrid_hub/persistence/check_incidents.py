# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Evaluate network-check and TLS incidents inside the caller's transaction."""

from __future__ import annotations
import sqlite3
from typing import cast
from ..check_types import CheckDefinition, CheckResult
from .context import StoreContext


def _clear_stale_candidate(store: StoreContext, db: sqlite3.Connection, server_id: str,
                           kind: str, now: int, max_gap: int) -> None:
    # A gap in observations cannot prove that the breach continued throughout.
    candidate = db.execute("SELECT last_seen FROM incident_candidates WHERE server_id=? AND kind=?",
                           (server_id, kind)).fetchone()
    if candidate is not None and now - candidate["last_seen"] > max_gap:
        store._clear_incident_candidate(db, server_id, kind)


def evaluate_check_incidents(store: StoreContext, db: sqlite3.Connection, server_id: str,
                             check_id: str, definition: CheckDefinition,
                             result: CheckResult, *, now: int) -> list[dict[str, object]]:
    """Return reachability and TLS transitions in notification order."""
    check_kind = f"check:{check_id}"
    max_gap = max(90, 2 * definition["interval_seconds"])
    down = result["status"] == "down"
    if down:
        _clear_stale_candidate(store, db, server_id, check_kind, now, max_gap)
    hold_seconds = store._monitoring_settings(db)["trigger_minutes"] * 60
    subject = definition["name"]
    event = store._set_incident(db, server_id, check_kind, down, now, 1.0 if down else 0.0, 1.0,
                                hold_seconds, subject=subject)
    events = [event] if event else []

    tls_kind = f"tls:{check_id}"
    days = cast(int | None, definition.get("tls_alert_days"))
    expires_at = result["tls_expires_at"]
    if days is None or expires_at is None:
        # Missing TLS evidence resets the unconfirmed hold and leaves a firing incident open.
        store._clear_incident_candidate(db, server_id, tls_kind)
        return events

    remaining_days = (expires_at - now) / 86400
    active = remaining_days <= days
    if active:
        _clear_stale_candidate(store, db, server_id, tls_kind, now, max_gap)
    tls_event = store._set_incident(db, server_id, tls_kind, active, now, remaining_days, float(days),
                                    hold_seconds, subject=subject)
    if tls_event is not None:
        events.append(tls_event)
    return events
