# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Jigokuraku01
# Additional author attribution terms: see ATTRIBUTION.md.
"""Shared telemetry bounds and persistence policy constants."""

from __future__ import annotations

import re

METRIC_FIELDS = (
    "cpu_percent",
    "memory_percent",
    "disk_percent",
    "network_rx_bytes",
    "network_tx_bytes",
    "load1",
    "uptime_seconds",
)

OPTIONAL_FIELDS = ("memory_total_bytes", "memory_available_bytes", "disk_total_bytes", "disk_available_bytes")

PERCENT_FIELDS = {"cpu_percent", "memory_percent", "disk_percent"}

NONNEGATIVE_FIELDS = set(METRIC_FIELDS + OPTIONAL_FIELDS) - PERCENT_FIELDS

ALERT_FIELDS = {"high_cpu": "cpu_percent", "high_memory": "memory_percent", "high_disk": "disk_percent"}

DEFAULT_THRESHOLDS = {"high_cpu": 90.0, "high_memory": 90.0, "high_disk": 90.0}

PRESSURE_ALERT_FIELDS = {
    "high_psi_cpu_some": ("pressure", "cpu", "some", "avg10"),
    "high_psi_memory_some": ("pressure", "memory", "some", "avg10"),
    "high_psi_memory_full": ("pressure", "memory", "full", "avg10"),
    "high_psi_io_some": ("pressure", "io", "some", "avg10"),
    "high_psi_io_full": ("pressure", "io", "full", "avg10"),
    "high_cpu_iowait": ("cpu_times", "iowait_percent"),
    "high_cpu_steal": ("cpu_times", "steal_percent"),
}

PRESSURE_ALERT_DEFAULT_HOLD_SECONDS = 60

ROOT_INODE_ALERT_KIND = "high_root_inodes"

ROOT_INODE_ALERT_DEFAULT_HOLD_SECONDS = 60

DETAIL_KEYS = {"swap", "filesystems", "filesystems_truncated", "interfaces", "load5", "load15", "processes", "top_processes", "disk_io", "services", "journal_units", "clock", "containers", "pressure", "cpu_times"}

PRESSURE_MODES = {"cpu": ("some",), "memory": ("some", "full"), "io": ("some", "full")}

PRESSURE_AVERAGES = ("avg10", "avg60", "avg300")

SERVICE_NAME = re.compile(r"[A-Za-z0-9_.@-]{1,96}[.]service\Z")

PROCESS_NAME = re.compile(r"[A-Za-z0-9_.:+@-]{1,16}\Z")

TIME_ZONE = re.compile(r"[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+){0,4}\Z")

CLOCK_FIELDS = {"system_utc_epoch", "timezone", "ntp_synchronized", "rtc_local_time", "rtc_utc_epoch", "rtc_offset_seconds"}

CLOCK_MAX_EPOCH = 253402300799

CLOCK_MAX_OFFSET = 2**31 - 1

CONTAINER_ID = re.compile(r"[0-9a-f]{64}\Z")

CONTAINER_STATES = ("created", "running", "paused", "restarting", "removing", "exited", "dead", "unknown")

CONTAINER_HEALTH = (None, "starting", "healthy", "unhealthy")

CONTAINER_REASONS = (None, "no_socket", "no_access", "error")

MAX_COMMAND_BYTES = 2048

BOT_PAIRING_LIMIT = 100

BOT_PAIRING_TTL_SECONDS = 7 * 86400

BOT_PAIRING_REJECT_SECONDS = 86400

BOT_UPDATE_CURSOR_IDLE_SECONDS = 48 * 3600

JOURNAL_OUTPUT_TTL_SECONDS = 300

JOURNAL_OUTPUT_LIMIT = 32

JOURNAL_MIN_INTERVAL_SECONDS = 20

MAINTENANCE_MIN_SECONDS = 60

MAINTENANCE_MAX_SECONDS = 7 * 86400

OUTBOX_LEASE_SECONDS = 60

OUTBOX_RETRY_MAX_SECONDS = 3600
