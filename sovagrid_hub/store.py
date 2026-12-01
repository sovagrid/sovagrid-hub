# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""SQLite transaction boundary and the assembled public Store."""

from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator
from .telemetry_types import ProcessDetails, ContainersSnapshot

from .agent_maintenance import AgentMaintenanceStore, migrate_agent_maintenance
from .agent_management import AgentManagementStore, migrate_agent_management
from .auth import AccountStore, SESSION_SCHEMA, SSH_GRANT_SCHEMA, USER_SCHEMA, migrate_accounts
from .mfa import MfaCrypto, MfaStore, migrate_mfa
from .checks import CheckStore, migrate_checks
from .container_alerts import migrate as migrate_container_alerts
from .enrollment import EnrollmentStore, migrate_enrollments
from .filesystem_alerts import migrate as migrate_filesystem_alerts
from .persistence.audit import AuditStore
from .persistence.commands import (
    _JOB_COLUMNS as _JOB_COLUMNS,
    _control_kind_matches as _control_kind_matches,
    _job_list_output as _job_list_output,
    _migrate_container_control_jobs as _migrate_container_control_jobs,
    validate_command as validate_command,
)
from .persistence.constants import (
    ALERT_FIELDS as ALERT_FIELDS,
    BOT_PAIRING_LIMIT as BOT_PAIRING_LIMIT,
    BOT_PAIRING_REJECT_SECONDS as BOT_PAIRING_REJECT_SECONDS,
    BOT_PAIRING_TTL_SECONDS as BOT_PAIRING_TTL_SECONDS,
    BOT_UPDATE_CURSOR_IDLE_SECONDS as BOT_UPDATE_CURSOR_IDLE_SECONDS,
    CLOCK_FIELDS as CLOCK_FIELDS,
    CLOCK_MAX_EPOCH as CLOCK_MAX_EPOCH,
    CLOCK_MAX_OFFSET as CLOCK_MAX_OFFSET,
    CONTAINER_HEALTH as CONTAINER_HEALTH,
    CONTAINER_ID as CONTAINER_ID,
    CONTAINER_REASONS as CONTAINER_REASONS,
    CONTAINER_STATES as CONTAINER_STATES,
    DEFAULT_THRESHOLDS as DEFAULT_THRESHOLDS,
    DETAIL_KEYS as DETAIL_KEYS,
    JOURNAL_MIN_INTERVAL_SECONDS as JOURNAL_MIN_INTERVAL_SECONDS,
    JOURNAL_OUTPUT_LIMIT as JOURNAL_OUTPUT_LIMIT,
    JOURNAL_OUTPUT_TTL_SECONDS as JOURNAL_OUTPUT_TTL_SECONDS,
    MAINTENANCE_MAX_SECONDS as MAINTENANCE_MAX_SECONDS,
    MAINTENANCE_MIN_SECONDS as MAINTENANCE_MIN_SECONDS,
    MAX_COMMAND_BYTES as MAX_COMMAND_BYTES,
    METRIC_FIELDS as METRIC_FIELDS,
    NONNEGATIVE_FIELDS as NONNEGATIVE_FIELDS,
    OPTIONAL_FIELDS as OPTIONAL_FIELDS,
    OUTBOX_LEASE_SECONDS as OUTBOX_LEASE_SECONDS,
    OUTBOX_RETRY_MAX_SECONDS as OUTBOX_RETRY_MAX_SECONDS,
    PERCENT_FIELDS as PERCENT_FIELDS,
    PRESSURE_ALERT_DEFAULT_HOLD_SECONDS as PRESSURE_ALERT_DEFAULT_HOLD_SECONDS,
    PRESSURE_ALERT_FIELDS as PRESSURE_ALERT_FIELDS,
    PRESSURE_AVERAGES as PRESSURE_AVERAGES,
    PRESSURE_MODES as PRESSURE_MODES,
    PROCESS_NAME as PROCESS_NAME,
    ROOT_INODE_ALERT_DEFAULT_HOLD_SECONDS as ROOT_INODE_ALERT_DEFAULT_HOLD_SECONDS,
    ROOT_INODE_ALERT_KIND as ROOT_INODE_ALERT_KIND,
    SERVICE_NAME as SERVICE_NAME,
    TIME_ZONE as TIME_ZONE,
)
from .persistence.errors import (
    AmneziaControlUnavailable as AmneziaControlUnavailable,
    ContainerControlUnavailable as ContainerControlUnavailable,
    IdempotencyConflict as IdempotencyConflict,
    InodeSettingsConflict as InodeSettingsConflict,
    InvalidMetric as InvalidMetric,
    JournalRateLimited as JournalRateLimited,
    MaintenanceConflict as MaintenanceConflict,
    MonitoringSettingsConflict as MonitoringSettingsConflict,
    PressureSettingsConflict as PressureSettingsConflict,
    ServiceControlUnavailable as ServiceControlUnavailable,
)
from .persistence.incidents import IncidentStore
from .persistence.jobs import JobStore
from .persistence.maintenance import MaintenanceStore
from .persistence.metrics import (
    _detail_name as _detail_name,
    _detail_number as _detail_number,
    _validate_clock as _validate_clock,
    _validate_containers as _validate_containers,
    _validate_pressure as _validate_pressure,
    root_inode_percent as root_inode_percent,
    validate_details as validate_details,
    validate_metric as validate_metric,
)
from .persistence.servers import ServerStore
from .persistence.settings import MonitoringSettingsStore
from .persistence.telegram import TelegramStore
from .persistence.telemetry import TelemetryStore
from .persistence.monitoring_sources import MonitoringSourcesStore, migrate_monitoring_sources
from .managed_monitoring import ManagedMonitoringStore, migrate_managed_monitoring
from .server_acl import ServerACLStore, migrate_server_acl
from .telegram_outbox import TelegramOutboxStore, migrate_telegram_outbox


class Store(
    AgentMaintenanceStore,
    ServerACLStore,
    AccountStore,
    MfaStore,
    CheckStore,
    EnrollmentStore,
    AgentManagementStore,
    TelegramOutboxStore,
    MonitoringSettingsStore,
    MonitoringSourcesStore,
    ManagedMonitoringStore,
    AuditStore,
    ServerStore,
    MaintenanceStore,
    TelemetryStore,
    IncidentStore,
    TelegramStore,
    JobStore,
):
    """Public persistence facade composed from explicit domain mixins."""

    def __init__(self, path: str | Path, *, offline_seconds: int = 120, thresholds: dict[str, float] | None = None,
                 mfa_key: bytes | None = None, mfa_enrollment: bool = False) -> None:
        self.path = str(path)
        self._mfa_crypto = MfaCrypto(mfa_key) if mfa_key is not None else None
        self._mfa_enrollment = mfa_enrollment and self._mfa_crypto is not None
        self.offline_seconds = offline_seconds
        self.thresholds = DEFAULT_THRESHOLDS | (thresholds or {})
        # Process names are transient diagnostics. Keep only the newest report
        # in memory; historical metrics never persist individual processes.
        self._processes_lock = threading.Lock()
        self._latest_processes: dict[str, tuple[int, int, list[ProcessDetails] | None]] = {}
        # Container names and image tags are transient diagnostics. Persisting
        # them every 30 seconds would inflate SQLite and retain old inventory.
        self._latest_containers: dict[str, tuple[int, int, ContainersSnapshot | None]] = {}
        # Journal text and process names stay transient. Keep at most 32 recent
        # bounded results in this Hub process; never persist them in SQLite.
        self._journal_lock = threading.RLock()
        self._journal_outputs: dict[str, tuple[float, str]] = {}

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def initialize(self, username: str, password: str) -> None:
        if not 1 <= len(username) <= 80 or not username.isprintable():
            raise ValueError("Username must contain 1–80 printable characters")
        if not 12 <= len(password) <= 1024:
            raise ValueError("Password must contain 12–1024 characters")
        if Path(self.path).exists():
            raise FileExistsError("Database already exists; init will not overwrite it")
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        salt = secrets.token_bytes(16)
        digest = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)
        with self.connection() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(USER_SCHEMA + ";" + SESSION_SCHEMA + ";" + SSH_GRANT_SCHEMA + ";" + """
                CREATE TABLE servers (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, agent_token_hash TEXT NOT NULL,
                    created_at INTEGER NOT NULL, last_seen INTEGER,
                    remote_commands_enabled INTEGER NOT NULL DEFAULT 0,
                    terminal_enabled INTEGER CHECK(terminal_enabled IN (0,1)),
                    management_revision INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE metrics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
                    collected_at INTEGER NOT NULL, received_at INTEGER NOT NULL,
                    cpu_percent REAL NOT NULL, memory_percent REAL NOT NULL, disk_percent REAL NOT NULL,
                    network_rx_bytes INTEGER NOT NULL, network_tx_bytes INTEGER NOT NULL,
                    load1 REAL NOT NULL, uptime_seconds INTEGER NOT NULL,
                    memory_total_bytes INTEGER, memory_available_bytes INTEGER,
                    disk_total_bytes INTEGER, disk_available_bytes INTEGER,
                    details_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE INDEX metrics_server_time ON metrics(server_id, collected_at DESC, id DESC);
                CREATE TABLE incidents (
                    id TEXT PRIMARY KEY, server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
                    kind TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('firing','resolved')),
                    opened_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, resolved_at INTEGER,
                    acknowledged_at INTEGER, current_value REAL, threshold REAL,
                    alerted_at INTEGER, subject TEXT
                );
                CREATE INDEX incidents_state_time ON incidents(state, updated_at DESC);
                CREATE UNIQUE INDEX one_active_incident ON incidents(server_id, kind) WHERE state='firing';
                CREATE TABLE incident_outbox (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
                    chat_id INTEGER NOT NULL,
                    event_type TEXT NOT NULL CHECK(event_type IN ('firing','recovery','reminder')),
                    source_window_id TEXT NOT NULL DEFAULT '',
                    event_at INTEGER NOT NULL, value REAL,
                    attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at INTEGER NOT NULL,
                    lease_generation INTEGER NOT NULL DEFAULT 0, lease_until INTEGER,
                    delivered_at INTEGER, dropped_at INTEGER,
                    UNIQUE(incident_id, chat_id, event_type, source_window_id)
                );
                CREATE INDEX incident_outbox_due ON incident_outbox(next_attempt_at, id)
                    WHERE delivered_at IS NULL AND dropped_at IS NULL;
                CREATE INDEX incident_outbox_order ON incident_outbox(incident_id, chat_id, id)
                    WHERE delivered_at IS NULL AND dropped_at IS NULL;
                CREATE TABLE incident_candidates (
                    server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
                    kind TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
                    current_value REAL, threshold REAL,
                    PRIMARY KEY(server_id, kind)
                );
                CREATE TABLE maintenance_windows (
                    id TEXT PRIMARY KEY, server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
                    starts_at INTEGER NOT NULL, ends_at INTEGER NOT NULL CHECK(ends_at > starts_at),
                    reason TEXT NOT NULL, cancelled_at INTEGER
                );
                CREATE INDEX maintenance_server_time ON maintenance_windows(server_id, starts_at DESC);
                CREATE TABLE maintenance_deferred (
                    incident_id TEXT PRIMARY KEY REFERENCES incidents(id) ON DELETE CASCADE,
                    server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE monitoring_settings (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    high_cpu REAL NOT NULL, high_memory REAL NOT NULL, high_disk REAL NOT NULL,
                    offline_seconds INTEGER NOT NULL, trigger_minutes INTEGER NOT NULL DEFAULT 0,
                    revision INTEGER NOT NULL
                );
                CREATE TABLE pressure_alert_settings (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    thresholds_json TEXT NOT NULL,
                    hold_seconds INTEGER NOT NULL, revision INTEGER NOT NULL
                );
                CREATE TABLE root_inode_alert_settings (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    threshold_percent REAL,
                    hold_seconds INTEGER NOT NULL, revision INTEGER NOT NULL
                );
                CREATE TABLE bot_users (
                    user_id INTEGER NOT NULL, chat_id INTEGER NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('viewer','operator','admin')),
                    first_name TEXT NOT NULL DEFAULT '', last_name TEXT NOT NULL DEFAULT '',
                    username TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY(user_id, chat_id)
                );
                CREATE TABLE bot_pairing_requests (
                    user_id INTEGER PRIMARY KEY, chat_id INTEGER NOT NULL CHECK(chat_id=user_id),
                    first_name TEXT NOT NULL, last_name TEXT NOT NULL, username TEXT NOT NULL,
                    requested_at INTEGER NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('pending','rejected')),
                    rejected_at INTEGER
                );
                CREATE TABLE telegram_bot_info (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    token_hash TEXT NOT NULL, username TEXT
                );
                CREATE TABLE telegram_update_cursors (
                    token_hash TEXT PRIMARY KEY, next_offset INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE pending_commands (
                    code_hash TEXT PRIMARY KEY, server_id TEXT NOT NULL REFERENCES servers(id),
                    actor_user_id INTEGER NOT NULL, chat_id INTEGER NOT NULL,
                    command TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
                );
                CREATE TABLE jobs (
                    id TEXT PRIMARY KEY, server_id TEXT NOT NULL REFERENCES servers(id),
                    actor_user_id INTEGER NOT NULL, chat_id INTEGER NOT NULL,
                    source TEXT NOT NULL DEFAULT 'telegram' CHECK(source IN ('telegram','web')),
                    session_token_hash TEXT,
                    idempotency_key TEXT,
                    command_sha256 TEXT,
                    control_kind TEXT NOT NULL DEFAULT 'generic'
                        CHECK(control_kind IN ('generic','vpn','amnezia','service','container')),
                    command TEXT NOT NULL, state TEXT NOT NULL,
                    created_at INTEGER NOT NULL, delivered_at INTEGER, completed_at INTEGER,
                    exit_code INTEGER, output TEXT
                );
                CREATE INDEX jobs_server_state ON jobs(server_id, state, created_at);
                CREATE UNIQUE INDEX web_job_request_key ON jobs(session_token_hash, idempotency_key)
                    WHERE idempotency_key IS NOT NULL;
                CREATE TABLE container_control_jobs (
                    job_id TEXT PRIMARY KEY REFERENCES jobs(id) ON DELETE CASCADE,
                    engine TEXT NOT NULL CHECK(engine='docker'),
                    action TEXT NOT NULL CHECK(action IN ('status','start','stop','restart')),
                    container_id TEXT NOT NULL CHECK(length(container_id)=64)
                );
                CREATE TABLE audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,
                    actor TEXT NOT NULL, action TEXT NOT NULL, server_id TEXT,
                    subject_id TEXT, details TEXT NOT NULL DEFAULT '{}'
                );
                CREATE INDEX audit_events_time ON audit_events(at DESC);
            """)
            migrate_checks(db)
            migrate_enrollments(db)
            migrate_agent_management(db)
            migrate_agent_maintenance(db)
            migrate_server_acl(db)
            migrate_mfa(db)
            migrate_monitoring_sources(db)
            migrate_managed_monitoring(db)
            migrate_telegram_outbox(db)
            db.execute("""CREATE TABLE IF NOT EXISTS vpn_inventory (
                server_id TEXT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
                received_at INTEGER NOT NULL,
                projection_json TEXT NOT NULL
            )""")
            migrate_container_alerts(db)
            migrate_filesystem_alerts(db)
            now = int(time.time())
            db.execute("INSERT INTO hub_users VALUES (?, ?, ?, ?, 'admin', 1, 1, ?, ?)",
                       (str(uuid.uuid4()), username, salt, digest, now, now))
        os.chmod(self.path, 0o600)

    def migrate(self) -> None:
        """Add columns introduced since the first MVP without resetting the database."""
        with self.connection() as db:
            # DDL must roll back with its backfill. Otherwise an interruption
            # can leave a new table that makes the next startup skip migration.
            db.execute("BEGIN IMMEDIATE")
            migrate_accounts(db)
            migrate_mfa(db)
            migrate_monitoring_sources(db)
            migrate_managed_monitoring(db)
            db.execute("""CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,
                actor TEXT NOT NULL, action TEXT NOT NULL, server_id TEXT,
                subject_id TEXT, details TEXT NOT NULL DEFAULT '{}'
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS audit_events_time ON audit_events(at DESC)")
            db.execute("""CREATE TABLE IF NOT EXISTS incidents (
                id TEXT PRIMARY KEY, server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
                kind TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('firing','resolved')),
                opened_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, resolved_at INTEGER,
                acknowledged_at INTEGER, current_value REAL, threshold REAL, alerted_at INTEGER,
                subject TEXT
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS incidents_state_time ON incidents(state, updated_at DESC)")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS one_active_incident ON incidents(server_id, kind) WHERE state='firing'")
            had_outbox = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='incident_outbox'").fetchone() is not None
            db.execute("""CREATE TABLE IF NOT EXISTS incident_outbox (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
                chat_id INTEGER NOT NULL,
                event_type TEXT NOT NULL CHECK(event_type IN ('firing','recovery','reminder')),
                source_window_id TEXT NOT NULL DEFAULT '',
                event_at INTEGER NOT NULL, value REAL,
                attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at INTEGER NOT NULL,
                lease_generation INTEGER NOT NULL DEFAULT 0, lease_until INTEGER,
                delivered_at INTEGER, dropped_at INTEGER,
                UNIQUE(incident_id, chat_id, event_type, source_window_id)
            )""")
            db.execute("""CREATE INDEX IF NOT EXISTS incident_outbox_due
                          ON incident_outbox(next_attempt_at, id)
                          WHERE delivered_at IS NULL AND dropped_at IS NULL""")
            db.execute("""CREATE INDEX IF NOT EXISTS incident_outbox_order
                          ON incident_outbox(incident_id, chat_id, id)
                          WHERE delivered_at IS NULL AND dropped_at IS NULL""")
            db.execute("""CREATE TABLE IF NOT EXISTS maintenance_windows (
                id TEXT PRIMARY KEY, server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
                starts_at INTEGER NOT NULL, ends_at INTEGER NOT NULL CHECK(ends_at > starts_at),
                reason TEXT NOT NULL, cancelled_at INTEGER
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS maintenance_server_time ON maintenance_windows(server_id, starts_at DESC)")
            db.execute("""CREATE TABLE IF NOT EXISTS incident_candidates (
                server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
                kind TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
                current_value REAL, threshold REAL,
                PRIMARY KEY(server_id, kind)
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS maintenance_deferred (
                incident_id TEXT PRIMARY KEY REFERENCES incidents(id) ON DELETE CASCADE,
                server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
                created_at INTEGER NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS monitoring_settings (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                high_cpu REAL NOT NULL, high_memory REAL NOT NULL, high_disk REAL NOT NULL,
                offline_seconds INTEGER NOT NULL, trigger_minutes INTEGER NOT NULL DEFAULT 0,
                revision INTEGER NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS pressure_alert_settings (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                thresholds_json TEXT NOT NULL,
                hold_seconds INTEGER NOT NULL, revision INTEGER NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS root_inode_alert_settings (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                threshold_percent REAL,
                hold_seconds INTEGER NOT NULL, revision INTEGER NOT NULL
            )""")
            settings_columns = {row["name"] for row in db.execute("PRAGMA table_info(monitoring_settings)")}
            if "trigger_minutes" not in settings_columns:
                db.execute("ALTER TABLE monitoring_settings ADD COLUMN trigger_minutes INTEGER NOT NULL DEFAULT 0")
            incident_columns = {row["name"] for row in db.execute("PRAGMA table_info(incidents)")}
            if "subject" not in incident_columns:
                db.execute("ALTER TABLE incidents ADD COLUMN subject TEXT")
            if "alerted_at" not in incident_columns:
                db.execute("ALTER TABLE incidents ADD COLUMN alerted_at INTEGER")
                # Legacy active incidents may already have emitted a firing alert.
                # Maintenance-deferred incidents were deliberately silent.
                db.execute("""UPDATE incidents SET alerted_at=opened_at WHERE state='firing'
                              AND id NOT IN (SELECT incident_id FROM maintenance_deferred)""")
            db.execute("""CREATE TABLE IF NOT EXISTS bot_users (
                user_id INTEGER NOT NULL, chat_id INTEGER NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('viewer','operator','admin')),
                first_name TEXT NOT NULL DEFAULT '', last_name TEXT NOT NULL DEFAULT '',
                username TEXT NOT NULL DEFAULT '', PRIMARY KEY(user_id, chat_id)
            )""")
            bot_columns = {row["name"] for row in db.execute("PRAGMA table_info(bot_users)")}
            for column in ("first_name", "last_name", "username"):
                if column not in bot_columns:
                    db.execute(f"ALTER TABLE bot_users ADD COLUMN {column} TEXT NOT NULL DEFAULT ''")
            if not had_outbox:
                # Existing active alerts had already been handed to the old
                # in-memory sender. These markers preserve recovery ordering
                # without replaying an uncertain historical firing alert.
                db.execute("""INSERT OR IGNORE INTO incident_outbox
                              (incident_id, chat_id, event_type, event_at, next_attempt_at, delivered_at)
                              SELECT i.id, b.chat_id, 'firing', i.alerted_at, i.alerted_at, i.alerted_at
                              FROM incidents AS i CROSS JOIN bot_users AS b
                              WHERE i.state='firing' AND i.alerted_at IS NOT NULL""")
            db.execute("""CREATE TABLE IF NOT EXISTS bot_pairing_requests (
                user_id INTEGER PRIMARY KEY, chat_id INTEGER NOT NULL CHECK(chat_id=user_id),
                first_name TEXT NOT NULL, last_name TEXT NOT NULL, username TEXT NOT NULL,
                requested_at INTEGER NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('pending','rejected')),
                rejected_at INTEGER
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS telegram_bot_info (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                token_hash TEXT NOT NULL, username TEXT
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS telegram_update_cursors (
                token_hash TEXT PRIMARY KEY, next_offset INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            )""")
            migrate_telegram_outbox(db)
            columns = {row["name"] for row in db.execute("PRAGMA table_info(metrics)")}
            if "details_json" not in columns:
                db.execute("ALTER TABLE metrics ADD COLUMN details_json TEXT NOT NULL DEFAULT '{}' ")
            job_columns = {row["name"] for row in db.execute("PRAGMA table_info(jobs)")}
            if job_columns:
                if "source" not in job_columns:
                    db.execute("ALTER TABLE jobs ADD COLUMN source TEXT NOT NULL DEFAULT 'telegram' CHECK(source IN ('telegram','web'))")
                if "session_token_hash" not in job_columns:
                    db.execute("ALTER TABLE jobs ADD COLUMN session_token_hash TEXT")
                if "idempotency_key" not in job_columns:
                    db.execute("ALTER TABLE jobs ADD COLUMN idempotency_key TEXT")
                if "command_sha256" not in job_columns:
                    db.execute("ALTER TABLE jobs ADD COLUMN command_sha256 TEXT")
                if "control_kind" not in job_columns:
                    db.execute("""ALTER TABLE jobs ADD COLUMN control_kind TEXT NOT NULL DEFAULT 'generic'
                               CHECK(control_kind IN ('generic','vpn','amnezia','service','container'))""")
                historical_web_jobs = list(db.execute(
                    "SELECT id, command FROM jobs WHERE source='web' AND command_sha256 IS NULL AND command<>''"))
                for job in historical_web_jobs:
                    db.execute("UPDATE jobs SET command_sha256=? WHERE id=?",
                               (hashlib.sha256(job["command"].encode()).hexdigest(), job["id"]))
                db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS web_job_request_key
                           ON jobs(session_token_hash, idempotency_key)
                           WHERE idempotency_key IS NOT NULL""")
                # The agent already received these commands; only queue entries need plaintext.
                db.execute("UPDATE jobs SET command='' WHERE state<>'queued' AND command<>''")
                _migrate_container_control_jobs(db)
            migrate_checks(db)
            migrate_enrollments(db)
            migrate_agent_management(db)
            migrate_agent_maintenance(db)
            migrate_server_acl(db)
            db.execute("""CREATE TABLE IF NOT EXISTS vpn_inventory (
                server_id TEXT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
                received_at INTEGER NOT NULL,
                projection_json TEXT NOT NULL
            )""")
            migrate_container_alerts(db)
            migrate_filesystem_alerts(db)

    @contextmanager
    def authorized_admin_session(self, token: str) -> Iterator[None]:
        """Serialize an external admin side effect with logout/password change."""
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            self._require_unrestricted_admin(db, token)
            yield

    def logout(self, token: str) -> None:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with self._journal_lock:
            with self.connection() as db:
                db.execute("BEGIN IMMEDIATE")
                identity = self._session_row(db, token)
                ids = [row[0] for row in db.execute("SELECT id FROM jobs WHERE session_token_hash=?",
                                                      (token_hash,)).fetchall()]
                db.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))
                cancelled = db.execute("UPDATE jobs SET state='cancelled', command='', completed_at=? WHERE source='web' AND session_token_hash=? AND state='queued'",
                                       (int(time.time()), token_hash)).rowcount
                if cancelled:
                    self._audit_account(db, identity, "queued_web_jobs_cancelled", details={"count": cancelled, "reason": "logout"})
                if identity is not None:
                    self._audit_account(db, identity, "session_logout")
            for job_id in ids:
                self._journal_outputs.pop(job_id, None)
