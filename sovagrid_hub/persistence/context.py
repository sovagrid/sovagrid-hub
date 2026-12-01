# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Capabilities supplied by Store to its persistence mixins."""

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from _thread import LockType, RLock
    from contextlib import AbstractContextManager
    from sqlite3 import Connection, Row
    from typing import Mapping, Protocol, overload

    from ..mfa import MfaCrypto
    from ..auth_types import AccountIdentity, MfaChallenge
    from ..settings_types import MonitoringSettings
    from ..alert_types import ContainerSettings, FilesystemSettings, PressureSettings, InodeSettings
    from ..telemetry_types import ContainersSnapshot, Metric, ProcessDetails

    Record = dict[str, object]
    BotIdentity = tuple[int, int]

    class StoreContext(Protocol):
        offline_seconds: int
        thresholds: dict[str, float]
        _mfa_crypto: MfaCrypto | None
        _mfa_enrollment: bool
        _processes_lock: LockType
        _journal_lock: RLock
        _latest_processes: dict[str, tuple[int, int, list[ProcessDetails] | None]]
        _latest_containers: dict[str, tuple[int, int, ContainersSnapshot | None]]
        _journal_outputs: dict[str, tuple[float, str]]

        def connection(self) -> AbstractContextManager[Connection]: ...

        @staticmethod
        def _session_row(db: Connection, token: str, now: int | None = None) -> Row | None: ...

        @overload
        @classmethod
        def _require_role_session(
            cls, db: Connection, token: str, role: str = "admin", now: int | None = None
        ) -> Row: ...

        @overload
        @classmethod
        def _require_role_session(
            cls, db: Connection, token: None, role: str = "admin", now: int | None = None
        ) -> None: ...

        @overload
        @classmethod
        def _require_admin_session(cls, db: Connection, token: str) -> Row: ...

        @overload
        @classmethod
        def _require_admin_session(cls, db: Connection, token: None) -> None: ...

        @overload
        @classmethod
        def _require_server_session(
            cls, db: Connection, token: str, server_id: str,
            role: str = "viewer", now: int | None = None
        ) -> Row: ...

        @overload
        @classmethod
        def _require_server_session(
            cls, db: Connection, token: None, server_id: str,
            role: str = "viewer", now: int | None = None
        ) -> None: ...

        @overload
        @classmethod
        def _require_unrestricted_admin(cls, db: Connection, token: str) -> Row: ...

        @overload
        @classmethod
        def _require_unrestricted_admin(cls, db: Connection, token: None) -> None: ...

        @staticmethod
        def _audit(
            db: Connection, actor: str, action: str, server_id: str | None = None,
            subject_id: str | None = None, details: Mapping[str, object] | None = None, now: int | None = None
        ) -> None: ...

        @classmethod
        def _audit_account(
            cls, db: Connection, identity: AccountIdentity | None, action: str,
            server_id: str | None = None, subject_id: str | None = None,
            details: Mapping[str, object] | None = None, now: int | None = None
        ) -> None: ...

        @classmethod
        def _user_allowed(
            cls, db: Connection, identity: Row | None, server_id: str, role: str = "viewer"
        ) -> bool: ...

        @classmethod
        def _bot_allowed(
            cls, db: Connection, user_id: int, chat_id: int, server_id: str, role: str = "viewer"
        ) -> bool: ...

        @classmethod
        def _effective_user_role(cls, db: Connection, identity: Row | None, server_id: str) -> str | None: ...

        @classmethod
        def _effective_bot_role(
            cls, db: Connection, user_id: int, chat_id: int, server_id: str
        ) -> str | None: ...

        @classmethod
        def _visible_server_ids(
            cls, db: Connection, *, identity: Row | None = None,
            bot: BotIdentity | None = None, role: str = "viewer"
        ) -> set[str] | None: ...

        @staticmethod
        def _agent_maintenance_active(db: Connection, server_id: str, now: int) -> bool: ...

        @classmethod
        def _reject_agent_maintenance(cls, db: Connection, server_id: str, now: int) -> None: ...

        @staticmethod
        def _check_agent(db: Connection, server_id: str, token: str) -> str: ...

        def _monitoring_settings(self, db: Connection) -> MonitoringSettings: ...

        @staticmethod
        def _pressure_settings(db: Connection) -> PressureSettings: ...

        @staticmethod
        def _inode_settings(db: Connection) -> InodeSettings: ...

        @staticmethod
        def _container_alert_settings(db: Connection, server_id: str) -> ContainerSettings: ...

        @staticmethod
        def _filesystem_alert_settings(db: Connection, server_id: str) -> FilesystemSettings: ...

        @staticmethod
        def _clear_incident_candidate(db: Connection, server_id: str, kind: str) -> None: ...

        def _set_incident(
            self, db: Connection, server_id: str, kind: str, active: bool, now: int,
            value: float | None = None, threshold: float | None = None,
            trigger_seconds: int = 0, first_seen: int | None = None, subject: str | None = None
        ) -> Record | None: ...

        def _retire_incident(
            self, db: Connection, server_id: str, kind: str, now: int, *, subject: str | None = None
        ) -> None: ...

        def _retire_root_inode_alert(self, db: Connection, server_id: str, now: int) -> None: ...

        def _maintenance_notifications(
            self, db: Connection, events: list[Record], now: int
        ) -> list[Record]: ...

        def _queue_telegram_notice(
            self, db: Connection, *, kind: str, source_id: str, user_id: int, chat_id: int, now: int,
            server_id: str | None = None, role: str | None = None,
            pairing_requested_at: int | None = None
        ) -> bool: ...

        @staticmethod
        def _metric_from_row(row: Row | None) -> Metric | None: ...

        def _write_management_permissions(
            self, db: Connection, server: Row, commands_enabled: bool, identity: Row | None, *,
            enrollment: str | None = None, terminal_enabled: bool | None = None
        ) -> tuple[int, bool]: ...

        def _new_mfa_challenge(self, db: Connection, user: Row, login_kind: str, now: int) -> MfaChallenge | None: ...

        def _create_authenticated_session(
            self, db: Connection, user: Row, login_kind: str, now: int
        ) -> tuple[str, int]: ...

        @staticmethod
        def _revoke_user_sessions(db: Connection, user_id: str, now: int) -> tuple[list[str], list[str], int]: ...
else:
    StoreContext = object
