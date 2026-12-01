# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Audit records for authenticated administrative operations."""

from __future__ import annotations

import sqlite3
from typing import Mapping
import json
import re
import time
import uuid
from .context import StoreContext


class AuditStore(StoreContext):
    """Audit records for authenticated administrative operations.

    Composed by Store; uses its connection and authorization helpers.
    Methods keep their write transactions local to the owning operation.
    """

    def audit_terminal(self, action: str, server_id: str, terminal_id: str, *, session_token: str | None = None) -> None:
        if action not in ("terminal_opened", "terminal_closed", "terminal_exited"):
            raise ValueError("Invalid terminal audit action")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            if action == "terminal_exited":
                self._audit(db, f"agent:{server_id}", action, server_id, terminal_id)
            else:
                identity = self._require_server_session(db, session_token, server_id, "admin")
                self._audit_account(db, identity, action, server_id, terminal_id)

    def audit_file(self, action: str, server_id: str, operation_id: str,
                   kind: str, path_hash: str, outcome: str | None = None, *, session_token: str | None = None) -> None:
        if action not in ("file_requested", "file_completed"):
            raise ValueError("Invalid file audit action")
        details = {"operation_id": operation_id, "kind": kind, "path_hash": path_hash}
        if outcome is not None:
            details["outcome"] = outcome
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            if action == "file_completed":
                self._audit(db, f"agent:{server_id}", action, server_id, operation_id, details=details)
            else:
                identity = self._require_server_session(db, session_token, server_id, "admin")
                self._audit_account(db, identity, action, server_id, operation_id, details=details)

    def audit_backup_request(self, request_key: str, *, session_token: str) -> None:
        try:
            if not isinstance(request_key, str) or str(uuid.UUID(request_key)) != request_key:
                raise ValueError("Invalid backup request key")
        except (AttributeError, ValueError) as exc:
            raise ValueError("Invalid backup request key") from exc
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_unrestricted_admin(db, session_token)
            self._audit_account(db, identity, "backup_create_requested",
                                subject_id=request_key)

    def audit_host_backup_request(self, request_id: str, *, recover: bool,
                                  portable: bool = False,
                                  session_token: str) -> None:
        if (not isinstance(request_id, str) or
                re.fullmatch(r"[0-9a-f]{32}", request_id) is None or
                type(recover) is not bool or type(portable) is not bool or
                (recover and portable)):
            raise ValueError("Invalid host backup request")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_unrestricted_admin(db, session_token)
            self._audit_account(db, identity,
                                "host_backup_recovery_requested" if recover
                                else "host_backup_portable_create_requested" if portable
                                else "host_backup_create_requested",
                                subject_id=request_id)

    def audit_host_backup_download(self, request_id: str, part: str, stage: str,
                                   *, session_token: str) -> None:
        if (not isinstance(request_id, str) or
                re.fullmatch(r"[0-9a-f]{32}", request_id) is None or
                part not in ("archive", "host_manifest", "images", "images_manifest",
                             "receipt") or
                stage not in ("granted", "started", "completed")):
            raise ValueError("Invalid host backup download")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_unrestricted_admin(db, session_token)
            self._audit_account(db, identity, "host_backup_download_" + stage,
                                subject_id=request_id, details={"part": part})

    def audit_release_feed_request(self, action: str, expected_state: str, *,
                                   session_token: str) -> None:
        if (action not in ("enable", "disable", "retry") or
                not isinstance(expected_state, str) or
                re.fullmatch(r"[0-9a-f]{64}", expected_state) is None):
            raise ValueError("Invalid release feed request")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_unrestricted_admin(db, session_token)
            self._audit_account(db, identity, "release_feed_" + action + "_requested",
                                details={"expected_state": expected_state})

    def audit_external_agent_update_request(self, request_id: str, archive_sha256: str,
                                            current_hub_manifest_sha256: str,
                                            external_agent_manifest_sha256: str,
                                            review_sha256: str, *,
                                            session_token: str) -> None:
        try:
            if not isinstance(request_id, str) or str(uuid.UUID(request_id)) != request_id:
                raise ValueError("Invalid external Agent update request")
        except (ValueError, AttributeError) as exc:
            raise ValueError("Invalid external Agent update request") from exc
        digests = {"archive_sha256": archive_sha256,
                   "current_hub_manifest_sha256": current_hub_manifest_sha256,
                   "external_agent_manifest_sha256": external_agent_manifest_sha256,
                   "review_sha256": review_sha256}
        if any(not isinstance(value, str) or
               re.fullmatch(r"[0-9a-f]{64}", value) is None for value in digests.values()):
            raise ValueError("Invalid external Agent update request")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_unrestricted_admin(db, session_token)
            self._audit_account(db, identity, "external_agent_update_apply_requested",
                                subject_id=request_id, details=digests)

    def audit_public_web_request(self, action: str, config_sha256: str, *,
                                 request_id: str | None, session_token: str) -> None:
        try:
            canonical_id = isinstance(request_id, str) and str(uuid.UUID(request_id)) == request_id
        except (AttributeError, ValueError):
            canonical_id = False
        if (action not in ("preview", "apply") or
                not isinstance(config_sha256, str) or
                re.fullmatch(r"[0-9a-f]{64}", config_sha256) is None or
                (action == "preview" and request_id is not None) or
                (action == "apply" and not canonical_id)):
            raise ValueError("Invalid public Web audit request")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_unrestricted_admin(db, session_token)
            self._audit_account(db, identity, "public_web_" + action + "_requested",
                                subject_id=request_id,
                                details={"config_sha256": config_sha256})

    def audit_local_web_request(self, action: str, config_sha256: str | None, *,
                                request_id: str | None, session_token: str) -> None:
        try:
            canonical_id = isinstance(request_id, str) and str(uuid.UUID(request_id)) == request_id
        except (AttributeError, ValueError):
            canonical_id = False
        if (action not in ("preview", "apply", "disable") or
                ((action == "disable") != (config_sha256 is None)) or
                (config_sha256 is not None and
                 (not isinstance(config_sha256, str) or
                  re.fullmatch(r"[0-9a-f]{64}", config_sha256) is None)) or
                (action == "preview" and request_id is not None) or
                (action != "preview" and not canonical_id)):
            raise ValueError("Invalid local Web audit request")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_unrestricted_admin(db, session_token)
            details = {"config_sha256": config_sha256} if config_sha256 is not None else {}
            self._audit_account(db, identity, "local_web_" + action + "_requested",
                                subject_id=request_id, details=details)

    def audit_restore_request(self, request_id: str, *, target_id: str | None = None,
                              recover: bool = False, session_token: str) -> None:
        try:
            if (not isinstance(request_id, str) or
                    str(uuid.UUID(request_id)) != request_id or
                    (not recover and
                     (not isinstance(target_id, str) or
                      str(uuid.UUID(target_id)) != target_id)) or
                    (recover and target_id is not None)):
                raise ValueError("Invalid restore request")
        except (AttributeError, ValueError) as exc:
            raise ValueError("Invalid restore request") from exc
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            identity = self._require_unrestricted_admin(db, session_token)
            self._audit_account(db, identity,
                                "backup_restore_recovery_requested" if recover
                                else "backup_restore_requested",
                                subject_id=request_id,
                                details={} if recover else {"backup_id": target_id})

    @staticmethod
    def _audit(db: sqlite3.Connection, actor: str, action: str, server_id: str | None = None,
               subject_id: str | None = None, details: Mapping[str, object] | None = None, now: int | None = None) -> None:
        db.execute("INSERT INTO audit_events (at, actor, action, server_id, subject_id, details) VALUES (?, ?, ?, ?, ?, ?)",
                   (int(time.time()) if now is None else now, actor, action, server_id, subject_id,
                    json.dumps(details or {}, separators=(",", ":"))))

    def audit_events(self, limit: int = 100, *, session_token: str | None = None) -> list[dict[str, object]]:
        with self.connection() as db:
            identity = self._require_admin_session(db, session_token) if session_token is not None else None
            visible = self._visible_server_ids(db, identity=identity, role="admin")
            if visible is not None:
                if not visible:
                    return []
                rows = db.execute("SELECT * FROM audit_events WHERE server_id IN (" + ",".join("?" for _ in visible) + ") ORDER BY id DESC LIMIT ?", (*sorted(visible), limit)).fetchall()
            else:
                rows = db.execute("SELECT * FROM audit_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(row) for row in rows]
