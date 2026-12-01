# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Backups HTTP routes using the shared Hub transport and application state."""

from __future__ import annotations

import re
from urllib.parse import urlsplit, SplitResult
from ..context import HandlerContext
from ...backup_client import BackupClientError, canonical_id as backup_id



class BackupRoutes(HandlerContext):
    def _get_backups(self, url: SplitResult) -> bool:
        restore_status = re.fullmatch(r"/api/v1/backups/restores/([^/]+)", url.path)
        if url.path == "/api/v1/backups/restores" or restore_status:
            if not self._admin():
                return True
            if url.query:
                self._error(400, "Unexpected restore query parameters")
                return True
            if restore_status and not backup_id(restore_status.group(1)):
                self._error(400, "Invalid restore request ID")
                return True
            try:
                result = (self.app.backups.restore_status(restore_status.group(1))
                          if restore_status else self.app.backups.restore_list())
                if not self.app.store.unrestricted_admin(self._token()):
                    self._error(401, "Unauthorized")
                    return True
                self._send(200, result)
            except BackupClientError as exc:
                self._error(exc.status, str(exc))
            return True
        if url.path == "/api/v1/backups" or re.fullmatch(r"/api/v1/backups/[^/]+", url.path):
            if not self._admin():
                return True
            if url.query:
                self._error(400, "Unexpected backup query parameters")
                return True
            if not self.app.backup_lock.acquire(blocking=False):
                self._error(409, "Backup operation is busy")
                return True
            try:
                if url.path == "/api/v1/backups":
                    result = self.app.backups.list()
                else:
                    identity = url.path.rsplit("/", 1)[1]
                    if not backup_id(identity):
                        self._error(400, "Invalid backup ID")
                        return True
                    result = {"backup": self.app.backups.verify(identity)}
                if not self.app.store.unrestricted_admin(self._token()):
                    self._error(401, "Unauthorized")
                    return True
                self._send(200, result)
            except BackupClientError as exc:
                self._error(exc.status, str(exc))
            finally:
                self.app.backup_lock.release()
            return True
        return False

    def _post_backups(self, path: str) -> bool:
        restore_recover = re.fullmatch(r"/api/v1/backups/restores/([^/]+)/recover", path)
        if path == "/api/v1/backups/restore" or restore_recover:
            if not self._admin():
                return True
            if urlsplit(self.path).query:
                self._error(400, "Unexpected restore query parameters")
                return True
            data = self._body(128, reject_duplicate_keys=True)
            if data is None:
                return True
            if restore_recover:
                request_id = restore_recover.group(1)
                if data != {} or not backup_id(request_id):
                    self._error(400, "Expected an empty object and a restore request UUID")
                    return True
                target_id = None
            else:
                if (not isinstance(data, dict) or set(data) != {"backup_id", "request_id"} or
                        not backup_id(data["backup_id"]) or
                        not backup_id(data["request_id"]) or
                        data["backup_id"] == data["request_id"]):
                    self._error(400, "Expected backup_id and request_id UUIDs")
                    return True
                request_id, target_id = data["request_id"], data["backup_id"]
            if not self.app.backup_lock.acquire(blocking=False):
                self._error(409, "Backup operation is busy")
                return True
            try:
                self.app.store.audit_restore_request(request_id, target_id=target_id,
                                                     recover=bool(restore_recover),
                                                     session_token=self._token())
                result = (self.app.backups.restore_recover(request_id) if restore_recover
                          else self.app.backups.restore_apply(target_id, request_id))
                self._send(200 if result["phase"] in ("complete", "failed_recovered")
                           else 202, result)
            except BackupClientError as exc:
                self._error(exc.status, str(exc))
            finally:
                self.app.backup_lock.release()
            return True
        if path == "/api/v1/backups":
            if not self._admin():
                return True
            if urlsplit(self.path).query:
                self._error(400, "Unexpected backup query parameters")
                return True
            keys = self.headers.get_all("Idempotency-Key", [])
            if len(keys) != 1 or not backup_id(keys[0]):
                self._error(400, "Exactly one canonical UUID Idempotency-Key is required")
                return True
            data = self._body(64, reject_duplicate_keys=True)
            if data is None:
                return True
            if data != {}:
                self._error(400, "Expected an empty object")
                return True
            if not self.app.backup_lock.acquire(blocking=False):
                self._error(409, "Backup operation is busy")
                return True
            try:
                self.app.store.audit_backup_request(keys[0], session_token=self._token())
                backup, created = self.app.backups.create(keys[0])
                if not self.app.store.unrestricted_admin(self._token()):
                    self._error(401, "Unauthorized")
                    return True
                self._send(201 if created else 200, {"backup": backup})
            except BackupClientError as exc:
                self._error(exc.status, str(exc))
            finally:
                self.app.backup_lock.release()
            return True
        return False
