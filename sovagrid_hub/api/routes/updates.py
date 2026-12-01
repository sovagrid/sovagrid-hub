# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Updates HTTP routes using the shared Hub transport and application state."""

from __future__ import annotations

import re
from urllib.parse import urlsplit, SplitResult
from ..context import HandlerContext
from ...backup_client import BackupClientError
from ...external_agent_operations import canonical_id as external_operation_id
from ..constants import BUNDLE_MANIFEST_SHA256



class UpdateRoutes(HandlerContext):
    def _get_updates(self, url: SplitResult) -> bool:
        result: object
        if url.path == "/api/v1/release-feed":
            if not self._admin():
                return True
            if url.query:
                self._error(400, "INVALID_REQUEST")
                return True
            try:
                result = self.app.release_feed.status()
                if not self.app.store.unrestricted_admin(self._token()):
                    self._error(401, "Unauthorized")
                    return True
                self._send(200, result)
            except BackupClientError as exc:
                self._error(exc.status, str(exc))
            return True
        if url.path == "/api/v1/external-agent-update":
            if not self._admin():
                return True
            if url.query:
                self._error(400, "INVALID_REQUEST")
                return True
            try:
                result = self.app.external_agent_update.status()
                if not self.app.store.unrestricted_admin(self._token()):
                    self._error(401, "Unauthorized")
                    return True
                self._send(200, result)
            except BackupClientError as exc:
                self._error(exc.status, str(exc))
            return True
        if url.path == "/api/v1/external-agent-update/operations":
            if not self._admin():
                return True
            if url.query:
                self._error(400, "INVALID_REQUEST")
                return True
            try:
                result = self.app.external_agent_update.operations()
                if not self.app.store.unrestricted_admin(self._token()):
                    self._error(401, "Unauthorized")
                    return True
                self._send(200, result)
            except BackupClientError as exc:
                self._error(exc.status, str(exc))
            return True
        operation = re.fullmatch(r"/api/v1/external-agent-update/operations/([^/]+)", url.path)
        if operation:
            if not self._admin():
                return True
            if url.query or not external_operation_id(operation.group(1)):
                self._error(400, "INVALID_REQUEST")
                return True
            try:
                result = self.app.external_agent_update.operation_status(operation.group(1))
                if not self.app.store.unrestricted_admin(self._token()):
                    self._error(401, "Unauthorized")
                    return True
                self._send(200, result)
            except BackupClientError as exc:
                self._error(exc.status, str(exc))
            return True
        return False

    def _post_updates(self, path: str) -> bool:
        if path in ("/api/v1/external-agent-update/preview",
                    "/api/v1/external-agent-update/preflight",
                    "/api/v1/external-agent-update/apply"):
            if not self._admin() or not self._public_web_origin_ok():
                return True
            if urlsplit(self.path).query:
                self._error(400, "INVALID_REQUEST")
                return True
            action = path.rsplit("/", 1)[1]
            data = self._body(512, reject_duplicate_keys=True)
            if data is None:
                return True
            fields = {"archive_sha256", "current_hub_manifest_sha256"}
            if action == "apply":
                fields |= {"request_id", "external_agent_manifest_sha256", "review_sha256",
                           "confirmed"}
            if (not isinstance(data, dict) or set(data) != fields or
                    (action == "apply" and data["confirmed"] is not True) or
                    (action == "apply" and not external_operation_id(data["request_id"])) or
                    any(not isinstance(data[name], str) or
                        BUNDLE_MANIFEST_SHA256.fullmatch(data[name]) is None
                        for name in fields - {"confirmed", "request_id"})):
                self._error(400, "INVALID_REQUEST")
                return True
            if not self.app.external_agent_update_lock.acquire(blocking=False):
                self._error(409, "EXTERNAL_BUSY")
                return True
            try:
                if action == "apply":
                    self.app.store.audit_external_agent_update_request(
                        data["request_id"], data["archive_sha256"],
                        data["current_hub_manifest_sha256"],
                        data["external_agent_manifest_sha256"], data["review_sha256"],
                        session_token=self._token())
                arguments = [data["archive_sha256"], data["current_hub_manifest_sha256"]]
                if action == "apply":
                    arguments.insert(0, data["request_id"])
                    arguments += [data["external_agent_manifest_sha256"], data["review_sha256"]]
                result = getattr(self.app.external_agent_update, action)(*arguments)
                if not self.app.store.unrestricted_admin(self._token()):
                    self._error(401, "Unauthorized")
                    return True
                self._send(200, result)
            except BackupClientError as exc:
                self._error(exc.status, str(exc))
            finally:
                self.app.external_agent_update_lock.release()
            return True
        if path in ("/api/v1/release-feed/enable", "/api/v1/release-feed/disable", "/api/v1/release-feed/retry"):
            if not self._admin() or not self._public_web_origin_ok():
                return True
            if urlsplit(self.path).query:
                self._error(400, "INVALID_REQUEST")
                return True
            data = self._body(256, reject_duplicate_keys=True)
            if data is None:
                return True
            if (not isinstance(data, dict) or set(data) != {"expected_state"} or
                    not isinstance(data["expected_state"], str) or
                    BUNDLE_MANIFEST_SHA256.fullmatch(data["expected_state"]) is None):
                self._error(400, "INVALID_REQUEST")
                return True
            if not self.app.release_feed_lock.acquire(blocking=False):
                self._error(409, "STATE_CHANGED")
                return True
            try:
                action = path.rsplit("/", 1)[1]
                self.app.store.audit_release_feed_request(
                    action, data["expected_state"], session_token=self._token())
                result = getattr(self.app.release_feed, action)(data["expected_state"])
                if not self.app.store.unrestricted_admin(self._token()):
                    self._error(401, "Unauthorized")
                    return True
                self._send(200, result)
            except BackupClientError as exc:
                self._error(exc.status, str(exc))
            finally:
                self.app.release_feed_lock.release()
            return True
        return False
