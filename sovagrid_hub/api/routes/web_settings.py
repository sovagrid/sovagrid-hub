# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Web settings HTTP routes using the shared Hub transport and application state."""

from __future__ import annotations

import json
import hashlib
from ...web_types import WebConfig
from urllib.parse import urlsplit, SplitResult
from ..context import HandlerContext
from ...public_settings import (
    PublicSettingsClientError,
    PublicSettingsError,
    valid_hash as public_hash,
    valid_id as public_id,
    validate_config as public_config,
)
from ...local_settings import validate_config as local_config
from ..constants import DEFAULT_PANEL_PATH



class WebSettingsRoutes(HandlerContext):
    def _get_web_settings(self, url: SplitResult) -> bool:
        if url.path == "/api/v1/public-web":
            if not self._admin():
                return True
            if url.query:
                self._error(400, "Unexpected public Web query parameters")
                return True
            try:
                result = self.app.public_web.status()
                if not self.app.store.unrestricted_admin(self._token()):
                    self._error(401, "Unauthorized")
                    return True
                self._send(200, result)
            except PublicSettingsClientError as exc:
                self._error(exc.status, str(exc))
            return True
        if url.path == "/api/v1/local-web":
            if not self._admin():
                return True
            if url.query:
                self._error(400, "Unexpected local Web query parameters")
                return True
            try:
                result = self.app.local_web.status()
                if not self.app.store.unrestricted_admin(self._token()):
                    self._error(401, "Unauthorized")
                    return True
                self._send(200, result)
            except PublicSettingsClientError as exc:
                self._error(exc.status, str(exc))
            return True
        return False

    def _post_web_settings(self, path: str) -> bool:
        if path in ("/api/v1/public-web/preview", "/api/v1/public-web/apply"):
            if not self._admin() or not self._public_web_origin_ok():
                return True
            if urlsplit(self.path).query:
                self._error(400, "Unexpected public Web query parameters")
                return True
            data = self._body(1024, reject_duplicate_keys=True)
            if data is None:
                return True
            action = path.rsplit("/", 1)[1]
            if not isinstance(data, dict):
                self._error(400, "Invalid public Web request")
                return True
            if action == "preview":
                if set(data) != {"config"}:
                    self._error(400, "Invalid public Web preview")
                    return True
            elif (set(data) != {"config", "expected_state_sha256",
                                "source_manifest_sha256", "request_id"} or
                  not public_hash(data["expected_state_sha256"], nullable=True) or
                  not public_hash(data["source_manifest_sha256"]) or
                  not public_id(data["request_id"])):
                self._error(400, "Invalid public Web apply")
                return True
            try:
                config = public_config(data["config"])
            except PublicSettingsError:
                self._error(400, "Invalid public address or panel path")
                return True
            if not self.app.public_web_lock.acquire(blocking=False):
                self._error(409, "Public Web operation is busy")
                return True
            try:
                config_sha = hashlib.sha256(json.dumps(config, sort_keys=True,
                                                       separators=(",", ":")).encode()).hexdigest()
                self.app.store.audit_public_web_request(
                    action, config_sha, request_id=data.get("request_id"),
                    session_token=self._token())
                if action == "apply":
                    self.app._invalidate_panel_location()
                result = (self.app.public_web.preview(config) if action == "preview" else
                          self.app.public_web.apply(config, data["expected_state_sha256"],
                                                    data["source_manifest_sha256"],
                                                    data["request_id"]))
                if action == "apply":
                    self.app._set_panel_location(config["panel_path"])
                # Root apply can take minutes and restart Hub. A revoked token
                # cannot receive the result after that gap.
                if not self.app.store.unrestricted_admin(self._token()):
                    self._error(401, "Unauthorized")
                    return True
                self._send(200, result)
            except PublicSettingsClientError as exc:
                if action == "apply":
                    self.app._start_panel_location_refresh(invalidate=True)
                self._error(exc.status, str(exc))
            finally:
                self.app.public_web_lock.release()
            return True
        if path in ("/api/v1/local-web/preview", "/api/v1/local-web/apply",
                    "/api/v1/local-web/disable"):
            if not self._admin() or not self._public_web_origin_ok():
                return True
            if urlsplit(self.path).query:
                self._error(400, "Unexpected local Web query parameters")
                return True
            data = self._body(1024, reject_duplicate_keys=True)
            if data is None:
                return True
            action = path.rsplit("/", 1)[1]
            if not isinstance(data, dict):
                self._error(400, "Invalid local Web request")
                return True
            if action == "preview":
                valid = set(data) == {"config"}
            elif action == "apply":
                valid = (set(data) == {"config", "expected_state_sha256",
                                       "source_manifest_sha256", "request_id"} and
                         public_hash(data["expected_state_sha256"], nullable=True) and
                         public_hash(data["source_manifest_sha256"]) and
                         public_id(data["request_id"]))
            else:
                valid = (set(data) == {"expected_state_sha256", "request_id"} and
                         public_hash(data["expected_state_sha256"], nullable=True) and
                         public_id(data["request_id"]))
            if not valid:
                self._error(400, "Invalid local Web " + action)
                return True
            local_value: WebConfig | None
            if action != "disable":
                try:
                    local_value = local_config(data["config"])
                except PublicSettingsError:
                    self._error(400, "Invalid local panel path or root behavior")
                    return True
            else:
                local_value = None
            if not self.app.local_web_lock.acquire(blocking=False):
                self._error(409, "Local Web operation is busy")
                return True
            try:
                local_sha = (hashlib.sha256(json.dumps(local_value, sort_keys=True,
                                                       separators=(",", ":")).encode()).hexdigest()
                              if local_value is not None else None)
                self.app.store.audit_local_web_request(
                    action, local_sha, request_id=data.get("request_id"),
                    session_token=self._token())
                if action != "preview":
                    self.app._invalidate_panel_location()
                if action == "preview":
                    result = self.app.local_web.preview(local_value)
                elif action == "apply":
                    result = self.app.local_web.apply(local_value, data["expected_state_sha256"],
                                                      data["source_manifest_sha256"],
                                                      data["request_id"])
                else:
                    result = self.app.local_web.disable(data["expected_state_sha256"],
                                                        data["request_id"])
                if action != "preview":
                    self.app._set_panel_location(local_value["panel_path"] if local_value is not None
                                                 else DEFAULT_PANEL_PATH)
                if not self.app.store.unrestricted_admin(self._token()):
                    self._error(401, "Unauthorized")
                    return True
                self._send(200, result)
            except PublicSettingsClientError as exc:
                if action != "preview":
                    self.app._start_panel_location_refresh(invalidate=True)
                self._error(exc.status, str(exc))
            finally:
                self.app.local_web_lock.release()
            return True
        return False
