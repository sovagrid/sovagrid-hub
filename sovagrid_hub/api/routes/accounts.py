# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Accounts HTTP routes using the shared Hub transport and application state."""

from __future__ import annotations

import re
from typing import cast
from urllib.parse import parse_qs, urlsplit, SplitResult
from ..context import HandlerContext



class AccountRoutes(HandlerContext):
    def _get_public(self, url: SplitResult) -> bool:
        if url.path == "/healthz":
            payload: dict[str, object] = {"ok": True}
            if self.app.runtime_admission.ready():
                payload["runtime_admission"] = self.app.runtime_admission.CONTRACT
            self._send(200, payload)
            return True
        if url.path == "/api/v1/panel-location":
            if url.query:
                self._error(400, "Unexpected panel location query parameters")
                return True
            path = self.app.panel_location()
            if path is None:
                self._error(503, "Panel location is not ready")
            else:
                self._send(200, {"panel_path": path})
            return True
        return False

    def _get_access(self, url: SplitResult) -> bool:
        user_access = re.fullmatch(r"/api/v1/users/([^/]+)/server-access", url.path)
        bot_access = re.fullmatch(r"/api/v1/telegram/bindings/([0-9]+)/([0-9]+)/server-access", url.path)
        if user_access or bot_access:
            if not self._admin():
                return True
            if url.query:
                self._error(400, "Unexpected access query parameters")
                return True
            kind = "user" if user_access else "bot"
            key = (user_access.group(1),) if user_access else (int(cast(re.Match[str], bot_access).group(1)), int(cast(re.Match[str], bot_access).group(2)))
            policy = self.app.store.server_access_policy(kind, key, session_token=self._token())
            if policy is None:
                self._error(404, "Principal not found")
            else:
                self._send(200, {"access": policy})
            return True
        return False

    def _get_accounts(self, url: SplitResult) -> bool:
        if url.path == "/api/v1/users":
            self._send(200, {"users": self.app.store.users(session_token=self._token())})
            return True
        return False

    def _post_accounts(self, path: str) -> bool:
        result: object
        if path == "/api/v1/users":
            data = self._body()
            if data is None:
                return True
            if not isinstance(data, dict) or set(data) != {"username", "password", "role"}:
                self._error(400, "Expected username, password and role")
                return True
            try:
                user = self.app.store.create_user(data["username"], data["password"], data["role"],
                                                  session_token=self._token())
            except ValueError as exc:
                self._error(400, str(exc))
                return True
            self._send(201, {"user": user})
            return True
        match = re.fullmatch(r"/api/v1/users/([^/]+)/password", path)
        if match:
            data = self._body()
            if data is None:
                return True
            if not isinstance(data, dict) or set(data) != {"revision", "password"}:
                self._error(400, "Expected revision and password")
                return True
            try:
                result = self.app.store.reset_user_password(match.group(1), data["revision"], data["password"],
                                                             session_token=self._token())
            except ValueError as exc:
                self._error(400, str(exc))
                return True
            if result is None:
                self._error(404, "User not found")
            else:
                self._send(200, self.app.close_revoked(result))
            return True
        return False

    def _delete_accounts(self, url: SplitResult) -> bool:
        result: object
        path = url.path
        match = re.fullmatch(r"/api/v1/users/([^/]+)", path)
        if match:
            args = parse_qs(url.query, keep_blank_values=True)
            revision = args.get("revision", [])
            if (set(args) != {"revision"} or len(revision) != 1 or len(revision[0]) > 19 or
                    not revision[0].isascii() or not revision[0].isdecimal()):
                self._error(400, "Exactly one revision query parameter is required")
                return True
            try:
                result = self.app.store.delete_user(match.group(1), int(revision[0]), session_token=self._token())
            except ValueError as exc:
                self._error(400, str(exc))
                return True
            if result is None:
                self._error(404, "User not found")
            else:
                self._send(200, self.app.close_revoked(result))
            return True
        return False

    def _patch(self) -> None:
        result: object
        path = urlsplit(self.path).path
        if not self._admin():
            return
        user_access = re.fullmatch(r"/api/v1/users/([^/]+)/server-access", path)
        bot_access = re.fullmatch(r"/api/v1/telegram/bindings/([0-9]+)/([0-9]+)/server-access", path)
        if user_access or bot_access:
            if urlsplit(self.path).query:
                self._error(400, "Unexpected access query parameters")
                return
            data = self._body(131072, reject_duplicate_keys=True)
            if data is None:
                return
            kind = "user" if user_access else "bot"
            key = (user_access.group(1),) if user_access else (int(cast(re.Match[str], bot_access).group(1)), int(cast(re.Match[str], bot_access).group(2)))
            try:
                result = self.app.store.save_server_access_policy(kind, key, data, session_token=self._token())
            except ValueError as exc:
                self._error(400, str(exc))
                return
            if result is None:
                self._error(404, "Principal not found")
            else:
                self._send(200, {"access": self.app.close_revoked(result)})
            return
        match = re.fullmatch(r"/api/v1/users/([^/]+)", path)
        if not match:
            self._error(404, "Not found")
            return
        data = self._body()
        if data is None:
            return
        try:
            result = self.app.store.update_user(match.group(1), data, session_token=self._token())
        except ValueError as exc:
            self._error(400, str(exc))
            return
        if result is None:
            self._error(404, "User not found")
        else:
            self._send(200, self.app.close_revoked(result))
