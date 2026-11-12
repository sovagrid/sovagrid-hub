# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Jigokuraku01
# Additional author attribution terms: see ATTRIBUTION.md.
"""Accounts HTTP routes using the shared Hub transport and application state."""

from __future__ import annotations

import re
from urllib.parse import parse_qs, urlsplit


class AccountRoutes:
    def _get_public(self, url) -> bool:
        if url.path == "/healthz":
            self._send(200, {"ok": True})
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

    def _get_access(self, url) -> bool:
        user_access = re.fullmatch(r"/api/v1/users/([^/]+)/server-access", url.path)
        bot_access = re.fullmatch(r"/api/v1/telegram/bindings/([0-9]+)/([0-9]+)/server-access", url.path)
        if user_access or bot_access:
            if not self._admin():
                return True
            if url.query:
                self._error(400, "Unexpected access query parameters")
                return True
            kind = "user" if user_access else "bot"
            key = (user_access.group(1),) if user_access else (int(bot_access.group(1)), int(bot_access.group(2)))
            policy = self.app.store.server_access_policy(kind, key, session_token=self._token())
            if policy is None:
                self._error(404, "Principal not found")
            else:
                self._send(200, {"access": policy})
            return True
        return False

    def _get_accounts(self, url) -> bool:
        if url.path == "/api/v1/session":
            info = self.app.store.session_info(self._token())
            if info is None:
                self._error(401, "Unauthorized")
            else:
                self._send(200, info)
            return True
        if url.path == "/api/v1/session/access":
            self._send(200, {"access": self.app.store.own_access_summary(self._token())})
            return True
        if url.path == "/api/v1/users":
            self._send(200, {"users": self.app.store.users(session_token=self._token())})
            return True
        return False

    def _post_ssh_grant(self, path) -> bool:
        if path == "/api/v1/session/ssh-grant":
            if urlsplit(self.path).query:
                self._error(400, "Unexpected query parameters")
                return True
            data = self._body(max_size=128, reject_duplicate_keys=True)
            if data is None:
                return True
            if not isinstance(data, dict) or set(data) != {"grant"}:
                self._error(400, "Expected one SSH grant")
                return True
            state, result = self.app.redeem_ssh_grant(data["grant"], self._source_ip())
            if state == "rate_limited":
                self._error(429, "Too many SSH grant attempts")
            elif state == "invalid":
                self._error(401, "Invalid or expired SSH grant")
            else:
                info = self.app.store.session_info(result[0])
                if info is None:
                    self._error(401, "Unauthorized")
                else:
                    self._send(200, {"token": result[0], **info})
            return True
        return False

    def _post_login(self, path) -> bool:
        if path == "/api/v1/session":
            data = self._body()
            if data is None:
                return True
            if not isinstance(data, dict) or not isinstance(data.get("username"), str) or not isinstance(data.get("password"), str):
                self._error(400, "Expected username and password")
                return True
            if len(data["password"]) > 1024 or len(data["username"]) > 80:
                self._error(400, "Invalid credentials")
                return True
            try:
                data["password"].encode("utf-8")
                data["username"].encode("utf-8")
            except UnicodeError:
                self._error(400, "Invalid credentials")
                return True
            state, result = self.app.login(data["username"], data["password"], self._source_ip())
            if state == "rate_limited":
                self._error(429, "Too many login attempts")
            elif state == "invalid":
                self._error(401, "Invalid credentials")
            else:
                info = self.app.store.session_info(result[0])
                if info is None:
                    self._error(401, "Unauthorized")
                else:
                    self._send(200, {"token": result[0], **info})
            return True
        return False

    def _post_accounts(self, path) -> bool:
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
        if path in ("/api/v1/admin/password", "/api/v1/session/password"):
            data = self._body()
            if data is None:
                return True
            if (not isinstance(data, dict) or set(data) != {"current_password", "new_password"}
                    or not isinstance(data["current_password"], str)
                    or not isinstance(data["new_password"], str)):
                self._error(400, "Expected current_password and new_password")
                return True
            old_password, new_password = data["current_password"], data["new_password"]
            if not old_password or len(old_password) > 1024:
                self._error(400, "Current password is required")
                return True
            try:
                old_password.encode("utf-8")
                new_password.encode("utf-8")
            except UnicodeError:
                self._error(400, "Passwords must contain valid Unicode text")
                return True
            if not 12 <= len(new_password) <= 1024 or not new_password.strip():
                self._error(400, "New password must contain 12–1024 characters and not be blank")
                return True
            if old_password == new_password:
                self._error(400, "New password must differ from current password")
                return True
            state = self.app.change_password(self._token(), old_password, new_password, self._source_ip())
            if state == "rate_limited":
                self._error(429, "Too many password attempts; retry after 30 seconds")
            elif state == "unauthorized":
                self._error(401, "Unauthorized")
            elif state == "invalid":
                self._error(403, "Current password is incorrect")
            else:
                self._send(200, {"changed": True, "sessions_revoked": True})
            return True
        return False

    def _delete_accounts(self, url) -> bool:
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

    def _delete_session(self, url) -> bool:
        path = url.path
        if path == "/api/v1/session":
            self.app.terminals.close_owner(self._terminal_owner())
            self.app.files.close_owner(self._terminal_owner())
            self.app.store.logout(self._token())
            self._send(200, {"revoked": True})
            return True
        return False

    def _patch(self):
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
            key = (user_access.group(1),) if user_access else (int(bot_access.group(1)), int(bot_access.group(2)))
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
