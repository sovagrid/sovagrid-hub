# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Telegram HTTP routes using the shared Hub transport and application state."""

from __future__ import annotations

import re
from typing import cast
from ..context import HandlerContext
from ...telegram_runtime import TelegramActivationError, TelegramModeError, TelegramStorageError

from urllib.parse import SplitResult



class TelegramRoutes(HandlerContext):
    def _get_telegram(self, url: SplitResult) -> bool:
        if url.path == "/api/v1/telegram":
            if self.app.telegram is None:
                self._error(503, "Telegram management is unavailable")
            else:
                self._send(200, {"telegram": self.app.telegram.status()})
            return True
        return False

    def _post_telegram(self, path: str) -> bool:
        if path == "/api/v1/telegram/token":
            if self.app.telegram is None:
                self._error(503, "Telegram management is unavailable")
                return True
            data = self._body()
            if data is None:
                return True
            if not isinstance(data, dict) or set(data) != {"token"}:
                self._error(400, "Expected only token")
                return True
            try:
                result = self.app.telegram.set_token(data["token"], self._token())
            except TelegramModeError as exc:
                self._error(409, str(exc))
                return True
            except TelegramActivationError as exc:
                self._error(exc.status, str(exc))
                return True
            except TelegramStorageError as exc:
                self._error(503, str(exc))
                return True
            except ValueError as exc:
                self._error(400, str(exc))
                return True
            except PermissionError:
                self._error(401, "Unauthorized")
                return True
            self.app.store.audit_telegram_token("telegram_token_saved", identity=self._identity)
            self._send(200, {"telegram": result})
            return True
        if path == "/api/v1/telegram/bindings":
            data = self._body()
            if data is None:
                return True
            if not isinstance(data, dict) or set(data) != {"user_id", "chat_id", "role"}:
                self._error(400, "Expected user_id, chat_id and role")
                return True
            try:
                self.app.store.add_bot_user(data["user_id"], data["chat_id"],
                                            data["role"], actor="hub-admin",
                                            session_token=self._token())
            except ValueError as exc:
                self._error(400, str(exc))
                return True
            except PermissionError:
                self._error(401, "Unauthorized")
                return True
            self._send(200, {"binding": {"user_id": data["user_id"],
                                         "chat_id": data["chat_id"], "role": data["role"]}})
            return True
        match = re.fullmatch(r"/api/v1/telegram/requests/([0-9]+)/([0-9]+)/(approve|reject)", path)
        if match:
            if self.app.telegram is None:
                self._error(503, "Telegram management is unavailable")
                return True
            data = self._body()
            if data is None:
                return True
            user_id, chat_id, action = int(match.group(1)), int(match.group(2)), match.group(3)
            if action == "approve":
                if not isinstance(data, dict) or set(data) != {"role"}:
                    self._error(400, "Expected only role")
                    return True
                try:
                    binding = self.app.store.approve_bot_pairing(
                        user_id, chat_id, data["role"], session_token=self._token())
                except ValueError as exc:
                    self._error(400, str(exc))
                    return True
                except PermissionError:
                    self._error(401, "Unauthorized")
                    return True
                if binding is None:
                    self._error(404, "Telegram request not found")
                    return True
                self.app.telegram.notify_pairing_result(chat_id, cast(str, binding["role"]))
            else:
                if data != {}:
                    self._error(400, "Expected an empty object")
                    return True
                try:
                    rejected = self.app.store.reject_bot_pairing(
                        user_id, chat_id, session_token=self._token())
                except ValueError as exc:
                    self._error(400, str(exc))
                    return True
                except PermissionError:
                    self._error(401, "Unauthorized")
                    return True
                if not rejected:
                    self._error(404, "Telegram request not found")
                    return True
                self.app.telegram.notify_pairing_result(chat_id, None)
            self._send(200, {"telegram": self.app.telegram.status()})
            return True
        return False

    def _delete_telegram(self, url: SplitResult) -> bool:
        path = url.path
        if path == "/api/v1/telegram/token":
            if self.app.telegram is None:
                self._error(503, "Telegram management is unavailable")
                return True
            try:
                result = self.app.telegram.remove_token(self._token())
            except TelegramModeError as exc:
                self._error(409, str(exc))
                return True
            except TelegramStorageError as exc:
                self._error(503, str(exc))
                return True
            except PermissionError:
                self._error(401, "Unauthorized")
                return True
            self.app.store.audit_telegram_token("telegram_token_removed", identity=self._identity)
            self._send(200, {"telegram": result})
            return True
        match = re.fullmatch(r"/api/v1/telegram/bindings/([0-9]+)/([0-9]+)", path)
        if match:
            try:
                removed = self.app.store.remove_bot_user(
                    int(match.group(1)), int(match.group(2)), actor="hub-admin",
                    session_token=self._token())
            except ValueError as exc:
                self._error(400, str(exc))
                return True
            except PermissionError:
                self._error(401, "Unauthorized")
                return True
            self._send(200, {"removed": removed})
            return True
        return False
