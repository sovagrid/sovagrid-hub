# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Relays HTTP routes using the shared Hub transport and application state."""

from __future__ import annotations

import hashlib
import re
import uuid
from typing import cast
from ...files import FileRequest
from urllib.parse import parse_qs, SplitResult
from ..context import HandlerContext
from ...terminal import TerminalError, dimension
from ...files import FileRelayError, MAX_FILE_BODY, path_digest



class RelayRoutes(HandlerContext):
    _body_auth: tuple[str, str | None] | None

    def _get_agent_relays(self, url: SplitResult) -> bool:
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/terminal/next", url.path)
        if match:
            server_id = match.group(1)
            if not self.app.store.agent_valid(server_id, self._token()):
                self._error(401, "Unauthorized")
                return True
            with self.app.agent_maintenance_lock:
                enabled = self.app.store.server_terminal_enabled(server_id)
                if not enabled:
                    self.app.terminals.close_server(server_id, "permission_revoked")
            if not enabled:
                self._error(403, "Terminal access is disabled")
                return True
            try:
                session = self.app.terminals.next_agent(server_id)
            except TerminalError as exc:
                self._error(exc.status, str(exc))
                return True
            # A token can be rotated while the long poll is waiting. Recheck
            # before disclosing a leased session to the old Agent.
            if not self.app.store.agent_valid(server_id, self._token()):
                self._error(401, "Unauthorized")
                return True
            if session:
                with self.app.agent_maintenance_lock:
                    owner = self.app.terminals.starting_owner_hash(server_id, session["id"])
                    if owner is None:
                        session = None
                    elif self.app.store.agent_maintenance_active(server_id):
                        self.app.terminals.close(server_id, session["id"], reason="agent_maintenance")
                        session = None
                    elif not self._terminal_allowed(owner, server_id):
                        self.app.terminals.close(server_id, session["id"], reason="permission_revoked")
                        session = None
            self._send(200, {"session": session})
            return True
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/files/next", url.path)
        if match:
            server_id = match.group(1)
            if not self.app.store.agent_valid(server_id, self._token()):
                self._error(401, "Unauthorized")
                return True
            if not self.app.store.server_commands_enabled(server_id):
                self.app.files.close_server(server_id)
                self._error(403, "Remote commands are disabled")
                return True
            try:
                operation = self.app.files.next_agent(
                    server_id, lambda owner: self.app.store.file_access_valid(owner, server_id))
            except FileRelayError as exc:
                self._error(exc.status, str(exc))
                return True
            if not self.app.store.agent_valid(server_id, self._token()):
                self._error(401, "Unauthorized")
                return True
            with self.app.agent_maintenance_lock:
                if operation and self.app.store.agent_maintenance_active(server_id):
                    self.app.files.close_operation(server_id, operation["id"])
                    operation = None
            if operation:
                try:
                    owner = self.app.files.owner_hash(server_id, operation["id"])
                except FileRelayError:
                    operation = None
                else:
                    if not self.app.store.file_access_valid(owner, server_id):
                        self.app.files.close_operation(server_id, operation["id"])
                        operation = None
            self._send(200, {"operation": operation})
            return True
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/terminal/sessions/([^/]+)/controls", url.path)
        if match:
            server_id, session_id = match.groups()
            if not self.app.store.agent_valid(server_id, self._token()):
                self._error(401, "Unauthorized")
                return True
            try:
                after = self._terminal_after(url)
                result = self.app.terminals.controls(
                    server_id, session_id, after,
                    lambda owner: self._terminal_allowed(owner, server_id))
            except TerminalError as exc:
                self._error(exc.status, str(exc))
                return True
            if not self.app.store.agent_valid(server_id, self._token()):
                self._error(401, "Unauthorized")
                return True
            if not self._terminal_allowed(self.app.terminals.owner_hash(server_id, session_id), server_id):
                self.app.terminals.close(server_id, session_id, reason="permission_revoked")
                # Tell the Agent to stop without returning buffered input.
                result = {"events": [], "next_after": after, "state": "closed",
                          "reason": result["reason"] or "permission_revoked"}
            self._send(200, result)
            return True
        return False

    def _get_user_relays(self, url: SplitResult) -> bool:
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/files/operations/([^/]+)", url.path)
        if match:
            server_id, operation_id = match.groups()
            if not self.app.store.file_access_valid(self._terminal_owner(), server_id):
                self.app.files.close_owner(self._terminal_owner())
                self._error(403, "File permission revoked")
                return True
            try:
                operation = self.app.files.get(server_id, operation_id, self._terminal_owner())
            except FileRelayError as exc:
                self._error(exc.status, str(exc))
                return True
            if not self.app.store.session_valid(self._token()):
                self._error(401, "Unauthorized")
                return True
            if not self.app.store.file_access_valid(self._terminal_owner(), server_id):
                self.app.files.close_owner(self._terminal_owner())
                self._error(403, "File permission revoked")
                return True
            self._send(200, {"operation": operation})
            return True
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/terminal/sessions/([^/]+)/events", url.path)
        if match:
            server_id, session_id = match.groups()
            try:
                after = self._terminal_after(url)
                result = self.app.terminals.events(
                    server_id, session_id, self._terminal_owner(), after,
                    lambda owner: self._terminal_allowed(owner, server_id))
            except TerminalError as exc:
                self._error(exc.status, str(exc))
                return True
            # Logout and password change can occur between the registry's
            # permission check and a long-poll response carrying PTY output.
            if not self.app.store.session_valid(self._token()):
                self._error(401, "Unauthorized")
                return True
            if not self._terminal_allowed(self._terminal_owner(), server_id):
                self.app.terminals.close(server_id, session_id, self._terminal_owner(), "permission_revoked")
                self._error(403, "Terminal permission revoked")
                return True
            self._send(200, result)
            return True
        return False

    def _post_agent_relays(self, path: str) -> bool:
        result: object
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/terminal/sessions/([^/]+)/(ready|output|exit)", path)
        if match:
            server_id, session_id, action = match.groups()
            if not self.app.store.agent_valid(server_id, self._token()):
                self._error(401, "Unauthorized")
                return True
            self._body_auth = ("agent", server_id)
            data = self._body()
            if data is None:
                return True
            try:
                if not isinstance(data, dict):
                    raise TerminalError(400, "Expected terminal object")
                if action == "ready" and set(data) == set():
                    if not self._terminal_allowed(self.app.terminals.owner_hash(server_id, session_id), server_id):
                        self.app.terminals.close(server_id, session_id, reason="permission_revoked")
                        raise TerminalError(403, "Terminal permission revoked")
                    result = self.app.terminals.ready(server_id, session_id)
                    status = 200
                elif action == "output" and set(data) == {"seq", "data"}:
                    if not self._terminal_allowed(self.app.terminals.owner_hash(server_id, session_id), server_id):
                        self.app.terminals.close(server_id, session_id, reason="permission_revoked")
                        raise TerminalError(403, "Terminal permission revoked")
                    result, created = self.app.terminals.output(server_id, session_id,
                                                                data["seq"], data["data"])
                    status = 202 if created else 200
                elif action == "exit" and set(data) == {"exit_code"}:
                    result = self.app.terminals.exit(server_id, session_id, data["exit_code"])
                    self.app.store.audit_terminal("terminal_exited", server_id, session_id)
                    status = 200
                else:
                    raise TerminalError(400, "Invalid terminal action body")
            except TerminalError as exc:
                self._error(exc.status, str(exc))
                return True
            self._send(status, result)
            return True
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/files/operations/([^/]+)/result", path)
        if match:
            server_id, operation_id = match.groups()
            if not self.app.store.agent_valid(server_id, self._token()):
                self._error(401, "Unauthorized")
                return True
            self._body_auth = ("agent", server_id)
            if not self.app.store.server_commands_enabled(server_id):
                self.app.files.close_server(server_id)
                self._error(403, "Remote commands are disabled")
                return True
            data = self._body(max_size=MAX_FILE_BODY)
            if data is None:
                return True
            try:
                if not self.app.store.agent_valid(server_id, self._token()):
                    raise FileRelayError(401, "Unauthorized")
                owner = self.app.files.owner_hash(server_id, operation_id)
                if not self.app.store.file_access_valid(owner, server_id):
                    self.app.files.close_operation(server_id, operation_id)
                    raise FileRelayError(403, "File permission revoked")
                kind, digest = self.app.files.audit_meta(server_id, operation_id)
                result = self.app.files.result(server_id, operation_id, data)
            except FileRelayError as exc:
                self._error(exc.status, str(exc))
                return True
            data = cast(dict[str, str], data)
            self.app.store.audit_file("file_completed", server_id, operation_id, kind, digest,
                                      data["state"] if data["state"] == "succeeded" else data["code"])
            self._send(200, {"operation": result})
            return True
        return False

    def _post_user_relays(self, path: str) -> bool:
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/files/operations", path)
        if match:
            server_id = match.group(1)
            if not self.app.store.file_access_valid(self._terminal_owner(), server_id):
                enabled = self.app.store.server_commands_enabled(server_id)
                self._error(404 if enabled is None else 403,
                            "Server not found" if enabled is None else "Remote commands are disabled")
                return True
            keys = self.headers.get_all("Idempotency-Key", [])
            if len(keys) != 1:
                self._error(400, "Exactly one Idempotency-Key header is required")
                return True
            data = self._body(max_size=MAX_FILE_BODY)
            if data is None:
                return True
            try:
                with self.app.agent_maintenance_lock:
                    if self.app.store.agent_maintenance_active(server_id):
                        raise FileRelayError(409, "Agent maintenance is in progress")
                    operation, created = self.app.files.create(
                        server_id, self._terminal_owner(), keys[0], data)
            except FileRelayError as exc:
                self._error(exc.status, str(exc))
                return True
            if not self.app.store.session_valid(self._token()):
                self.app.files.close_operation(server_id, operation["id"])
                self._error(401, "Unauthorized")
                return True
            if not self.app.store.file_access_valid(self._terminal_owner(), server_id):
                self.app.files.close_operation(server_id, operation["id"])
                self._error(403, "Remote commands are disabled")
                return True
            if created:
                data = cast(FileRequest, data)
                self.app.store.audit_file("file_requested", server_id, operation["id"],
                                          data["action"], path_digest(data), session_token=self._token())
            self._send(201 if created else 200, {"operation": operation})
            return True
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/terminal/sessions", path)
        if match:
            server_id = match.group(1)
            keys = self.headers.get_all("Idempotency-Key", [])
            if len(keys) != 1:
                self._error(400, "Exactly one Idempotency-Key header is required")
                return True
            try:
                if str(uuid.UUID(keys[0])) != keys[0]:
                    raise ValueError()
            except (ValueError, AttributeError):
                self._error(400, "Idempotency-Key must be a canonical UUID")
                return True
            data = self._body()
            if data is None:
                return True
            try:
                if not isinstance(data, dict) or set(data) != {"cols", "rows"}:
                    raise TerminalError(400, "Expected terminal size")
                cols = dimension(data["cols"], 20, 300)
                rows = dimension(data["rows"], 10, 120)
                with self.app.agent_maintenance_lock:
                    enabled = self.app.store.server_terminal_enabled(server_id)
                    if enabled is None:
                        raise TerminalError(404, "Server not found")
                    if not enabled:
                        raise TerminalError(403, "Terminal access is disabled")
                    owner = self._terminal_owner()
                    if not self._terminal_allowed(owner, server_id):
                        raise TerminalError(403, "Terminal permission revoked")
                    if self.app.store.agent_maintenance_active(server_id):
                        raise TerminalError(409, "Agent maintenance is in progress")
                    session, created = self.app.terminals.create(
                        server_id, owner, keys[0], cols, rows)
            except TerminalError as exc:
                self._error(exc.status, str(exc))
                return True
            if created:
                self.app.store.audit_terminal("terminal_opened", server_id, session["id"], session_token=self._token())
            if not self.app.store.session_valid(self._token()):
                self.app.terminals.close(server_id, session["id"], reason="session_revoked")
                self._error(401, "Unauthorized")
                return True
            if not self._terminal_allowed(self._terminal_owner(), server_id):
                self.app.terminals.close(server_id, session["id"], reason="permission_revoked")
                self._error(403, "Terminal permission revoked")
                return True
            self._send(201 if created else 200, {"session": session})
            return True
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/terminal/sessions/([^/]+)/(input|resize)", path)
        if match:
            server_id, session_id, action = match.groups()
            data = self._body()
            if data is None:
                return True
            try:
                if not isinstance(data, dict):
                    raise TerminalError(400, "Expected terminal object")
                if not self._terminal_allowed(self._terminal_owner(), server_id):
                    self.app.terminals.close(server_id, session_id, self._terminal_owner(), "permission_revoked")
                    raise TerminalError(403, "Terminal permission revoked")
                if action == "input" and set(data) == {"seq", "data"}:
                    result, created = self.app.terminals.input(
                        server_id, session_id, self._terminal_owner(), data["seq"], data["data"])
                elif action == "resize" and set(data) == {"seq", "cols", "rows"}:
                    result, created = self.app.terminals.resize(
                        server_id, session_id, self._terminal_owner(), data["seq"],
                        dimension(data["cols"], 20, 300), dimension(data["rows"], 10, 120))
                else:
                    raise TerminalError(400, "Invalid terminal action body")
            except TerminalError as exc:
                self._error(exc.status, str(exc))
                return True
            self._send(202 if created else 200, result)
            return True
        return False

    def _delete_files(self, url: SplitResult) -> bool:
        path = url.path
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/files/operations/([^/]+)", path)
        if match:
            server_id, operation_id = match.groups()
            if not self.app.store.file_access_valid(self._terminal_owner(), server_id):
                self.app.files.close_owner(self._terminal_owner())
                self._error(403, "File permission revoked")
                return True
            try:
                self.app.files.get(server_id, operation_id, self._terminal_owner())
            except FileRelayError as exc:
                self._error(exc.status, str(exc))
                return True
            self.app.files.close_operation(server_id, operation_id)
            self._send(200, {"closed": True})
            return True
        return False

    def _delete_terminal(self, url: SplitResult) -> bool:
        path = url.path
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/terminal/sessions/([^/]+)", path)
        if match:
            server_id, session_id = match.groups()
            try:
                result = self.app.terminals.close(server_id, session_id, self._terminal_owner())
            except TerminalError as exc:
                self._error(exc.status, str(exc))
                return True
            self.app.store.audit_terminal("terminal_closed", server_id, session_id, session_token=self._token())
            self._send(200, result)
            return True
        return False

    def _terminal_owner(self) -> str:
        return hashlib.sha256(self._token().encode()).hexdigest()

    @staticmethod
    def _terminal_after(url: SplitResult) -> int:
        args = parse_qs(url.query, keep_blank_values=True)
        value = args.get("after", ["0"])
        if set(args) - {"after"} or len(value) != 1 or not value[0].isascii() or not value[0].isdecimal():
            raise TerminalError(400, "Invalid terminal cursor")
        after = int(value[0])
        if after > 1_000_000_000:
            raise TerminalError(400, "Invalid terminal cursor")
        return after

    def _terminal_allowed(self, owner_hash: str, server_id: str) -> bool:
        return self.app.store.terminal_access_valid(owner_hash, server_id)
