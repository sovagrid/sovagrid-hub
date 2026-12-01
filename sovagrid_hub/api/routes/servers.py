# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Servers HTTP routes using the shared Hub transport and application state."""

from __future__ import annotations

import re
from ..context import HandlerContext
from ...store import MaintenanceConflict
from ...agent_maintenance import MaintenanceLeaseBusy

from urllib.parse import SplitResult



class ServerRoutes(HandlerContext):
    def _get_servers(self, url: SplitResult) -> bool:
        if url.path == "/api/v1/servers":
            self._send(200, {"servers": self.app.store.servers(session_token=self._token())})
            return True
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/maintenance", url.path)
        if match:
            windows = self.app.store.maintenance_windows(match.group(1), session_token=self._token())
            if windows is None:
                self._error(404, "Server not found")
            else:
                self._send(200, {"server_id": match.group(1), "windows": windows})
            return True
        return False

    def _post_servers(self, path: str) -> bool:
        if path == "/api/v1/servers":
            data = self._body()
            if data is None:
                return True
            try:
                server = self.app.store.create_server(data.get("name") if isinstance(data, dict) else None, session_token=self._token())
            except ValueError as exc:
                self._error(400, str(exc))
                return True
            self._send(201, server)
            return True
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/maintenance", path)
        if match:
            data = self._body()
            if data is None:
                return True
            try:
                window = self.app.store.create_maintenance(match.group(1), data, session_token=self._token())
            except KeyError:
                self._error(404, "Server not found")
                return True
            except ValueError as exc:
                self._error(400, str(exc))
                return True
            except MaintenanceConflict as exc:
                self._error(409, str(exc))
                return True
            self._send(201, {"window": window})
            return True
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/rotate-token", path)
        if match:
            try:
                token = self.app.store.rotate_agent_token(match.group(1), session_token=self._token())
            except MaintenanceLeaseBusy as exc:
                self._error(409, str(exc))
                return True
            if token is None:
                self._error(404, "Server not found")
            else:
                self.app.terminals.close_server(match.group(1), "agent_token_rotated")
                self.app.files.close_server(match.group(1))
                self._send(200, {"server_id": match.group(1), "agent_token": token})
            return True
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/commands", path)
        if match:
            data = self._body()
            if data is None:
                return True
            if not isinstance(data, dict) or not isinstance(data.get("enabled"), bool):
                self._error(400, "Expected boolean enabled")
                return True
            server_id = match.group(1)
            commands_enabled = data["enabled"]
            with self.app.agent_maintenance_lock:
                updated = self.app.store.set_remote_commands(server_id, commands_enabled, session_token=self._token())
                if updated:
                    self.app.close_disabled_relays(server_id, commands_enabled=commands_enabled,
                                                   terminal_enabled=bool(self.app.store.server_terminal_enabled(server_id)))
            if not updated:
                self._error(404, "Server not found")
            else:
                self._send(200, {"server_id": server_id, "remote_commands_enabled": commands_enabled})
            return True
        return False

    def _delete_maintenance(self, url: SplitResult) -> bool:
        path = url.path
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/maintenance/([^/]+)", path)
        if match:
            try:
                result = self.app.store.cancel_maintenance(match.group(1), match.group(2), session_token=self._token())
            except MaintenanceConflict as exc:
                self._error(409, str(exc))
                return True
            if result is None:
                self._error(404, "Maintenance window not found")
                return True
            window, events = result
            self.app.emit(events)
            self._send(200, {"window": window})
            return True
        return False
