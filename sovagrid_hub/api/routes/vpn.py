# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Vpn HTTP routes using the shared Hub transport and application state."""

from __future__ import annotations

import re
from typing import cast
import time
from urllib.parse import parse_qs, SplitResult
from ..context import HandlerContext
from ...auth import AuthenticationError, AuthorizationError
from ...store import AmneziaControlUnavailable, IdempotencyConflict
from ...vpn_actions import build_vpn_command
from ...amnezia_actions import TARGETS as AMNEZIA_TARGETS, build_amnezia_command, control_status
from ...vpn_status import read_vpn_status



class VPNRoutes(HandlerContext):
    def _get_vpn(self, url: SplitResult) -> bool:
        if url.path == "/api/v1/vpn":
            self._send(200, {"vpn": read_vpn_status(self.app.vpn_status_path)})
            return True
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/vpn", url.path)
        if match:
            if url.query:
                self._error(400, "Unexpected VPN inventory query parameters")
            elif not self.app.store.server_exists(match.group(1)):
                self._error(404, "Server not found")
            else:
                try:
                    self._send(200, self.app.store.remote_vpn_inventory(
                        match.group(1), session_token=self._token()))
                except (AuthenticationError, AuthorizationError):
                    self._error(403 if self.app.store.session_valid(self._token()) else 401,
                                "Server access denied")
            return True
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/amnezia/control", url.path)
        if match:
            server_id = match.group(1)
            query = parse_qs(url.query, keep_blank_values=True)
            if (query and (set(query) != {"target"} or len(query["target"]) != 1 or
                           query["target"][0] not in AMNEZIA_TARGETS)):
                self._error(400, "Invalid Amnezia target query")
                return True
            target = query["target"][0] if query else "awg2"
            if not self.app.store.server_exists(server_id):
                self._error(404, "Server not found")
                return True
            status_job = self.app.store.latest_amnezia_control_job(
                server_id, target, session_token=self._token())
            self._send(200, {"control": control_status(status_job, int(time.time()), target)})
            return True
        return False

    def _post_vpn(self, path: str) -> bool:
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/vpn/actions", path)
        if match:
            keys = self.headers.get_all("Idempotency-Key", [])
            if len(keys) != 1:
                self._error(400, "Exactly one Idempotency-Key header is required")
                return True
            data = self._body()
            if data is None:
                return True
            try:
                command = build_vpn_command(data)
                job, created = self.app.store.queue_web_job(
                    match.group(1), self._token(), command, keys[0],
                    allow_vpn_marker=True)
            except KeyError:
                self._error(404, "Server not found")
                return True
            except PermissionError as exc:
                self._error(403, str(exc))
                return True
            except ValueError as exc:
                self._error(400, str(exc))
                return True
            except IdempotencyConflict as exc:
                self._error(409, str(exc))
                return True
            self._send(201 if created else 200, {"job": job})
            return True
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/amnezia/actions", path)
        if match:
            keys = self.headers.get_all("Idempotency-Key", [])
            if len(keys) != 1:
                self._error(400, "Exactly one Idempotency-Key header is required")
                return True
            data = self._body(reject_duplicate_keys=True)
            if data is None:
                return True
            try:
                command = build_amnezia_command(data)
                # The command builder validated the action and target strings.
                data = cast(dict[str, object], data)
                job, created = self.app.store.queue_web_job(
                    match.group(1), self._token(), command, keys[0],
                    require_amnezia_ready=cast(str, data["target"]) if data["action"] != "status" else None,
                    allow_amnezia_marker=True)
            except KeyError:
                self._error(404, "Server not found")
                return True
            except AmneziaControlUnavailable as exc:
                self._error(503, str(exc))
                return True
            except PermissionError as exc:
                self._error(403, str(exc))
                return True
            except ValueError as exc:
                self._error(400, str(exc))
                return True
            except IdempotencyConflict as exc:
                self._error(409, str(exc))
                return True
            self._send(201 if created else 200, {"job": job})
            return True
        return False
