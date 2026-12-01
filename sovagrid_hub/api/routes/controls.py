# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Controls HTTP routes using the shared Hub transport and application state."""

from __future__ import annotations

import re
from typing import cast
import time
from urllib.parse import parse_qs, urlsplit, SplitResult
from ..context import HandlerContext
from ...store import IdempotencyConflict, ServiceControlUnavailable, ContainerControlUnavailable
from ...service_actions import (
    build_service_command,
    control_status as service_control_status,
    protected_mutation_unit as protected_service_mutation_unit,
    status_command as service_status_command,
)
from ...container_actions import (
    build_command as build_container_action_command,
    control_status as container_control_status,
)



class ControlRoutes(HandlerContext):
    def _get_controls(self, url: SplitResult) -> bool:
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/services/control", url.path)
        if match:
            query = parse_qs(url.query, keep_blank_values=True)
            if set(query) != {"unit"} or len(query["unit"]) != 1:
                self._error(400, "Expected one service unit query")
                return True
            unit = query["unit"][0]
            try:
                service_status_command(unit)
            except ValueError as exc:
                self._error(400, str(exc))
                return True
            server_id = match.group(1)
            if not self.app.store.server_exists(server_id):
                self._error(404, "Server not found")
                return True
            status_job = self.app.store.latest_service_control_job(
                server_id, unit, session_token=self._token())
            self._send(200, {"control": service_control_status(
                status_job, int(time.time()), unit)})
            return True
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/containers/control", url.path)
        if match:
            query = parse_qs(url.query, keep_blank_values=True)
            if set(query) != {"engine", "id"} or any(len(values) != 1 for values in query.values()):
                self._error(400, "Expected one Docker engine and full container ID")
                return True
            ident = query["id"][0]
            try:
                build_container_action_command({"action": "status", "engine": query["engine"][0],
                                                "id": ident})
            except ValueError as exc:
                self._error(400, str(exc))
                return True
            server_id = match.group(1)
            if not self.app.store.server_exists(server_id):
                self._error(404, "Server not found")
                return True
            status_job = self.app.store.latest_container_control_job(
                server_id, ident, session_token=self._token())
            self._send(200, {"control": container_control_status(
                status_job, int(time.time()), ident)})
            return True
        return False

    def _post_controls(self, path: str) -> bool:
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/services/actions", path)
        if match:
            keys = self.headers.get_all("Idempotency-Key", [])
            if len(keys) != 1:
                self._error(400, "Exactly one Idempotency-Key header is required")
                return True
            data = self._body()
            if data is None:
                return True
            try:
                command = build_service_command(data)
                data = cast(dict[str, str], data)
                if data["action"] != "status" and protected_service_mutation_unit(data["unit"]):
                    raise PermissionError("This service is reserved for host access or SovaGrid")
                job, created = self.app.store.queue_web_job(
                    match.group(1), self._token(), command, keys[0],
                    require_service_ready=data["unit"] if data["action"] != "status" else None,
                    audit_details={"service_action": data["action"], "unit": data["unit"]},
                    allow_service_marker=True)
            except KeyError:
                self._error(404, "Server not found")
                return True
            except ServiceControlUnavailable as exc:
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
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/containers/actions", path)
        if match:
            if urlsplit(self.path).query:
                self._error(400, "Unexpected container action query")
                return True
            if not self._public_web_origin_ok():
                return True
            keys = self.headers.get_all("Idempotency-Key", [])
            if len(keys) != 1:
                self._error(400, "Exactly one Idempotency-Key header is required")
                return True
            data = self._body(max_size=512, reject_duplicate_keys=True)
            if data is None:
                return True
            try:
                command = build_container_action_command(data)
                data = cast(dict[str, str], data)
                action, ident = data["action"], data["id"]
                job, created = self.app.store.queue_web_job(
                    match.group(1), self._token(), command, keys[0],
                    require_container_ready=ident if action != "status" else None,
                    allow_container_action_marker=True)
            except KeyError:
                self._error(404, "Server not found")
                return True
            except ContainerControlUnavailable as exc:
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
