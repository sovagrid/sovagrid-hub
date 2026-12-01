# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Agents HTTP routes using the shared Hub transport and application state."""

from __future__ import annotations

import re
from typing import cast
from ...agent_types import PermissionChange, ManagementChange
from urllib.parse import urlsplit, SplitResult
from ..context import HandlerContext
from ...auth import AuthenticationError
from ...store import InvalidMetric
from ...agent_maintenance import MaintenanceLeaseBusy, MaintenanceLeaseInvalid

AGENT_MANAGEMENT_PATH = r"/api/v1/servers/([^/]+)/agent-management(/permissions)?"



class AgentRoutes(HandlerContext):
    _body_auth: tuple[str, str | None] | None

    def _get_agent_jobs(self, url: SplitResult) -> bool:
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/jobs/next", url.path)
        if match:
            server_id = match.group(1)
            token = self._token()
            if not self.app.store.agent_valid(server_id, token):
                self._error(401, "Unauthorized")
                return True
            job = self.app.store.lease_job(server_id, agent_token=token)
            if not self.app.store.agent_valid(server_id, token):
                if job is not None:
                    self.app.store.cancel_undisclosed_job(server_id, job["id"])
                self._error(401, "Unauthorized")
                return True
            self._send(200, {"job": job})
            return True
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/agent-compatibility", url.path)
        if match:
            server_id = match.group(1)
            token = self._token()
            if not self.app.store.agent_valid(server_id, token):
                self._error(401, "Unauthorized")
                return True
            if url.query:
                self._error(400, "Unexpected compatibility query parameters")
                return True
            digest = self.app.bundle_manifest_sha256
            if digest is None:
                self._error(503, "Running Hub bundle manifest is unavailable")
                return True
            # Token rotation can race a request; disclose the compatibility
            # proof only while this exact server credential is still current.
            if not self.app.store.agent_valid(server_id, token):
                self._error(401, "Unauthorized")
                return True
            self._send(200, {"protocol": 1, "bundle_manifest_sha256": digest})
            return True
        return False

    def _post_agent_maintenance(self, path: str) -> bool:
        maintenance = re.fullmatch(
            r"/api/v1/servers/([^/]+)/agent-maintenance/lease(?:/(renew|release))?", path)
        if maintenance:
            server_id, action = maintenance.groups()
            token = self._token()
            if not self.app.store.agent_valid(server_id, token):
                self._error(401, "Unauthorized")
                return True
            if urlsplit(self.path).query:
                self._error(400, "Unexpected maintenance query parameters")
                return True
            self._body_auth = ("agent", server_id)
            data = self._body(256, reject_duplicate_keys=True)
            if data is None:
                return True
            if not isinstance(data, dict):
                self._error(400, "Invalid maintenance lease request")
                return True
            try:
                if action is None:
                    digest = self.app.bundle_manifest_sha256
                    if digest is None:
                        self._error(503, "Running Hub bundle manifest is unavailable")
                        return True
                    if set(data) != {"bundle_manifest_sha256"} or data["bundle_manifest_sha256"] != digest:
                        self._error(409, "Running Hub bundle does not match")
                        return True
                    with self.app.agent_maintenance_lock:
                        active = (self.app.terminals.has_active(server_id) or
                                  self.app.files.has_active(server_id))
                        result = self.app.store.acquire_agent_maintenance_lease(
                            server_id, token, digest,
                            hub_epoch=self.app.agent_maintenance_epoch,
                            relays_active=active)
                    status = 201
                else:
                    if set(data) != {"lease_token"}:
                        self._error(400, "Invalid maintenance lease request")
                        return True
                    if action == "renew":
                        result = self.app.store.renew_agent_maintenance_lease(
                            server_id, token, data["lease_token"],
                            hub_epoch=self.app.agent_maintenance_epoch,
                            bundle_manifest_sha256=self.app.bundle_manifest_sha256 or "")
                        status = 200
                    else:
                        released = self.app.store.release_agent_maintenance_lease(
                            server_id, token, data["lease_token"])
                        result = {"released": released} if released is not None else None
                        status = 200
            except MaintenanceLeaseBusy as exc:
                self._error(409, str(exc))
                return True
            except MaintenanceLeaseInvalid as exc:
                self._error(409, str(exc))
                return True
            except ValueError as exc:
                self._error(400, str(exc))
                return True
            if result is None or not self.app.store.agent_valid(server_id, token):
                self._error(401, "Unauthorized")
                return True
            self._send(status, result)
            return True
        return False

    def _post_agent_reports(self, path: str) -> bool:
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/vpn", path)
        if match:
            server_id = match.group(1)
            if urlsplit(self.path).query:
                self._error(400, "Unexpected VPN inventory query parameters")
                return True
            if not self.app.store.agent_valid(server_id, self._token()):
                self._error(401, "Unauthorized")
                return True
            self._body_auth = ("agent", server_id)
            data = self._body(max_size=65536, reject_duplicate_keys=True)
            if data is None:
                return True
            try:
                received_at = self.app.store.put_vpn_inventory(
                    server_id, data, agent_token=self._token())
            except ValueError as exc:
                self._error(422, str(exc))
                return True
            except AuthenticationError:
                self._error(401, "Unauthorized")
                return True
            self._send(202, {"accepted": True, "received_at": received_at})
            return True
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/metrics", path)
        if match:
            server_id = match.group(1)
            if not self.app.store.agent_valid(server_id, self._token()):
                self._error(401, "Unauthorized")
                return True
            self._body_auth = ("agent", server_id)
            data = self._body()
            if data is None:
                return True
            try:
                events = self.app.store.ingest(server_id, data, agent_token=self._token())
            except InvalidMetric as exc:
                self._error(422, str(exc))
                return True
            self.app.emit(events)
            # The first report from a new Agent stays compatible with an old
            # Hub. Advertise optional detail categories after accepting it.
            self._send(202, {"accepted": True, "metric_details": ["pressure", "cpu_times"]})
            return True
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/jobs/([^/]+)/result", path)
        if match:
            server_id, job_id = match.groups()
            if not self.app.store.agent_valid(server_id, self._token()):
                self._error(401, "Unauthorized")
                return True
            self._body_auth = ("agent", server_id)
            data = self._body()
            if data is None:
                return True
            if not isinstance(data, dict):
                self._error(400, "Expected JSON object")
                return True
            try:
                job = self.app.store.finish_job(server_id, job_id, data.get("state"), data.get("exit_code"), data.get("output"))
            except ValueError as exc:
                self._error(400, str(exc))
                return True
            if job is None:
                self._error(404, "Job not found")
            else:
                self.app.emit_job_result(job)
                job.pop("just_completed", None)
                self._send(200, {"job": job})
            return True
        return False

    def _enrollment_get(self, url: SplitResult) -> bool:
        match = re.fullmatch(r"/api/v1/agent-enrollments/([^/]+)", url.path)
        if match is None:
            return False
        if not self._admin():
            return True
        try:
            if url.query:
                raise ValueError("Unexpected enrollment query parameters")
            result = self.app.store.agent_enrollment(match.group(1), session_token=self._token())
        except ValueError as exc:
            self._error(400, str(exc))
            return True
        self._send(200, {"protocol": 1, "enrollment": result})
        return True

    def _enrollment_post(self, path: str) -> bool:
        match = re.fullmatch(r"/api/v1/agent-enrollments/([^/]+)(/cancel)?", path)
        if match is None:
            return False
        if not self._admin():
            return True
        if urlsplit(self.path).query:
            self._error(400, "Unexpected enrollment query parameters")
            return True
        payload = self._body(4096, reject_duplicate_keys=True)
        if payload is None:
            return True
        try:
            if match.group(2):
                result = self.app.store.cancel_agent_enrollment(match.group(1), payload, session_token=self._token())
                status = 200
            else:
                result, created = self.app.store.register_agent_enrollment(match.group(1), payload, session_token=self._token())
                status = 201 if created else 200
        except ValueError as exc:
            self._error(400, str(exc))
            return True
        self._send(status, {"protocol": 1, "enrollment": result})
        return True

    def _agent_management_get(self, url: SplitResult) -> bool:
        result: object
        match = re.fullmatch(AGENT_MANAGEMENT_PATH, url.path)
        if match is None and url.path != "/api/v1/agent-management":
            return False
        if not self._admin():
            return True
        try:
            if url.query:
                raise ValueError("Unexpected Agent management query parameters")
            if match is None:
                result = self.app.store.agent_management_servers(session_token=self._token())
            else:
                server_id, permissions = match.groups()
                read = (self.app.store.agent_management_permissions if permissions
                        else self.app.store.agent_management)
                result = read(server_id, session_token=self._token())
        except ValueError as exc:
            self._error(400, str(exc))
            return True
        self._send(200, result)
        return True

    def _agent_management_post(self, path: str) -> bool:
        match = re.fullmatch(AGENT_MANAGEMENT_PATH, path)
        if match is None:
            return False
        if not self._admin():
            return True
        if urlsplit(self.path).query:
            self._error(400, "Unexpected Agent management query parameters")
            return True
        server_id, permissions = match.groups()
        if permissions and not self.app.independent_terminal_writes:
            self._error(503, "Independent terminal permission changes are unavailable")
            return True
        payload = self._body(4096, reject_duplicate_keys=True)
        if payload is None:
            return True
        save = (self.app.store.save_agent_management_permissions if permissions
                else self.app.store.save_agent_management)
        try:
            with self.app.agent_maintenance_lock:
                result = save(server_id, payload, session_token=self._token())
                commands_enabled, terminal_enabled = (
                    (cast(PermissionChange, result)["commands_enabled"], cast(PermissionChange, result)["terminal_access"]["enabled"])
                    if permissions else (cast(ManagementChange, result)["enabled"], cast(ManagementChange, result)["enabled"]))
                self.app.close_disabled_relays(server_id, commands_enabled=commands_enabled,
                                               terminal_enabled=terminal_enabled)
        except ValueError as exc:
            self._error(400, str(exc))
            return True
        self._send(200, result)
        return True
