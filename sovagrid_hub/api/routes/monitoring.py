# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Monitoring HTTP routes using the shared Hub transport and application state."""

from __future__ import annotations

import re
from time import time
from urllib.parse import parse_qs, urlsplit, SplitResult
from ..context import HandlerContext
from ...store import InodeSettingsConflict, MonitoringSettingsConflict, PressureSettingsConflict
from ...container_alerts import ContainerAlertConflict, ContainerAlertInventoryUnavailable
from ...detailed_monitoring import DetailedMonitoringError, MetricWindow, PERIODS, valid_server_id
from ...filesystem_alerts import FilesystemAlertConflict, FilesystemAlertInventoryUnavailable


MAX_HISTORY_AGE_SECONDS = 30 * 86400



class MonitoringRoutes(HandlerContext):
    _body_auth: tuple[str, str | None] | None

    def _get_detailed_metrics(self, url: SplitResult) -> bool:
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/metrics/detailed", url.path)
        if match is None:
            return False
        server_id = match.group(1)
        if not valid_server_id(server_id):
            self._error(400, "Invalid server identifier")
            return True
        if not self._authenticated("viewer"):
            return True
        if not self.app.store.server_exists(server_id):
            self._error(404, "Server not found")
            return True
        try:
            params = (parse_qs(url.query, keep_blank_values=True, strict_parsing=True, max_num_fields=2)
                      if url.query else {})
            period = params.get("period", ["1h"])[0]
            if (params.keys() - {"period", "end"} or period not in PERIODS
                    or any(len(values) != 1 for values in params.values())):
                raise ValueError
        except ValueError:
            self._error(400, "Expected a single supported period")
            return True

        now = int(time())
        earliest_end = max(0, now - MAX_HISTORY_AGE_SECONDS)
        requested_end = params.get("end", [None])[0]
        if requested_end is not None and not re.fullmatch(r"[0-9]{1,16}", requested_end):
            self._error(400, "Expected end as Unix seconds")
            return True
        end = int(requested_end) if requested_end is not None else now
        if not earliest_end <= end <= now:
            self._error(400, "Expected end within the last 30 days")
            return True

        source = self.app.detailed_monitoring
        if source is None:
            self._error(503, "Detailed monitoring is not configured")
            return True
        window = MetricWindow.ending_at(period, end)
        try:
            series = source.read(server_id, window)
        except DetailedMonitoringError as exc:
            if self._authenticated("viewer"):
                self._error(exc.status, str(exc))
            return True
        if not self._authenticated("viewer"):
            return True
        if not self.app.store.server_exists(server_id):
            self._error(404, "Server not found")
            return True
        self._send(200, {"server_id": server_id, "period": window.period, "start": window.start,
                         "end": window.end, "earliest_end": earliest_end,
                         "step_seconds": window.step_seconds, "series": series})
        return True

    def _get_monitoring_settings(self, url: SplitResult) -> bool:
        if url.path == "/api/v1/monitoring/settings":
            self._send(200, {"settings": self.app.store.monitoring_settings()})
            return True
        if url.path == "/api/v1/monitoring/pressure-settings":
            if url.query:
                self._error(400, "Unexpected pressure settings query parameters")
                return True
            self._send(200, {"settings": self.app.store.pressure_settings()})
            return True
        if url.path == "/api/v1/monitoring/inode-settings":
            if url.query:
                self._error(400, "Unexpected inode settings query parameters")
                return True
            self._send(200, {"settings": self.app.store.inode_settings()})
            return True
        return False

    def _get_alert_rules(self, url: SplitResult) -> bool:
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/containers/alerts", url.path)
        if match:
            if url.query:
                self._error(400, "Unexpected Docker alert query parameters")
                return True
            server_id = match.group(1)
            if not self.app.store.server_exists(server_id):
                self._error(404, "Server not found")
                return True
            self._send(200, self.app.store.container_alert_settings(
                server_id, session_token=self._token()))
            return True
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/filesystems/alerts", url.path)
        if match:
            if url.query:
                self._error(400, "Unexpected filesystem alert query parameters")
                return True
            server_id = match.group(1)
            if not self.app.store.server_exists(server_id):
                self._error(404, "Server not found")
                return True
            self._send(200, self.app.store.filesystem_alert_settings(
                server_id, session_token=self._token()))
            return True
        return False

    def _get_metrics_incidents(self, url: SplitResult) -> bool:
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/metrics", url.path)
        if match:
            server_id = match.group(1)
            if not self.app.store.server_exists(server_id):
                self._error(404, "Server not found")
                return True
            try:
                limit = int(parse_qs(url.query).get("limit", ["60"])[0])
            except ValueError:
                limit = 0
            if not 1 <= limit <= 1000:
                self._error(400, "limit must be between 1 and 1000")
                return True
            self._send(200, {"server_id": server_id, "metrics": self.app.store.history(server_id, limit, session_token=self._token())})
            return True
        if url.path == "/api/v1/incidents":
            state = parse_qs(url.query).get("state", [None])[0]
            if state not in (None, "firing", "resolved"):
                self._error(400, "Invalid state")
                return True
            self._send(200, {"incidents": self.app.store.incidents(state=state, session_token=self._token())})
            return True
        return False

    def _post_monitoring_settings(self, path: str) -> bool:
        settings: object
        if path == "/api/v1/monitoring/settings":
            data = self._body()
            if data is None:
                return True
            try:
                settings = self.app.store.save_monitoring_settings(data, session_token=self._token())
            except MonitoringSettingsConflict:
                self._error(409, "Monitoring settings changed in another session; reload before saving")
                return True
            except ValueError as exc:
                self._error(400, str(exc))
                return True
            self._send(200, {"settings": settings})
            return True
        if path == "/api/v1/monitoring/pressure-settings":
            if urlsplit(self.path).query:
                self._error(400, "Unexpected pressure settings query parameters")
                return True
            data = self._body(4096, reject_duplicate_keys=True)
            if data is None:
                return True
            try:
                settings = self.app.store.save_pressure_settings(data, session_token=self._token())
            except PressureSettingsConflict:
                self._error(409, "Pressure settings changed in another session; reload before saving")
                return True
            except ValueError as exc:
                self._error(400, str(exc))
                return True
            self._send(200, {"settings": settings})
            return True
        if path == "/api/v1/monitoring/inode-settings":
            if urlsplit(self.path).query:
                self._error(400, "Unexpected inode settings query parameters")
                return True
            data = self._body(4096, reject_duplicate_keys=True)
            if data is None:
                return True
            try:
                settings = self.app.store.save_inode_settings(data, session_token=self._token())
            except InodeSettingsConflict:
                self._error(409, "Inode settings changed in another session; reload before saving")
                return True
            except ValueError as exc:
                self._error(400, str(exc))
                return True
            self._send(200, {"settings": settings})
            return True
        return False

    def _post_incident_ack(self, path: str) -> bool:
        match = re.fullmatch(r"/api/v1/incidents/([^/]+)/ack", path)
        if match:
            incident = self.app.store.acknowledge(match.group(1), session_token=self._token())
            if incident is None:
                self._error(404, "Incident not found")
            else:
                self._send(200, {"incident": incident})
            return True
        return False

    def _put(self) -> None:
        self._body_auth = None
        url = urlsplit(self.path)
        if self._monitoring_source(url):
            return
        filesystem_match = re.fullmatch(r"/api/v1/servers/([^/]+)/filesystems/alerts", url.path)
        if filesystem_match:
            if not self._authenticated("admin") or not self._public_web_origin_ok():
                return
            if url.query:
                self._error(400, "Unexpected filesystem alert query parameters")
                return
            data = self._body(8192, reject_duplicate_keys=True)
            if data is None:
                return
            try:
                result = self.app.store.save_filesystem_alert_settings(
                    filesystem_match.group(1), data, session_token=self._token())
            except FilesystemAlertConflict:
                self._error(409, "Filesystem alert settings changed; reload before saving")
                return
            except FilesystemAlertInventoryUnavailable:
                self._error(409, "Select new mountpoints from fresh filesystem inventory")
                return
            except KeyError:
                self._error(404, "Server not found")
                return
            except ValueError as exc:
                self._error(400, str(exc))
                return
            self._send(200, result)
            return
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/containers/alerts", url.path)
        if match is None:
            self._error(404, "Not found")
            return
        if not self._authenticated("admin") or not self._public_web_origin_ok():
            return
        if url.query:
            self._error(400, "Unexpected Docker alert query parameters")
            return
        data = self._body(4096, reject_duplicate_keys=True)
        if data is None:
            return
        try:
            result = self.app.store.save_container_alert_settings(
                match.group(1), data, session_token=self._token())
        except ContainerAlertConflict:
            self._error(409, "Docker alert settings changed in another session; reload before saving")
            return
        except ContainerAlertInventoryUnavailable:
            self._error(409, "Select new names from a fresh complete Docker inventory")
            return
        except KeyError:
            self._error(404, "Server not found")
            return
        except ValueError as exc:
            self._error(400, str(exc))
            return
        self._send(200, result)

    def _checks_get(self, url: SplitResult) -> bool:
        result: object
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/checks(?:/(config)|/([^/]+)/history)?", url.path)
        if match is None:
            return False
        server_id, config, check_id = match.groups()
        if not self._authenticated("admin" if config else "viewer"):
            return True
        try:
            if check_id is not None:
                query = parse_qs(url.query, keep_blank_values=True)
                values = query.get("limit", ["60"])
                if (set(query) - {"limit"} or len(values) != 1 or not values[0].isascii()
                        or not values[0].isdecimal() or len(values[0]) > 2):
                    raise ValueError("Check history limit must be between 1 and 60")
                result = self.app.store.check_history(server_id, check_id, int(values[0]), session_token=self._token())
            else:
                if url.query:
                    raise ValueError("Unexpected check query parameters")
                result = (self.app.store.check_config(server_id, session_token=self._token()) if config else
                          self.app.store.checks_summary(server_id, session_token=self._token()))
        except ValueError as exc:
            self._error(400, str(exc))
            return True
        self._send(200, result)
        return True

    def _checks_post(self, path: str) -> bool:
        result: object
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/checks/(config|claim|([^/]+)/(run|result))", path)
        if match is None:
            return False
        server_id, route, check_id, action = match.groups()
        agent = route == "claim" or action == "result"
        if agent:
            if not self.app.store.agent_valid(server_id, self._token()):
                self._error(401, "Unauthorized")
                return True
            self._body_auth = ("agent", server_id)
        elif not self._admin():
            return True
        data = self._body(32768 if route == "config" else 4096)
        if data is None:
            return True
        try:
            if route == "config":
                result = self.app.store.save_check_config(server_id, data, session_token=self._token())
            elif route == "claim":
                result = self.app.store.claim_check(server_id, self._token(), data)
            elif action == "run":
                result = self.app.store.run_check(server_id, check_id, data, session_token=self._token())
            else:
                result = self.app.store.record_check_result(server_id, check_id, self._token(), data)
        except ValueError as exc:
            self._error(400, str(exc))
            return True
        self._send(200, result)
        return True
