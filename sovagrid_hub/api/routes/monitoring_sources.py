# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Unrestricted-admin selection and validation of installed metrics sources."""

from urllib.parse import SplitResult
from typing import cast
from ...monitoring_sources import MonitoringCatalog
from ...monitoring_types import PublicMonitoringBinding, BindingPreview

import re

from ..context import HandlerContext
from ...detailed_monitoring import DetailedMonitoringError, valid_server_id

SOURCES = "/api/v1/monitoring/detailed/sources"
BINDING = re.compile(r"/api/v1/servers/([^/]+)/metrics/detailed/source(/validate)?")




class MonitoringSourceRoutes(HandlerContext):
    def _monitoring_source(self, url: SplitResult) -> bool:
        listing = self.command == "GET" and url.path == SOURCES
        match = BINDING.fullmatch(url.path)
        if not listing:
            if match is None:
                return False
            methods = ("POST",) if match[2] else ("GET", "PUT")
            if self.command not in methods:
                return False
        if not self._authenticated("admin"):
            return True
        if self.command != "GET" and not self._public_web_origin_ok():
            return True
        token = self._token()
        if not self.app.store.unrestricted_admin(token):
            if self.app.store.session_valid(token):
                self._error(403, "Unrestricted administrator required")
            else:
                self._error(401, "Unauthorized")
            return True
        if url.query:
            self._error(400, "Unexpected monitoring source query parameters")
            return True

        catalog = self.app.monitoring_catalog
        if listing:
            self._send(200, {"sources": catalog.public_sources()})
            return True
        server_id = cast(re.Match[str], match)[1]
        if not valid_server_id(server_id):
            self._error(400, "Invalid server identifier")
            return True
        try:
            result = self._monitoring_binding(catalog, server_id, token)
        except DetailedMonitoringError as error:
            self._error(error.status, str(error))
            return True
        if result is not None:
            self._send(200, result)
        return True

    def _monitoring_binding(self, catalog: MonitoringCatalog, server_id: str, token: str) -> PublicMonitoringBinding | BindingPreview | None:
        if self.command == "GET":
            binding = self.app.store.detailed_monitoring_binding(server_id, token)
            return catalog.describe_binding(server_id, binding)
        payload = self._body(max_size=2048, reject_duplicate_keys=True)
        if payload is None:
            return None
        keys = {"source_id", "target"}
        if self.command == "PUT":
            keys.add("revision")
        if not isinstance(payload, dict) or set(payload) != keys:
            raise DetailedMonitoringError(400, "Invalid monitoring source fields")
        source_id, target = payload["source_id"], payload["target"]
        if self.command == "PUT":
            return catalog.save(server_id, payload["revision"], source_id, target, token)
        self.app.store.detailed_monitoring_binding(server_id, token)
        result = catalog.preview(server_id, source_id, target)
        self.app.store.detailed_monitoring_binding(server_id, token)
        return result
