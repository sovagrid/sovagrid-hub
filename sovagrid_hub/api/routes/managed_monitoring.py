# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Serve only the isolated local Prometheus scraper."""

from ..context import HandlerContext
from ...detailed_monitoring import DetailedMonitoringError
from ...managed_monitoring import EXPORT_PATH

from urllib.parse import SplitResult



class ManagedMonitoringRoutes(HandlerContext):
    def _get_managed_scrape(self, url: SplitResult) -> bool:
        if url.path != EXPORT_PATH:
            return False
        if self.client_address[0] not in ("127.0.0.1", "::1") or url.query:
            self._error(404, "Not found")
            return True
        try:
            content = self.app.store.scrape_managed_monitoring(self.headers.get("Authorization", ""))
        except DetailedMonitoringError as failure:
            self._error(failure.status, str(failure))
            return True
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(content)
        return True
