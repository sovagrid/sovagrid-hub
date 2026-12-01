# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Activity HTTP routes using the shared Hub transport and application state."""

from __future__ import annotations

import re
from ..context import HandlerContext
from ...store import IdempotencyConflict

from urllib.parse import SplitResult



class ActivityRoutes(HandlerContext):
    def _get_jobs(self, url: SplitResult) -> bool:
        if url.path == "/api/v1/jobs":
            self._send(200, {"jobs": self.app.store.jobs(session_token=self._token())})
            return True
        match = re.fullmatch(r"/api/v1/jobs/([^/]+)", url.path)
        if match:
            try:
                job = self.app.store.job(match.group(1), self._token())
            except PermissionError:
                self._error(403, "Transient result belongs to another session")
                return True
            if job is None:
                self._error(404, "Job not found")
            else:
                self._send(200, {"job": job})
            return True
        return False

    def _get_audit(self, url: SplitResult) -> bool:
        if url.path == "/api/v1/audit":
            self._send(200, {"events": self.app.store.audit_events(session_token=self._token())})
            return True
        return False

    def _post_jobs(self, path: str) -> bool:
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/jobs", path)
        if match:
            data = self._body()
            if data is None:
                return True
            if not isinstance(data, dict) or set(data) != {"command"}:
                self._error(400, "Expected only command")
                return True
            try:
                job, created = self.app.store.queue_web_job(
                    match.group(1), self._token(), data["command"],
                    self.headers.get("Idempotency-Key"))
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
        return False
