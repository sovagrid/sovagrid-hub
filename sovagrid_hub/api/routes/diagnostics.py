# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Diagnostics HTTP routes using the shared Hub transport and application state."""

from __future__ import annotations

import hashlib
import re
from typing import cast
from urllib.parse import urlsplit
from ..context import HandlerContext
from ...store import IdempotencyConflict, JournalRateLimited
from ...journal_actions import build_journal_command
from ...process_actions import (
    build_process_command,
    request_parameters as process_request_parameters,
)
from ...container_log_actions import build_command as build_container_log_command



class DiagnosticRoutes(HandlerContext):
    def _post_diagnostics(self, path: str) -> bool:
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/processes/snapshot", path)
        if match:
            if urlsplit(self.path).query:
                self._error(400, "Unexpected process query parameters")
                return True
            keys = self.headers.get_all("Idempotency-Key", [])
            if len(keys) != 1:
                self._error(400, "Exactly one Idempotency-Key header is required")
                return True
            data = self._body(max_size=512, reject_duplicate_keys=True)
            if data is None:
                return True
            try:
                params = process_request_parameters(data)
                command = build_process_command(params)
                job, created = self.app.store.queue_web_job(
                    match.group(1), self._token(), command, keys[0],
                    audit_action="process_inventory_requested",
                    audit_details={"after_pid": params["after_pid"], "limit": params["limit"],
                                   "filter_sha256": hashlib.sha256(params["filter"].encode()).hexdigest()})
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
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/containers/logs", path)
        if match:
            keys = self.headers.get_all("Idempotency-Key", [])
            if len(keys) != 1:
                self._error(400, "Exactly one Idempotency-Key header is required")
                return True
            data = self._body(max_size=512, reject_duplicate_keys=True)
            if data is None:
                return True
            try:
                command = build_container_log_command(data)
                job, created = self.app.store.queue_web_job(
                    match.group(1), self._token(), command, keys[0],
                    audit_action="container_logs_requested")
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
            except JournalRateLimited as exc:
                self._error(429, str(exc))
                return True
            self._send(201 if created else 200, {"job": job})
            return True
        match = re.fullmatch(r"/api/v1/servers/([^/]+)/journal", path)
        if match:
            keys = self.headers.get_all("Idempotency-Key", [])
            if len(keys) != 1:
                self._error(400, "Exactly one Idempotency-Key header is required")
                return True
            data = self._body()
            if data is None:
                return True
            try:
                command = build_journal_command(data)
                # The journal command builder validated unit and line count.
                data = cast(dict[str, object], data)
                units = self.app.store.journal_units(match.group(1))
                if units is None:
                    self._error(404, "Server not found")
                    return True
                if data["unit"] not in units:
                    self._error(403, "Journal access is disabled or unit is not allowed")
                    return True
                job, created = self.app.store.queue_web_job(
                    match.group(1), self._token(), command, keys[0],
                    audit_action="journal_requested",
                    audit_details={"unit": data["unit"], "lines": data["lines"]})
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
            except JournalRateLimited as exc:
                self._error(429, str(exc))
                return True
            self._send(201 if created else 200, {"job": job})
            return True
        return False
