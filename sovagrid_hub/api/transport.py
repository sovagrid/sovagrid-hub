# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Shared JSON transport, request authentication, and dispatch error mapping."""

from __future__ import annotations

import json
import ipaddress
import logging
import re
import socket
import time
from collections.abc import Mapping
from urllib.parse import urlsplit
from ..auth import AuthenticationError, AuthorizationError, UserConflict, ROLES
from ..checks import CheckError
from ..enrollment import EnrollmentError
from ..mfa import MfaError
from ..server_acl import AccessConflict
from ..runtime_admission import RuntimeAdmissionError, RuntimeLease
from .constants import MAX_BODY, READ_TIMEOUT_SECONDS
from .context import HandlerContext


class HTTPTransportMixin(HandlerContext):
    _body_auth: tuple[str, str | None] | None

    def setup(self) -> None:
        self.request.settimeout(READ_TIMEOUT_SECONDS)
        # The concrete HubHandler adds BaseHTTPRequestHandler after this mixin.
        super().setup()  # type: ignore[safe-super]

    def log_message(self, format: str, *args: object) -> None:
        logging.info("HTTP %s", format % args)

    def _send(self, status: int, payload: object, *, headers: Mapping[str, str] | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if headers:
            for name, value in headers.items():
                self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _error(self, status: int, message: str) -> None:
        self._send(status, {"error": message})

    def _body(self, max_size: int = MAX_BODY, *, reject_duplicate_keys: bool = False) -> object | None:
        if self.headers.get_content_type() != "application/json":
            self._error(415, "Content-Type must be application/json")
            return None
        try:
            size = int(self.headers.get("Content-Length", "-1"))
        except ValueError:
            size = -1
        if size < 0 or size > max_size:
            self._error(413, "Invalid or oversized request body")
            return None
        try:
            deadline = time.monotonic() + READ_TIMEOUT_SECONDS
            body = bytearray()
            while len(body) < size:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise socket.timeout()
                self.connection.settimeout(remaining)
                chunk = self.rfile.read1(min(size - len(body), 4096))
                if not chunk:
                    self._error(400, "Incomplete request body")
                    self.close_connection = True
                    return None
                body.extend(chunk)
            self.connection.settimeout(READ_TIMEOUT_SECONDS)
            def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
                result: dict[str, object] = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError("Duplicate JSON field")
                    result[key] = value
                return result
            payload: object = json.loads(body, object_pairs_hook=unique_object if reject_duplicate_keys else None)
            if payload is None:
                self._error(400, "Expected a JSON request body")
                return None
            # A client can send headers, wait while its bearer token is
            # revoked, then finish the body. Authorization at route entry is
            # not enough for POST endpoints with side effects.
            body_auth = getattr(self, "_body_auth", None)
            if body_auth is not None:
                kind, server_id = body_auth
                if kind == "agent":
                    if not self.app.store.agent_valid(server_id, self._token()):
                        self._error(401, "Unauthorized")
                        return None
                elif not self._authenticated(kind):
                    return None
            return payload
        except (socket.timeout, TimeoutError):
            self.close_connection = True
            self.connection.settimeout(READ_TIMEOUT_SECONDS)
            self._error(408, "Request body timeout")
            return None
        except (UnicodeDecodeError, ValueError, RecursionError):
            self._error(400, "Invalid JSON")
            return None

    def _source_ip(self) -> str:
        # Only the loopback reverse proxy may supply this header. The bundled
        # Caddy configuration overwrites any value sent by a remote client.
        peer = self.client_address[0]
        if peer in self.app.trusted_proxies:
            forwarded = self.headers.get("X-SovaGrid-Client-IP", "")
            try:
                return str(ipaddress.ip_address(forwarded))
            except ValueError:
                pass
        return peer

    def _token(self) -> str:
        value = self.headers.get("Authorization", "")
        return value[7:] if value.startswith("Bearer ") else ""

    def _authenticated(self, role: str = "admin") -> bool:
        info = self.app.store.session_info(self._token())
        if info is None:
            self._error(401, "Unauthorized")
            return False
        if ROLES[info["user"]["role"]] < ROLES[role]:
            self._error(403, "Insufficient role")
            return False
        path = urlsplit(self.path).path
        match = re.match(r"/api/v1/servers/([^/]+)(?:/|$)", path)
        if match and not self.app.store.server_access_allowed(self._token(), match.group(1), role):
            valid = self.app.store.session_valid(self._token())
            self._error(403 if valid else 401, "Server access denied" if valid else "Unauthorized")
            return False
        global_admin = (path.startswith(("/api/v1/users", "/api/v1/telegram", "/api/v1/backups",
                                         "/api/v1/host-backups",
                                         "/api/v1/release-feed",
                                         "/api/v1/external-agent-update",
                                         "/api/v1/public-web",
                                         "/api/v1/local-web",
                                         "/api/v1/agent-enrollments")) or
                        (re.fullmatch(r"/api/v1/servers/[^/]+/agent-management/permissions", path) is not None) or
                        (path == "/api/v1/servers" and self.command == "POST") or
                        (path in ("/api/v1/monitoring/settings",
                                  "/api/v1/monitoring/pressure-settings",
                                  "/api/v1/monitoring/inode-settings") and self.command != "GET"))
        if global_admin and not self.app.store.unrestricted_admin(self._token()):
            valid = self.app.store.session_valid(self._token())
            self._error(403 if valid else 401,
                        "Unrestricted administrator required" if valid else "Unauthorized")
            return False
        if path == "/api/v1/vpn" and not self.app.store.session_unrestricted(self._token()):
            self._error(403, "Server access denied")
            return False
        self._identity = info["user"]
        self._body_auth = (role, None)
        return True

    def _admin(self) -> bool:
        return self._authenticated("admin")

    def _public_web_origin_ok(self) -> bool:
        """Bearer auth is primary; reject a browser request from another origin."""
        origin = self.headers.get("Origin")
        if origin is None:
            return True  # Native clients and CLI requests do not set Origin.
        host = self.headers.get("Host", "")
        proto = (self.headers.get("X-Forwarded-Proto", "http")
                 if self.client_address[0] in self.app.trusted_proxies else "http")
        if proto not in ("http", "https") or not host or origin != proto + "://" + host:
            self._error(403, "Cross-origin request denied")
            return False
        return True

    def _dispatch(self, name: str) -> None:
        lease = RuntimeLease()
        try:
            path = urlsplit(self.path).path
            passive = name == "get" and (path == "/healthz" or re.fullmatch(
                r"/api/v1/servers/[^/]+/(terminal|files)/next", path) is not None)
            # Empty Agent waits must not starve host maintenance. Their real
            # operations already own a registry lease before becoming visible.
            if not passive:
                lease = self.app.runtime_admission.acquire()
            getattr(self, "_" + name)()
        except RuntimeAdmissionError as exc:
            self._send(503, {"error": str(exc)}, headers={"Retry-After": "5"})
        except AuthenticationError:
            self._error(401, "Unauthorized")
        except AuthorizationError:
            self._error(403, "Insufficient role")
        except UserConflict as exc:
            self._error(409, str(exc))
        except AccessConflict as exc:
            self._error(409, str(exc))
        except (CheckError, EnrollmentError, MfaError) as exc:
            self._error(exc.status, str(exc))
        finally:
            lease.close()

    def do_GET(self) -> None:
        self._dispatch("get")

    def do_POST(self) -> None:
        self._dispatch("post")

    def do_PUT(self) -> None:
        self._dispatch("put")

    def do_DELETE(self) -> None:
        self._dispatch("delete")

    def do_PATCH(self) -> None:
        self._dispatch("patch")
