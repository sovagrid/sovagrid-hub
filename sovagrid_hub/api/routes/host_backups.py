# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Host backups HTTP routes using the shared Hub transport and application state."""

from __future__ import annotations

import re
from typing import cast
import socket
import time
from urllib.parse import urlsplit, SplitResult
from ..context import HandlerContext
from ...auth import AuthenticationError, AuthorizationError
from ...backup_client import BackupClientError, HOST_ID, HOST_SHA



class HostBackupRoutes(HandlerContext):
    def _get_host_backups(self, url: SplitResult) -> bool:
        result: object
        host_base = "/api/v1/host-backups"
        host_portable_download = re.fullmatch(
            r"/api/v1/host-backups/operations/([0-9a-f]{32})/portable/download/(archive|host_manifest|images|images_manifest|receipt)",
            url.path)
        if host_portable_download:
            self._serve_host_portable_download(host_portable_download.group(1),
                                               host_portable_download.group(2))
            return True
        host_portable_status = re.fullmatch(
            r"/api/v1/host-backups/operations/([0-9a-f]{32})/portable", url.path)
        host_portable_verify = re.fullmatch(
            r"/api/v1/host-backups/operations/([0-9a-f]{32})/portable/verify", url.path)
        host_status = re.fullmatch(r"/api/v1/host-backups/operations/([0-9a-f]{32})", url.path)
        host_verify = re.fullmatch(r"/api/v1/host-backups/archives/([0-9a-f]{32})/verify", url.path)
        if url.path in (host_base + "/plan", host_base + "/archives",
                        host_base + "/operations", host_base + "/portable/capabilities") or host_status or host_verify or (
                        host_portable_status or host_portable_verify):
            if not self._admin():
                return True
            if url.query:
                self._error(400, "Unexpected host backup query parameters")
                return True
            try:
                if url.path == host_base + "/portable/capabilities":
                    result = self.app.host_backups.portable_capabilities()
                elif url.path == host_base + "/plan":
                    result = self.app.host_backups.plan()
                elif url.path == host_base + "/archives":
                    result = self.app.host_backups.archives()
                elif url.path == host_base + "/operations":
                    result = self.app.host_backups.operations()
                elif host_verify:
                    result = self.app.host_backups.verify_archive(host_verify.group(1))
                elif host_portable_status:
                    result = self.app.host_backups.portable_status(host_portable_status.group(1))
                elif host_portable_verify:
                    result = self.app.host_backups.verify_portable(
                        host_portable_verify.group(1), cancel_socket=self.connection)
                else:
                    result = self.app.host_backups.operation_status(cast(re.Match[str], host_status).group(1))
                if not self.app.store.unrestricted_admin(self._token()):
                    self._error(401, "Unauthorized")
                    return True
                self._send(200, result)
            except BackupClientError as exc:
                if exc.status == 499:
                    self.close_connection = True
                    return True
                self._error(exc.status, str(exc))
            return True
        return False

    def _post_host_backups(self, path: str) -> bool:
        host_base = "/api/v1/host-backups"
        host_portable_start = path == host_base + "/portable/operations"
        host_download_grant = re.fullmatch(
            r"/api/v1/host-backups/operations/([0-9a-f]{32})/portable/download-grants/(archive|host_manifest|images|images_manifest|receipt)",
            path)
        if host_download_grant:
            if not self._admin() or not self._public_web_origin_ok():
                return True
            if not self._host_download_transport_ok():
                self._error(403, "HTTPS or a local SSH tunnel is required")
                return True
            if urlsplit(self.path).query:
                self._error(400, "Unexpected download grant query parameters")
                return True
            data = self._body(64, reject_duplicate_keys=True)
            if data is None:
                return True
            if data != {}:
                self._error(400, "Expected an empty object")
                return True
            request_id, part = host_download_grant.groups()
            try:
                status = self.app.host_backups.portable_status(request_id)
                if status["phase"] != "complete" or status["image_receipt"] is None:
                    self._error(409, "Portable backup is not complete")
                    return True
                if not self.app.store.unrestricted_admin(self._token()):
                    self._error(401, "Unauthorized")
                    return True
                self.app.store.audit_host_backup_download(
                    request_id, part, "granted", session_token=self._token())
                secret = self.app.grant_host_download(
                    request_id, part, self._token(), self._source_ip())
                self._send(200, {"request_id": request_id, "part": part,
                                 "expires_in_seconds": 60},
                           headers={"Set-Cookie": self._host_cookie_header(secret),
                                    "Referrer-Policy": "no-referrer"})
            except BackupClientError as exc:
                self._error(exc.status, str(exc))
            return True
        host_recover = re.fullmatch(
            r"/api/v1/host-backups/operations/([0-9a-f]{32})/recover", path)
        if path == host_base + "/operations" or host_portable_start or host_recover:
            if not self._admin():
                return True
            if urlsplit(self.path).query:
                self._error(400, "Unexpected host backup query parameters")
                return True
            data = self._body(256, reject_duplicate_keys=True)
            if data is None:
                return True
            if host_recover:
                request_id = host_recover.group(1)
                if data != {}:
                    self._error(400, "Expected an empty object")
                    return True
                digest = None
            else:
                if (not isinstance(data, dict) or set(data) != {
                        "request_id", "expected_manifest_sha256"} or
                        not isinstance(data["request_id"], str) or
                        HOST_ID.fullmatch(data["request_id"]) is None or
                        not isinstance(data["expected_manifest_sha256"], str) or
                        HOST_SHA.fullmatch(data["expected_manifest_sha256"]) is None):
                    self._error(400, "Expected request ID and manifest SHA-256")
                    return True
                request_id = data["request_id"]
                digest = data["expected_manifest_sha256"]
            if not self.app.host_backup_lock.acquire(blocking=False):
                self._error(409, "Host backup operation is busy")
                return True
            try:
                self.app.store.audit_host_backup_request(
                    request_id, recover=bool(host_recover), portable=host_portable_start,
                    session_token=self._token())
                result = (self.app.host_backups.recover(request_id) if host_recover else
                          self.app.host_backups.start_portable(request_id, digest)
                          if host_portable_start else
                          self.app.host_backups.start(request_id, digest))
                if not self.app.store.unrestricted_admin(self._token()):
                    self._error(401, "Unauthorized")
                    return True
                self._send(200 if result["phase"] in ("complete", "recovered", "failed")
                           else 202, result)
            except BackupClientError as exc:
                self._error(exc.status, str(exc))
            finally:
                self.app.host_backup_lock.release()
            return True
        return False

    def _host_download_cookie(self) -> str:
        headers = self.headers.get_all("Cookie", [])
        if len(headers) != 1 or len(headers[0]) > 1024:
            return ""
        found = []
        for item in headers[0].split(";"):
            name, separator, value = item.strip().partition("=")
            if separator and name == "sg_host_download":
                found.append(value)
        return found[0] if len(found) == 1 else ""

    def _host_cookie_header(self, secret: str, *, expire: bool = False) -> str:
        path = "/api/v1/host-backups/operations/"
        value = f"sg_host_download={secret}; Path={path}; HttpOnly; SameSite=Strict"
        if self._host_download_is_https():
            value += "; Secure"
        return value + ("; Max-Age=0" if expire else "; Max-Age=60")

    def _host_download_is_https(self) -> bool:
        proto = (self.headers.get("X-Forwarded-Proto", "http")
                 if self.client_address[0] in self.app.trusted_proxies else "http")
        return proto == "https"

    def _host_download_transport_ok(self) -> bool:
        if self._host_download_is_https():
            return True
        raw_host = self.headers.get("Host", "").lower()
        host = ((raw_host.split("]", 1)[0] + "]") if raw_host.startswith("[")
                else raw_host.split(":", 1)[0])
        return host in ("127.0.0.1", "[::1]", "localhost")

    def _serve_host_portable_download(self, request_id: str, part: str) -> None:
        if not self._host_download_transport_ok():
            self._error(403, "HTTPS or a local SSH tunnel is required")
            return
        if urlsplit(self.path).query:
            self._error(400, "Unexpected download query parameters")
            return
        secret = self._host_download_cookie()
        token = self.app.consume_host_download(secret, request_id, part,
                                               self._source_ip())
        if token is None or not self.app.store.unrestricted_admin(token):
            self._error(401, "Download grant expired or already used")
            return
        try:
            status = self.app.host_backups.portable_status(request_id)
            if (status["phase"] != "complete" or status["archive"] is None or
                    status["image_receipt"] is None):
                self._error(409, "Portable backup is not complete")
                return
            archive_id = status["archive"]["id"]
            self.app.store.audit_host_backup_download(
                request_id, part, "started", session_token=token)
            stream = self.app.host_backups.open_portable_stream(
                request_id, part, cancel_socket=self.connection)
        except BackupClientError as exc:
            if exc.status == 499:
                self.close_connection = True
                return
            self._error(exc.status, str(exc))
            return
        filenames = {"archive": archive_id + ".tar.gz",
                     "host_manifest": archive_id + ".manifest.json",
                     "images": "images.tar", "images_manifest": "manifest.json",
                     "receipt": "receipt.json"}
        with stream:
            try:
                # The root broker may take many minutes to verify a large
                # archive. A session revoked during that wait must never
                # receive the first response byte.
                if not self.app.store.unrestricted_admin(token):
                    self._error(401, "Download authorization expired")
                    return
                self.connection.settimeout(45)
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition", "attachment; filename=\"" +
                                 filenames[part] + "\"")
                self.send_header("Content-Length", str(stream.size))
                self.send_header("X-SovaGrid-SHA256", stream.sha256)
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Set-Cookie", self._host_cookie_header("", expire=True))
                self.end_headers()
                authorized_bytes = 0
                next_authorization = time.monotonic() + 1
                while True:
                    block = stream.read()
                    if not block:
                        break
                    if (authorized_bytes + len(block) > 1024 * 1024 or
                            time.monotonic() >= next_authorization):
                        if not self.app.store.unrestricted_admin(token):
                            self.close_connection = True
                            return
                        authorized_bytes = 0
                        next_authorization = time.monotonic() + 1
                    self.wfile.write(block)
                    authorized_bytes += len(block)
                if stream.remaining == 0:
                    try:
                        self.app.store.audit_host_backup_download(
                            request_id, part, "completed", session_token=token)
                    except (AuthenticationError, AuthorizationError):
                        # A logout while bytes were in flight cannot turn an
                        # already completed binary response into JSON.
                        pass
            except (BackupClientError, OSError, socket.timeout):
                # After headers, a partial attachment must end as a failed
                # transport; JSON cannot be appended to binary content.
                self.close_connection = True
