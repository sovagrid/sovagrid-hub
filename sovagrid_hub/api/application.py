# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Shared runtime state and session coordination for the Hub HTTP server."""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import threading
import time
from typing import TypeVar, cast
from ..telegram_runtime import TelegramRuntime
from ..job_types import JobSnapshot
from ..detailed_monitoring import DetailedMetricsSource
from ..auth_types import FirstFactorResult, ProofResult, RevocationPayload
from ..store import Store
from ..terminal import TerminalRegistry
from ..files import FileRegistry
from ..runtime_admission import RuntimeAdmission
from ..backup_client import (
    BackupBrokerClient,
    BackupClientError,
    HostBackupBrokerClient,
    ReleaseFeedBrokerClient,
    ExternalAgentUpdateBrokerClient,
)
from ..public_settings import PublicSettingsClient, PANEL_PATH, validate_config as public_config
from ..local_settings import LocalSettingsClient, validate_config as local_config
from ..monitoring_sources import MonitoringCatalog
from .constants import BUNDLE_MANIFEST_SHA256, DEFAULT_PANEL_PATH

R = TypeVar("R", bound=RevocationPayload)

class HubApp:
    def __init__(self, store: Store, telegram: TelegramRuntime | None = None, trusted_proxies: set[str] | None = None,
                 vpn_status_path: str = "/vpn/status.json", backups: BackupBrokerClient | None = None, host_backups: HostBackupBrokerClient | None = None,
                 public_web: PublicSettingsClient | None = None, local_web: LocalSettingsClient | None = None, release_feed: ReleaseFeedBrokerClient | None = None,
                 external_agent_update: ExternalAgentUpdateBrokerClient | None = None, *, independent_terminal_writes: bool = False,
                 detailed_monitoring: DetailedMetricsSource | None = None, monitoring_catalog: MonitoringCatalog | None = None,
                 runtime_admission: RuntimeAdmission | None = None) -> None:
        self.store = store
        # Deployment must verify update and restore compatibility before enabling writes.
        self.independent_terminal_writes = independent_terminal_writes is True
        self.monitoring_catalog = monitoring_catalog or MonitoringCatalog(store, {"format": 1, "sources": []})
        self.detailed_monitoring = detailed_monitoring if detailed_monitoring is not None else self.monitoring_catalog
        # The image build pins this public digest. A missing or malformed pin
        # must never be reported as a compatible running Hub.
        manifest_digest = os.environ.get("SOVAGRID_BUNDLE_MANIFEST_SHA256", "")
        self.bundle_manifest_sha256 = (manifest_digest if BUNDLE_MANIFEST_SHA256.fullmatch(manifest_digest)
                                       else None)
        self.telegram = telegram
        self.trusted_proxies = {"127.0.0.1", "::1"} | (trusted_proxies or set())
        self.vpn_status_path = vpn_status_path
        self.runtime_admission = (RuntimeAdmission.from_environment() if runtime_admission is None
                                  else runtime_admission)
        self.terminals = TerminalRegistry(self.runtime_admission)
        self.files = FileRegistry(self.runtime_admission)
        # Serialize lease and permission changes with in-memory relay creation and disclosure.
        # SQLite separately serializes all command queue operations.
        self.agent_maintenance_lock = threading.Lock()
        self.agent_maintenance_epoch = secrets.token_hex(16)
        self.backups = BackupBrokerClient() if backups is None else backups
        self.host_backups = HostBackupBrokerClient() if host_backups is None else host_backups
        self.release_feed = ReleaseFeedBrokerClient() if release_feed is None else release_feed
        self.external_agent_update = (ExternalAgentUpdateBrokerClient() if external_agent_update is None
                                      else external_agent_update)
        self.public_web = PublicSettingsClient() if public_web is None else public_web
        self.local_web = LocalSettingsClient() if local_web is None else local_web
        self.backup_lock = threading.Lock()
        self.host_backup_lock = threading.Lock()
        self.host_download_lock = threading.Lock()
        # One-use, short-lived browser attachment grants. Bearer credentials
        # never enter a download URL or a browser-readable cookie.
        self.host_download_grants: dict[str, tuple[float, str, str, str, str]] = {}
        self.release_feed_lock = threading.Lock()
        self.external_agent_update_lock = threading.Lock()
        self.public_web_lock = threading.Lock()
        self.local_web_lock = threading.Lock()
        self._panel_location_lock = threading.Lock()
        self._panel_location_path: str | None = None
        self._panel_location_refreshing = False
        self._panel_location_next_refresh = 0.0
        self._panel_location_generation = 0
        self.login_lock = threading.Lock()
        self.login_attempts: dict[str, tuple[int, float, float]] = {}
        self.ssh_grant_attempts: dict[str, tuple[int, float, float]] = {}
        self.password_attempts: dict[str, tuple[int, float, float]] = {}

    def sweep_relays(self) -> None:
        """Release expired activity independently of browser/Agent requests."""
        self.terminals.sweep()
        self.files.sweep()

    def close_disabled_relays(self, server_id: str, *, commands_enabled: bool, terminal_enabled: bool) -> None:
        """Apply a committed permission change while holding agent_maintenance_lock."""
        if not commands_enabled:
            self.files.close_server(server_id)
        if not terminal_enabled:
            self.terminals.close_server(server_id, "permission_revoked")

    def grant_host_download(self, request_id: str, part: str, token: str,
                            source_ip: str) -> str:
        secret = secrets.token_urlsafe(32)
        key = hashlib.sha256(secret.encode("ascii")).hexdigest()
        with self.host_download_lock:
            now = time.monotonic()
            self.host_download_grants = {
                item: record for item, record in self.host_download_grants.items()
                if record[0] > now}
            if len(self.host_download_grants) >= 64:
                raise BackupClientError(429, "Too many pending downloads")
            self.host_download_grants[key] = (now + 60, request_id, part, token, source_ip)
        return secret

    def consume_host_download(self, secret: str, request_id: str, part: str,
                              source_ip: str) -> str | None:
        if not isinstance(secret, str) or re.fullmatch(r"[A-Za-z0-9_-]{43}", secret) is None:
            return None
        key = hashlib.sha256(secret.encode("ascii")).hexdigest()
        with self.host_download_lock:
            record = self.host_download_grants.pop(key, None)
        if (record is None or record[0] <= time.monotonic() or record[1:3] != (
                request_id, part) or record[4] != source_ip):
            return None
        return record[3]

    def _set_panel_location(self, path: str, *, generation: int | None = None) -> None:
        # Status and apply results already cross a strict broker schema. Check
        # the one public value again before publishing it without auth.
        if (not isinstance(path, str) or len(path) > 96 or
                PANEL_PATH.fullmatch(path) is None or
                path.split("/")[1] in {"api", "healthz"}):
            return
        with self._panel_location_lock:
            if generation is not None and generation != self._panel_location_generation:
                return
            if generation is None:
                self._panel_location_generation += 1
            self._panel_location_path = path
            self._panel_location_next_refresh = time.monotonic() + 5

    def _refresh_panel_location(self) -> None:
        delay = 5
        with self._panel_location_lock:
            generation = self._panel_location_generation
        try:
            public = self.public_web.status()
            local = self.local_web.status()
            if public["enabled"] and local["enabled"]:
                # Two managed overlays must never be active together. Do not
                # conceal a damaged host by choosing one arbitrary route.
                with self._panel_location_lock:
                    if generation == self._panel_location_generation:
                        self._panel_location_path = None
                delay = 5
            elif public["enabled"]:
                path = public_config(public["config"])["panel_path"]
                self._set_panel_location(path, generation=generation)
            else:
                path = (local_config(local["config"])["panel_path"] if local["enabled"]
                        else DEFAULT_PANEL_PATH)
                self._set_panel_location(path, generation=generation)
            if not (public["enabled"] and local["enabled"]):
                delay = 5
        except Exception:
            # Discovery reveals only a validated relative path. Any broker or
            # reply failure must invalidate an older advertised route.
            with self._panel_location_lock:
                if generation == self._panel_location_generation:
                    self._panel_location_path = None
        finally:
            with self._panel_location_lock:
                self._panel_location_refreshing = False
                if generation == self._panel_location_generation:
                    self._panel_location_next_refresh = time.monotonic() + delay
                elif self._panel_location_path is None:
                    self._panel_location_next_refresh = time.monotonic()

    def _start_panel_location_refresh(self, *, invalidate: bool = False) -> None:
        with self._panel_location_lock:
            if invalidate:
                self._panel_location_path = None
                self._panel_location_generation += 1
            if self._panel_location_refreshing:
                return
            self._panel_location_refreshing = True
        threading.Thread(target=self._refresh_panel_location, daemon=True).start()

    def _invalidate_panel_location(self) -> None:
        # Do not queue a status request ahead of the pending root apply.
        with self._panel_location_lock:
            self._panel_location_path = None
            self._panel_location_generation += 1
            self._panel_location_next_refresh = time.monotonic() + 660

    def panel_location(self) -> str | None:
        with self._panel_location_lock:
            path = self._panel_location_path
            refresh = (not self._panel_location_refreshing and
                       time.monotonic() >= self._panel_location_next_refresh)
        if refresh:
            self._start_panel_location_refresh(invalidate=True)
            return None
        return path

    def login(self, username: str, password: str, source_ip: str = "127.0.0.1") -> ProofResult[FirstFactorResult]:
        with self.login_lock:
            now = time.monotonic()
            # Bound memory even if clients use many IP addresses.
            if len(self.login_attempts) > 4096:
                self.login_attempts = {ip: item for ip, item in self.login_attempts.items()
                                       if now - item[2] < 300}
                if len(self.login_attempts) > 4096:
                    oldest = min(self.login_attempts, key=lambda ip: self.login_attempts[ip][2])
                    self.login_attempts.pop(oldest, None)
            count, blocked_until, _ = self.login_attempts.get(source_ip, (0, 0.0, now))
            if now < blocked_until:
                return "rate_limited", None
            if now >= blocked_until and blocked_until:
                count = 0
            result = self.store.login(username, password)
            if result is None:
                count += 1
                self.login_attempts[source_ip] = (count, now + 30 if count >= 5 else 0.0, now)
                return "invalid", None
            self.login_attempts.pop(source_ip, None)
            return "ok", result

    def redeem_ssh_grant(self, grant: object, source_ip: str) -> ProofResult[FirstFactorResult]:
        with self.login_lock:
            now = time.monotonic()
            if len(self.ssh_grant_attempts) > 4096:
                self.ssh_grant_attempts = {ip: item for ip, item in self.ssh_grant_attempts.items()
                                           if now - item[2] < 300}
                while len(self.ssh_grant_attempts) > 4096:
                    oldest = min(self.ssh_grant_attempts, key=lambda ip: self.ssh_grant_attempts[ip][2])
                    self.ssh_grant_attempts.pop(oldest, None)
            count, blocked_until, _ = self.ssh_grant_attempts.get(source_ip, (0, 0.0, now))
            if now < blocked_until:
                return "rate_limited", None
            if now >= blocked_until and blocked_until:
                count = 0
            result = self.store.redeem_ssh_grant(grant)
            if result is None:
                count += 1
                self.ssh_grant_attempts[source_ip] = (count, now + 30 if count >= 5 else 0.0, now)
                return "invalid", None
            self.ssh_grant_attempts.pop(source_ip, None)
            return "ok", result

    def change_password(self, session_token: str, old_password: str, new_password: str,
                        source_ip: str) -> str:
        session_key = "session:" + hashlib.sha256(session_token.encode()).hexdigest()
        ip_key = "ip:" + source_ip
        with self.login_lock:
            now = time.monotonic()
            if len(self.password_attempts) > 8190:
                self.password_attempts = {key: item for key, item in self.password_attempts.items()
                                          if now - item[2] < 300}
                while len(self.password_attempts) > 8190:
                    oldest = min(self.password_attempts, key=lambda key: self.password_attempts[key][2])
                    self.password_attempts.pop(oldest, None)
            for key in (session_key, ip_key):
                count, blocked_until, _ = self.password_attempts.get(key, (0, 0.0, now))
                if now < blocked_until:
                    return "rate_limited"
            # Recheck inside the lock, since another password-change request may
            # have revoked this session after the handler authenticated it.
            if not self.store.session_valid(session_token):
                return "unauthorized"
            changed = self.store.change_session_password(session_token, old_password, new_password)
            if changed is not None:
                self.password_attempts.pop(session_key, None)
                self.password_attempts.pop(ip_key, None)
                self.close_revoked(changed)
                return "changed"
            for key in (session_key, ip_key):
                count, blocked_until, _ = self.password_attempts.get(key, (0, 0.0, now))
                if now >= blocked_until and blocked_until:
                    count = 0
                count += 1
                self.password_attempts[key] = (count, now + 30 if count >= 5 else 0.0, now)
            return "invalid"

    def close_revoked(self, result: R) -> R:
        # Private session hashes are never part of an HTTP response.
        for owner in cast(RevocationPayload, result).pop("_revoked_hashes", []):
            self.terminals.close_owner(owner)
            self.files.close_owner(owner)
        return result

    def emit(self, events: list[dict[str, object]]) -> None:
        if self.telegram and events:
            self.telegram.enqueue(events)

    def emit_job_result(self, job: JobSnapshot) -> None:
        if self.telegram and job.get("just_completed") and job.get("source") == "telegram":
            self.telegram.enqueue_job_result(job)
