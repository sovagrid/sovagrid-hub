# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Compose domain routes and preserve the original ordered authorization gates."""

from __future__ import annotations

import re
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit
from .. import __version__
from .application import HubApp
from .transport import HTTPTransportMixin
from .routes.accounts import AccountRoutes
from .routes.mfa import MfaRoutes
from .routes.updates import UpdateRoutes
from .routes.web_settings import WebSettingsRoutes
from .routes.host_backups import HostBackupRoutes
from .routes.backups import BackupRoutes
from .routes.relays import RelayRoutes
from .routes.agents import AgentRoutes
from .routes.servers import ServerRoutes
from .routes.monitoring import MonitoringRoutes
from .routes.monitoring_sources import MonitoringSourceRoutes
from .routes.managed_monitoring import ManagedMonitoringRoutes
from .routes.telegram import TelegramRoutes
from .routes.vpn import VPNRoutes
from .routes.controls import ControlRoutes
from .routes.activity import ActivityRoutes
from .routes.diagnostics import DiagnosticRoutes


class HubHandler(
    AccountRoutes,
    MfaRoutes,
    UpdateRoutes,
    WebSettingsRoutes,
    HostBackupRoutes,
    BackupRoutes,
    RelayRoutes,
    AgentRoutes,
    ServerRoutes,
    MonitoringRoutes,
    MonitoringSourceRoutes,
    ManagedMonitoringRoutes,
    TelegramRoutes,
    VPNRoutes,
    ControlRoutes,
    ActivityRoutes,
    DiagnosticRoutes,
    HTTPTransportMixin,
    BaseHTTPRequestHandler,
):
    app: HubApp
    server_version = f"SovaGridHub/{__version__}"
    sys_version = ""

    def _get(self):
        url = urlsplit(self.path)
        if self._get_public(url):
            return
        if self._get_managed_scrape(url):
            return
        if self._get_updates(url):
            return
        if self._get_web_settings(url):
            return
        if self._get_host_backups(url):
            return
        if self._get_backups(url):
            return
        if self._get_access(url):
            return
        if self._get_mfa(url):
            return
        if self._enrollment_get(url):
            return
        if self._agent_management_get(url):
            return
        if self._checks_get(url):
            return
        if self._get_agent_relays(url):
            return
        if self._get_agent_jobs(url):
            return
        if self._monitoring_source(url):
            return
        if self._get_detailed_metrics(url):
            return
        readable = url.path in ("/api/v1/session", "/api/v1/session/access",
                                "/api/v1/servers", "/api/v1/incidents",
                                "/api/v1/monitoring/settings",
                                "/api/v1/monitoring/pressure-settings",
                                "/api/v1/monitoring/inode-settings", "/api/v1/vpn") or re.fullmatch(
                                    r"/api/v1/servers/[^/]+/(metrics|vpn|maintenance|amnezia/control|services/control|containers/control|containers/alerts|filesystems/alerts)", url.path)
        if not self._authenticated("viewer" if readable else "admin"):
            return
        if self._get_accounts(url):
            return
        if self._get_user_relays(url):
            return
        if self._get_servers(url):
            return
        if self._get_monitoring_settings(url):
            return
        if self._get_telegram(url):
            return
        if self._get_vpn(url):
            return
        if self._get_controls(url):
            return
        if self._get_alert_rules(url):
            return
        if self._get_metrics_incidents(url):
            return
        if self._get_jobs(url):
            return
        if self._get_audit(url):
            return
        self._error(404, "Not found")

    def _post(self):
        self._body_auth = None
        url = urlsplit(self.path)
        if self._monitoring_source(url):
            return
        path = url.path
        if self._post_updates(path):
            return
        if self._post_agent_maintenance(path):
            return
        if self._post_web_settings(path):
            return
        if self._post_host_backups(path):
            return
        if self._post_ssh_grant(path):
            return
        if self._post_backups(path):
            return
        if self._enrollment_post(path):
            return
        if self._agent_management_post(path):
            return
        if self._checks_post(path):
            return
        if self._post_login(path):
            return
        if self._post_mfa(path):
            return
        if self._post_agent_reports(path):
            return
        if self._post_agent_relays(path):
            return
        role = ("viewer" if path in ("/api/v1/admin/password", "/api/v1/session/password") else
                "operator" if re.fullmatch(r"/api/v1/incidents/[^/]+/ack", path) else "admin")
        if not self._authenticated(role):
            return
        if self._post_accounts(path):
            return
        if self._post_monitoring_settings(path):
            return
        if self._post_telegram(path):
            return
        if self._post_user_relays(path):
            return
        if self._post_servers(path):
            return
        if self._post_jobs(path):
            return
        if self._post_diagnostics(path):
            return
        if self._post_vpn(path):
            return
        if self._post_controls(path):
            return
        if self._post_incident_ack(path):
            return
        self._error(404, "Not found")

    def _delete(self):
        url = urlsplit(self.path)
        path = url.path
        if not self._authenticated("viewer" if path == "/api/v1/session" else "admin"):
            return
        if self._delete_accounts(url):
            return
        if self._delete_files(url):
            return
        if self._delete_maintenance(url):
            return
        if self._delete_telegram(url):
            return
        if self._delete_terminal(url):
            return
        if self._delete_session(url):
            return
        self._error(404, "Not found")
