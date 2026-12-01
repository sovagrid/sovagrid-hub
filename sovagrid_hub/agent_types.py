# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Validated enrollment requests and normalized relay permissions."""

from typing import TypedDict


class EnrollmentRegistration(TypedDict):
    server_id: str
    name: str
    agent_token_sha256: str


class EnrollmentInfo(TypedDict):
    id: str
    server_id: str
    name: str
    state: str
    revision: int
    created_at: int
    last_seen: int | None


class TerminalAccess(TypedDict):
    enabled: bool
    mode: str


class ManagementFields(TypedDict):
    id: str
    remote_commands_enabled: int | bool
    terminal_enabled: int | bool | None
    management_revision: int


class ManagementIdentity(TypedDict):
    server_id: str
    enrollment_id: str
    agent_token_sha256: str
    revision: int


class ManagementInfo(ManagementIdentity):
    enabled: bool


class ManagementChange(ManagementInfo):
    changed: bool


class PermissionInfo(ManagementIdentity):
    commands_enabled: bool
    terminal_access: TerminalAccess


class PermissionChange(PermissionInfo):
    changed: bool


class ServerSummary(TypedDict):
    id: str
    name: str


class ManagementServers(TypedDict):
    servers: list[ServerSummary]
    truncated: bool


class ManagementRequestFields(TypedDict):
    enrollment_id: str
    agent_token_sha256: str
    expected_revision: int


class ManagementRequest(ManagementRequestFields, total=False):
    enabled: bool
    commands_enabled: bool
    terminal_enabled: bool
