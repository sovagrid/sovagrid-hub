# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Normalized server grants and the browser account capability summary."""

from typing import Literal, TypedDict
from .auth_types import RevocationPayload

AccessMode = Literal["all", "selected"]
AccessKey = tuple[str | int, ...]


class ServerGrant(TypedDict):
    server_id: str
    role: str


class AccessSummary(TypedDict):
    mode: AccessMode
    revision: int
    unrestricted_admin: bool


class AccessPolicy(TypedDict):
    revision: int
    mode: AccessMode
    grants: list[ServerGrant]


class AccessPolicyChange(AccessPolicy, RevocationPayload):
    pass
