# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Public account projections and transactional authentication outcomes."""

from sqlite3 import Row
from typing import Literal, TypeAlias, TypeVar, TypedDict


class PublicUser(TypedDict):
    id: str
    username: str
    role: str
    enabled: bool
    revision: int
    created_at: int
    updated_at: int


class SessionInfo(TypedDict):
    user: PublicUser
    expires_at: int


class SshGrant(TypedDict):
    protocol: int
    grant: str
    expires_at: int
    username: str


class MfaChallenge(TypedDict):
    id: str
    expires_at: int
    methods: list[str]


class MfaSetup(TypedDict):
    id: str
    expires_at: int
    secret: str
    provisioning_uri: str


class MfaStatus(TypedDict):
    enabled: bool
    recovery_codes_remaining: int
    setup_available: bool


class RevocationPayload(TypedDict, total=False):
    _revoked_hashes: list[str]


class AccountChange(RevocationPayload, total=False):
    user: PublicUser
    sessions_revoked: bool
    removed: bool
    enabled: bool
    recovery_codes: list[str]


FirstFactorResult = tuple[str, int] | MfaChallenge
FactorProof = tuple[str, str]
FactorState = Literal["ok", "invalid", "rate_limited"]
AccountIdentity = Row | PublicUser
T = TypeVar("T")
ProofResult: TypeAlias = tuple[Literal["ok"], T] | tuple[Literal["invalid", "rate_limited"], None]
