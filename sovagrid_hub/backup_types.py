# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Validated metadata for Hub snapshots and journaled restoration."""

from typing import TypedDict


class FileDigest(TypedDict):
    size: int
    sha256: str


class TokenDigest(FileDigest):
    source: str


class BackupManifest(TypedDict):
    format: int
    id: str
    created_at: int
    database: FileDigest
    telegram_token: TokenDigest | None


class SnapshotSummary(TypedDict):
    id: str
    created_at: int
    database_bytes: int
    telegram_token_included: bool


class VerifiedSnapshot(SnapshotSummary):
    verified: bool


class FileFingerprint(FileDigest):
    device: int
    inode: int
    mtime_ns: int
    ctime_ns: int


FingerprintMap = dict[str, FileFingerprint]


class RestorePlan(TypedDict):
    format: int
    id: str
    target_id: str
    safety_id: str
    target_manifest_sha256: str
    source_files: FingerprintMap
    restored_files: FingerprintMap | None


class RestorePreview(TypedDict):
    plan_id: str
    target_id: str
    safety_id: str
    database_bytes: int
    telegram_token_included: bool
    hub_must_remain_stopped: bool


class RestoreJournal(TypedDict):
    format: int
    request_id: str
    target_id: str
    container_id: str
    created_at: int
    updated_at: int
    phase: str
    safety_id: str | None
    plan_id: str | None
    source_files: FingerprintMap | None
    error: str | None


class RestoreUpdates(TypedDict, total=False):
    safety_id: str | None
    plan_id: str | None
    source_files: FingerprintMap | None
    error: str | None


class RestoreStatus(TypedDict):
    ok: bool
    protocol: int
    request_id: str
    target_id: str
    phase: str
    safety_id: str | None
    plan_id: str | None
    hub_running: bool | None
    error: str | None
    created_at: int


class HostArchive(TypedDict):
    id: str
    created_at: str
    layout: str
    bytes: int
    files: int


class UnitState(TypedDict):
    active: bool
    enablement: str
    sha256: str


class HostReceiptFields(TypedDict):
    protocol: str
    host_archive_id: str
    host_archive_sha256: str
    source_manifest_sha256: str
    images_sha256: str
    images: dict[str, str]
    container_ids: dict[str, str]
    exported_configs: dict[str, str]
    rootfs_sha256: dict[str, str]
    active_units: list[str]
    unit_hashes: dict[str, str]


class HostReceipt(HostReceiptFields, total=False):
    unit_states: dict[str, UnitState]


class HostOperation(TypedDict):
    ok: bool
    protocol: str
    request_id: str
    phase: str
    archive: HostArchive | None
    error: str | None
    created_at: str


class HostPortableOperation(HostOperation):
    image_receipt: HostReceipt | None


class VerifiedPortable(TypedDict):
    ok: bool
    request_id: str
    archive: HostArchive
    images_bytes: int
    receipt: HostReceipt


class FeedLedger(TypedDict):
    format: int
    highest_sequence: int
    highest_version: str
    highest_issued_at: int
    last_seen_at: int


class FeedOperation(TypedDict):
    state: str
    updated_at: int | None
    error: str | None
    retry_available: bool


class FeedStatusFields(TypedDict):
    format: int
    channel: str
    enabled: bool
    key_id: str | None
    available_keys: dict[str, str]
    timer_installed: bool
    timer_enabled: bool
    timer_active: bool
    manual_candidate_active: bool
    installed_manifest_sha256: str | None
    ledger: FeedLedger
    state_revision: str


class FeedStatus(FeedStatusFields, total=False):
    operation: FeedOperation
