# SPDX-License-Identifier: MIT
"""Validated alert rules, observations and persisted settings."""
from typing import TypedDict


class ContainerRule(TypedDict):
    name: str
    stopped: bool
    unhealthy: bool
    missing: bool


class ContainerEvidence(TypedDict):
    source_status: str
    observed_at: int | None
    states: dict[str, str]
    names: frozenset[str]


class ContainerObservation(TypedDict):
    name: str
    status: str


class ContainerSettings(TypedDict):
    revision: int
    hold_seconds: int
    rules: list[ContainerRule]
    last_observed_at: int | None


class FilesystemRule(TypedDict):
    mountpoint: str
    metric: str
    threshold_percent: int


class FilesystemMeasurement(TypedDict):
    mountpoint: str
    fstype: str
    space_used_percent: float | None
    inodes_used_percent: float | None


class FilesystemEvidence(TypedDict):
    source_status: str
    observed_at: int | None
    filesystems: list[FilesystemMeasurement]
    measurements: dict[tuple[str, str], float | None]


class FilesystemObservation(TypedDict):
    mountpoint: str
    metric: str
    status: str
    used_percent: float | None


class FilesystemSettings(TypedDict):
    revision: int
    hold_seconds: int
    rules: list[FilesystemRule]
    last_observed_at: int | None


class PressureSettings(TypedDict):
    thresholds: dict[str, float | None]
    hold_seconds: int
    revision: int


class InodeSettings(TypedDict):
    threshold_percent: float | None
    hold_seconds: int
    revision: int
