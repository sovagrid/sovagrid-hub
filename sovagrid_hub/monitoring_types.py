# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Installation-owned source descriptors and persisted server bindings."""

from typing import TypedDict


class ManagedMonitoringStatus(TypedDict):
    enabled: bool
    revision: int


class SourceDescriptor(TypedDict):
    id: str
    mode: str
    name: str


class MonitoringBinding(TypedDict):
    revision: int
    source_id: str | None
    target: str | None
    source_fingerprint: str | None


class PublicMonitoringBinding(TypedDict):
    server_id: str
    revision: int
    source_id: str | None
    target: str | None
    state: str


class BindingPreview(TypedDict):
    source_id: str
    target: str
    available_metrics: list[str]
