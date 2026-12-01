# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Installation-owned source catalog and server-scoped binding workflow."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import TYPE_CHECKING, cast

from .detailed_monitoring import (DetailedMonitoringError, MetricWindow,
                                  MetricSeries, PrometheusSource, SOURCE_LABEL, unique_json_object)
from .managed_monitoring import MANAGED_ORIGIN, MANAGED_SOURCE_ID
from .monitoring_types import BindingPreview, MonitoringBinding, PublicMonitoringBinding, SourceDescriptor

if TYPE_CHECKING:
    from .store import Store


SOURCE_ID = re.compile(r"[a-z][a-z0-9-]{0,39}")
MAX_CATALOG_BYTES = 64 * 1024
MAX_SOURCES = 8


@dataclass(frozen=True)
class MetricsSource:
    id: str
    mode: str
    name: str
    reader: PrometheusSource
    fingerprint: str

    @classmethod
    def from_config(cls, value: object) -> MetricsSource:
        required = {"id", "mode", "name", "origin"}
        if (not isinstance(value, dict) or not required <= value.keys()
                or value.keys() - (required | {"bearer_token"})):
            raise ValueError("Invalid monitoring source fields")
        source_id, mode, name = value["id"], value["mode"], value["name"]
        if (not isinstance(source_id, str) or not SOURCE_ID.fullmatch(source_id)
                or mode not in ("managed", "existing")
                or not isinstance(name, str) or len(name) > 80 or not name.strip() or not name.isprintable()):
            raise ValueError("Invalid monitoring source descriptor")
        source = PrometheusSource(value["origin"], {}, bearer_token=value.get("bearer_token"))
        if mode == "managed" and source.origin_identity[2]:
            raise ValueError("The managed monitoring source uses shared-loopback HTTP")
        fingerprint = hashlib.sha256(json.dumps(
            (source_id, mode, source.origin_identity), separators=(",", ":")).encode()).hexdigest()
        return cls(source_id, mode, name, source, fingerprint)

    def public(self) -> SourceDescriptor:
        return {"id": self.id, "mode": self.mode, "name": self.name}


class MonitoringCatalog:
    """Reads installed sources and manages bindings without accepting new origins."""

    def __init__(self, store: Store, value: object) -> None:
        if (not isinstance(value, dict) or set(value) != {"format", "sources"}
                or type(value["format"]) is not int or value["format"] != 1
                or not isinstance(value["sources"], list) or len(value["sources"]) > MAX_SOURCES):
            raise ValueError("Invalid monitoring source catalog")
        sources = [MetricsSource.from_config(source) for source in value["sources"]]
        self._sources = {source.id: source for source in sources}
        self._managed = MetricsSource.from_config({"id": MANAGED_SOURCE_ID, "mode": "managed",
                                                  "name": "SovaGrid Prometheus", "origin": MANAGED_ORIGIN})
        if (len(self._sources) != len(sources)
                or len({source.reader.origin_identity for source in sources}) != len(sources)
                or self._managed.id in self._sources
                or sum(source.mode == "managed" for source in sources) > 1):
            raise ValueError("Duplicate monitoring source")
        self._store = store

    def _active_sources(self) -> dict[str, MetricsSource]:
        if not self._store.managed_monitoring_status()["enabled"]:
            return self._sources
        existing = {key: source for key, source in self._sources.items()
                    if source.mode == "existing" and source.reader.origin_identity != self._managed.reader.origin_identity}
        return {self._managed.id: self._managed, **existing}

    def public_sources(self) -> list[SourceDescriptor]:
        return [source.public() for source in self._active_sources().values()]

    def _matching_source(self, binding: MonitoringBinding) -> MetricsSource | None:
        source_id = binding["source_id"]
        source = self._active_sources().get(source_id) if source_id is not None else None
        return source if source is not None and source.fingerprint == binding["source_fingerprint"] else None

    def describe_binding(self, server_id: str, binding: MonitoringBinding) -> PublicMonitoringBinding:
        if binding["source_id"] is None:
            state = "unbound"
        else:
            state = "bound" if self._matching_source(binding) else "unavailable"
        return {"server_id": server_id, "revision": binding["revision"], "source_id": binding["source_id"],
                "target": binding["target"], "state": state}

    def _validate(self, server_id: str, source_id: object, target: object) -> tuple[MetricsSource, str, list[str]]:
        if not isinstance(source_id, str) or not SOURCE_ID.fullmatch(source_id):
            raise DetailedMonitoringError(400, "Invalid monitoring source identifier")
        source = self._active_sources().get(source_id)
        if source is None:
            raise DetailedMonitoringError(503, "Monitoring source is not configured")
        if source.mode == "managed":
            if target is not None:
                raise DetailedMonitoringError(400, "The managed source uses the server identifier")
            target = server_id
        elif not isinstance(target, str) or not SOURCE_LABEL.fullmatch(target):
            raise DetailedMonitoringError(400, "Invalid monitoring target label")
        current = MetricWindow.ending_now("1h")
        recent = MetricWindow(current.period, current.end - 60, current.end, current.step_seconds)
        available = [metric for metric, values in source.reader.read_target(target, recent).items() if values]
        if self._active_sources().get(source_id) is not source:
            raise DetailedMonitoringError(503, "Monitoring source is no longer configured")
        if not available:
            raise DetailedMonitoringError(422, "No recent metrics match this target")
        return source, target, available

    def preview(self, server_id: str, source_id: object, target: object) -> BindingPreview:
        source, target, available = self._validate(server_id, source_id, target)
        return {"source_id": source.id, "target": target, "available_metrics": available}

    def save(self, server_id: str, revision: object, source_id: object, target: object,
              token: str) -> PublicMonitoringBinding:
        if type(revision) is not int or not 0 <= revision <= 2**63 - 2:
            raise DetailedMonitoringError(400, "Invalid monitoring binding revision")
        current = self._store.detailed_monitoring_binding(server_id, token)
        if current["revision"] != revision:
            raise DetailedMonitoringError(409, "Monitoring binding changed")
        if source_id is None:
            if target is not None:
                raise DetailedMonitoringError(400, "A monitoring target requires a source")
            fingerprint = None
        else:
            source, target, _ = self._validate(server_id, source_id, target)
            fingerprint = source.fingerprint
            source_id = source.id
        binding = self._store.save_detailed_monitoring_binding(
            server_id, revision, source_id, target, fingerprint, session_token=token)
        return self.describe_binding(server_id, binding)

    def read(self, server_id: str, window: MetricWindow) -> MetricSeries:
        binding = self._store.detailed_monitoring_binding(server_id)
        source = self._matching_source(binding)
        if source is None:
            raise DetailedMonitoringError(503, "Detailed monitoring is not configured for this server")
        data = source.reader.read_target(cast(str, binding["target"]), window)
        current = self._store.detailed_monitoring_binding(server_id)
        if current != binding or self._matching_source(current) is not source:
            raise DetailedMonitoringError(503, "Detailed monitoring binding changed")
        return data


def load_monitoring_catalog(path: str | Path, store: Store) -> MonitoringCatalog:
    """Read a root-owned, private catalog specified at trusted Hub startup."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) not in (0o400, 0o440, 0o600, 0o640)):
            raise ValueError("Unsafe monitoring catalog file")
        raw = handle.read(MAX_CATALOG_BYTES + 1)
        if len(raw) > MAX_CATALOG_BYTES:
            raise ValueError("Oversized monitoring source catalog")
    value = json.loads(raw, object_pairs_hook=unique_json_object)
    return MonitoringCatalog(store, value)
