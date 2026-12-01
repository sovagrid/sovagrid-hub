# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Fixed, bounded reads from a trusted Prometheus-compatible source."""

from __future__ import annotations

import http.client
import ipaddress
import json
import math
import re
import ssl
import threading
import time
from dataclasses import dataclass
from collections.abc import Mapping
from typing import Protocol
from types import MappingProxyType
from urllib.parse import urlencode, urlsplit
from uuid import UUID

PERIODS = {"1h": (3600, 15), "6h": (21600, 60), "24h": (86400, 300),
           "7d": (604800, 1800)}
METRIC_NAMES = {f"sovagrid_{key}": key for key in ("cpu_percent", "memory_percent", "disk_percent")}
SOURCE_LABEL = re.compile(r"[A-Za-z0-9._:-]{1,128}")
BEARER_TOKEN = re.compile(r"[A-Za-z0-9._~+/-]{1,4096}={0,8}")
MAX_RESPONSE = 64 * 1024
FETCH_TIMEOUT = 4
MetricSeries = dict[str, list[list[int | float]]]


class DetailedMonitoringError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class MetricWindow:
    period: str
    start: int
    end: int
    step_seconds: int

    @classmethod
    def ending_now(cls, period: str, now: int | None = None) -> MetricWindow:
        return cls.ending_at(period, int(time.time() if now is None else now))

    @classmethod
    def ending_at(cls, period: str, end: int) -> MetricWindow:
        duration, step = PERIODS[period]
        end = end // step * step
        return cls(period, end - duration, end, step)


class DetailedMetricsSource(Protocol):
    def read(self, server_id: str, window: MetricWindow) -> MetricSeries: ...


def valid_server_id(value: object) -> bool:
    try:
        return isinstance(value, str) and str(UUID(value)) == value
    except ValueError:
        return False


def _endpoint(origin: object) -> tuple[str, int, bool]:
    if not isinstance(origin, str) or not origin.isascii() or any(ord(char) <= 32 for char in origin):
        raise ValueError("Invalid monitoring source origin")
    value = urlsplit(origin)
    host, port = value.hostname, value.port
    if (not host or "%" in host or value.username is not None or value.path not in ("", "/")
            or "?" in origin or "#" in origin or port == 0):
        raise ValueError("Invalid monitoring source origin")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
        if not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", host):
            raise ValueError("Invalid monitoring source host") from None
    if value.scheme == "http" and address is not None and address.is_loopback:
        return host, 80 if port is None else port, False
    if value.scheme == "https":
        return host, 443 if port is None else port, True
    raise ValueError("Monitoring source requires HTTPS or loopback HTTP")


def unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    values: dict[str, object] = {}
    for key, value in pairs:
        if key in values:
            raise ValueError("Duplicate monitoring response field")
        values[key] = value
    return values


class PrometheusSource:
    """One source and immutable, unique bindings from Hub IDs to source labels."""

    def __init__(self, origin: str, bindings: Mapping[str, str], *, bearer_token: str | None=None) -> None:
        self._host, self._port, tls = _endpoint(origin)
        self.origin_identity = (self._host, self._port, tls)
        self._tls = ssl.create_default_context() if tls else None
        if bearer_token is not None and (not tls or not isinstance(bearer_token, str)
                                         or not BEARER_TOKEN.fullmatch(bearer_token)):
            raise ValueError("Invalid monitoring source bearer token")
        self._bearer_token = bearer_token
        bindings = dict(bindings)
        if (any(not valid_server_id(key) or not isinstance(label, str) or not SOURCE_LABEL.fullmatch(label)
                for key, label in bindings.items()) or len(set(bindings.values())) != len(bindings)):
            raise ValueError("Invalid monitoring target bindings")
        self._bindings = MappingProxyType(bindings)
        self._requests = threading.BoundedSemaphore(4)

    def read(self, server_id: str, window: MetricWindow) -> MetricSeries:
        label = self._bindings.get(server_id)
        if label is None:
            raise DetailedMonitoringError(503, "Detailed monitoring is not configured for this server")
        return self.read_target(label, window)

    def read_target(self, label: str, window: MetricWindow) -> MetricSeries:
        if not SOURCE_LABEL.fullmatch(label):
            raise DetailedMonitoringError(400, "Invalid monitoring target label")
        if not self._requests.acquire(blocking=False):
            raise DetailedMonitoringError(429, "Too many detailed monitoring requests")
        try:
            reply = self._query_range(label, window)
            return _parse_series(reply, label, window)
        except (OSError, http.client.HTTPException, ValueError, RecursionError):
            raise DetailedMonitoringError(502, "Metrics source unavailable") from None
        finally:
            self._requests.release()

    def _query_range(self, label: str, window: MetricWindow) -> object:
        metric_names = "|".join(METRIC_NAMES)
        query = f'{{__name__=~"{metric_names}",server_id="{label}"}}'
        params = urlencode({"query": query, "start": window.start, "end": window.end,
                            "step": window.step_seconds, "timeout": "2s",
                            "limit": len(METRIC_NAMES) + 1, "lookback_delta": "90s"})
        headers = {"Accept": "application/json", "Connection": "close"}
        if self._bearer_token is not None:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        deadline = time.monotonic() + FETCH_TIMEOUT
        if self._tls is None:
            connection = http.client.HTTPConnection(self._host, self._port, timeout=FETCH_TIMEOUT)
        else:
            connection = http.client.HTTPSConnection(self._host, self._port, timeout=FETCH_TIMEOUT,
                                                     context=self._tls)
        try:
            connection.request("GET", "/api/v1/query_range?" + params, headers=headers)
            with connection.getresponse() as response:
                if response.status != 200:
                    raise ValueError("Monitoring source returned an error")
                body = _read_bounded(response, deadline)
        finally:
            connection.close()
        value: object = json.loads(body, object_pairs_hook=unique_json_object)
        return value


def _read_bounded(response: http.client.HTTPResponse, deadline: float) -> bytearray:
    body = bytearray()
    while len(body) <= MAX_RESPONSE:
        chunk = response.read1(min(16384, MAX_RESPONSE + 1 - len(body)))
        if time.monotonic() > deadline:
            raise TimeoutError("Monitoring response deadline")
        if not chunk:
            if response.length not in (None, 0):
                raise ValueError("Incomplete monitoring response")
            return body
        body.extend(chunk)
    raise ValueError("Monitoring response exceeds limit")


def _parse_series(reply: object, label: str, window: MetricWindow) -> MetricSeries:
    if not isinstance(reply, dict) or reply.get("status") != "success":
        raise ValueError("Invalid monitoring response")
    data = reply.get("data")
    if not isinstance(data, dict) or data.get("resultType") != "matrix":
        raise ValueError("Expected a metrics matrix")
    rows = data.get("result")
    if not isinstance(rows, list) or len(rows) > len(METRIC_NAMES):
        raise ValueError("Too many metrics series")
    series: MetricSeries = {key: [] for key in METRIC_NAMES.values()}
    found = set()
    for row in rows:
        metric = row.get("metric") if isinstance(row, dict) else None
        if not isinstance(metric, dict) or metric.get("server_id") != label:
            raise ValueError("Unexpected metrics target")
        name = metric.get("__name__")
        if not isinstance(name, str) or name not in METRIC_NAMES or name in found:
            raise ValueError("Unexpected metrics series")
        found.add(name)
        series[METRIC_NAMES[name]] = _parse_values(row.get("values"), window)
    return series


def _parse_values(values: object, window: MetricWindow) -> list[list[int | float]]:
    limit = (window.end - window.start) // window.step_seconds + 1
    if not isinstance(values, list) or len(values) > limit:
        raise ValueError("Invalid sample count")
    points: list[list[int | float]] = []
    previous = window.start - 1
    for point in values:
        if not isinstance(point, list) or len(point) != 2:
            raise ValueError("Invalid sample")
        timestamp, value = point
        if (type(timestamp) not in (float, int) or not previous < timestamp <= window.end
                or timestamp < window.start or (timestamp - window.start) % window.step_seconds):
            raise ValueError("Invalid sample timestamp")
        previous = timestamp
        if value == "NaN":
            continue
        if not isinstance(value, str) or len(value) > 32:
            raise ValueError("Invalid sample value")
        percent = float(value)
        if not math.isfinite(percent) or not 0 <= percent <= 100:
            raise ValueError("Invalid sample percentage")
        points.append([int(timestamp), percent])
    return points
