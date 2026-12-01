# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Validated network-check definitions and their Agent wire envelopes."""

from typing import Literal, TypedDict


class CheckFields(TypedDict):
    id: str
    name: str
    enabled: bool
    interval_seconds: int
    timeout_seconds: int


class HttpOptions(TypedDict, total=False):
    tls_alert_days: int | None
    ca_cert_der_b64: str | None


class HttpCheck(CheckFields, HttpOptions):
    kind: Literal["http"]
    url: str


class TcpCheck(CheckFields):
    kind: Literal["tcp"]
    host: str
    port: int


class DnsCheck(CheckFields):
    kind: Literal["dns"]
    host: str
    record_type: Literal["A", "AAAA"]
    expected_ip: str | None


CheckDefinition = HttpCheck | TcpCheck | DnsCheck


class CheckResult(TypedDict):
    observed_at: int
    status: Literal["up", "down"]
    latency_ms: int
    http_status: int | None
    tls_expires_at: int | None
    error_code: str | None


class ReceivedCheckResult(CheckResult):
    received_at: int


class CheckConfig(TypedDict):
    server_id: str
    revision: int
    checks: list[CheckDefinition]


class CheckSummary(CheckFields):
    kind: str
    tls_alert_days: int | None
    latest: ReceivedCheckResult | None
    state: str


class ChecksSummary(TypedDict):
    server_id: str
    revision: int
    worker_seen_at: int | None
    checks: list[CheckSummary]


class CheckHistory(TypedDict):
    server_id: str
    check_id: str
    results: list[ReceivedCheckResult]


class ScheduledCheck(TypedDict):
    server_id: str
    check_id: str
    scheduled: bool


class CheckAccepted(TypedDict):
    accepted: bool


class AgentLease(TypedDict):
    id: str
    check_id: str
    config_revision: int
    expires_at: int
    check: CheckDefinition


class LeaseEnvelope(TypedDict):
    lease: AgentLease | None
