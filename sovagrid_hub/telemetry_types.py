# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Validated Agent telemetry and the retained historical projection."""

from typing import TypedDict


class ClockDetails(TypedDict):
    system_utc_epoch: int
    timezone: str | None
    ntp_synchronized: bool | None
    rtc_local_time: bool | None
    rtc_utc_epoch: int | None
    rtc_offset_seconds: int | None


class ContainerDetails(TypedDict):
    id: str
    name: str
    image: str
    state: str
    health: str | None
    restarts: int | None
    cpu_percent: float | None
    memory_bytes: int | None


class ContainerEngine(TypedDict):
    engine: str
    source_status: str
    reason: str | None
    truncated: bool
    containers: list[ContainerDetails]


class ContainersSnapshot(TypedDict):
    version: int
    collected_at: int
    engines: list[ContainerEngine]


class FilesystemDetails(TypedDict):
    mountpoint: str
    fstype: str
    total_bytes: int
    available_bytes: int
    used_percent: float
    inodes_total: int
    inodes_available: int
    inodes_used_percent: float


class InterfaceDetails(TypedDict):
    name: str
    rx_bytes: int
    tx_bytes: int
    rx_errors: int
    tx_errors: int


class DiskIoDetails(TypedDict):
    device: str
    read_bytes: int
    write_bytes: int


class SwapDetails(TypedDict):
    total_bytes: int
    free_bytes: int
    used_percent: float


class CpuTimes(TypedDict):
    iowait_percent: float
    steal_percent: float


class ProcessesSummary(TypedDict):
    running: int
    blocked: int


class ProcessDetails(TypedDict):
    pid: int
    name: str
    rss_bytes: int


class ServiceDetails(TypedDict):
    name: str
    active: str
    sub: str


class ServicesSnapshot(TypedDict):
    failed_count: int
    units: list[ServiceDetails]


class MetricDetails(TypedDict, total=False):
    clock: ClockDetails
    containers: ContainersSnapshot
    pressure: dict[str, dict[str, dict[str, float | int]]]
    cpu_times: CpuTimes
    swap: SwapDetails
    filesystems: list[FilesystemDetails]
    filesystems_truncated: bool
    interfaces: list[InterfaceDetails]
    disk_io: list[DiskIoDetails]
    load5: float
    load15: float
    processes: ProcessesSummary
    top_processes: list[ProcessDetails]
    services: ServicesSnapshot
    journal_units: list[str]


class RequiredMetric(TypedDict):
    collected_at: int
    cpu_percent: float
    memory_percent: float
    disk_percent: float
    network_rx_bytes: int
    network_tx_bytes: int
    load1: float
    uptime_seconds: int


class Metric(RequiredMetric, total=False):
    # Older retained samples may have NULL optional capacity fields.
    memory_total_bytes: int | None
    memory_available_bytes: int | None
    disk_total_bytes: int | None
    disk_available_bytes: int | None
    details: MetricDetails
