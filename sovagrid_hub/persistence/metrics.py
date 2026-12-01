# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Pure validation and projection of Agent telemetry."""

from __future__ import annotations

import json
import math
import re
import time
from collections.abc import Mapping
from typing import Literal, cast, overload

from ..journal_actions import UNIT_NAME
from ..telemetry_types import (
    ClockDetails, ContainerDetails, ContainerEngine, ContainersSnapshot, FilesystemDetails,
    Metric, MetricDetails, ProcessDetails, SwapDetails,
)
from .constants import (
    CLOCK_FIELDS,
    CLOCK_MAX_EPOCH,
    CLOCK_MAX_OFFSET,
    CONTAINER_HEALTH,
    CONTAINER_ID,
    CONTAINER_REASONS,
    CONTAINER_STATES,
    DETAIL_KEYS,
    METRIC_FIELDS,
    NONNEGATIVE_FIELDS,
    OPTIONAL_FIELDS,
    PERCENT_FIELDS,
    PRESSURE_AVERAGES,
    PRESSURE_MODES,
    PROCESS_NAME,
    SERVICE_NAME,
    TIME_ZONE,
)
from .errors import InvalidMetric


@overload
def _detail_number(value: object, name: str, *, integer: Literal[True], percent: bool = False) -> int: ...


@overload
def _detail_number(value: object, name: str, *, integer: Literal[False] = False, percent: bool = False) -> float: ...


@overload
def _detail_number(value: object, name: str, *, integer: bool, percent: bool = False) -> int | float: ...


def _detail_number(value: object, name: str, *, integer: bool = False, percent: bool = False) -> int | float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InvalidMetric(f"details.{name} must be a finite number")
    if value < 0 or (percent and value > 100):
        raise InvalidMetric(f"details.{name} is out of range")
    try:
        finite = math.isfinite(value)
    except OverflowError:
        finite = False
    if not finite:
        raise InvalidMetric(f"details.{name} must be a finite number")
    if integer and (value > 2**63 - 1 or int(value) != value):
        raise InvalidMetric(f"details.{name} must be a 64-bit integer")
    return int(value) if integer else float(value)


def _detail_name(value: object, name: str, max_length: int) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= max_length or not value.isprintable():
        raise InvalidMetric(f"details.{name} is invalid")
    return value


def _validate_clock(value: object) -> ClockDetails:
    if not isinstance(value, dict) or set(value) != CLOCK_FIELDS:
        raise InvalidMetric("details.clock has invalid fields")
    system = value["system_utc_epoch"]
    rtc = value["rtc_utc_epoch"]
    offset = value["rtc_offset_seconds"]
    zone = value["timezone"]
    if type(system) is not int or not 1 <= system <= CLOCK_MAX_EPOCH:
        raise InvalidMetric("details.clock.system_utc_epoch is invalid")
    if zone is not None and (not isinstance(zone, str) or not 1 <= len(zone) <= 64 or not TIME_ZONE.fullmatch(zone)):
        raise InvalidMetric("details.clock.timezone is invalid")
    for key in ("ntp_synchronized", "rtc_local_time"):
        if value[key] is not None and type(value[key]) is not bool:
            raise InvalidMetric(f"details.clock.{key} is invalid")
    if rtc is not None and (type(rtc) is not int or not 1 <= rtc <= CLOCK_MAX_EPOCH):
        raise InvalidMetric("details.clock.rtc_utc_epoch is invalid")
    if offset is not None and (type(offset) is not int or abs(offset) > CLOCK_MAX_OFFSET):
        raise InvalidMetric("details.clock.rtc_offset_seconds is invalid")
    if (rtc is None) != (offset is None) or (rtc is not None and
            (value["rtc_local_time"] is not False or rtc - system != offset)):
        raise InvalidMetric("details.clock RTC fields are inconsistent")
    return cast(ClockDetails, {key: value[key] for key in CLOCK_FIELDS})


def _validate_containers(value: object) -> ContainersSnapshot:
    if (not isinstance(value, dict) or set(value) != {"version", "collected_at", "engines"} or
            type(value["version"]) is not int or value["version"] != 1):
        raise InvalidMetric("details.containers has invalid fields")
    stamp = value["collected_at"]
    if type(stamp) is not int or not 1 <= stamp <= CLOCK_MAX_EPOCH:
        raise InvalidMetric("details.containers.collected_at is invalid")
    engines = value["engines"]
    if not isinstance(engines, list) or len(engines) != 2:
        raise InvalidMetric("details.containers.engines is invalid")
    clean_engines: list[ContainerEngine] = []
    for expected, engine in zip(("docker", "podman"), engines):
        if (not isinstance(engine, dict) or set(engine) != {"engine", "source_status", "reason", "truncated", "containers"} or
                engine["engine"] != expected or engine["source_status"] not in ("ok", "unavailable") or
                engine["reason"] not in CONTAINER_REASONS or type(engine["truncated"]) is not bool or
                not isinstance(engine["containers"], list) or len(engine["containers"]) > 12 or
                (engine["source_status"] == "ok") != (engine["reason"] is None) or
                (engine["source_status"] == "unavailable" and (engine["containers"] or engine["truncated"]))):
            raise InvalidMetric("details.containers engine is invalid")
        clean_items: list[ContainerDetails] = []
        seen: set[str] = set()
        for item in engine["containers"]:
            if not isinstance(item, dict) or set(item) != {"id", "name", "image", "state", "health", "restarts", "cpu_percent", "memory_bytes"}:
                raise InvalidMetric("details.containers item has invalid fields")
            ident, name, image = item["id"], item["name"], item["image"]
            if (not isinstance(ident, str) or not CONTAINER_ID.fullmatch(ident) or ident in seen or
                    not isinstance(name, str) or not 1 <= len(name) <= 96 or not name.isprintable() or
                    not isinstance(image, str) or not 1 <= len(image) <= 160 or not image.isprintable() or
                    item["state"] not in CONTAINER_STATES or item["health"] not in CONTAINER_HEALTH):
                raise InvalidMetric("details.containers identity is invalid")
            seen.add(ident)
            restarts, cpu, memory = item["restarts"], item["cpu_percent"], item["memory_bytes"]
            if restarts is not None and (type(restarts) is not int or not 0 <= restarts <= 2**31 - 1):
                raise InvalidMetric("details.containers.restarts is invalid")
            if cpu is not None and (isinstance(cpu, bool) or not isinstance(cpu, (int, float)) or not math.isfinite(cpu) or not 0 <= cpu <= 10000):
                raise InvalidMetric("details.containers.cpu_percent is invalid")
            if memory is not None and (type(memory) is not int or not 0 <= memory <= 2**63 - 1):
                raise InvalidMetric("details.containers.memory_bytes is invalid")
            clean_items.append(cast(ContainerDetails, {key: item[key] for key in ("id", "name", "image", "state", "health", "restarts", "cpu_percent", "memory_bytes")}))
        clean_engines.append({"engine": expected, "source_status": engine["source_status"], "reason": engine["reason"],
                              "truncated": engine["truncated"], "containers": clean_items})
    clean: ContainersSnapshot = {"version": 1, "collected_at": stamp, "engines": clean_engines}
    if len(json.dumps(clean, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > 10000:
        raise InvalidMetric("details.containers exceeds 10 KiB")
    return clean


def _validate_pressure(value: object) -> dict[str, dict[str, dict[str, int | float]]]:
    if not isinstance(value, dict) or not value or set(value) - set(PRESSURE_MODES):
        raise InvalidMetric("details.pressure has invalid resources")
    clean: dict[str, dict[str, dict[str, int | float]]] = {}
    for resource, modes in PRESSURE_MODES.items():
        if resource not in value:
            continue
        source = value[resource]
        if not isinstance(source, dict) or set(source) != set(modes):
            raise InvalidMetric(f"details.pressure.{resource} has invalid modes")
        clean[resource] = {}
        for mode in modes:
            item = source[mode]
            if not isinstance(item, dict) or set(item) != {*PRESSURE_AVERAGES, "total_us"}:
                raise InvalidMetric(f"details.pressure.{resource}.{mode} has invalid fields")
            clean[resource][mode] = {
                key: _detail_number(item[key], f"pressure.{resource}.{mode}.{key}", percent=True)
                for key in PRESSURE_AVERAGES
            }
            total = item["total_us"]
            if type(total) is not int or not 0 <= total <= 2**63 - 1:
                raise InvalidMetric(f"details.pressure.{resource}.{mode}.total_us is invalid")
            clean[resource][mode]["total_us"] = total
    return clean


def validate_details(details: object) -> MetricDetails:
    if not isinstance(details, dict) or set(details) - DETAIL_KEYS:
        raise InvalidMetric("details must be an object with supported categories")
    clean: dict[str, object] = {}
    if "filesystems_truncated" in details:
        if type(details["filesystems_truncated"]) is not bool:
            raise InvalidMetric("details.filesystems_truncated must be a boolean")
        clean["filesystems_truncated"] = details["filesystems_truncated"]
    if "clock" in details:
        clean["clock"] = _validate_clock(details["clock"])
    if "containers" in details:
        clean["containers"] = _validate_containers(details["containers"])
    if "pressure" in details:
        clean["pressure"] = _validate_pressure(details["pressure"])
    if "cpu_times" in details:
        item = details["cpu_times"]
        if not isinstance(item, dict) or set(item) != {"iowait_percent", "steal_percent"}:
            raise InvalidMetric("details.cpu_times has invalid fields")
        clean["cpu_times"] = {
            key: _detail_number(item[key], f"cpu_times.{key}", percent=True)
            for key in ("iowait_percent", "steal_percent")
        }
    if "swap" in details:
        item = details["swap"]
        if not isinstance(item, dict) or set(item) != {"total_bytes", "free_bytes", "used_percent"}:
            raise InvalidMetric("details.swap has invalid fields")
        swap: SwapDetails = {
            "total_bytes": _detail_number(item["total_bytes"], "swap.total_bytes", integer=True),
            "free_bytes": _detail_number(item["free_bytes"], "swap.free_bytes", integer=True),
            "used_percent": _detail_number(item["used_percent"], "swap.used_percent", percent=True),
        }
        if swap["free_bytes"] > swap["total_bytes"]:
            raise InvalidMetric("details.swap free_bytes exceeds total_bytes")
        clean["swap"] = swap
    for key, name_key, max_name, numeric_fields in (
        ("filesystems", "mountpoint", 128, {"total_bytes": "int", "available_bytes": "int", "used_percent": "percent",
                                             "inodes_total": "int", "inodes_available": "int", "inodes_used_percent": "percent"}),
        ("interfaces", "name", 64, {"rx_bytes": "int", "tx_bytes": "int", "rx_errors": "int", "tx_errors": "int"}),
        ("disk_io", "device", 64, {"read_bytes": "int", "write_bytes": "int"}),
    ):
        if key not in details:
            continue
        items = details[key]
        if not isinstance(items, list) or len(items) > 16:
            raise InvalidMetric(f"details.{key} must contain at most 16 items")
        clean_entries: list[dict[str, str | int | float]] = []
        seen_names: set[str] = set()
        for item in items:
            extra = {"fstype"} if key == "filesystems" else set()
            if not isinstance(item, dict) or set(item) != {name_key, *numeric_fields, *extra}:
                raise InvalidMetric(f"details.{key} item has invalid fields")
            name = _detail_name(item[name_key], f"{key}.{name_key}", max_name)
            if name in seen_names:
                raise InvalidMetric(f"details.{key} contains duplicate names")
            seen_names.add(name)
            clean_item: dict[str, str | int | float] = {name_key: name}
            if key == "filesystems":
                clean_item["fstype"] = _detail_name(item["fstype"], "filesystems.fstype", 32)
            for field, kind in numeric_fields.items():
                clean_item[field] = _detail_number(item[field], f"{key}.{field}", integer=kind == "int", percent=kind == "percent")
            if key == "filesystems":
                filesystem = cast(FilesystemDetails, clean_item)
                if filesystem["available_bytes"] > filesystem["total_bytes"] or filesystem["inodes_available"] > filesystem["inodes_total"]:
                    raise InvalidMetric("details.filesystems available exceeds total")
            clean_entries.append(clean_item)
        clean[key] = clean_entries
    for key in ("load5", "load15"):
        if key in details:
            clean[key] = _detail_number(details[key], key)
    if "processes" in details:
        item = details["processes"]
        if not isinstance(item, dict) or set(item) != {"running", "blocked"}:
            raise InvalidMetric("details.processes has invalid fields")
        clean["processes"] = {key: _detail_number(item[key], f"processes.{key}", integer=True) for key in ("running", "blocked")}
    if "top_processes" in details:
        items = details["top_processes"]
        if not isinstance(items, list) or len(items) > 10:
            raise InvalidMetric("details.top_processes must contain at most 10 items")
        processes: list[ProcessDetails] = []
        seen_processes: set[int] = set()
        for item in items:
            if not isinstance(item, dict) or set(item) != {"pid", "name", "rss_bytes"}:
                raise InvalidMetric("details.top_processes item has invalid fields")
            pid = item["pid"]
            name = item["name"]
            rss = item["rss_bytes"]
            if (type(pid) is not int or not 1 <= pid <= 2**31 - 1 or pid in seen_processes
                    or not isinstance(name, str) or not PROCESS_NAME.fullmatch(name)
                    or type(rss) is not int or not 0 < rss <= 2**63 - 1):
                raise InvalidMetric("details.top_processes item is invalid")
            seen_processes.add(pid)
            processes.append({"pid": pid, "name": name, "rss_bytes": rss})
        clean["top_processes"] = processes
    if "services" in details:
        item = details["services"]
        if not isinstance(item, dict) or set(item) != {"failed_count", "units"}:
            raise InvalidMetric("details.services has invalid fields")
        failed_count = _detail_number(item["failed_count"], "services.failed_count", integer=True)
        units = item["units"]
        if not isinstance(units, list) or len(units) > 16:
            raise InvalidMetric("details.services.units must contain at most 16 items")
        clean_units = []
        seen = set()
        for unit in units:
            if not isinstance(unit, dict) or set(unit) != {"name", "active", "sub"}:
                raise InvalidMetric("details.services unit has invalid fields")
            name = unit["name"]
            active = unit["active"]
            sub = unit["sub"]
            if (not isinstance(name, str) or not SERVICE_NAME.fullmatch(name) or name in seen or
                    active not in ("active", "inactive", "failed", "activating", "deactivating") or
                    not isinstance(sub, str) or not re.fullmatch(r"[a-z-]{1,32}", sub)):
                raise InvalidMetric("details.services unit is invalid")
            seen.add(name)
            clean_units.append({"name": name, "active": active, "sub": sub})
        clean["services"] = {"failed_count": failed_count, "units": clean_units}
    if "journal_units" in details:
        units = details["journal_units"]
        if (not isinstance(units, list) or not 1 <= len(units) <= 16 or
                any(not isinstance(unit, str) or not UNIT_NAME.fullmatch(unit) for unit in units) or
                len(set(units)) != len(units)):
            raise InvalidMetric("details.journal_units must contain 1–16 unique .service names")
        clean["journal_units"] = list(units)
    if len(json.dumps(clean, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > 12000:
        raise InvalidMetric("details exceeds 12 KiB")
    return cast(MetricDetails, clean)


def validate_metric(payload: object, now: float | None = None) -> Metric:
    if not isinstance(payload, dict):
        raise InvalidMetric("Expected a JSON object")
    if now is None:
        now = time.time()
    allowed = set(METRIC_FIELDS + OPTIONAL_FIELDS + ("collected_at", "details"))
    if set(payload) - allowed:
        raise InvalidMetric("Unknown metric fields")
    if set(METRIC_FIELDS + ("collected_at",)) - set(payload):
        raise InvalidMetric("Missing required metric fields")
    clean: dict[str, object] = {}
    for field in METRIC_FIELDS + OPTIONAL_FIELDS + ("collected_at",):
        if field not in payload:
            continue
        value = payload[field]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise InvalidMetric(f"{field} must be a finite number")
        if field in PERCENT_FIELDS and not 0 <= value <= 100:
            raise InvalidMetric(f"{field} must be between 0 and 100")
        if field in NONNEGATIVE_FIELDS and value < 0:
            raise InvalidMetric(f"{field} must be nonnegative")
        if field not in PERCENT_FIELDS and field != "load1":
            if value > 2**63 - 1 or int(value) != value:
                raise InvalidMetric(f"{field} must be a 64-bit integer")
        clean[field] = float(value) if field in PERCENT_FIELDS or field == "load1" else int(value)
    if "details" in payload:
        clean["details"] = validate_details(payload["details"])
    metric = cast(Metric, clean)
    skew = abs(metric["collected_at"] - now)
    clock = metric.get("details", {}).get("clock")
    unsynchronized = (clock is not None and clock["ntp_synchronized"] is False and
                      abs(clock["system_utc_epoch"] - metric["collected_at"]) <= 10 and
                      skew <= 86400)
    if skew > 300 and not unsynchronized:
        raise InvalidMetric("collected_at differs from hub clock by more than five minutes")
    if skew > 30 and unsynchronized:
        # Graphs use Hub receipt time when the source clock is known to be
        # unreliable. Its own UTC epoch remains visible in diagnostics.
        metric["collected_at"] = int(now)
    return metric


def root_inode_percent(details: Mapping[str, object]) -> float | None:
    """Trust only a root mount with supported, internally consistent counters."""
    filesystems = details.get("filesystems")
    if not isinstance(filesystems, list):
        return None
    root = next((item for item in filesystems if item["mountpoint"] == "/"), None)
    if root is None:
        return None
    total, available = root["inodes_total"], root["inodes_available"]
    if total <= 0 or not 0 <= available <= total:
        return None
    used: float = round(100.0 * (1 - available / total), 2)
    if abs(root["inodes_used_percent"] - used) > 0.05:
        return None
    return used
