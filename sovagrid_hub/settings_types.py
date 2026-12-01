# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Normalized, persisted monitoring settings."""

from typing import TypedDict


class MonitoringSettings(TypedDict):
    high_cpu: float
    high_memory: float
    high_disk: float
    offline_seconds: int
    trigger_minutes: int
    revision: int
