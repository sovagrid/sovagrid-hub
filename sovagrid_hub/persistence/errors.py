# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Jigokuraku01
# Additional author attribution terms: see ATTRIBUTION.md.
"""Stable exceptions raised by the Hub persistence layer."""

from __future__ import annotations




class IdempotencyConflict(Exception):
    """The same request key was already used for a different command."""


class JournalRateLimited(Exception):
    """A session already requested a journal snapshot recently."""


class AmneziaControlUnavailable(Exception):
    """No recent successful status probe proves local opt-in."""


class ServiceControlUnavailable(Exception):
    """No recent successful unit status proves the local service policy."""


class ContainerControlUnavailable(Exception):
    """No complete current inventory or exact status proves safe control."""


class InvalidMetric(ValueError):
    pass


class MonitoringSettingsConflict(Exception):
    """Another administrator saved monitoring settings first."""


class PressureSettingsConflict(Exception):
    """Another administrator saved optional pressure thresholds first."""


class InodeSettingsConflict(Exception):
    """Another administrator saved the root inode alert rule first."""


class MaintenanceConflict(Exception):
    """A server already has an active window, or the window has ended."""
