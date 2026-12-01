# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Normalized local/public routing requests and their CAS journal."""

from typing import Literal, TypedDict


class LocalWebConfig(TypedDict):
    panel_path: str
    root_behavior: Literal["untouched", "panel", "redirect", "not_found"]


class PublicWebConfig(LocalWebConfig):
    mode: Literal["ip", "dns"]
    address: str
    acme_environment: Literal["production", "staging"]


WebConfig = LocalWebConfig | PublicWebConfig


class WebRequest(TypedDict, total=False):
    config: WebConfig
    expected_state_sha256: str | None
    source_manifest_sha256: str
    request_id: str


class JournalFields(TypedDict):
    format: int
    request_id: str
    request_sha256: str
    phase: str
    result: dict[str, object] | str | None


class WebJournal(JournalFields, total=False):
    action: str
