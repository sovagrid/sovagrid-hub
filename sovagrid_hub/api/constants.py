# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Shared bounds and public deployment identifiers for the HTTP API."""

import re

MAX_BODY = 16384
READ_TIMEOUT_SECONDS = 10
DEFAULT_PANEL_PATH = "/sovagrid/monitoring/"
BUNDLE_MANIFEST_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
