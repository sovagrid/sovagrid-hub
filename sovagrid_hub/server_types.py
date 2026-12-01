# SPDX-License-Identifier: MIT
"""Server dashboard projection with optional historical telemetry."""
from typing import TypedDict
from .agent_types import TerminalAccess
from .telemetry_types import Metric


class ServerSummary(TypedDict):
    id: str
    name: str
    created_at: int
    last_seen: int | None
    online: bool
    access_role: str | None
    maintenance: dict[str, object] | None
    remote_commands_enabled: bool
    terminal_access: TerminalAccess
    latest: Metric | None
