# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Fields consumed when projecting a stored control job."""

from typing import TypedDict


class JobSnapshot(TypedDict, total=False):
    state: str
    exit_code: int | None
    completed_at: int | None
    output: str

    id: str
    server_id: str
    server_name: str
    source: str
    actor_user_id: int
    chat_id: int
    created_at: int
    delivered_at: int | None
    command: str
    timeout_seconds: int
    output_limit_bytes: int
    just_completed: bool
    transient_output: bool
    output_expired: bool
