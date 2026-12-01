# SPDX-License-Identifier: MIT
"""SQL projections delivered by the durable notification queues."""
from typing import TypedDict


class IncidentRecord(TypedDict, total=False):
    id: str
    server_id: str
    server_name: str
    kind: str
    state: str
    event_type: str
    event_at: int
    opened_at: int
    value: float | None
    chat_id: int
    lease_generation: int


class IncidentDelivery(TypedDict, total=False):
    id: int
    server_id: str
    server_name: str
    kind: str
    state: str
    event_type: str
    event_at: int
    opened_at: int
    value: float | None
    chat_id: int
    lease_generation: int


class TelegramNotice(TypedDict, total=False):
    id: int
    source_id: str
    kind: str
    role: str | None
    job_state: str
    exit_code: int | None
    chat_id: int
    lease_generation: int
