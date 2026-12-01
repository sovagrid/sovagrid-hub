# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""The HTTP capabilities shared by the independently composed route classes."""

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping
    from email.message import Message
    from io import BufferedIOBase
    from socket import socket
    from typing import Protocol
    from urllib.parse import SplitResult

    from .application import HubApp
    from ..auth_types import PublicUser

    class HandlerContext(Protocol):
        app: HubApp
        headers: Message
        path: str
        command: str
        client_address: tuple[str, int]
        request: socket
        connection: socket
        rfile: BufferedIOBase
        wfile: BufferedIOBase
        close_connection: bool
        _identity: PublicUser
        _body_auth: tuple[str, str | None] | None

        def setup(self) -> None: ...

        def send_response(self, code: int, message: str | None = None) -> None: ...

        def send_header(self, keyword: str, value: str) -> None: ...

        def end_headers(self) -> None: ...

        def _send(
            self, status: int, payload: object, *, headers: Mapping[str, str] | None = None
        ) -> None: ...

        def _error(self, status: int, message: str) -> None: ...

        def _body(
            self, max_size: int = ..., *, reject_duplicate_keys: bool = False
        ) -> object | None: ...

        def _source_ip(self) -> str: ...

        def _token(self) -> str: ...

        def _authenticated(self, role: str = "admin") -> bool: ...

        def _admin(self) -> bool: ...

        def _public_web_origin_ok(self) -> bool: ...

        def _terminal_owner(self) -> str: ...

        def _monitoring_source(self, url: SplitResult) -> bool: ...
else:
    # Route composition keeps its original runtime MRO.
    HandlerContext = object
