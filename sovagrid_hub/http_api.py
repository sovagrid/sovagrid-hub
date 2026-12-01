# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Public entry points for the Hub HTTP application and server.

Implementation lives in api/: application state, transport and domain routes.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .api.application import HubApp
from .api.handler import HubHandler

__all__ = ["HubApp", "HubHandler", "HubHTTPServer", "make_server"]


class HubHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler], app: HubApp) -> None:
        self.app = app
        super().__init__(address, handler)

    def service_actions(self) -> None:
        # serve_forever invokes this even when no peer makes another request.
        self.app.sweep_relays()

    def server_close(self) -> None:
        super().server_close()
        self.app.terminals.close_all()
        self.app.files.close_all()



def make_server(app: HubApp, port: int = 8765, bind: str = "127.0.0.1") -> HubHTTPServer:
    handler = type("BoundHubHandler", (HubHandler,), {"app": app})
    return HubHTTPServer((bind, port), handler, app)
