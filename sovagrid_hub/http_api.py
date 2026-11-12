# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Jigokuraku01
# Additional author attribution terms: see ATTRIBUTION.md.
"""Public entry points for the Hub HTTP application and server.

Implementation lives in api/: application state, transport and domain routes.
"""

from __future__ import annotations

from http.server import ThreadingHTTPServer

from .api.application import HubApp
from .api.handler import HubHandler

__all__ = ["HubApp", "HubHandler", "HubHTTPServer", "make_server"]


class HubHTTPServer(ThreadingHTTPServer):
    daemon_threads = True



def make_server(app: HubApp, port: int = 8765, bind: str = "127.0.0.1") -> HubHTTPServer:
    handler = type("BoundHubHandler", (HubHandler,), {"app": app})
    return HubHTTPServer((bind, port), handler)
