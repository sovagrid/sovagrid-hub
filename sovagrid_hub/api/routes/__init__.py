# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Route mixins; each method reports whether it handled the request.

Mixins use the shared transport methods and HubApp state from HubHandler.
They do not open a second server or own a separate authentication boundary.
"""
