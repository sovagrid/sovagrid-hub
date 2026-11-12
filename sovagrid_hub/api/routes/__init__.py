# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Jigokuraku01
# Additional author attribution terms: see ATTRIBUTION.md.
"""Route mixins; each method reports whether it handled the request.

Mixins use the shared transport methods and HubApp state from HubHandler.
They do not open a second server or own a separate authentication boundary.
"""
