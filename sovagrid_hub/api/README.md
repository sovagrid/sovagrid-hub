# HTTP API layout

`../http_api.py` keeps the public `HubApp`, `HubHandler`, `HubHTTPServer` and
`make_server` entry points. The implementation is divided by responsibility:

| Location | Responsibility |
| --- | --- |
| `application.py` | Shared runtime state, session coordination, download grants and panel location cache. |
| `transport.py` | Bounded JSON reads, response headers, authentication, request logging and exception mapping. |
| `handler.py` | Ordered route dispatch and common role gates. |
| `constants.py` | Request bounds and shared deployment identifiers. |
| `routes/sessions.py` | Password and SSH login, own session and password, logout and MFA. |
| `routes/accounts.py`, `telegram.py` | Account administration, access policies and bot settings. |
| `routes/agents.py`, `servers.py` | Enrollment, Agent maintenance, telemetry reports and server administration. |
| `routes/monitoring.py`, `activity.py` | Checks, alert settings, incidents, job history and audit reads. |
| `routes/relays.py` | Terminal and file relays, including their Agent endpoints. |
| `routes/backups.py`, `host_backups.py` | Hub backups and host backup operations/downloads. |
| `routes/updates.py`, `web_settings.py` | Existing release controls and web deployment settings. |
| `routes/vpn.py`, `controls.py`, `diagnostics.py` | VPN, service/container actions and bounded diagnostic requests. |

Route classes are explicit mixins composed by `HubHandler`. They share the same
transport and `HubApp`; no route creates a separate application or authorization
boundary. A grouped route method returns `True` after handling a matching request
and `False` when dispatch should continue. The dispatcher preserves the order of
Agent-specific routes and common viewer/admin gates, including authentication
before long polls and revalidation after a request body or broker operation.

Tests patch dependencies where they are used: HTTP logging and read timeouts
belong to `api.transport`. Persistence and broker contracts remain independent
of HTTP route organization.
