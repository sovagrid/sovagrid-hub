# Persistence domains

`../store.py` remains the public entry point. `Store` creates the shared locks and
transient snapshots, owns the SQLite connection/rollback boundary, and initializes
and migrates the schema. It explicitly composes the following domain mixins; they
do not construct independent stores or open independent nested transactions.

| Module | Responsibility and shared collaborators |
| --- | --- |
| `metrics.py` | Pure validation of incoming telemetry; no database access. |
| `commands.py` | Command protocol validation and the jobs-table migration used by the core. |
| `settings.py` | Monitoring thresholds and container/filesystem alert rules; retires incidents through the incident mixin. |
| `servers.py` | Server registration, Agent credentials, command opt-in and inventory projections; uses the existing account/ACL helpers. |
| `telemetry.py` | Metric ingestion and history; owns the ingest transaction and updates transient snapshots after commit. |
| `metric_incidents.py` | Metric-driven alert rules; uses the ingest connection and existing incident transitions. |
| `check_incidents.py` | Reachability and TLS alert rules; uses the check result transaction and returns ordered incident transitions. |
| `incidents.py` | Incident state, notification eligibility, maintenance-aware outbox leases and retries. |
| `maintenance.py` | Server maintenance windows; quiets/releases notifications through the incident helpers. |
| `jobs.py` | Command queue, leases and transient journal output; uses server authorization and Agent maintenance checks. |
| `control_evidence.py` | Reads exact broker-status evidence for service, Docker and Amnezia control using the job operation's SQLite connection. |
| `telegram.py` | Bot bindings, pairing, token metadata and update cursors; uses account checks and the existing Telegram notice outbox. |
| `audit.py` | Bounded audit records for administrative operations; uses account/server authorization. |
| `constants.py`, `errors.py` | Shared bounds and stable exception types without store imports. |

Each operation retains its own `BEGIN IMMEDIATE` and authorization checks. Shared
helpers accept the caller's `db` connection so a domain transition stays inside
the original transaction. Domain modules never import the assembled `Store`,
which keeps the dependency direction explicit and avoids import cycles.

`../checks.py` owns network-check configuration, lease, and history transactions.
`../check_protocol.py` validates check inputs and builds the Agent lease response
used for both size limits and issuance.

Existing imports of `Store`, validators, constants and persistence exceptions from
`sovagrid_hub.store` remain available through explicit re-exports. When patching a
dependency in a test, patch the domain that now owns the operation; for example,
monitoring setting timestamps belong to `persistence.settings.time.time`.
