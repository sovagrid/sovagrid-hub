# Python typing migration

Hub continues to target Python 3.10 and later. The type checker targets Python
3.10 even when development and the container use a newer interpreter.

Create a development virtual environment, install the runtime dependencies from
`requirements.txt`, and install the developer tools separately:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements.txt
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/ruff check sovagrid_hub
.venv/bin/mypy
.venv/bin/python -B -m unittest discover -s tests -v
```

The runtime requirements file pins wheels for the container's CPython 3.13 Linux
platforms. On another development platform, install compatible versions of the
same runtime dependencies in the virtual environment before running the tools.

## Current checkpoint

This is a partial migration, not a fully green typing gate. Strict mypy checks
**all production modules**; it has no module allowlist, excluded production
directories, missing-import suppression or blanket `ignore_errors` overrides.
Unit tests remain runtime checks; they are not required to have typed fixture
definitions in this checkpoint. The documented Ruff command covers production
source. Existing test style issues are not hidden by per-file suppressions.

The migration introduces explicit wire/SQL projections for telemetry, network
checks, enrollment, permissions, accounts and MFA, terminal/file relays,
monitoring sources, alert rules and notification queues. HTTP and Store mixins
share capability protocols for their existing composition. A single narrow
`safe-super` suppression documents the HTTP mixin's existing runtime MRO;
the composed handler supplies the concrete standard-library implementation.

The checkpoint has **129 remaining strict diagnostics in six files**:

| Module | Diagnostics | Remaining work |
| --- | ---: | --- |
| `backup_broker.py` | 54 | Validated broker requests, host receipts and responses |
| `backup_restore.py` | 29 | Restore journal/plan models and subprocess boundary |
| `backup.py` | 23 | Manifest, fingerprint and restore-plan models |
| `backup_client.py` | 18 | Bounded stream and broker-response contracts |
| `api/routes/host_backups.py` | 4 | Host backup request/result narrowing |
| `api/routes/backups.py` | 1 | Restore request narrowing |

Checkpoint validation on macOS with CPython 3.13: all 432 Hub tests passed;
production Ruff checks and Python 3.10 grammar parsing of all 94 production
modules passed. This is not a Linux runtime verification. Of 844 function
definitions (including protocols and overloads), 834 have complete annotations;
the remaining definitions belong to the backup migration above.

Run the full checker to refresh these numbers; importing one file can also
surface diagnostics in its dependencies. Do not mark the remaining modules as
ignored to make the gate green. Complete the backup contracts and their API
adapters before enabling mypy as a required CI check.
