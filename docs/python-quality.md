# Python quality

Hub targets Python 3.10 and later. Strict mypy checks every production module
against Python 3.10, including backup orchestration and the root broker.
Ruff checks production source for invalid syntax, undefined names, unused
bindings, import errors and related correctness issues.

Create a development virtual environment, install the runtime dependencies from
`requirements.txt`, and install the developer tools separately:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements.txt
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m mypy
.venv/bin/python -m ruff check sovagrid_hub
.venv/bin/python -B -m unittest discover -s tests -v
```

The runtime requirements file pins wheels for the container's CPython 3.13 Linux
platforms. On another development platform, install compatible versions of the
same runtime dependencies in the virtual environment before running the tools.

The existing CI test matrix runs the static checks once, in its Python 3.13
job, alongside the full MFA dependencies. Tests continue to exercise each
existing Python version; the checks do not add another matrix or job.

## Contracts

The `*_types.py` modules describe validated wire and SQLite projections for
telemetry, network checks, enrollment, permissions, accounts and MFA,
terminal/file relays, monitoring sources, alert rules, notification queues and
backups. Backup metadata distinguishes snapshot manifests, file fingerprints,
restore plans, durable journals, portable host receipts and release-feed state.
Runtime validators remain responsible for accepting external input before it
is used as a typed record.

HTTP and Store mixins share capability protocols for their existing
composition. At runtime those protocol bases resolve to `object`, preserving
the original method resolution order. A single narrow `safe-super` suppression
documents the HTTP mixin's existing call to the composed standard-library
handler implementation.

The mypy configuration has no production exclusions, module allowlist,
missing-import suppression or blanket `ignore_errors` overrides. Unit tests
remain runtime checks; fixture definitions are not required to have production
type annotations. The Ruff command covers production source and does not hide
existing test style issues with per-file suppressions.
