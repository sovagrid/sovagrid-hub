# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""SovaGrid Hub command line."""

from __future__ import annotations

import argparse
import getpass
import ipaddress
import json
import logging
import os
import re
import signal
from types import FrameType
from typing import Sequence
import threading
import time
from pathlib import Path

from .http_api import HubApp, make_server
from .managed_monitoring import read_managed_monitoring_status, require_host_monitoring_command
from .mfa import read_key_file
from .monitoring_sources import load_monitoring_catalog
from .store import Store
from .telegram_runtime import TelegramRuntime


def _independent_terminal_writes() -> bool:
    """Only a managed build with the matching guard proof enables terminal writes."""
    digest = os.environ.get("SOVAGRID_BUNDLE_MANIFEST_SHA256", "")
    guard = os.environ.get("SOVAGRID_TERMINAL_GUARD_MANIFEST_SHA256", "")
    return re.fullmatch(r"[0-9a-f]{64}", digest) is not None and guard == digest


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="SovaGrid Hub")
    parser.add_argument("--db", default="/var/lib/sovagrid-hub/hub.sqlite", help="SQLite database path")
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="Create database and admin account")
    init.add_argument("--username", default="admin")
    serve = sub.add_parser("serve", help="Serve HTTP behind a TLS reverse proxy")
    serve.add_argument("--bind", default="127.0.0.1", help="IPv4 listen address (default: 127.0.0.1)")
    serve.add_argument("--trusted-proxy", action="append", default=[], help="IPv4 proxy address allowed to set the client-IP header")
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--telegram-token-file", help="Managed data token path, or legacy external read-only token file")
    serve.add_argument("--mfa-key-file", type=Path, help="Private 32-byte key for existing second factors")
    serve.add_argument("--detailed-monitoring-sources-file", type=Path,
                       help="Private installation-owned catalog for detailed metrics")
    serve.add_argument("--no-telegram-poll", action="store_true")
    serve.add_argument("--cpu-threshold", type=float, default=90)
    serve.add_argument("--memory-threshold", type=float, default=90)
    serve.add_argument("--disk-threshold", type=float, default=90)
    serve.add_argument("--offline-seconds", type=int, default=120)
    serve.add_argument("--retention-days", type=int, default=30)
    bot = sub.add_parser("bot-user", help="Manage private Telegram bot bindings")
    bot.add_argument("action", choices=("add", "remove"))
    bot.add_argument("--user-id", type=int, required=True)
    bot.add_argument("--chat-id", type=int, required=True)
    bot.add_argument("--role", choices=("viewer", "operator", "admin"))
    passwd = sub.add_parser("passwd", help="Change admin password and revoke sessions")
    passwd.add_argument("--username", default="admin")
    sub.add_parser("ssh-grant", help="Issue a short, one-use Hub login grant from a host-authorized one-shot container")
    mfa_reset = sub.add_parser("mfa-reset", help="Reset one account's second factor from a host-authorized one-shot container")
    mfa_reset.add_argument("--username", required=True)
    managed = sub.add_parser("monitoring-managed", help="Configure private Prometheus from a host-authorized container")
    managed_sub = managed.add_subparsers(dest="monitoring_action", required=True)
    managed_sub.add_parser("status")
    managed_configure = managed_sub.add_parser("configure")
    managed_configure.add_argument("--expected-revision", type=int, required=True)
    managed_configure.add_argument("--exporter-token-sha256", required=True)
    managed_disable = managed_sub.add_parser("disable")
    managed_disable.add_argument("--expected-revision", type=int, required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    if args.command == "ssh-grant" and (os.getpid() != 1 or os.getuid() != 10001 or os.geteuid() != 10001):
        parser.error("ssh-grant requires a host-authorized one-shot Hub container running as UID 10001")
    if args.command == "mfa-reset" and (os.getpid() != 1 or os.getuid() != 10001 or os.geteuid() != 10001):
        parser.error("mfa-reset requires a host-authorized one-shot Hub container running as UID 10001")
    if args.command == "monitoring-managed":
        try:
            require_host_monitoring_command()
        except PermissionError as exc:
            parser.error(str(exc))
    if args.command == "serve":
        if any(not 0 < x <= 100 for x in (args.cpu_threshold, args.memory_threshold, args.disk_threshold)):
            parser.error("Thresholds must be >0 and <=100")
        if args.offline_seconds < 10 or not 1 <= args.retention_days <= 3650:
            parser.error("Invalid offline or retention interval")
        if not 1 <= args.port <= 65535:
            parser.error("Port must be between 1 and 65535")
        try:
            ipaddress.IPv4Address(args.bind)
            for proxy in args.trusted_proxy:
                ipaddress.IPv4Address(proxy)
        except ValueError:
            parser.error("--bind and --trusted-proxy must be IPv4 addresses")
    store = Store(args.db)
    if args.command == "init":
        password = getpass.getpass("Admin password (at least 12 characters): ")
        again = getpass.getpass("Repeat admin password: ")
        if password != again:
            parser.error("Passwords do not match")
        store.initialize(args.username, password)
        print("SovaGrid Hub database initialized.")
        return
    if not Path(args.db).exists():
        parser.error("Database does not exist; run init first")
    if args.command == "monitoring-managed" and args.monitoring_action == "status":
        try:
            state = read_managed_monitoring_status(args.db)
        except ValueError as exc:
            parser.error(str(exc))
        print(json.dumps(state, separators=(",", ":")))
        return
    store.migrate()
    if args.command == "ssh-grant":
        print(json.dumps(store.issue_ssh_grant(), separators=(",", ":")))
        return
    if args.command == "mfa-reset":
        if not store.reset_mfa_locally(args.username):
            parser.error("No configured second factor for that account")
        print("Second factor reset; existing sessions revoked.")
        return
    if args.command == "monitoring-managed":
        try:
            digest = args.exporter_token_sha256 if args.monitoring_action == "configure" else None
            state = store.set_managed_monitoring(args.expected_revision, digest)
        except ValueError as exc:
            parser.error(str(exc))
        print(json.dumps(state, separators=(",", ":")))
        return
    if args.command == "bot-user":
        if args.action == "add":
            if args.role is None:
                parser.error("--role is required for add")
            store.add_bot_user(args.user_id, args.chat_id, args.role)
            print("Telegram binding saved.")
        else:
            store.remove_bot_user(args.user_id, args.chat_id)
            print("Telegram binding removed.")
        return
    if args.command == "passwd":
        old = getpass.getpass("Current admin password: ")
        new = getpass.getpass("New admin password (at least 12 characters): ")
        again = getpass.getpass("Repeat new admin password: ")
        if new != again:
            parser.error("Passwords do not match")
        if not store.change_password(args.username, old, new):
            parser.error("Current credentials are invalid")
        print("Password changed; existing sessions revoked.")
        return
    try:
        mfa_key = read_key_file(args.mfa_key_file) if args.mfa_key_file is not None else None
        store = Store(args.db, offline_seconds=args.offline_seconds,
                  thresholds={"high_cpu": args.cpu_threshold, "high_memory": args.memory_threshold,
                              "high_disk": args.disk_threshold}, mfa_key=mfa_key)
    except (OSError, ValueError, ImportError):
        parser.error("MFA key or cryptographic dependency is unavailable")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    catalog = None
    if args.detailed_monitoring_sources_file is not None:
        try:
            catalog = load_monitoring_catalog(args.detailed_monitoring_sources_file, store)
        except (OSError, ValueError, RecursionError):
            logging.warning("Detailed monitoring source catalog is unavailable")
    telegram = TelegramRuntime(store, args.db, args.telegram_token_file,
                               poll=not args.no_telegram_poll)
    app = HubApp(store, telegram, set(args.trusted_proxy),
                 monitoring_catalog=catalog,
                 independent_terminal_writes=_independent_terminal_writes())
    server = make_server(app, args.port, bind=args.bind)
    stop = threading.Event()

    def sweep() -> None:
        last_prune = 0.0
        while not stop.wait(10):
            try:
                app.emit(store.sweep_offline())
                store.prune_journal_outputs()
                if time.monotonic() - last_prune > 86400:
                    store.prune_metrics(args.retention_days)
                    store.prune_incident_outbox()
                    last_prune = time.monotonic()
            except Exception:
                logging.exception("Offline alert sweep failed")

    sweeper = threading.Thread(target=sweep, daemon=True, name="sovagrid-offline-sweep")
    previous_sigterm = None

    def terminate(_signum: int, _frame: FrameType | None) -> None:
        # Docker stops the Hub with SIGTERM. Unwind serve_forever on the main
        # thread so its existing cleanup runs before the container exits.
        raise SystemExit(0)

    try:
        if threading.current_thread() is threading.main_thread():
            previous_sigterm = signal.signal(signal.SIGTERM, terminate)
        sweeper.start()
        telegram.start()
        logging.info("Hub listening on %s:%d", args.bind, server.server_port)
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        if previous_sigterm is not None:
            signal.signal(signal.SIGTERM, previous_sigterm)
        stop.set()
        server.server_close()
        telegram.close()


if __name__ == "__main__":
    main()
