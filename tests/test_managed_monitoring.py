# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Exercise a genuine local scrape and the host-only management boundary."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from sovagrid_hub.__main__ import main
from sovagrid_hub.api.routes.managed_monitoring import ManagedMonitoringRoutes
from sovagrid_hub.http_api import HubApp, make_server
from sovagrid_hub.managed_monitoring import EXPORT_PATH, MANAGED_SOURCE_ID
from sovagrid_hub.store import Store


PASSWORD = "fixture-admin-password"
TOKEN = "s" * 43
DIGEST = hashlib.sha256(TOKEN.encode()).hexdigest()


class ManagedMonitoringTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "hub.sqlite"
        self.store = Store(self.path)
        self.store.initialize("owner", PASSWORD)

    def run_cli(self, *args):
        stdout = io.StringIO()
        with (mock.patch("sovagrid_hub.managed_monitoring.os.getpid", return_value=1),
              mock.patch("sovagrid_hub.managed_monitoring.os.getuid", return_value=10001),
              mock.patch("sovagrid_hub.managed_monitoring.os.geteuid", return_value=10001),
              redirect_stdout(stdout)):
            main(["--db", str(self.path), "monitoring-managed", *args])
        return json.loads(stdout.getvalue())

    def start_hub(self):
        hub = make_server(HubApp(self.store), 0)
        thread = threading.Thread(target=lambda: hub.serve_forever(poll_interval=.05), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(hub.server_close)
        self.addCleanup(hub.shutdown)
        return f"http://127.0.0.1:{hub.server_port}"

    def fetch(self, base, path, bearer=None):
        headers = {"Authorization": "Bearer " + bearer} if bearer is not None else {}
        request = Request(base + path, headers=headers)
        try:
            response = urlopen(request, timeout=3)
        except HTTPError as error:
            response = error
        with response:
            self.assertEqual(response.getheader("Cache-Control"), "no-store")
            return response.status, response.getheader("Content-Type"), response.read()

    def configure(self, revision=0):
        return self.run_cli("configure", "--expected-revision", str(revision), "--exporter-token-sha256", DIGEST)

    def test_setup_cli_checks_process_identity_and_revision_without_disclosing_hash(self):
        with self.assertRaises(PermissionError):
            self.store.set_managed_monitoring(0, DIGEST)
        with (mock.patch("sovagrid_hub.managed_monitoring.os.getpid", return_value=2),
              redirect_stderr(io.StringIO()), self.assertRaises(SystemExit)):
            main(["--db", str(self.path), "monitoring-managed", "status"])
        with mock.patch("sovagrid_hub.store.Store.migrate", side_effect=AssertionError("read-only status")):
            self.assertEqual(self.run_cli("status"), {"enabled": False, "revision": 0})
        self.assertEqual(self.configure(), {"enabled": True, "revision": 1})
        self.assertEqual(self.configure(1), {"enabled": True, "revision": 1})
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.configure()
        self.assertEqual(self.run_cli("disable", "--expected-revision", "1"), {"enabled": False, "revision": 2})
        self.assertEqual(self.run_cli("disable", "--expected-revision", "2"), {"enabled": False, "revision": 2})
        self.assertNotIn(DIGEST, json.dumps(self.store.audit_events()))

    def test_scrape_requires_separate_bearer_and_exports_fresh_samples_only(self):
        base = self.start_hub()
        token, _ = self.store.login("owner", PASSWORD)
        self.assertEqual(self.fetch(base, EXPORT_PATH)[0], 404)
        self.configure()
        self.assertEqual(self.fetch(base, EXPORT_PATH)[0], 401)
        self.assertEqual(self.fetch(base, EXPORT_PATH, token)[0], 401)
        self.assertEqual(self.fetch(base, EXPORT_PATH + "?unexpected=1", TOKEN)[0], 404)

        fresh = self.store.create_server("current.example.test")
        stale = self.store.create_server("historical.example.test")
        now = int(time.time())
        for server, age in ((fresh, 1), (stale, 120)):
            self.store.ingest(server["id"], {"collected_at": now - age,
                "cpu_percent": 21, "memory_percent": 30.5, "disk_percent": 47,
                "network_rx_bytes": 55, "network_tx_bytes": 65, "load1": 1, "uptime_seconds": 1234},
                now=now - age, agent_token=server["agent_token"])

        status, mime, body = self.fetch(base, EXPORT_PATH, TOKEN)
        self.assertEqual(status, 200)
        self.assertIn("text/plain", mime)
        text = body.decode()
        for metric, value in (("cpu_percent", 21), ("memory_percent", 30.5), ("disk_percent", 47)):
            self.assertIn(f'sovagrid_{metric}{{server_id="{fresh["id"]}"}} {value}\n', text)
        for private in (stale["id"], "example.test", TOKEN, token, "network_rx", "uptime"):
            self.assertNotIn(private, text)

        sources = "/api/v1/monitoring/detailed/sources"
        self.assertEqual(json.loads(self.fetch(base, sources, token)[2])["sources"],
                         [{"id": MANAGED_SOURCE_ID, "mode": "managed", "name": "SovaGrid Prometheus"}])
        self.run_cli("disable", "--expected-revision", "1")
        self.assertEqual(self.fetch(base, EXPORT_PATH, TOKEN)[0], 404)
        self.assertEqual(json.loads(self.fetch(base, sources, token)[2])["sources"], [])

    def test_forwarding_headers_do_not_make_a_remote_peer_local(self):
        handler = SimpleNamespace(client_address=("192.0.2.7", 44444),
                                  headers={"X-SovaGrid-Client-IP": "127.0.0.1",
                                           "Authorization": "Bearer " + TOKEN},
                                  _error=mock.Mock())
        self.assertTrue(ManagedMonitoringRoutes._get_managed_scrape(handler, urlsplit(EXPORT_PATH)))
        handler._error.assert_called_once_with(404, "Not found")
