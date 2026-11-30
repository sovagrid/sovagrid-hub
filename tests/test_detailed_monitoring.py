# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Exercise the detailed metrics HTTP route with two synthetic targets."""

from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import ssl
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen
from uuid import uuid4

from sovagrid_hub.detailed_monitoring import METRIC_NAMES, MAX_RESPONSE, PrometheusSource
from sovagrid_hub.http_api import HubApp, make_server
from sovagrid_hub.store import Store


PASSWORD = "synthetic-monitoring-password"


class FixturePrometheus(BaseHTTPRequestHandler):
    def do_GET(self):
        options = parse_qs(urlsplit(self.path).query)
        self.server.requests.append((urlsplit(self.path).path, options, self.headers.get("Authorization")))
        label = re.search(r'server_id="([^"]+)"', options["query"][0])[1]
        start = int(options["start"][0])
        step = int(options["step"][0])
        values = self.server.readings.get(label)
        rows = [
            {"metric": {"__name__": name, "server_id": label, "job": "fixture-private"},
             "values": [[start, str(values[index])],
                        [start + step, "NaN"], [start + 2 * step, "1.5"]]}
            for index, name in enumerate(METRIC_NAMES)
        ] if values is not None else []
        code, body = self.server.rewrite(rows) if self.server.rewrite else (200, None)
        if body is None:
            body = json.dumps({"status": "success", "data": {"resultType": "matrix", "result": rows}}).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class DetailedMonitoringTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.store = Store(Path(temporary.name) / "hub.sqlite")
        self.store.initialize("owner", PASSWORD)
        self.owner = self.store.login("owner", PASSWORD)[0]
        self.first = self.store.create_server("First fixture")["id"]
        self.second = self.store.create_server("Second fixture")["id"]
        self.viewer_id = self.store.create_user("viewer", PASSWORD, "viewer")["id"]
        self.policy(grants=[self.first], revision=0)
        self.viewer = self.store.login("viewer", PASSWORD)[0]

        upstream = ThreadingHTTPServer(("127.0.0.1", 0), FixturePrometheus)
        upstream.readings = {"asset-one": (20, 30.5, 40), "asset-two": (50, 60, 70)}
        upstream.requests = []
        upstream.rewrite = None
        self.upstream = upstream
        self._serve(upstream)
        self.source = PrometheusSource(f"http://127.0.0.1:{upstream.server_port}",
                                       {self.first: "asset-one", self.second: "asset-two"})
        self.app = HubApp(self.store, detailed_monitoring=self.source)
        hub = make_server(self.app, 0)
        self._serve(hub)
        self.url = f"http://127.0.0.1:{hub.server_port}"

    def _serve(self, server):
        thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=.05), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

    def policy(self, grants, revision):
        self.store.save_server_access_policy(
            "user", (self.viewer_id,), {"revision": revision, "mode": "selected",
                                        "grants": [{"server_id": server_id, "role": "viewer"}
                                                   for server_id in grants]},
            session_token=self.owner)

    def request(self, server_id, query="", *, token=None, detailed=True):
        url = f"{self.url}/api/v1/servers/{server_id}/metrics"
        if detailed:
            url += "/detailed"
        headers = {"Authorization": "Bearer " + token} if token else {}
        request = Request(url + query, headers=headers)
        try:
            response = urlopen(request, timeout=6)
        except HTTPError as error:
            response = error
        with response:
            self.assertEqual(response.headers.get("Cache-Control"), "no-store")
            return response.status, json.load(response)

    def test_exact_projection_and_server_scope(self):
        self.assertEqual(self.request(self.first)[0], 401)
        self.assertEqual(self.request(self.second, token=self.viewer)[0], 403)
        self.assertEqual(self.upstream.requests, [])

        status, body = self.request(self.first, token=self.viewer)
        self.assertEqual(status, 200)
        self.assertEqual(set(body), {"server_id", "period", "start", "end", "earliest_end", "step_seconds", "series"})
        self.assertEqual(body["server_id"], self.first)
        self.assertEqual(body["period"], "1h")
        self.assertEqual(body["end"] - body["start"], 3600)
        self.assertEqual(body["step_seconds"], 15)
        self.assertEqual(body["series"], {
            "cpu_percent": [[body["start"], 20], [body["start"] + 30, 1.5]],
            "memory_percent": [[body["start"], 30.5], [body["start"] + 30, 1.5]],
            "disk_percent": [[body["start"], 40], [body["start"] + 30, 1.5]],
        })
        self.assertNotIn("fixture-private", json.dumps(body))
        path, options, auth = self.upstream.requests[-1]
        self.assertEqual(path, "/api/v1/query_range")
        self.assertIn('server_id="asset-one"', options["query"][0])
        self.assertEqual(options["limit"], ["4"])
        self.assertIsNone(auth)
        for period, duration, step in (("6h", 21600, 60), ("24h", 86400, 300), ("7d", 604800, 1800)):
            status, body = self.request(self.second, "?period=" + period, token=self.owner)
            self.assertEqual(status, 200)
            self.assertEqual(body["end"] - body["start"], duration)
            self.assertEqual(body["step_seconds"], step)
            self.assertEqual(body["series"]["cpu_percent"][0][1], 50)

    @patch("sovagrid_hub.api.routes.monitoring.time", return_value=1_800_000_123)
    def test_historical_window_uses_requested_end_and_preserves_server_scope(self, clock):
        now = clock.return_value
        cutoff = now - 30 * 86400
        requested_end = now - 86400
        query = f"?period=6h&end={requested_end}"
        self.assertEqual(self.request(self.second, query, token=self.viewer)[0], 403)
        self.assertEqual(self.upstream.requests, [])

        status, body = self.request(self.first, query, token=self.viewer)
        self.assertEqual(status, 200)
        self.assertEqual(body["server_id"], self.first)
        self.assertEqual(body["period"], "6h")
        self.assertEqual(body["end"], 1_799_913_720)
        self.assertEqual(body["start"], 1_799_892_120)
        self.assertEqual(body["step_seconds"], 60)
        self.assertEqual(body["earliest_end"], cutoff)
        _, options, _ = self.upstream.requests[-1]
        self.assertEqual(options["start"], [str(body["start"])])
        self.assertEqual(options["end"], [str(body["end"])])
        self.assertEqual(options["step"], ["60"])

        for requested_end in (cutoff, now):
            with self.subTest(requested_end=requested_end):
                status, body = self.request(self.first, f"?end={requested_end}", token=self.viewer)
                self.assertEqual(status, 200)
                self.assertEqual(body["period"], "1h")
                self.assertEqual(body["end"], requested_end - 3)
                self.assertEqual(body["earliest_end"], cutoff)

        status, latest = self.request(self.first, token=self.viewer)
        self.assertEqual(status, 200)
        self.assertEqual(latest, body)

    @patch("sovagrid_hub.api.routes.monitoring.time", return_value=1_800_000_123)
    def test_rejects_invalid_historical_end_without_fetching(self, clock):
        now = clock.return_value
        for query in ("?end", "?end=", "?end=-1", "?end=%EF%BC%91", f"?end=%2B{now}",
                      f"?end=%20{now}", f"?end={now}.0", "?end=99999999999999999",
                      f"?end={now + 1}", f"?end={now - 30 * 86400 - 1}",
                      f"?end={now}&end={now}", f"?start=42&end={now}"):
            with self.subTest(query=query):
                self.assertEqual(self.request(self.first, query, token=self.viewer)[0], 400)
        self.assertEqual(self.upstream.requests, [])

    def test_invalid_period_missing_source_and_unknown_server_do_not_fetch(self):
        for query in ("?period=", "?period=5m", "?period=1h&period=1h", "?start=42", "?period"):
            self.assertEqual(self.request(self.first, query, token=self.owner)[0], 400)
        self.assertEqual(self.request("invalid-id", token=self.owner)[0], 400)
        self.assertEqual(self.request(str(uuid4()), token=self.owner)[0], 404)
        self.app.detailed_monitoring = PrometheusSource(f"http://127.0.0.1:{self.upstream.server_port}", {})
        self.assertEqual(self.request(self.first, token=self.owner)[0], 503)
        self.app.detailed_monitoring = None
        self.assertEqual(self.request(self.first, token=self.owner)[0], 503)
        self.assertEqual(self.request(self.first, token=self.viewer, detailed=False),
                         (200, {"server_id": self.first, "metrics": []}))
        self.assertEqual(self.upstream.requests, [])

    def test_empty_results_return_empty_series(self):
        self.upstream.rewrite = lambda rows: (200, b'{"status":"success","data":{"resultType":"matrix","result":[]}}')
        status, body = self.request(self.first, token=self.viewer)
        self.assertEqual(status, 200)
        self.assertEqual(body["series"], {name: [] for name in METRIC_NAMES.values()})

    @patch("sovagrid_hub.api.routes.monitoring.time", return_value=1_800_000_123)
    def test_rechecks_server_grant_after_response_arrives(self, clock):
        entered = threading.Event()
        resume = threading.Event()

        def wait_for_acl_change(_rows):
            entered.set()
            resume.wait(timeout=3)
            return 200, None

        self.upstream.rewrite = wait_for_acl_change
        with ThreadPoolExecutor(1) as worker:
            pending = worker.submit(self.request, self.first, f"?end={clock.return_value - 3600}", token=self.viewer)
            try:
                self.assertTrue(entered.wait(timeout=2))
                self.policy(grants=[], revision=1)
            finally:
                resume.set()
            self.assertEqual(pending.result()[0], 403)
        self.assertEqual(self.request(self.first, token=self.viewer)[0], 403)
        self.assertEqual(len(self.upstream.requests), 1)

    def test_wrong_or_ambiguous_scope_returns_one_sanitized_error(self):
        def wrong_target(rows):
            rows[0]["metric"]["server_id"] = "asset-two"
            return 200, None

        def duplicate_series(rows):
            rows[1]["metric"] = rows[0]["metric"]
            return 200, None

        def invalid_point(rows):
            rows[0]["values"][0][1] = "101"
            return 200, None

        for malformed in (wrong_target, duplicate_series, invalid_point,
                          lambda rows: (200, b"x" * (MAX_RESPONSE + 1)),
                          lambda rows: (503, b"synthetic backend details"),
                          lambda rows: (302, b"synthetic redirect")):
            self.upstream.rewrite = malformed
            status, body = self.request(self.first, token=self.viewer)
            self.assertEqual(status, 502)
            self.assertEqual(body, {"error": "Metrics source unavailable"})

    def test_limits_concurrent_fetches_and_releases_slots(self):
        entered = threading.Barrier(5)
        resume = threading.Event()

        def wait_for_slot_test(_rows):
            entered.wait(timeout=3)
            resume.wait(timeout=3)
            return 200, None

        self.upstream.rewrite = wait_for_slot_test
        with ThreadPoolExecutor(4) as workers:
            pending = [workers.submit(self.request, self.first, token=self.viewer) for _ in range(4)]
            try:
                entered.wait(timeout=3)
                self.assertEqual(self.request(self.first, token=self.viewer)[0], 429)
            finally:
                resume.set()
            self.assertEqual([future.result()[0] for future in pending], [200] * 4)
        self.assertEqual(len(self.upstream.requests), 4)
        self.upstream.rewrite = None
        self.assertEqual(self.request(self.first, token=self.viewer)[0], 200)

    def test_requires_unique_bindings_and_tls_outside_loopback(self):
        for origin in ("http://localhost:9090", "http://192.0.2.1", "https://example.test/path",
                       "https://user:pass@example.test", "https://example.test?ignored=1"):
            with self.subTest(origin=origin):
                with self.assertRaises(ValueError):
                    PrometheusSource(origin, {})
        with self.assertRaises(ValueError):
            PrometheusSource("http://127.0.0.1:9090", {}, bearer_token="token")
        with self.assertRaises(ValueError):
            PrometheusSource("https://example.test", {self.first: "same", self.second: "same"})
        source = PrometheusSource("https://example.test", {self.first: "valid:target.1"}, bearer_token="token")
        self.assertTrue(source._tls.check_hostname)
        self.assertEqual(source._tls.verify_mode, ssl.CERT_REQUIRED)
