# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Configure trusted source bindings through a disposable Hub installation."""

from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from sovagrid_hub.http_api import HubApp, make_server
from sovagrid_hub.monitoring_sources import MonitoringCatalog, load_monitoring_catalog
from sovagrid_hub.store import Store

from test_detailed_monitoring import FixturePrometheus, PASSWORD


class MonitoringSourceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.path = self.root / "hub.sqlite"
        self.store = Store(self.path)
        self.store.initialize("owner", PASSWORD)
        self.owner = self.store.login("owner", PASSWORD)[0]
        self.first = self.store.create_server("First")["id"]
        self.second = self.store.create_server("Second")["id"]
        self.managed = self.upstream({self.first: (71, 83, 34), self.second: (10, 20, 30)})
        self.external = self.upstream({"asset-one": (12, 13, 14), "asset-two": (34, 45, 56)})
        self.config = {"format": 1, "sources": [
            {"id": "managed", "mode": "managed", "name": "Managed monitoring", "origin": self.origin(self.managed)},
            {"id": "existing", "mode": "existing", "name": "Existing monitoring", "origin": self.origin(self.external)},
        ]}
        self.app = self.start_hub(self.store, self.config)
        self.viewer = self.create_session("reader", "viewer")

    def start_hub(self, store, config):
        app = HubApp(store, monitoring_catalog=MonitoringCatalog(store, config))
        self.hub = make_server(app, 0)
        self.serve(self.hub)
        return app

    @staticmethod
    def origin(server):
        return f"http://127.0.0.1:{server.server_port}"

    def create_session(self, username, role):
        self.store.create_user(username, PASSWORD, role, session_token=self.owner)
        return self.store.login(username, PASSWORD)[0]

    def upstream(self, labels):
        source = ThreadingHTTPServer(("127.0.0.1", 0), FixturePrometheus)
        source.readings = labels
        source.requests = []
        source.rewrite = None
        self.serve(source)
        return source

    def serve(self, server):
        thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=.05), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

    def request(self, method, path, payload=None, token=None):
        headers = {"Authorization": "Bearer " + (self.owner if token is None else token)}
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode()
        request = Request(self.origin(self.hub) + path, data=body, method=method, headers=headers)
        try:
            response = urlopen(request, timeout=5)
        except HTTPError as error:
            response = error
        with response:
            self.assertEqual(response.headers.get("Cache-Control"), "no-store")
            return response.status, json.load(response)

    def settings(self, server_id=None):
        return f"/api/v1/servers/{server_id or self.first}/metrics/detailed/source"

    def bind(self, revision, source_id, target, server_id=None, token=None):
        return self.request("PUT", self.settings(server_id),
                            {"revision": revision, "source_id": source_id, "target": target}, token=token)

    def test_persists_both_public_source_modes_and_uses_exact_target(self):
        status, result = self.request("GET", "/api/v1/monitoring/detailed/sources")
        self.assertEqual(status, 200)
        self.assertEqual(result, {"sources": [
            {"id": "managed", "mode": "managed", "name": "Managed monitoring"},
            {"id": "existing", "mode": "existing", "name": "Existing monitoring"}]})
        self.assertEqual(self.request("GET", self.settings()), (200, {
            "server_id": self.first, "revision": 0, "source_id": None, "target": None, "state": "unbound"}))
        settings = {"source_id": "managed", "target": None}
        status, sample = self.request("POST", self.settings() + "/validate", settings)
        self.assertEqual(status, 200)
        self.assertEqual(sample, {"source_id": "managed", "target": self.first,
                                  "available_metrics": ["cpu_percent", "memory_percent", "disk_percent"]})
        self.assertEqual(self.request("GET", self.settings())[1]["revision"], 0)
        self.assertEqual(self.bind(0, "managed", None), (200, {
            "server_id": self.first, "revision": 1, "source_id": "managed",
            "target": self.first, "state": "bound"}))
        self.assertEqual(self.bind(0, "existing", "asset-two", self.second)[0], 200)
        self.start_hub(Store(self.path), self.config)
        self.assertEqual(self.request("GET", self.settings())[1]["state"], "bound")
        for server, expected in ((self.first, 71), (self.second, 34)):
            path = f"/api/v1/servers/{server}/metrics/detailed"
            status, reply = self.request("GET", path, token=self.viewer)
            self.assertEqual(status, 200)
            self.assertEqual(reply["series"]["cpu_percent"][0][1], expected)

    def test_validation_denies_unknown_targets_arbitrary_origins_and_other_roles(self):
        path = self.settings() + "/validate"
        settings = {"source_id": "existing", "target": "asset-one"}
        self.assertEqual(self.request("GET", "/api/v1/monitoring/detailed/sources", token=self.viewer)[0], 403)
        self.assertEqual(self.request("POST", path, settings, token=self.viewer)[0], 403)
        admin = self.store.create_user("scoped-admin", PASSWORD, "admin", session_token=self.owner)
        self.store.save_server_access_policy("user", (admin["id"],),
            {"revision": 0, "mode": "selected", "grants": [{"server_id": self.first, "role": "admin"}]},
            session_token=self.owner)
        scoped, _ = self.store.login("scoped-admin", PASSWORD)
        self.assertEqual(self.request("GET", self.settings(), token=scoped)[0], 403)
        self.assertEqual(self.bind(0, "existing", "asset-one", token=scoped)[0], 403)
        self.assertEqual(self.request("POST", path, settings | {"origin": "unused"})[0], 400)
        self.assertEqual(self.request("POST", path, settings | {"source_id": "not-installed"})[0], 503)
        self.assertEqual(self.request("POST", path, settings | {"source_id": "managed"})[0], 400)
        self.assertEqual(self.request("POST", path, settings | {"target": "asset-absent"})[0], 422)
        self.assertEqual(self.bind(0, "existing", "asset-absent")[0], 422)
        self.assertEqual(len(self.external.requests), 2)
        self.assertEqual(self.managed.requests, [])

    def test_source_changes_and_stale_revisions_require_explicit_revalidation(self):
        self.assertEqual(self.bind(0, "existing", "asset-one")[0], 200)
        self.assertEqual(self.bind(0, "existing", "asset-one", self.second)[0], 409)
        self.assertEqual(self.bind(0, None, None)[0], 409)
        new_external = self.upstream({"asset-one": (90, 91, 92)})
        config = {"format": 1, "sources": [self.config["sources"][1] | {"origin": self.origin(new_external)}]}
        self.start_hub(Store(self.path), config)
        self.assertEqual(self.request("GET", self.settings())[1]["state"], "unavailable")
        self.assertEqual(self.request("GET", self.settings().removesuffix("/source"))[0], 503)
        self.assertEqual(new_external.requests, [])
        self.assertEqual(self.bind(1, "existing", "asset-one")[1]["revision"], 2)

        self.start_hub(Store(self.path), {"format": 1, "sources": []})
        self.assertEqual(self.bind(2, None, None), (200, {
            "server_id": self.first, "revision": 3, "source_id": None, "target": None, "state": "unbound"}))

    def test_binding_changes_while_query_is_running_discard_old_data(self):
        self.assertEqual(self.bind(0, "existing", "asset-one")[0], 200)
        entered = threading.Event()
        resume = threading.Event()

        def wait_for_rebind(_rows):
            entered.set()
            resume.wait(timeout=3)
            return 200, None

        self.external.rewrite = wait_for_rebind
        with ThreadPoolExecutor(1) as worker:
            pending = worker.submit(self.request, "GET", self.settings().removesuffix("/source"))
            try:
                self.assertTrue(entered.wait(timeout=2))
                self.assertEqual(self.bind(1, "managed", None)[0], 200)
            finally:
                resume.set()
            self.assertEqual(pending.result()[0], 503)

    def test_catalog_is_root_owned_private_and_has_unique_origins(self):
        path = self.root / "catalog.json"
        path.write_text(json.dumps(self.config), encoding="utf-8")
        path.chmod(0o640)
        ordinary_stat = path.stat()
        with mock.patch("sovagrid_hub.monitoring_sources.os.fstat",
                        return_value=mock.Mock(st_mode=ordinary_stat.st_mode, st_nlink=1, st_uid=0)):
            self.assertEqual(len(load_monitoring_catalog(path, self.store).public_sources()), 2)
        with mock.patch("sovagrid_hub.monitoring_sources.os.fstat",
                        return_value=mock.Mock(st_mode=ordinary_stat.st_mode, st_nlink=1, st_uid=10001)):
            with self.assertRaises(ValueError):
                load_monitoring_catalog(path, self.store)
        link = self.root / "link.json"
        link.symlink_to(path)
        with self.assertRaises(OSError):
            load_monitoring_catalog(link, self.store)
        managed, existing = self.config["sources"]
        with self.assertRaises(ValueError):
            MonitoringCatalog(self.store, {"format": 1, "sources": [managed, existing | {"origin": managed["origin"]}]})
