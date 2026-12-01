# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Exercise the host/container flock contract on Linux, using real descriptors."""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import uuid
from unittest import mock

from sovagrid_hub.auth import AuthenticationError
from sovagrid_hub.files import FileRegistry, FileRelayError
from sovagrid_hub.http_api import HubApp, make_server
from sovagrid_hub.runtime_admission import RuntimeAdmission, RuntimeAdmissionError
from sovagrid_hub.store import Store
from sovagrid_hub.terminal import TerminalRegistry


class StandaloneAdmissionTests(unittest.TestCase):
    def test_unconfigured_standalone_hub_remains_opt_out(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            admission = RuntimeAdmission.from_environment()
        self.assertFalse(admission.ready())
        with admission.acquire():
            pass
        with mock.patch.dict(os.environ, {"SOVAGRID_RUNTIME_ADMISSION_LOCK": ""}):
            broken = RuntimeAdmission.from_environment()
        self.assertFalse(broken.ready())
        with self.assertRaises(RuntimeAdmissionError):
            broken.acquire()


class RuntimeFixture:
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "activity.lock"
        self.path.write_bytes(b"")
        self.path.chmod(0o444)
        self.admission = RuntimeAdmission(str(self.path))

    def host_lock(self):
        fd = os.open(self.path, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        return fd

    def assert_busy(self, fd):
        with self.assertRaises(BlockingIOError):
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def assert_idle(self, fd):
        # A completed response can reach the client immediately before its
        # handler's finally clause runs; allow that thread to finish normally.
        deadline = time.monotonic() + 2
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fd, fcntl.LOCK_UN)
                return
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    self.fail("Runtime lease was not released")
                time.sleep(0.005)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0,
                     "The production lock contract requires a root-owned Linux fixture")
class RuntimeAdmissionTests(RuntimeFixture, unittest.TestCase):
    def test_each_lease_has_independent_file_description_and_idempotent_close(self):
        host = self.host_lock()
        first, second = self.admission.acquire(), self.admission.acquire()
        self.addCleanup(first.close)
        self.addCleanup(second.close)
        self.assert_busy(host)
        first.close()
        first.close()
        self.assert_busy(host)
        second.close()
        self.assert_idle(host)

    def test_another_process_exclusively_locks_without_waiting_or_losing_health_ack(self):
        program = ("import fcntl,sys; f=open(sys.argv[1]); "
                   "fcntl.flock(f,fcntl.LOCK_EX); print('ready',flush=True); sys.stdin.read()")
        child = subprocess.Popen([sys.executable, "-c", program, str(self.path)],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(child.stdout.readline().strip(), "ready")
            start = time.monotonic()
            with self.assertRaises(RuntimeAdmissionError):
                self.admission.acquire()
            self.assertLess(time.monotonic() - start, 0.5)
            self.assertTrue(self.admission.ready())
        finally:
            child.communicate(timeout=3)
        with self.admission.acquire():
            pass

    def test_wrong_files_fail_closed_without_open_fd_leaks(self):
        other = Path(self.temp.name) / "other"
        before = len(os.listdir("/proc/self/fd"))
        variants = ("missing", "symlink", "fifo", "directory", "writable", "owner", "group", "hardlink")
        for variant in variants:
            with self.subTest(variant=variant):
                if variant == "symlink":
                    other.symlink_to(self.path)
                elif variant == "fifo":
                    os.mkfifo(other, 0o444)
                elif variant == "directory":
                    other.mkdir(mode=0o444)
                elif variant != "missing":
                    other.write_bytes(b"")
                    other.chmod(0o444)
                    if variant == "writable":
                        other.chmod(0o644)
                    elif variant == "owner":
                        os.chown(other, 10001, 0)
                    elif variant == "group":
                        os.chown(other, 0, 10001)
                    elif variant == "hardlink":
                        os.link(other, str(other) + ".link")
                admission = RuntimeAdmission(str(other))
                self.assertFalse(admission.ready())
                with self.assertRaises(RuntimeAdmissionError):
                    admission.acquire()
                if other.is_dir():
                    other.rmdir()
                elif other.exists() or other.is_symlink():
                    other.unlink()
                if variant == "hardlink":
                    Path(str(other) + ".link").unlink()
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)

    def test_validation_failure_after_flock_releases_the_fd(self):
        with mock.patch.object(self.admission, "_validate", side_effect=[None, RuntimeAdmissionError("changed")]):
            with self.assertRaises(RuntimeAdmissionError):
                self.admission.acquire()
        self.assert_idle(self.host_lock())

    def test_replacing_inode_between_open_and_flock_is_rejected(self):
        original_flock = fcntl.flock
        old_inode = Path(str(self.path) + ".old")

        def lock_then_replace(fd, operation):
            original_flock(fd, operation)
            self.path.rename(old_inode)
            self.path.write_bytes(b"")
            self.path.chmod(0o444)

        with mock.patch("sovagrid_hub.runtime_admission.fcntl.flock", side_effect=lock_then_replace):
            with self.assertRaises(RuntimeAdmissionError):
                self.admission.acquire()
        with old_inode.open() as previous:
            original_flock(previous, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.assert_idle(self.host_lock())

    def test_terminal_lease_covers_pending_starting_active_and_all_close_paths(self):
        host = self.host_lock()
        for close in ("close", "exit", "owner", "server", "all"):
            with self.subTest(close=close):
                registry = TerminalRegistry(self.admission)
                self.addCleanup(registry.close_all)
                session, created = registry.create("server", "owner", "key", 80, 24)
                self.assertTrue(created)
                sid = session["id"]
                self.assert_busy(host)
                self.assertEqual(registry.create("server", "owner", "key", 80, 24)[1], False)
                registry.next_agent("server")
                self.assert_busy(host)
                registry.ready("server", sid)
                self.assert_busy(host)
                if close == "close":
                    registry.close("server", sid)
                elif close == "exit":
                    registry.exit("server", sid, 0)
                elif close == "owner":
                    registry.close_owner("owner")
                elif close == "server":
                    registry.close_server("server", "disabled")
                else:
                    registry.close_all()
                self.assert_idle(host)

    def test_file_lease_covers_queue_running_errors_result_and_removal_paths(self):
        host = self.host_lock()
        for close in ("success", "failure", "operation", "owner", "server", "all"):
            with self.subTest(close=close):
                registry = FileRegistry(self.admission)
                self.addCleanup(registry.close_all)
                operation, _ = registry.create("server", "owner", str(uuid.uuid4()), {"action": "roots"})
                oid = operation["id"]
                self.assert_busy(host)
                registry.next_agent("server", lambda _: True)
                self.assert_busy(host)
                with self.assertRaises(FileRelayError):
                    registry.result("server", oid, {"state": "succeeded", "value": "invalid"})
                self.assert_busy(host)
                if close == "success":
                    registry.result("server", oid, {"state": "succeeded", "value": {"roots": []}})
                elif close == "failure":
                    registry.result("server", oid, {"state": "failed", "code": "denied"})
                elif close == "operation":
                    registry.close_operation("server", oid)
                elif close == "owner":
                    registry.close_owner("owner")
                elif close == "server":
                    registry.close_server("server")
                else:
                    registry.close_all()
                self.assert_idle(host)

    def test_admission_failure_cannot_leave_partially_created_relays(self):
        host = self.host_lock()
        fcntl.flock(host, fcntl.LOCK_EX | fcntl.LOCK_NB)
        terminals, files = TerminalRegistry(self.admission), FileRegistry(self.admission)
        with self.assertRaises(RuntimeAdmissionError):
            terminals.create("server", "owner", "key", 80, 24)
        with self.assertRaises(RuntimeAdmissionError):
            files.create("server", "owner", str(uuid.uuid4()), {"action": "roots"})
        self.assertEqual(terminals._sessions, {})
        self.assertEqual(terminals._keys, {})
        self.assertEqual(files._operations, {})
        fcntl.flock(host, fcntl.LOCK_UN)
        session, _ = terminals.create("server", "owner", "key", 80, 24)
        terminals.close("server", session["id"])
        self.assert_idle(host)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0,
                     "The production lock contract requires a root-owned Linux fixture")
class RuntimeAdmissionHTTPTests(RuntimeFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.store = Store(Path(self.temp.name) / "hub.sqlite")
        self.store.initialize("admin", "runtime-admission-test-password")
        self.app = HubApp(self.store, runtime_admission=self.admission)
        self.server = make_server(self.app, 0)
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=0.02), daemon=True)
        self.thread.start()
        self.addCleanup(self.stop_server)
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def stop_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)

    def request(self, method, path, body=None, token="", key=None):
        headers = {"Content-Type": "application/json", "Authorization": "Bearer " + token}
        if key is not None:
            headers["Idempotency-Key"] = key
        request = urllib.request.Request(self.base + path, method=method, headers=headers,
                                         data=json.dumps(body).encode() if body is not None else None)
        try:
            response = urllib.request.urlopen(request, timeout=4)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, json.load(response), response.headers

    def login(self):
        result = self.request("POST", "/api/v1/session", {
            "username": "admin", "password": "runtime-admission-test-password"})
        self.assertEqual(result[0], 200)
        return result[1]["token"]

    def test_valid_login_is_not_activity_and_maintenance_returns_retry_without_revoking_it(self):
        token = self.login()
        host = self.host_lock()
        self.assert_idle(host)
        self.assertTrue(self.store.session_valid(token))
        self.assertEqual(self.request("GET", "/api/v1/servers", token=token)[0], 200)
        self.assert_idle(host)
        fcntl.flock(host, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for method, path in (("GET", "/api/v1/servers"), ("POST", "/api/v1/session"),
                             ("POST", "/api/v1/servers/x/terminal/next"),
                             ("GET", "/api/v1/servers/x/terminal/sessions/x/controls")):
            status, _, headers = self.request(method, path, token=token)
            self.assertEqual(status, 503)
            self.assertEqual(headers["Retry-After"], "5")
        self.assertEqual(self.request("GET", "/healthz")[1], {
            "ok": True, "runtime_admission": "flock-v1"})
        fcntl.flock(host, fcntl.LOCK_UN)
        self.assertEqual(self.request("GET", "/api/v1/servers", token=token)[0], 200)

    def test_entire_concurrent_requests_hold_independent_leases_even_on_failure(self):
        token = self.login()
        host = self.host_lock()
        entered = [threading.Event(), threading.Event()]
        released = [threading.Event(), threading.Event()]
        index_lock = threading.Lock()
        indexes = iter(range(2))
        results = []

        def delayed_servers(**_):
            with index_lock:
                index = next(indexes)
            entered[index].set()
            self.assertTrue(released[index].wait(2))
            if index == 0:
                raise AuthenticationError()
            return []

        with mock.patch.object(self.store, "servers", side_effect=delayed_servers):
            threads = [threading.Thread(target=lambda: results.append(self.request(
                "GET", "/api/v1/servers", token=token)[0])) for _ in range(2)]
            try:
                for thread in threads:
                    thread.start()
                for event in entered:
                    self.assertTrue(event.wait(1))
                self.assert_busy(host)
                released[0].set()
                deadline = time.monotonic() + 1
                while not results and time.monotonic() < deadline:
                    time.sleep(0.005)
                self.assertEqual(results, [401])
                self.assert_busy(host)
            finally:
                for event in released:
                    event.set()
                for thread in threads:
                    thread.join(3)
        self.assertCountEqual(results, [401, 200])
        self.assert_idle(host)

    def test_passive_agent_waits_do_not_starve_exclusive_lock_or_create_work_during_it(self):
        token = self.login()
        created = self.store.create_server("passive-agent-test")
        sid, agent = created["id"], created["agent_token"]
        self.store.set_remote_commands(sid, True)
        results = []
        threads = [threading.Thread(target=lambda kind=kind: results.append(self.request(
            "GET", f"/api/v1/servers/{sid}/{kind}/next", token=agent)[0]))
            for kind in ("terminal", "files")]
        for thread in threads:
            thread.start()
        try:
            deadline = time.monotonic() + 1
            while (sid not in self.app.terminals._next_waiting or sid not in self.app.files._next_waiting):
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.005)
            host = self.host_lock()
            fcntl.flock(host, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(self.request("POST", f"/api/v1/servers/{sid}/terminal/sessions",
                                          {"cols": 80, "rows": 24}, token)[0], 503)
            self.assertEqual(results, [])
            fcntl.flock(host, fcntl.LOCK_UN)
        finally:
            # Wake the real long polls without sleeping for their 15/8s timeouts.
            owner = hashlib.sha256(token.encode()).hexdigest()
            self.app.terminals.create(sid, owner, "key", 80, 24)
            self.app.files.create(sid, owner, str(uuid.uuid4()), {"action": "roots"})
            for thread in threads:
                thread.join(3)
            self.app.terminals.close_all()
            self.app.files.close_all()
        self.assertEqual(len(results), 2)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assert_idle(host)

    def test_service_loop_expires_terminal_and_file_without_any_browser_or_agent_calls(self):
        host = self.host_lock()
        self.app.terminals.IDLE_SECONDS = 0.08
        with mock.patch("sovagrid_hub.files.TTL_SECONDS", 0.08):
            session, _ = self.app.terminals.create("server", "owner", "key", 80, 24)
            operation, _ = self.app.files.create("server", "owner", str(uuid.uuid4()), {"action": "roots"})
            self.app.terminals.next_agent("server")
            self.app.terminals.ready("server", session["id"])
            self.app.files.next_agent("server", lambda _: True)
            self.assert_busy(host)
            self.assert_idle(host)
            self.assertEqual(self.app.terminals._sessions[session["id"]].reason, "browser_idle")
            self.assertNotIn(operation["id"], self.app.files._operations)

    def test_http_request_hands_off_to_retained_relay_leases_without_unlocking_them(self):
        token = self.login()
        created = self.store.create_server("handoff-test")
        sid = created["id"]
        self.store.set_remote_commands(sid, True)
        root = f"/api/v1/servers/{sid}"
        terminal = self.request("POST", root + "/terminal/sessions", {"cols": 80, "rows": 24},
                                token, str(uuid.uuid4()))
        self.assertEqual(terminal[0], 201)
        operation = self.request("POST", root + "/files/operations", {"action": "roots"},
                                 token, str(uuid.uuid4()))
        self.assertEqual(operation[0], 201)
        host = self.host_lock()
        self.assert_busy(host)
        terminal_path = root + "/terminal/sessions/" + terminal[1]["session"]["id"]
        self.assertEqual(self.request("DELETE", terminal_path, token=token)[0], 200)
        self.assert_busy(host)
        file_path = root + "/files/operations/" + operation[1]["operation"]["id"]
        self.assertEqual(self.request("DELETE", file_path, token=token)[0], 200)
        self.assert_idle(host)

    def test_broken_config_is_not_advertised_and_requests_fail_closed(self):
        self.path.chmod(0o644)
        self.assertEqual(self.request("GET", "/healthz")[1], {"ok": True})
        self.assertEqual(self.request("POST", "/api/v1/session", {
            "username": "admin", "password": "runtime-admission-test-password"})[0], 503)


if __name__ == "__main__":
    unittest.main()
