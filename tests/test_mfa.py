# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Exercise real login routes and one-use factor state in a disposable Hub."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import importlib.util
import json
from pathlib import Path
import secrets
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from sovagrid_hub.backup import BackupError, HubBackups, Layout
from sovagrid_hub.http_api import HubApp, make_server
from sovagrid_hub.mfa import EPHEMERAL_TABLES, MfaError, read_key_file
from sovagrid_hub.store import Store

HAS_CRYPTO = bool(importlib.util.find_spec("cryptography") and importlib.util.find_spec("pyotp"))
PASSWORD = "a-long-second-factor-test-password"
SESSION = "/api/v1/session"
MFA = SESSION + "/mfa"


@unittest.skipUnless(HAS_CRYPTO, "MFA crypto dependencies are not installed")
class MfaTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / "hub.sqlite"
        self.key = secrets.token_bytes(32)
        self.store = Store(self.path, mfa_key=self.key, mfa_enrollment=True)
        self.store.initialize("owner", PASSWORD)

    def login(self, now=None, username="owner", password=PASSWORD):
        return self.store.login(username, password, now=now)

    @staticmethod
    def totp(secret, now):
        import pyotp

        return pyotp.TOTP(secret).at(now)

    def start_setup(self, now, token, current=None):
        state, setup = self.store.begin_mfa_setup(token, PASSWORD, current, "192.0.2.1", now=now)
        self.assertEqual(state, "ok")
        return setup

    def configure(self, now, username="owner"):
        token, _ = self.login(now, username)
        setup = self.start_setup(now, token)
        state, result = self.store.confirm_mfa_setup(
            token, setup["id"], self.totp(setup["secret"], now), "192.0.2.1", now=now)
        self.assertEqual(state, "ok")
        self.assertTrue(result["sessions_revoked"])
        self.assertIsNone(self.store.session_info(token, now=now))
        return setup["secret"], result["recovery_codes"]

    def issue_ssh_grant(self, now):
        with (mock.patch("sovagrid_hub.auth.os.getpid", return_value=1),
              mock.patch("sovagrid_hub.auth.os.getuid", return_value=10001),
              mock.patch("sovagrid_hub.auth.os.geteuid", return_value=10001)):
            return self.store.issue_ssh_grant(now)["grant"]

    def run_http(self, store=None):
        server = make_server(HubApp(store or self.store), 0)
        thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=.05), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}"

    def request(self, origin, method, path, data=None, token=None):
        headers = {"Authorization": "Bearer " + token} if token else {}
        body = None
        if data is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(data).encode()
        request = Request(origin + path, data=body, headers=headers, method=method)
        try:
            response = urlopen(request, timeout=3)
        except HTTPError as error:
            response = error
        with response:
            self.assertEqual(response.headers.get("Cache-Control"), "no-store")
            return response.status, json.load(response)

    def test_viewer_setup_and_password_login_use_the_same_session_contract(self):
        origin = self.run_http()
        self.store.create_user("observer", PASSWORD, "viewer")
        unprotected = {"username": "observer", "password": PASSWORD}
        status, first_session = self.request(origin, "POST", SESSION, unprotected)
        self.assertEqual(status, 200)
        token = first_session["token"]
        status, settings = self.request(origin, "GET", MFA, token=token)
        self.assertEqual(status, 200)
        self.assertEqual(settings, {"enabled": False, "recovery_codes_remaining": 0, "setup_available": True})
        status, body = self.request(origin, "POST", MFA + "/setup", {"password": PASSWORD}, token)
        self.assertEqual(status, 200)
        setup = body["setup"]
        self.assertIn("otpauth://totp/", setup["provisioning_uri"])
        code = self.totp(setup["secret"], int(time.time()))
        status, body = self.request(origin, "POST", MFA + "/confirm", {"id": setup["id"], "code": code}, token)
        self.assertEqual(status, 200)
        self.assertEqual(set(body), {"recovery_codes", "sessions_revoked"})
        codes = body["recovery_codes"]
        self.assertEqual(len(set(codes)), 10)
        self.assertEqual(self.request(origin, "GET", SESSION, token=token)[0], 401)

        status, body = self.request(origin, "POST", SESSION, unprotected)
        self.assertEqual(status, 202)
        self.assertEqual(set(body), {"challenge"})
        challenge = body["challenge"]
        self.assertEqual(challenge["methods"], ["totp", "recovery_code"])
        self.assertEqual(self.request(origin, "GET", SESSION, token=challenge["id"])[0], 401)
        payload = {"id": challenge["id"], "method": "totp", "code": code}
        self.assertEqual(self.request(origin, "POST", SESSION + "/challenge", payload)[0], 401)
        payload.update(method="recovery_code", code=codes[0])
        status, session = self.request(origin, "POST", SESSION + "/challenge", payload)
        self.assertEqual(status, 200)
        self.assertEqual(set(session), set(first_session))
        self.assertEqual(session["user"]["role"], "viewer")
        self.assertEqual(self.request(origin, "GET", MFA, token=session["token"])[1]["recovery_codes_remaining"], 9)
        self.assertEqual(self.request(origin, "POST", SESSION + "/challenge", payload)[0], 401)

    def test_default_hub_can_read_settings_and_cannot_start_enrollment(self):
        unconfigured = Store(self.path)
        origin = self.run_http(unconfigured)
        credentials = {"username": "owner", "password": PASSWORD}
        status, body = self.request(origin, "POST", SESSION, credentials)
        self.assertEqual(status, 200)
        token = body["token"]
        self.assertEqual(self.request(origin, "GET", MFA, token=token),
                         (200, {"enabled": False, "recovery_codes_remaining": 0, "setup_available": False}))
        self.assertEqual(self.request(origin, "POST", MFA + "/setup", {"password": PASSWORD}, token)[0], 503)

    def test_ssh_grant_is_consumed_and_session_has_original_lifetime(self):
        now = 1_799_000_000
        secret, _ = self.configure(now)
        origin = self.run_http()
        now += 90
        with mock.patch("sovagrid_hub.mfa.time.time", return_value=now):
            grant = self.issue_ssh_grant(now)
            status, body = self.request(origin, "POST", SESSION + "/ssh-grant", {"grant": grant})
            self.assertEqual(status, 202)
            self.assertEqual(set(body), {"challenge"})
            self.assertEqual(self.request(origin, "POST", SESSION + "/ssh-grant", {"grant": grant})[0], 401)
            data = {"id": body["challenge"]["id"], "method": "totp", "code": self.totp(secret, now)}
            status, session = self.request(origin, "POST", SESSION + "/challenge", data)
            self.assertEqual(status, 200)
            self.assertEqual(session["expires_at"], now + 3600)
            self.assertEqual(session["user"]["role"], "admin")

    def test_pending_ssh_challenge_is_invalid_after_access_restriction_and_restore(self):
        now = 1_798_000_000
        secret, _ = self.configure(now)
        now += 90
        grant = self.issue_ssh_grant(now)
        challenge = self.store.redeem_ssh_grant(grant, now)
        self.store.create_user("second-admin", PASSWORD, "admin")
        owner = next(row for row in self.store.users() if row["username"] == "owner")
        key = (owner["id"],)
        self.store.save_server_access_policy("user", key, {"revision": 0, "mode": "selected", "grants": []},
                                             session_token=None)
        self.store.save_server_access_policy("user", key, {"revision": 1, "mode": "all", "grants": []},
                                             session_token=None)
        self.assertEqual(self.store.complete_mfa_challenge(
            challenge["id"], "totp", self.totp(secret, now), "192.0.2.1", now), ("invalid", None))

    def test_two_parallel_challenges_accept_one_copy_of_a_timecode(self):
        now = 1_799_000_000
        secret, _ = self.configure(now)
        now += 90
        challenges = [self.login(now)["id"] for _ in range(2)]
        barrier = threading.Barrier(2)

        def complete(identity):
            worker = Store(self.path, mfa_key=self.key)
            barrier.wait(2)
            return worker.complete_mfa_challenge(identity, "totp", self.totp(secret, now),
                                                 "192.0.2.2", now)[0]

        with ThreadPoolExecutor(2) as workers:
            self.assertEqual(sorted(workers.map(complete, challenges)), ["invalid", "ok"])
        earlier = now - 30
        challenge = self.login(earlier)
        self.assertEqual(self.store.complete_mfa_challenge(
            challenge["id"], "totp", self.totp(secret, earlier), "192.0.2.3", earlier), ("rate_limited", None))

    def test_attempt_budget_survives_new_challenges_new_addresses_and_process_restart(self):
        now = 1_799_000_000
        _, codes = self.configure(now)
        now += 90
        for index in range(6):
            identity = self.login(now)["id"]
            worker = Store(self.path, mfa_key=self.key)
            state, _ = worker.complete_mfa_challenge(
                identity, "recovery_code", "0" * 32, f"192.0.2.{index + 1}", now)
            self.assertEqual(state, "rate_limited" if index == 5 else "invalid")
        now += 61
        identity = self.login(now)["id"]
        self.assertEqual(self.store.complete_mfa_challenge(identity, "recovery_code", codes[0],
                                                          "192.0.2.1", now)[0], "ok")
        now += 61
        self.assertEqual(self.store.complete_mfa_challenge(self.login(now)["id"], "recovery_code", codes[0],
                                                          "192.0.2.1", now)[0], "invalid")

    def test_factor_and_recovery_code_replacement_revoke_previous_proofs(self):
        now = int(time.time())
        _, old_codes = self.configure(now)
        now += 90
        source = "192.0.2.1"
        first = self.login(now)["id"]
        state, result = self.store.complete_mfa_challenge(first, "recovery_code", old_codes[0], source, now)
        self.assertEqual(state, "ok")
        setup = self.start_setup(now, result[0], ("recovery_code", old_codes[1].replace("-", "")))
        before = self.login(now)["id"]
        state, changed = self.store.confirm_mfa_setup(
            result[0], setup["id"], self.totp(setup["secret"], now), source, now)
        self.assertEqual(state, "ok")
        self.assertEqual(self.store.complete_mfa_challenge(before, "recovery_code", old_codes[2], source, now)[0],
                         "invalid")

        now += 90
        first = self.login(now)["id"]
        state, result = self.store.complete_mfa_challenge(
            first, "recovery_code", changed["recovery_codes"][0], source, now)
        self.assertEqual(state, "ok")
        state, replacement = self.store.change_mfa_factor(
            result[0], PASSWORD, ("totp", self.totp(setup["secret"], now)), "recovery-codes", source, now)
        self.assertEqual(state, "ok")
        self.assertIsNone(self.store.session_info(result[0], now))

        now += 90
        first = self.login(now)["id"]
        self.assertEqual(self.store.complete_mfa_challenge(
            first, "recovery_code", changed["recovery_codes"][1], source, now)[0], "invalid")
        state, result = self.store.complete_mfa_challenge(
            first, "recovery_code", replacement["recovery_codes"][0], source, now)
        self.assertEqual(state, "ok")
        state, result = self.store.change_mfa_factor(
            result[0], PASSWORD, ("totp", self.totp(setup["secret"], now)), "disable", source, now)
        self.assertEqual(state, "ok")
        self.assertFalse(result["enabled"])
        self.assertIsInstance(self.login(now), tuple)

    def test_setup_is_bound_to_session_and_expires(self):
        now = 1_799_000_000
        token, _ = self.login(now)
        second, _ = self.login(now)
        setup = self.start_setup(now, token)
        code = self.totp(setup["secret"], now)
        self.assertEqual(self.store.confirm_mfa_setup(second, setup["id"], code, "192.0.2.1", now)[0], "invalid")
        expires = setup["expires_at"]
        code = self.totp(setup["secret"], expires)
        self.assertEqual(self.store.confirm_mfa_setup(token, setup["id"], code, "192.0.2.1", expires)[0], "invalid")
        self.store.logout(token)
        with self.store.connection() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM mfa_setups").fetchone()[0], 0)

    def test_existing_factor_is_enforced_when_enrollment_or_key_is_unavailable(self):
        now = 1_799_000_000
        secret, codes = self.configure(now)
        now += 90
        for key in (None, secrets.token_bytes(32)):
            stale_config = Store(self.path, mfa_key=key)
            challenge = stale_config.login("owner", PASSWORD, now)
            with self.assertRaises(MfaError) as error:
                stale_config.complete_mfa_challenge(challenge["id"], "totp", self.totp(secret, now), "192.0.2.2", now)
            self.assertEqual(error.exception.status, 503)
        read_only = Store(self.path, mfa_key=self.key)
        challenge = read_only.login("owner", PASSWORD, now)
        state, session = read_only.complete_mfa_challenge(
            challenge["id"], "recovery_code", codes[0].replace("-", ""), "192.0.2.3", now)
        self.assertEqual(state, "ok")
        self.assertFalse(read_only.mfa_status(session[0])["setup_available"])
        with self.assertRaises(MfaError) as error:
            read_only.begin_mfa_setup(session[0], PASSWORD, None, "192.0.2.1", now)
        self.assertEqual(error.exception.status, 503)

    def test_password_change_and_local_recovery_revoke_sessions_without_remote_factor_reset(self):
        now = 1_799_000_000
        _, codes = self.configure(now)
        now += 90
        # Use the real time for the existing account/password management functions.
        now = int(time.time()) if int(time.time()) > now else now
        challenge = self.login(now)
        with mock.patch("sovagrid_hub.mfa.time.time", return_value=now):
            state, session = self.store.complete_mfa_challenge(challenge["id"], "recovery_code", codes[0], "192.0.2.1", now)
            self.assertEqual(state, "ok")
            token = session[0]
            pending = self.login(now)
            replacement = "a-different-long-test-password"
            self.assertIsNotNone(self.store.change_session_password(token, PASSWORD, replacement))
            self.assertFalse(self.store.session_valid(token))
            self.assertEqual(self.store.complete_mfa_challenge(
                pending["id"], "recovery_code", codes[1], "192.0.2.1", now)[0], "invalid")
            self.assertIsInstance(self.login(now, password=replacement), dict)
            with self.assertRaises(PermissionError):
                self.store.reset_mfa_locally("owner")
            with (mock.patch("sovagrid_hub.mfa.os.getpid", return_value=1),
                  mock.patch("sovagrid_hub.mfa.os.getuid", return_value=10001),
                  mock.patch("sovagrid_hub.mfa.os.geteuid", return_value=10001)):
                self.assertTrue(self.store.reset_mfa_locally("owner"))
            self.assertIsInstance(self.login(now, password=replacement), tuple)
        serialized = json.dumps(self.store.audit_events())
        self.assertIn("mfa_reset_locally", serialized)
        self.assertNotIn(codes[0], serialized)

    def test_backups_remove_pending_state_and_block_restore_of_or_over_a_protected_database(self):
        data = self.root / "data"
        data.mkdir(mode=0o700)
        # Same directory layout and identity checks as the backup regression tests.
        self.store = Store(data / "hub.sqlite", mfa_key=self.key, mfa_enrollment=True)
        self.store.initialize("owner", PASSWORD)
        self.root.chmod(0o700)
        layout = Layout(parent=self.root, data=data, backups=self.root / "backups",
                        external_token=self.root / "external.token")
        manager = HubBackups(layout=layout, require_root=False)
        before = manager.create()["id"]
        self.assertEqual(json.loads((layout.backups / before / "manifest.json").read_text())["format"], 1)
        server = self.store.create_server("terminal-policy-fixture")
        with self.store.connection() as db:
            db.execute("UPDATE servers SET terminal_enabled=0 WHERE id=?", (server["id"],))
        terminal_only = manager.create()["id"]
        manifest = json.loads((layout.backups / terminal_only / "manifest.json").read_text())
        self.assertEqual(manifest["format"], 2)
        now = int(time.time())
        secret, _ = self.configure(now)
        self.assertIn("id", self.login(now))
        backup = manager.create()["id"]
        self.assertEqual(json.loads((layout.backups / backup / "manifest.json").read_text())["format"], 3)
        with closing(sqlite3.connect(layout.backups / backup / "hub.sqlite")) as db:
            for table in EPHEMERAL_TABLES:
                self.assertEqual(db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0)
            self.assertNotIn(secret.encode(), db.execute("SELECT secret FROM mfa_factors").fetchone()[0])
            self.assertEqual(db.execute("SELECT terminal_enabled FROM servers WHERE id=?",
                                        (server["id"],)).fetchone(), (0,))
        with mock.patch.object(manager, "_require_offline"):
            for identity in (before, terminal_only, backup):
                with self.assertRaisesRegex(BackupError, "MFA_RESTORE_UNSUPPORTED"):
                    manager.plan_restore(identity)


class MfaKeyFileTests(unittest.TestCase):
    def test_key_file_requires_exact_bytes_private_mode_and_regular_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "key"
            key = secrets.token_bytes(32)
            path.write_bytes(key)
            path.chmod(0o600)
            self.assertEqual(read_key_file(path), key)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                read_key_file(path)
            path.chmod(0o600)
            path.write_bytes(key + b"\n")
            with self.assertRaises(ValueError):
                read_key_file(path)
            link = path.with_name("link")
            link.symlink_to(path)
            with self.assertRaises(OSError):
                read_key_file(link)
