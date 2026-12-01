# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Account-owned TOTP and recovery proofs. Each state change is transactional."""

from __future__ import annotations

import sqlite3
import hashlib
import hmac
import os
import re
import secrets
import stat
import time
from pathlib import Path
from typing import TypeGuard, cast

from .auth import password_digest
from .auth_types import (
    AccountChange, FactorProof, FactorState, MfaChallenge, MfaSetup, MfaStatus, ProofResult,
)
from .persistence.context import StoreContext

CHALLENGE_SECONDS = 180
SETUP_SECONDS = 300
METHODS = ("totp", "recovery_code")
TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{43}")
TOTP_RE = re.compile(r"[0-9]{6}")
RECOVERY_RE = re.compile(r"(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{8}){3})")
EPHEMERAL_TABLES = ("mfa_challenges", "mfa_setups", "mfa_attempts")


class MfaError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def migrate_mfa(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS mfa_factors(
        user_id TEXT PRIMARY KEY REFERENCES hub_users(id) ON DELETE CASCADE,
        secret BLOB NOT NULL, last_timecode INTEGER NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS mfa_recovery_codes(
        user_id TEXT NOT NULL REFERENCES mfa_factors(user_id) ON DELETE CASCADE,
        code_hash TEXT NOT NULL, PRIMARY KEY(user_id,code_hash))""")
    db.execute("""CREATE TABLE IF NOT EXISTS mfa_challenges(
        id_hash TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES hub_users(id) ON DELETE CASCADE,
        user_revision INTEGER NOT NULL, expires_at INTEGER NOT NULL,
        login_kind TEXT NOT NULL CHECK(login_kind IN ('password','ssh')))""")
    db.execute("CREATE INDEX IF NOT EXISTS mfa_challenges_expiry ON mfa_challenges(expires_at)")
    db.execute("CREATE INDEX IF NOT EXISTS mfa_challenges_user ON mfa_challenges(user_id)")
    db.execute("""CREATE TABLE IF NOT EXISTS mfa_setups(
        user_id TEXT PRIMARY KEY REFERENCES hub_users(id) ON DELETE CASCADE,
        session_hash TEXT NOT NULL REFERENCES sessions(token_hash) ON DELETE CASCADE,
        id_hash TEXT NOT NULL, user_revision INTEGER NOT NULL,
        expires_at INTEGER NOT NULL, secret BLOB NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS mfa_attempts(
        bucket TEXT PRIMARY KEY, started_at INTEGER NOT NULL, attempts INTEGER NOT NULL)""")


def read_key_file(path: str | Path) -> bytes:
    """Read exactly 32 random bytes from a private file owned by this service."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)):
            raise ValueError("MFA key must be owned by the service with mode 0400 or 0600")
        key = stream.read(33)
    if len(key) != 32:
        raise ValueError("MFA key must contain exactly 32 bytes")
    return key


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _valid_token(value: object) -> TypeGuard[str]:
    return isinstance(value, str) and TOKEN_RE.fullmatch(value) is not None


def validate_proof(method: object, code: object) -> str:
    if not isinstance(method, str) or not isinstance(code, str):
        raise MfaError(400, "Invalid second-factor fields")
    if method == "totp" and TOTP_RE.fullmatch(code):
        return code
    if method == "recovery_code" and RECOVERY_RE.fullmatch(code):
        return code.lower().replace("-", "")
    raise MfaError(400, "Invalid second-factor fields")


def validate_factor_password(password: object) -> None:
    if not isinstance(password, str) or not 1 <= len(password) <= 1024:
        raise MfaError(400, "Invalid password field")
    try:
        password.encode("utf-8")
    except UnicodeError:
        raise MfaError(400, "Invalid password field") from None


class MfaCrypto:
    def __init__(self, key: bytes) -> None:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        import pyotp

        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError("MFA key must contain exactly 32 bytes")
        self._cipher = AESGCM(key)
        self._recovery_key = hmac.digest(key, b"SovaGrid Hub MFA recovery key v1", "sha256")
        self._otp = pyotp

    def new_secret(self) -> str:
        return self._otp.random_base32()

    def provisioning_uri(self, secret: str, username: str) -> str:
        return self._otp.TOTP(secret).provisioning_uri(name=username, issuer_name="SovaGrid")

    def seal(self, secret: str, user_id: str, purpose: str) -> bytes:
        nonce = secrets.token_bytes(12)
        aad = f"sovagrid-hub-mfa:v1:{user_id}:{purpose}".encode("ascii")
        return nonce + self._cipher.encrypt(nonce, secret.encode("ascii"), aad)

    def open(self, payload: bytes, user_id: str, purpose: str) -> str:
        from cryptography.exceptions import InvalidTag

        aad = f"sovagrid-hub-mfa:v1:{user_id}:{purpose}".encode("ascii")
        try:
            return self._cipher.decrypt(payload[:12], payload[12:], aad).decode("ascii")
        except (InvalidTag, TypeError, ValueError):
            raise MfaError(503, "Second factor is unavailable") from None

    def timecode(self, secret: str, code: str, now: int) -> int | None:
        try:
            return self._otp.TOTP(secret).verify_and_get_timecode(code, for_time=now, valid_window=1)
        except self._otp.OTPVerificationError:
            return None

    def recovery_hash(self, user_id: str, code: str) -> str:
        return hmac.new(self._recovery_key, f"{user_id}:{code}".encode("ascii"), "sha256").hexdigest()


class MfaStore(StoreContext):
    """Used with the AccountStore transaction and session helpers."""

    def _mfa_backend(self) -> MfaCrypto:
        if self._mfa_crypto is None:
            raise MfaError(503, "Second factor is unavailable")
        return self._mfa_crypto

    def _new_mfa_challenge(self, db: sqlite3.Connection, user: sqlite3.Row,
                           login_kind: str, now: int) -> MfaChallenge | None:
        if not db.execute("SELECT 1 FROM mfa_factors WHERE user_id=?", (user["id"],)).fetchone():
            return None
        db.execute("DELETE FROM mfa_challenges WHERE expires_at<=?", (now,))
        db.execute("""DELETE FROM mfa_challenges WHERE user_id=? AND rowid NOT IN
            (SELECT rowid FROM mfa_challenges WHERE user_id=? ORDER BY rowid DESC LIMIT 7)""",
                   (user["id"], user["id"]))
        identity = secrets.token_urlsafe(32)
        expires = now + CHALLENGE_SECONDS
        db.execute("INSERT INTO mfa_challenges VALUES (?,?,?,?,?)",
                   (_token_hash(identity), user["id"], user["revision"], expires, login_kind))
        return {"id": identity, "expires_at": expires, "methods": list(METHODS)}

    @staticmethod
    def _mfa_attempt(db: sqlite3.Connection, user_id: str | None, source: str, now: int) -> bool:
        """Share budgets across open challenges, even through different workers."""
        cutoff = now - 60
        db.execute("DELETE FROM mfa_attempts WHERE started_at<=?", (cutoff,))
        source_bucket = ("source:" + hashlib.sha256(source.encode()).hexdigest(), 25)
        buckets = [source_bucket, ("user:" + user_id, 5)] if user_id is not None else [source_bucket]
        entries = [(bucket, limit, db.execute(
            "SELECT started_at,attempts FROM mfa_attempts WHERE bucket=?", (bucket,)).fetchone())
                   for bucket, limit in buckets]
        if any(row and (row["started_at"] > now or row["attempts"] >= limit)
               for _, limit, row in entries):
            return False
        if any(row is None for _, _, row in entries):
            if db.execute("SELECT COUNT(*) FROM mfa_attempts").fetchone()[0] + len(buckets) > 8192:
                return False
        for bucket, _, _ in entries:
            db.execute("""INSERT INTO mfa_attempts VALUES (?,?,1)
                ON CONFLICT(bucket) DO UPDATE SET attempts=attempts+1""", (bucket, now))
        return True

    def _consume_mfa_proof(self, db: sqlite3.Connection, user_id: str, factor: sqlite3.Row,
                           method: str, code: str, now: int) -> bool:
        backend = self._mfa_backend()
        if method == "recovery_code":
            digest = backend.recovery_hash(user_id, code)
            return bool(db.execute("DELETE FROM mfa_recovery_codes WHERE user_id=? AND code_hash=?",
                                   (user_id, digest)).rowcount)
        secret = backend.open(factor["secret"], user_id, "active")
        matched = backend.timecode(secret, code, now)
        if matched is None:
            return False
        return bool(db.execute("UPDATE mfa_factors SET last_timecode=? WHERE user_id=? AND last_timecode<?",
                               (matched, user_id, matched)).rowcount)

    def complete_mfa_challenge(self, identity: object, method: str, code: object, source: str,
                               now: int | None=None) -> ProofResult[tuple[str, int]]:
        if not _valid_token(identity):
            raise MfaError(400, "Invalid challenge identifier")
        code = validate_proof(method, code)
        now = int(time.time()) if now is None else now
        digest = _token_hash(identity)
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            user = db.execute("""SELECT c.expires_at AS challenge_expires,c.user_revision,c.login_kind,u.*
                FROM mfa_challenges c JOIN hub_users u ON c.user_id=u.id WHERE c.id_hash=?""",
                              (digest,)).fetchone()
            user_id = user["id"] if user is not None else None
            if not self._mfa_attempt(db, user_id, source, now):
                return "rate_limited", None
            if (user is None or not now < user["challenge_expires"] <= now + CHALLENGE_SECONDS
                    or not user["enabled"] or user["revision"] != user["user_revision"]):
                return "invalid", None
            user_id = cast(str, user_id)
            if user["login_kind"] == "ssh":
                acl = db.execute("SELECT mode FROM user_server_policies WHERE user_id=?",
                                 (user_id,)).fetchone()
                if user["role"] != "admin" or (acl is not None and acl["mode"] != "all"):
                    return "invalid", None
            factor = self._mfa_factor(db, user_id)
            if factor is None or not self._consume_mfa_proof(db, user_id, factor, method, code, now):
                return "invalid", None
            db.execute("DELETE FROM mfa_challenges WHERE id_hash=?", (digest,))
            return "ok", self._create_authenticated_session(db, user, user["login_kind"], now)

    @staticmethod
    def _mfa_factor(db: sqlite3.Connection, user_id: str) -> sqlite3.Row | None:
        return cast(sqlite3.Row | None, db.execute("SELECT secret,last_timecode FROM mfa_factors WHERE user_id=?",
                          (user_id,)).fetchone())

    def mfa_status(self, session_token: str) -> MfaStatus:
        with self.connection() as db:
            db.execute("BEGIN")
            row = self._require_role_session(db, session_token, "viewer")
            count = db.execute("SELECT COUNT(*) FROM mfa_recovery_codes WHERE user_id=?",
                               (row["id"],)).fetchone()[0]
            return {"enabled": self._mfa_factor(db, row["id"]) is not None,
                    "recovery_codes_remaining": count, "setup_available": self._mfa_enrollment}

    def _factor_operation(self, db: sqlite3.Connection, row: sqlite3.Row, password: str,
                           proof: FactorProof | None, source: str, now: int, *, protected: bool) -> FactorState:
        if not self._mfa_attempt(db, row["id"], source, now):
            return "rate_limited"
        factor = self._mfa_factor(db, row["id"])
        if not hmac.compare_digest(password_digest(password, row["salt"]), row["password_hash"]):
            return "invalid"
        if factor is None:
            return "invalid" if protected or proof is not None else "ok"
        return ("ok" if proof is not None
                and self._consume_mfa_proof(db, row["id"], factor, *proof, now) else "invalid")

    def begin_mfa_setup(self, session_token: str, password: str, proof: FactorProof | None,
                        source: str, now: int | None=None) -> ProofResult[MfaSetup]:
        backend = self._require_mfa_enrollment()
        now = int(time.time()) if now is None else now
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = self._require_role_session(db, session_token, "viewer", now=now)
            result = self._factor_operation(db, row, password, proof, source, now, protected=False)
            if result != "ok":
                return result, None
            identity = secrets.token_urlsafe(32)
            identity_hash = _token_hash(identity)
            secret = backend.new_secret()
            expires = now + SETUP_SECONDS
            db.execute("DELETE FROM mfa_setups WHERE expires_at<=? OR user_id=?", (now, row["id"]))
            db.execute("INSERT INTO mfa_setups VALUES (?,?,?,?,?,?)",
                       (row["id"], row["token_hash"], identity_hash, row["revision"], expires,
                        backend.seal(secret, row["id"], "setup:" + identity_hash)))
            setup: MfaSetup = {"id": identity, "expires_at": expires, "secret": secret,
                               "provisioning_uri": backend.provisioning_uri(secret, row["username"])}
            return "ok", setup

    def _require_mfa_enrollment(self) -> MfaCrypto:
        if not self._mfa_enrollment:
            raise MfaError(503, "Second-factor settings are unavailable")
        return self._mfa_backend()

    def _replace_recovery_codes(self, db: sqlite3.Connection, user_id: str) -> list[str]:
        backend = self._mfa_backend()
        raw = [secrets.token_hex(16) for _ in range(10)]
        db.execute("DELETE FROM mfa_recovery_codes WHERE user_id=?", (user_id,))
        db.executemany("INSERT INTO mfa_recovery_codes VALUES (?,?)",
                       [(user_id, backend.recovery_hash(user_id, code)) for code in raw])
        return ["-".join(code[index:index + 8] for index in range(0, 32, 8)) for code in raw]

    def _finish_mfa_change(self, db: sqlite3.Connection, row: sqlite3.Row,
                           action: str, now: int) -> tuple[AccountChange, list[str]]:
        hashes, jobs, cancelled = self._revoke_user_sessions(db, row["id"], now)
        self._audit_account(db, row, action, subject_id=row["id"],
                            details={"queued_web_jobs_cancelled": cancelled}, now=now)
        return {"sessions_revoked": True, "_revoked_hashes": hashes}, jobs

    def confirm_mfa_setup(self, session_token: str, identity: object, code: object, source: str,
                          now: int | None=None) -> ProofResult[AccountChange]:
        backend = self._require_mfa_enrollment()
        if not _valid_token(identity):
            raise MfaError(400, "Invalid setup identifier")
        code = validate_proof("totp", code)
        now = int(time.time()) if now is None else now
        with self._journal_lock:
            with self.connection() as db:
                db.execute("BEGIN IMMEDIATE")
                row = self._require_role_session(db, session_token, "viewer", now=now)
                if not self._mfa_attempt(db, row["id"], source, now):
                    return "rate_limited", None
                identity_hash = _token_hash(identity)
                setup = db.execute("""SELECT * FROM mfa_setups WHERE user_id=? AND session_hash=?
                    AND id_hash=? AND user_revision=?""",
                                   (row["id"], row["token_hash"], identity_hash, row["revision"])).fetchone()
                if setup is None or not now < setup["expires_at"] <= now + SETUP_SECONDS:
                    return "invalid", None
                secret = backend.open(setup["secret"], row["id"], "setup:" + identity_hash)
                matched = backend.timecode(secret, code, now)
                if matched is None:
                    return "invalid", None
                db.execute("""INSERT INTO mfa_factors VALUES (?,?,?)
                    ON CONFLICT(user_id) DO UPDATE SET secret=excluded.secret,last_timecode=excluded.last_timecode""",
                           (row["id"], backend.seal(secret, row["id"], "active"), matched))
                codes = self._replace_recovery_codes(db, row["id"])
                result, jobs = self._finish_mfa_change(db, row, "mfa_configured", now)
            for job in jobs:
                self._journal_outputs.pop(job, None)
            change: AccountChange = {**result, "recovery_codes": codes}
            return "ok", change

    def change_mfa_factor(self, session_token: str, password: str, proof: FactorProof | None,
                          operation: str, source: str, now: int | None=None) -> ProofResult[AccountChange]:
        self._require_mfa_enrollment()
        now = int(time.time()) if now is None else now
        with self._journal_lock:
            with self.connection() as db:
                db.execute("BEGIN IMMEDIATE")
                row = self._require_role_session(db, session_token, "viewer", now=now)
                factor_state = self._factor_operation(db, row, password, proof, source, now, protected=True)
                if factor_state != "ok":
                    return factor_state, None
                reply: AccountChange
                if operation == "disable":
                    db.execute("DELETE FROM mfa_factors WHERE user_id=?", (row["id"],))
                    reply = {"enabled": False}
                    action = "mfa_disabled"
                else:
                    reply = {"recovery_codes": self._replace_recovery_codes(db, row["id"])}
                    action = "mfa_recovery_codes_replaced"
                result, jobs = self._finish_mfa_change(db, row, action, now)
            for job in jobs:
                self._journal_outputs.pop(job, None)
            change: AccountChange = {**result, **reply}
            return "ok", change

    def reset_mfa_locally(self, username: str) -> bool:
        if os.getpid() != 1 or os.getuid() != 10001 or os.geteuid() != 10001:
            raise PermissionError("MFA reset requires the host-authorized one-shot Hub container")
        now = int(time.time())
        with self._journal_lock:
            with self.connection() as db:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute("SELECT id FROM hub_users WHERE username=?", (username,)).fetchone()
                if row is None or not db.execute("DELETE FROM mfa_factors WHERE user_id=?",
                                                (row["id"],)).rowcount:
                    return False
                _, jobs, cancelled = self._revoke_user_sessions(db, row["id"], now)
                self._audit_account(db, None, "mfa_reset_locally", subject_id=row["id"],
                                    details={"queued_web_jobs_cancelled": cancelled}, now=now)
            for job in jobs:
                self._journal_outputs.pop(job, None)
            return True
