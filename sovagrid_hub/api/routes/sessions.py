# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Password and SSH entry, session lifecycle and second-factor routes."""

from urllib.parse import SplitResult

from ..context import HandlerContext
from ...auth_types import AccountChange, FactorProof, FactorState, FirstFactorResult, MfaSetup, ProofResult
from typing import cast
from ...mfa import validate_factor_password, validate_proof

SESSION = "/api/v1/session"
SESSION_ACCESS = SESSION + "/access"
SSH_GRANT = SESSION + "/ssh-grant"
CHALLENGE = SESSION + "/challenge"
MFA = SESSION + "/mfa"
PASSWORD_CHANGE = (SESSION + "/password", "/api/v1/admin/password")
SETTINGS_OPERATIONS = {
    MFA + "/setup": "setup",
    MFA + "/confirm": "confirm",
    MFA + "/disable": "disable",
    MFA + "/recovery-codes": "recovery-codes",
}




class SessionRoutes(HandlerContext):
    def _get_session(self, url: SplitResult) -> bool:
        path = url.path
        if path not in (SESSION, SESSION_ACCESS, MFA):
            return False
        if path == MFA and url.query:
            self._error(400, "Unexpected query parameters")
        elif self._authenticated("viewer"):
            token = self._token()
            if path == SESSION_ACCESS:
                self._send(200, {"access": self.app.store.own_access_summary(token)})
            elif path == MFA:
                self._send(200, self.app.store.mfa_status(token))
            else:
                info = self.app.store.session_info(token)
                if info is None:
                    self._error(401, "Unauthorized")
                else:
                    self._send(200, info)
        return True

    def _post_session(self, url: SplitResult) -> bool:
        path = url.path
        if path == SESSION:
            self._login_with_password()
            return True
        if path in PASSWORD_CHANGE:
            if self._authenticated("viewer"):
                self._change_session_password()
            return True
        operation = SETTINGS_OPERATIONS.get(path)
        if path not in (SSH_GRANT, CHALLENGE) and operation is None:
            return False
        if url.query:
            self._error(400, "Unexpected query parameters")
        elif path == SSH_GRANT:
            self._login_with_grant()
        elif path == CHALLENGE or self._authenticated("viewer"):
            self._handle_mfa_post(operation)
        return True

    def _delete_session(self, url: SplitResult) -> bool:
        if url.path != SESSION:
            return False
        if self._authenticated("viewer"):
            self.app.terminals.close_owner(self._terminal_owner())
            self.app.files.close_owner(self._terminal_owner())
            self.app.store.logout(self._token())
            self._send(200, {"revoked": True})
        return True

    def _login_with_password(self) -> None:
        data = self._body()
        if data is None:
            return
        if not isinstance(data, dict) or not isinstance(data.get("username"), str) or not isinstance(data.get("password"), str):
            self._error(400, "Expected username and password")
            return
        if len(data["password"]) > 1024 or len(data["username"]) > 80:
            self._error(400, "Invalid credentials")
            return
        try:
            data["password"].encode("utf-8")
            data["username"].encode("utf-8")
        except UnicodeError:
            self._error(400, "Invalid credentials")
            return
        state, result = self.app.login(data["username"], data["password"], self._source_ip())
        if state == "rate_limited":
            self._error(429, "Too many login attempts")
        elif state == "invalid":
            self._error(401, "Invalid credentials")
        else:
            self._send_login_session(cast(FirstFactorResult, result))

    def _login_with_grant(self) -> None:
        data = self._body(max_size=128, reject_duplicate_keys=True)
        if data is None:
            return
        if not isinstance(data, dict) or set(data) != {"grant"}:
            self._error(400, "Expected one SSH grant")
            return
        state, result = self.app.redeem_ssh_grant(data["grant"], self._source_ip())
        if state == "rate_limited":
            self._error(429, "Too many SSH grant attempts")
        elif state == "invalid":
            self._error(401, "Invalid or expired SSH grant")
        else:
            self._send_login_session(cast(FirstFactorResult, result))

    def _send_login_session(self, result: FirstFactorResult) -> None:
        if isinstance(result, dict):
            self._send(202, {"challenge": result})
            return
        token, _ = result
        info = self.app.store.session_info(token)
        if info is None:
            self._error(401, "Unauthorized")
        else:
            self._send(200, {"token": token, **info})

    def _change_session_password(self) -> None:
        data = self._body()
        if data is None:
            return
        if (not isinstance(data, dict) or set(data) != {"current_password", "new_password"}
                or not isinstance(data["current_password"], str)
                or not isinstance(data["new_password"], str)):
            self._error(400, "Expected current_password and new_password")
            return
        old_password, new_password = data["current_password"], data["new_password"]
        if not old_password or len(old_password) > 1024:
            self._error(400, "Current password is required")
            return
        try:
            old_password.encode("utf-8")
            new_password.encode("utf-8")
        except UnicodeError:
            self._error(400, "Passwords must contain valid Unicode text")
            return
        if not 12 <= len(new_password) <= 1024 or not new_password.strip():
            self._error(400, "New password must contain 12–1024 characters and not be blank")
            return
        if old_password == new_password:
            self._error(400, "New password must differ from current password")
            return
        state = self.app.change_password(self._token(), old_password, new_password, self._source_ip())
        if state == "rate_limited":
            self._error(429, "Too many password attempts; retry after 30 seconds")
        elif state == "unauthorized":
            self._error(401, "Unauthorized")
        elif state == "invalid":
            self._error(403, "Current password is incorrect")
        else:
            self._send(200, {"changed": True, "sessions_revoked": True})

    def _handle_mfa_post(self, operation: str | None) -> None:
        is_challenge = operation is None
        data = self._body(max_size=256 if is_challenge or operation == "confirm" else 8192,
                          reject_duplicate_keys=True)
        if data is None:
            return
        if not isinstance(data, dict):
            self._error(400, "Expected an object")
            return

        result: FirstFactorResult | MfaSetup | AccountChange | None
        state: FactorState
        if is_challenge:
            if set(data) != {"id", "method", "code"}:
                self._error(400, "Expected id, method and code")
                return
            state, result = self.app.store.complete_mfa_challenge(
                data["id"], data["method"], data["code"], self._source_ip())
        else:
            response = self._change_mfa_settings(cast(str, operation), data)
            if response is None:
                return
            state, result = response

        if state == "rate_limited":
            self._error(429, "Too many second-factor attempts")
        elif state == "invalid":
            self._error(401 if is_challenge else 403, "Invalid or expired second-factor proof")
        elif is_challenge:
            self._send_login_session(cast(FirstFactorResult, result))
        elif operation == "setup":
            self._send(200, {"setup": result})
        else:
            self._send(200, self.app.close_revoked(cast(AccountChange, result)))

    def _change_mfa_settings(self, operation: str, data: dict[str, object]) -> ProofResult[MfaSetup | AccountChange] | None:
        token, source = self._token(), self._source_ip()
        if operation == "confirm":
            if set(data) != {"id", "code"}:
                self._error(400, "Expected id and code")
                return None
            return self.app.store.confirm_mfa_setup(token, data["id"], data["code"], source)
        if operation == "setup" and set(data) == {"password"}:
            proof: FactorProof | None = None
        elif set(data) == {"password", "method", "code"}:
            proof = cast(str, data["method"]), validate_proof(data["method"], data["code"])
        else:
            self._error(400, "Expected password and any required second-factor proof")
            return None
        password = data["password"]
        validate_factor_password(password)
        password = cast(str, password)
        if operation == "setup":
            return self.app.store.begin_mfa_setup(token, password, proof, source)
        return self.app.store.change_mfa_factor(token, password, proof, operation, source)
