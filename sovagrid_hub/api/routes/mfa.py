# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Second-factor settings and challenge completion."""

from urllib.parse import urlsplit

from ...mfa import validate_factor_password, validate_proof

MFA = "/api/v1/session/mfa"
CHALLENGE = "/api/v1/session/challenge"
SETTINGS_OPERATIONS = {
    MFA + "/setup": "setup",
    MFA + "/confirm": "confirm",
    MFA + "/disable": "disable",
    MFA + "/recovery-codes": "recovery-codes",
}


class MfaRoutes:
    def _get_mfa(self, url):
        if url.path != MFA:
            return False
        if url.query:
            self._error(400, "Unexpected query parameters")
        elif self._authenticated("viewer"):
            self._send(200, self.app.store.mfa_status(self._token()))
        return True

    def _post_mfa(self, path):
        is_challenge = path == CHALLENGE
        operation = SETTINGS_OPERATIONS.get(path)
        if not is_challenge and operation is None:
            return False
        if urlsplit(self.path).query:
            self._error(400, "Unexpected query parameters")
            return True
        if not is_challenge and not self._authenticated("viewer"):
            return True
        data = self._body(max_size=256 if is_challenge or operation == "confirm" else 8192,
                          reject_duplicate_keys=True)
        if data is None:
            return True
        if not isinstance(data, dict):
            self._error(400, "Expected an object")
            return True

        if is_challenge:
            if set(data) != {"id", "method", "code"}:
                self._error(400, "Expected id, method and code")
                return True
            state, result = self.app.store.complete_mfa_challenge(
                data["id"], data["method"], data["code"], self._source_ip())
        else:
            response = self._change_mfa_settings(operation, data)
            if response is None:
                return True
            state, result = response

        if state == "rate_limited":
            self._error(429, "Too many second-factor attempts")
        elif state == "invalid":
            self._error(401 if is_challenge else 403, "Invalid or expired second-factor proof")
        elif is_challenge:
            self._send_login_session(result)
        elif operation == "setup":
            self._send(200, {"setup": result})
        else:
            self._send(200, self.app.close_revoked(result))
        return True

    def _change_mfa_settings(self, operation, data):
        token, source = self._token(), self._source_ip()
        if operation == "confirm":
            if set(data) != {"id", "code"}:
                self._error(400, "Expected id and code")
                return None
            return self.app.store.confirm_mfa_setup(token, data["id"], data["code"], source)
        if operation == "setup" and set(data) == {"password"}:
            proof = None
        elif set(data) == {"password", "method", "code"}:
            proof = data["method"], validate_proof(data["method"], data["code"])
        else:
            self._error(400, "Expected password and any required second-factor proof")
            return None
        password = data["password"]
        validate_factor_password(password)
        if operation == "setup":
            return self.app.store.begin_mfa_setup(token, password, proof, source)
        return self.app.store.change_mfa_factor(token, password, proof, operation, source)
