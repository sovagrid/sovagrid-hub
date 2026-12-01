# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Network-check validation and the Agent lease response format."""
from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
import ssl
import uuid
from collections.abc import Iterator
from typing import TypeGuard, cast
from urllib.parse import SplitResult, urlsplit

from .check_types import CheckDefinition, CheckResult, HttpCheck, LeaseEnvelope


MAX_CHECKS = 16
MAX_CA_CERT_DER = 1536
MAX_AGENT_RESPONSE = 4096
ERROR_CODES = frozenset(("dns_error", "connect_error", "tls_error", "timeout",
                         "http_error", "invalid_response", "internal_error", "dns_mismatch"))
RESULT_FIELDS = frozenset(("observed_at", "status", "latency_ms", "http_status",
                           "tls_expires_at", "error_code"))
_DNS_LABEL = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\Z")
_NUMERIC_ALIAS = re.compile(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)(?:\.(?:0[xX][0-9a-fA-F]+|[0-9]+))*\Z")


def _integer(value: object, low: int, high: int) -> TypeGuard[int]:
    return type(value) is int and low <= value <= high


def canonical_uuid(value: object) -> str:
    try:
        if not isinstance(value, str) or str(uuid.UUID(value)) != value:
            raise ValueError
    except (ValueError, AttributeError):
        raise ValueError("Check and lease IDs must be canonical UUIDs") from None
    return value


def validate_host(value: object) -> str:
    if (not isinstance(value, str) or not value or len(value) > 253
            or not value.isascii() or any(c.isspace() or ord(c) < 33 or ord(c) == 127 for c in value)
            or any(c in value for c in "/\\@%[]")):
        raise ValueError("Invalid check host")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        if (":" in value or _NUMERIC_ALIAS.fullmatch(value)
                or not all(_DNS_LABEL.fullmatch(label) for label in value.removesuffix(".").split("."))):
            raise ValueError("Invalid check host") from None
    else:
        mapped = getattr(address, "ipv4_mapped", None)
        if (address.is_unspecified or address.is_multicast
                or (mapped is not None and (mapped.is_unspecified or mapped.is_multicast))):
            raise ValueError("Unspecified and multicast check addresses are not supported")
    return value


def validate_dns_target(host: object, record_type: object, expected_ip: object) -> str:
    host = validate_host(host)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("DNS check needs a hostname, not an IP address")
    if record_type not in ("A", "AAAA"):
        raise ValueError("DNS record type must be A or AAAA")
    if expected_ip is not None:
        if not isinstance(expected_ip, str):
            raise ValueError("Expected DNS address must be an IP address or null")
        try:
            address = ipaddress.ip_address(expected_ip)
        except ValueError:
            raise ValueError("Expected DNS address must be an IP address or null") from None
        mapped = getattr(address, "ipv4_mapped", None)
        if (address.version != (4 if record_type == "A" else 6) or "%" in expected_ip
                or address.is_unspecified or address.is_multicast
                or (mapped is not None and (mapped.is_unspecified or mapped.is_multicast))):
            raise ValueError("Expected DNS address has the wrong family")
    return host


def http_target(value: object) -> SplitResult:
    try:
        if (not isinstance(value, str) or len(value.encode("utf-8")) > 1024
                or any(c.isspace() or ord(c) < 33 or ord(c) == 127 for c in value)
                or any(c in value for c in "\\?#")):
            raise ValueError
        parsed = urlsplit(value)
        host, port = parsed.hostname, parsed.port
        if (parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.netloc.endswith(":")
                or parsed.username is not None or parsed.password is not None or host is None):
            raise ValueError
        validate_host(host)
        authority = f"[{host}]" if ":" in host else host
        if not re.fullmatch(re.escape(authority) + r"(?::[0-9]+)?", parsed.netloc, re.IGNORECASE):
            raise ValueError
        if port is not None and not 1 <= port <= 65535:
            raise ValueError
    except (ValueError, UnicodeError):
        raise ValueError("Expected an HTTP/HTTPS URL without credentials, query or fragment") from None
    return parsed


def _der_tlv(data: bytes, offset: int, limit: int) -> tuple[int, int, int]:
    """Read one definite-length DER element inside a bounded parent."""
    if offset + 2 > limit:
        raise ValueError("Invalid HTTPS CA certificate")
    tag = data[offset]
    length = data[offset + 1]
    start = offset + 2
    if length & 0x80:
        count = length & 0x7f
        if count == 0 or count > 2 or start + count > limit or data[start] == 0:
            raise ValueError("Invalid HTTPS CA certificate")
        length = int.from_bytes(data[start:start + count], "big")
        if length < 128:
            raise ValueError("Invalid HTTPS CA certificate")
        start += count
    end = start + length
    if end > limit:
        raise ValueError("Invalid HTTPS CA certificate")
    return tag, start, end


def _der_members(data: bytes, start: int, end: int) -> Iterator[tuple[int, int, int]]:
    while start < end:
        tag, value_start, value_end = _der_tlv(data, start, end)
        yield tag, value_start, value_end
        start = value_end


def _ca_extensions(der: bytes) -> None:
    """Require a CA BasicConstraints extension and, if present, keyCertSign."""
    tag, start, end = _der_tlv(der, 0, len(der))
    if tag != 0x30 or end != len(der):
        raise ValueError("Invalid HTTPS CA certificate")
    certificate = list(_der_members(der, start, end))
    if len(certificate) != 3 or certificate[0][0] != 0x30:
        raise ValueError("Invalid HTTPS CA certificate")
    tbs = certificate[0]
    wrappers = [member for member in _der_members(der, tbs[1], tbs[2]) if member[0] == 0xa3]
    if len(wrappers) != 1:
        raise ValueError("HTTPS CA certificate must have BasicConstraints CA=true")
    wrapper = list(_der_members(der, wrappers[0][1], wrappers[0][2]))
    if len(wrapper) != 1 or wrapper[0][0] != 0x30:
        raise ValueError("Invalid HTTPS CA certificate")
    seen = set()
    is_ca = False
    can_sign = True
    for extension in _der_members(der, wrapper[0][1], wrapper[0][2]):
        if extension[0] != 0x30:
            raise ValueError("Invalid HTTPS CA certificate")
        fields = list(_der_members(der, extension[1], extension[2]))
        if len(fields) not in (2, 3) or fields[0][0] != 0x06 or fields[-1][0] != 0x04:
            raise ValueError("Invalid HTTPS CA certificate")
        oid = der[fields[0][1]:fields[0][2]]
        if oid not in (b"\x55\x1d\x13", b"\x55\x1d\x0f"):
            continue
        if oid in seen:
            raise ValueError("Invalid HTTPS CA certificate")
        seen.add(oid)
        payload = der[fields[-1][1]:fields[-1][2]]
        inner_tag, inner_start, inner_end = _der_tlv(payload, 0, len(payload))
        if inner_end != len(payload):
            raise ValueError("Invalid HTTPS CA certificate")
        if oid == b"\x55\x1d\x13":
            if inner_tag != 0x30:
                raise ValueError("Invalid HTTPS CA certificate")
            constraints = list(_der_members(payload, inner_start, inner_end))
            is_ca = bool(constraints and constraints[0][0] == 0x01
                         and payload[constraints[0][1]:constraints[0][2]] == b"\xff")
        else:
            if inner_tag != 0x03 or inner_end - inner_start < 2:
                raise ValueError("Invalid HTTPS CA certificate")
            bits = payload[inner_start:inner_end]
            can_sign = bits[0] <= 7 and bool(bits[1] & 0x04)
    if not is_ca or not can_sign:
        raise ValueError("HTTPS CA certificate must permit CA signing")


def validate_ca_certificate(value: object) -> str:
    if not isinstance(value, str) or len(value) > 4 * ((MAX_CA_CERT_DER + 2) // 3):
        raise ValueError("HTTPS CA certificate must be base64 DER up to 1536 bytes")
    try:
        der = base64.b64decode(value, validate=True)
        if not der or len(der) > MAX_CA_CERT_DER or base64.b64encode(der).decode("ascii") != value:
            raise ValueError
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(der))
        _ca_extensions(der)
    except (ValueError, UnicodeError, binascii.Error, ssl.SSLError):
        raise ValueError("Invalid HTTPS CA certificate") from None
    return value


def build_agent_lease(definition: CheckDefinition, *, lease_id: str, check_id: str,
                      config_revision: int, expires_at: int) -> LeaseEnvelope:
    """Build the response used for issuance and the conservative size check."""
    # Older Agents validate an exact field set. The Hub evaluates TLS expiry,
    # and a null CA uses the Agent's default trust store.
    executable = {
        key: value for key, value in definition.items()
        if key != "tls_alert_days" and not (key == "ca_cert_der_b64" and value is None)
    }
    return {"lease": {
        "id": lease_id,
        "check_id": check_id,
        "config_revision": config_revision,
        "expires_at": expires_at,
        "check": cast(CheckDefinition, executable),
    }}


def _validate_lease_size(value: CheckDefinition) -> None:
    envelope = build_agent_lease(
        value, lease_id="0" * 36, check_id=value["id"],
        config_revision=2**63 - 1, expires_at=253402300799,
    )
    if len(json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > MAX_AGENT_RESPONSE:
        raise ValueError("Check definition exceeds Agent response limit")


def validate_definition(value: object) -> CheckDefinition:
    common = {"id", "name", "kind", "enabled", "interval_seconds", "timeout_seconds"}
    if not isinstance(value, dict) or value.get("kind") not in ("http", "tcp", "dns"):
        raise ValueError("Check kind must be http, tcp or dns")
    expected = common | ({"url"} if value["kind"] == "http" else
                         {"host", "port"} if value["kind"] == "tcp" else
                         {"host", "record_type", "expected_ip"})
    fields = set(value)
    optional = {"tls_alert_days", "ca_cert_der_b64"} if value["kind"] == "http" else set()
    if not expected <= fields or fields - expected - optional:
        raise ValueError("Unexpected or missing check fields")
    canonical_uuid(value["id"])
    name = value["name"]
    if (not isinstance(name, str) or not 1 <= len(name) <= 80 or name != name.strip()
            or any(ord(c) < 32 or ord(c) == 127 for c in name)):
        raise ValueError("Check name must contain 1–80 characters without surrounding whitespace or controls")
    try:
        name.encode("utf-8")
    except UnicodeError:
        raise ValueError("Check name must contain valid Unicode") from None
    if (type(value["enabled"]) is not bool
            or not _integer(value["interval_seconds"], 60, 3600)
            or not _integer(value["timeout_seconds"], 1, 10)):
        raise ValueError("Check interval must be 60–3600 seconds and timeout 1–10 seconds")
    if value["kind"] == "http":
        scheme = http_target(value["url"]).scheme
        if "tls_alert_days" in value and (scheme != "https" or
                (value["tls_alert_days"] is not None and not _integer(value["tls_alert_days"], 1, 90))):
            raise ValueError("HTTPS certificate alert must be null or 1–90 days")
        if "ca_cert_der_b64" in value:
            if scheme != "https":
                raise ValueError("Custom CA is only supported for HTTPS checks")
            if value["ca_cert_der_b64"] is not None:
                validate_ca_certificate(value["ca_cert_der_b64"])
    elif value["kind"] == "tcp":
        validate_host(value["host"])
        if not _integer(value["port"], 1, 65535):
            raise ValueError("TCP check port must be between 1 and 65535")
    else:
        validate_dns_target(value["host"], value["record_type"], value["expected_ip"])
    definition = cast(CheckDefinition, dict(value))
    _validate_lease_size(definition)
    return definition


def validate_config(payload: object) -> tuple[int, list[CheckDefinition]]:
    if not isinstance(payload, dict) or set(payload) != {"revision", "checks"}:
        raise ValueError("Expected revision and checks")
    if not _integer(payload["revision"], 0, 2**63 - 2):
        raise ValueError("Invalid check configuration revision")
    if not isinstance(payload["checks"], list) or len(payload["checks"]) > MAX_CHECKS:
        raise ValueError("At most 16 checks are supported per server")
    checks = [validate_definition(value) for value in payload["checks"]]
    if len({item["id"] for item in checks}) != len(checks):
        raise ValueError("Duplicate check ID")
    if len(json.dumps(payload, ensure_ascii=False).encode("utf-8")) > 32768:
        raise ValueError("Check configuration exceeds 32 KiB")
    return payload["revision"], checks


def validate_result(payload: object, definition: CheckDefinition, now: int) -> CheckResult:
    if not isinstance(payload, dict) or set(payload) != RESULT_FIELDS | {"lease_id", "config_revision"}:
        raise ValueError("Unexpected or missing check result fields")
    canonical_uuid(payload["lease_id"])
    if (not _integer(payload["config_revision"], 1, 2**63 - 1)
            or not _integer(payload["observed_at"], 1, 253402300799)
            or abs(payload["observed_at"] - now) > 300
            or not _integer(payload["latency_ms"], 0, 10000)
            or payload["status"] not in ("up", "down")
            or (payload["http_status"] is not None and not _integer(payload["http_status"], 100, 599))
            or (payload["tls_expires_at"] is not None and not _integer(payload["tls_expires_at"], 1, 253402300799))
            or (payload["error_code"] is not None and (not isinstance(payload["error_code"], str) or payload["error_code"] not in ERROR_CODES))):
        raise ValueError("Invalid check result types or observation time")
    status, code, http, tls = (payload[key] for key in ("status", "error_code", "http_status", "tls_expires_at"))
    if ((status == "up") != (code is None)
            or (code == "http_error" and (http is None or 200 <= http < 300))
            or (code in ("dns_error", "connect_error", "tls_error") and http is not None)
            or (code == "tls_error" and tls is not None)
            or (status == "up" and http is not None and not 200 <= http < 300)):
        raise ValueError("Inconsistent check result")
    if definition["kind"] in ("tcp", "dns"):
        if http is not None or tls is not None or code in ("http_error", "tls_error"):
            raise ValueError("TCP and DNS checks cannot report HTTP or TLS data")
        if definition["kind"] == "dns" and code == "connect_error":
            raise ValueError("DNS checks cannot report TCP connection errors")
        if definition["kind"] == "dns" and code == "dns_mismatch" and definition["expected_ip"] is None:
            raise ValueError("DNS mismatch needs an expected address")
        if definition["kind"] == "tcp" and code == "dns_mismatch":
            raise ValueError("TCP checks cannot report DNS mismatches")
    else:
        scheme = http_target(cast(HttpCheck, definition)["url"]).scheme
        if ((scheme != "https" and tls is not None) or (status == "up" and http is None)
                or (scheme == "https" and status == "up" and tls is None)
                or code == "dns_mismatch"):
            raise ValueError("Result does not match check type")
    return cast(CheckResult, {key: payload[key] for key in sorted(RESULT_FIELDS)})
