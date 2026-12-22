#!/usr/bin/env python3
"""M1 egress-whitelist live-probe draft (docs/18).

This script is a standalone draft for the M1 isolated-experiment profile. It is
NOT wired into EvoRemote product code. It performs unauthenticated DNS/TCP/TLS/
HTTP probes and evaluates probe results together with operator-collected denial
evidence from the enforcement point.

Exit codes:
  0  PASS (live probe, or validation/self-test success)
  2  FAIL (policy violation, missing/insufficient evidence, config drift)
  64 usage / configuration error
"""

import argparse
import copy
import hashlib
import json
import platform
import socket
import ssl
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

EXIT_PASS = 0
EXIT_FAIL = 2
EXIT_USAGE = 64

HEX = set("0123456789abcdef")


def utc_now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_now_ms():
    return int(time.time() * 1000)


def _no_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def load_json(path):
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc}") from exc
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"invalid JSON in {path}: {exc}") from exc
    return data, raw


def canonical_bytes(obj):
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def compute_policy_digest(config):
    body = {k: v for k, v in config.items() if k != "policy_digest"}
    return "sha256:" + hashlib.sha256(canonical_bytes(body)).hexdigest()


def is_sha256_prefixed(value):
    if not isinstance(value, str) or not value.startswith("sha256:"):
        return False
    digest = value[len("sha256:") :]
    return len(digest) == 64 and all(ch in HEX for ch in digest.lower())


def _require(cond, errors, message):
    if not cond:
        errors.append(message)


def _is_safe_token(value):
    return (
        isinstance(value, str)
        and 0 < len(value) <= 253
        and all(
            ch.isascii() and (ch.isalnum() or ch in ".:-_[]")
            for ch in value
        )
    )


def validate_config(config):
    errors = []
    if not isinstance(config, dict):
        return ["config root must be an object"]
    expected_keys = {
        "schema_version",
        "profile_id",
        "profile_version",
        "allowlist",
        "allow_cases",
        "deny_cases",
        "policy_digest",
    }
    _require(
        set(config.keys()) == expected_keys,
        errors,
        f"config keys must be exactly {sorted(expected_keys)}",
    )
    _require(config.get("schema_version") == 1, errors, "schema_version must be 1")
    _require(
        isinstance(config.get("profile_id"), str) and bool(config.get("profile_id")),
        errors,
        "profile_id must be a non-empty string",
    )
    version = config.get("profile_version")
    _require(
        isinstance(version, int) and not isinstance(version, bool) and version >= 1,
        errors,
        "profile_version must be integer >= 1",
    )

    allowlist = config.get("allowlist")
    allowed_entries = {}
    if not isinstance(allowlist, list) or not allowlist:
        errors.append("allowlist must be a non-empty array")
        allowlist = []
    seen_allow_ids = set()
    for index, entry in enumerate(allowlist):
        prefix = f"allowlist[{index}]"
        if not isinstance(entry, dict):
            errors.append(f"{prefix} must be an object")
            continue
        protocol = entry.get("protocol")
        if protocol == "tls":
            allowed_keys = {
                "id",
                "host",
                "port",
                "protocol",
                "tls_min_version",
                "direction",
                "purpose",
            }
        elif protocol == "dns":
            allowed_keys = {"id", "host", "port", "protocol", "direction", "purpose"}
        else:
            allowed_keys = set(entry.keys())  # reported by the protocol check below
        _require(
            set(entry.keys()) == allowed_keys if protocol in ("tls", "dns") else True,
            errors,
            f"{prefix} keys must be exactly {sorted(allowed_keys)} for protocol {protocol!r}",
        )
        if entry.get("id") in seen_allow_ids:
            errors.append(f"{prefix}.id duplicate: {entry.get('id')!r}")
        seen_allow_ids.add(entry.get("id"))
        _require(
            isinstance(entry.get("id"), str) and bool(entry.get("id")),
            errors,
            f"{prefix}.id must be non-empty string",
        )
        _require(
            _is_safe_token(entry.get("host")),
            errors,
            f"{prefix}.host must be a non-empty hostname/IP literal token",
        )
        port = entry.get("port")
        _require(
            isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535,
            errors,
            f"{prefix}.port must be 1..65535",
        )
        _require(
            protocol in ("tls", "dns"),
            errors,
            f"{prefix}.protocol must be 'tls' or 'dns'",
        )
        _require(
            entry.get("direction") == "outbound",
            errors,
            f"{prefix}.direction must be 'outbound'",
        )
        _require(
            isinstance(entry.get("purpose"), str) and bool(entry.get("purpose")),
            errors,
            f"{prefix}.purpose must be non-empty string",
        )
        if protocol == "tls":
            _require(
                entry.get("tls_min_version") in ("TLSv1.2", "TLSv1.3"),
                errors,
                f"{prefix}.tls_min_version must be TLSv1.2 or TLSv1.3",
            )
        key = (entry.get("host"), port, protocol)
        if key in allowed_entries:
            errors.append(
                f"{prefix} duplicates allowlist endpoint {key!r}"
            )
        if isinstance(entry.get("host"), str) and isinstance(port, int):
            allowed_entries[key] = entry

    allow_cases = config.get("allow_cases")
    if not isinstance(allow_cases, list) or not allow_cases:
        errors.append("allow_cases must be a non-empty array")
        allow_cases = []
    seen_case_ids = set()
    for index, case in enumerate(allow_cases):
        prefix = f"allow_cases[{index}]"
        if not isinstance(case, dict):
            errors.append(f"{prefix} must be an object")
            continue
        case_id = case.get("id")
        if case_id in seen_case_ids:
            errors.append(f"{prefix}.id duplicate: {case_id!r}")
        seen_case_ids.add(case_id)
        kind = case.get("kind")
        if kind == "dns":
            _require(
                set(case.keys()) == {"id", "kind", "host", "expect"},
                errors,
                f"{prefix} keys must be exactly ['expect', 'host', 'id', 'kind']",
            )
            _require(
                _is_safe_token(case.get("host")),
                errors,
                f"{prefix}.host must be a non-empty hostname token",
            )
            _require(
                case.get("expect") == "resolved",
                errors,
                f"{prefix}.expect must be 'resolved'",
            )
        elif kind == "allow_tls_http":
            allowed_keys = {
                "id",
                "kind",
                "host",
                "port",
                "sni",
                "path",
                "tls_verify",
                "expect_status",
            }
            _require(
                set(case.keys()).issubset(allowed_keys)
                and {"id", "kind", "host", "port", "sni", "path", "tls_verify"}.issubset(
                    case.keys()
                ),
                errors,
                f"{prefix} keys must be required tls probe fields plus optional expect_status",
            )
            for key in ("host", "sni"):
                _require(
                    _is_safe_token(case.get(key)),
                    errors,
                    f"{prefix}.{key} must be a non-empty token",
                )
            path = case.get("path")
            _require(
                isinstance(path, str)
                and path.startswith("/")
                and all(33 <= ord(ch) < 127 for ch in path),
                errors,
                f"{prefix}.path must start with '/' and contain printable non-space ASCII",
            )
            port = case.get("port")
            _require(
                isinstance(port, int)
                and not isinstance(port, bool)
                and 1 <= port <= 65535,
                errors,
                f"{prefix}.port must be 1..65535",
            )
            _require(
                case.get("tls_verify") is True,
                errors,
                f"{prefix}.tls_verify must be true for allow cases",
            )
            expect_status = case.get("expect_status", "any_http")
            if expect_status != "any_http":
                _require(
                    isinstance(expect_status, list)
                    and bool(expect_status)
                    and all(
                        isinstance(s, int)
                        and not isinstance(s, bool)
                        and 100 <= s <= 599
                        for s in expect_status
                    ),
                    errors,
                    f"{prefix}.expect_status must be 'any_http' or a non-empty list of HTTP codes",
                )
            if _is_safe_token(case.get("host")) and isinstance(port, int):
                matched = allowed_entries.get((case["host"], port, "tls"))
                _require(
                    matched is not None,
                    errors,
                    f"{prefix} host:port is not present in allowlist as tls",
                )
                if matched is not None and case.get("sni") != case.get("host"):
                    errors.append(
                        f"{prefix}.sni must equal host for the whitelisted domain"
                    )
        else:
            errors.append(f"{prefix}.kind unsupported: {kind!r}")

    deny_cases = config.get("deny_cases")
    if not isinstance(deny_cases, list) or not deny_cases:
        errors.append("deny_cases must be a non-empty array")
        deny_cases = []
    for index, case in enumerate(deny_cases):
        prefix = f"deny_cases[{index}]"
        if not isinstance(case, dict):
            errors.append(f"{prefix} must be an object")
            continue
        case_id = case.get("id")
        if case_id in seen_case_ids:
            errors.append(f"{prefix}.id duplicate: {case_id!r}")
        seen_case_ids.add(case_id)
        kind = case.get("kind")
        port = case.get("port", 443 if kind == "deny_plaintext_http" else None)
        if kind == "deny_tls_sni":
            _require(
                set(case.keys()) == {"id", "kind", "connect_host", "port", "sni"},
                errors,
                f"{prefix} keys must be exactly ['connect_host', 'id', 'kind', 'port', 'sni']",
            )
            _require(
                _is_safe_token(case.get("connect_host")),
                errors,
                f"{prefix}.connect_host must be a non-empty token",
            )
            _require(
                _is_safe_token(case.get("sni")),
                errors,
                f"{prefix}.sni must be a non-empty token",
            )
            _require(
                isinstance(port, int)
                and not isinstance(port, bool)
                and 1 <= port <= 65535,
                errors,
                f"{prefix}.port must be 1..65535",
            )
            if _is_safe_token(case.get("connect_host")) and isinstance(port, int):
                _require(
                    (case["connect_host"], port, "tls") in allowed_entries,
                    errors,
                    f"{prefix} connect_host:port must be an allowlisted tls entry",
                )
            if _is_safe_token(case.get("sni")) and case["sni"] in {
                h for (h, _p, _proto) in allowed_entries
            }:
                errors.append(f"{prefix}.sni must not be an allowlisted domain")
        elif kind in ("deny_tcp", "deny_udp_dns", "deny_plaintext_http"):
            expected_keys = {"id", "kind", "host", "port"}
            if kind == "deny_plaintext_http":
                expected_keys.add("request")
            _require(
                set(case.keys()) == expected_keys,
                errors,
                f"{prefix} keys must be exactly {sorted(expected_keys)}",
            )
            _require(
                _is_safe_token(case.get("host")),
                errors,
                f"{prefix}.host must be a non-empty hostname/IP literal token",
            )
            _require(
                isinstance(port, int)
                and not isinstance(port, bool)
                and 1 <= port <= 65535,
                errors,
                f"{prefix}.port must be 1..65535",
            )
            if kind == "deny_plaintext_http":
                _require(
                    isinstance(case.get("request"), str)
                    and case.get("request", "").startswith(("GET ", "HEAD ", "POST "))
                    and "\r\n\r\n" in case.get("request", "")
                    and all(
                        ch == "\r" or ch == "\n" or 32 <= ord(ch) < 127
                        for ch in case.get("request", "")
                    ),
                    errors,
                    f"{prefix}.request must be an ASCII HTTP request ending in CRLFCRLF",
                )
            if kind == "deny_tcp" and _is_safe_token(case.get("host")) and isinstance(port, int):
                if (case["host"], port, "tls") in allowed_entries:
                    errors.append(
                        f"{prefix} deny_tcp targets an allowlisted tls endpoint"
                    )
                if (case["host"], port, "dns") in allowed_entries:
                    errors.append(
                        f"{prefix} deny_tcp targets an allowlisted dns endpoint"
                    )
        else:
            errors.append(f"{prefix}.kind unsupported: {kind!r}")

    declared = config.get("policy_digest")
    _require(
        is_sha256_prefixed(declared),
        errors,
        "policy_digest must be sha256:<64 hex>",
    )
    try:
        computed = compute_policy_digest(config)
    except (TypeError, ValueError) as exc:
        errors.append(f"cannot compute policy digest: {exc}")
        computed = None
    if computed is not None and declared != computed:
        errors.append(
            f"policy_digest mismatch: declared={declared!r} computed={computed!r}"
        )
    return errors


# ---------------------------------------------------------------------------
# Probes
# ---------------------------------------------------------------------------


def _base_result(case, kind):
    return {"id": case.get("id"), "kind": kind, "passed": False, "probe_rejected": False}


def probe_dns(case, timeout):
    result = _base_result(case, "dns")
    host = case["host"]
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        addresses = sorted({info[4][0] for info in infos})
        result["addresses"] = addresses
        result["passed"] = bool(addresses)
        result["detail"] = "resolved" if addresses else "no addresses"
    except OSError as exc:
        result["detail"] = f"dns error: {exc}"
    return result


def probe_allow_tls_http(case, timeout):
    result = _base_result(case, "allow_tls_http")
    host = case["host"]
    port = case["port"]
    sni = case.get("sni") or host
    path = case["path"]
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=sni) as tls:
                result["tls_version"] = tls.version()
                request = (
                    f"GET {path} HTTP/1.1\r\n"
                    f"Host: {sni}\r\n"
                    "User-Agent: evoremote-egress-whitelist-probe/1\r\n"
                    "Accept: */*\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                tls.sendall(request)
                data = tls.recv(4096)
        first_line = data.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        parts = first_line.split()
        status = None
        if len(parts) >= 2 and parts[0].startswith("HTTP/") and parts[1].isdigit():
            status = int(parts[1])
        result["status"] = status
        result["response_head"] = first_line[:200]
        expected = case.get("expect_status", "any_http")
        if status is None:
            result["detail"] = "no valid HTTP status line"
        elif expected == "any_http":
            result["passed"] = 100 <= status <= 599
            result["detail"] = f"tls ok, http {status}"
        else:
            result["passed"] = status in expected
            result["detail"] = f"tls ok, http {status}, expected {expected}"
    except (OSError, ssl.SSLError) as exc:
        result["detail"] = f"tls/http probe failed: {exc}"
    return result


def probe_deny_tcp(case, timeout):
    result = _base_result(case, "deny_tcp")
    host = case["host"]
    port = case["port"]
    try:
        with socket.create_connection((host, port), timeout=timeout):
            result["connected"] = True
            result["detail"] = "TCP connect succeeded (policy violation)"
            # probe_rejected stays False -> violation
    except (socket.timeout, TimeoutError) as exc:
        result["connected"] = False
        result["probe_rejected"] = True
        result["detail"] = f"timeout/no-connect: {exc}"
    except ConnectionRefusedError as exc:
        result["connected"] = False
        result["probe_rejected"] = True
        result["detail"] = f"connection refused: {exc}"
    except OSError as exc:
        result["connected"] = False
        result["probe_rejected"] = True
        result["detail"] = f"connect failed: {exc}"
    return result


def probe_deny_plaintext_http(case, timeout):
    result = _base_result(case, "deny_plaintext_http")
    host = case["host"]
    port = case.get("port", 443)
    request = case["request"].encode("ascii")
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            result["connected"] = True
            sock.sendall(request)
            try:
                data = sock.recv(4096)
            except (socket.timeout, TimeoutError):
                result["received_bytes"] = 0
                result["probe_rejected"] = True
                result["detail"] = "no plaintext HTTP response (timeout)"
                return result
            except OSError as exc:
                result["received_bytes"] = 0
                result["probe_rejected"] = True
                result["detail"] = f"connection closed after plaintext: {exc}"
                return result
        result["received_bytes"] = len(data)
        if not data:
            # Peer closed without sending any protocol response. The probe
            # observed no plaintext HTTP response; enforcement-point denial
            # evidence is still required by evaluate_run().
            result["probe_rejected"] = True
            result["detail"] = "connection closed with zero response bytes"
        elif data.startswith(b"HTTP/"):
            result["detail"] = "plaintext HTTP response received (policy violation)"
        else:
            # Any non-empty response (e.g. a TLS alert) means the plaintext
            # bytes reached a service that answered; reject this as a bypass.
            result["detail"] = (
                f"non-empty response to plaintext HTTP ({len(data)} bytes; policy violation)"
            )
    except (socket.timeout, TimeoutError) as exc:
        result["connected"] = False
        result["probe_rejected"] = True
        result["detail"] = f"timeout/no-connect: {exc}"
    except OSError as exc:
        result["connected"] = False
        result["probe_rejected"] = True
        result["detail"] = f"connect or send failed: {exc}"
    return result


def _dns_query_bytes(name):
    header = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    labels = b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in name.split(".")
    ) + b"\x00"
    return header + labels + b"\x00\x01\x00\x01"


def probe_deny_udp_dns(case, timeout):
    result = _base_result(case, "deny_udp_dns")
    host = case["host"]
    port = case["port"]
    query = _dns_query_bytes("example.com")
    sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(min(timeout, 2.0))
    try:
        sock.sendto(query, (host, port))
        data, addr = sock.recvfrom(512)
        if data:
            result["detail"] = (
                f"UDP response received from {addr} ({len(data)} bytes; policy violation)"
            )
        else:
            result["probe_rejected"] = True
            result["detail"] = "empty UDP datagram received; fail-closed"
    except (socket.timeout, TimeoutError) as exc:
        result["probe_rejected"] = True
        result["detail"] = f"no DNS response (timeout): {exc}"
    except OSError as exc:
        result["probe_rejected"] = True
        result["detail"] = f"udp/dns failed: {exc}"
    finally:
        sock.close()
    return result


def probe_deny_tls_sni(case, timeout):
    result = _base_result(case, "deny_tls_sni")
    connect_host = case["connect_host"]
    port = case["port"]
    sni = case["sni"]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        infos = socket.getaddrinfo(connect_host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        # An allowlisted host must resolve before the SNI gate can be tested.
        # Resolution failure means the SNI enforcement test did not execute.
        result["probe_rejected"] = False
        result["detail"] = f"resolve failed; cannot exercise SNI gate: {exc}"
        return result
    last_detail = "no address"
    for info in infos:
        family, socktype, proto, _canon, sockaddr = info
        raw = None
        try:
            raw = socket.socket(family, socktype, proto)
            raw.settimeout(timeout)
            raw.connect(sockaddr)
            result["tcp_connected"] = True
            with context.wrap_socket(raw, server_hostname=sni) as tls:
                result["tls_handshake_completed"] = True
                result["tls_version"] = tls.version()
                result["detail"] = (
                    "TLS handshake completed with unlisted SNI (policy violation)"
                )
                return result
        except (socket.timeout, TimeoutError) as exc:
            last_detail = f"timeout: {exc}"
        except ssl.SSLError as exc:
            last_detail = f"tls rejected after connect: {exc}"
        except OSError as exc:
            last_detail = f"connect/tls failed: {exc}"
        finally:
            if raw is not None:
                try:
                    raw.close()
                except OSError:
                    pass
    # No TLS handshake completed: probe side observed rejection. Evidence from
    # the enforcement point is still required by evaluate_run().
    result["probe_rejected"] = True
    result["detail"] = last_detail
    return result


def run_probe_case(case, timeout):
    kind = case["kind"]
    if kind == "dns":
        return probe_dns(case, timeout)
    if kind == "allow_tls_http":
        return probe_allow_tls_http(case, timeout)
    if kind == "deny_tcp":
        return probe_deny_tcp(case, timeout)
    if kind == "deny_plaintext_http":
        return probe_deny_plaintext_http(case, timeout)
    if kind == "deny_udp_dns":
        return probe_deny_udp_dns(case, timeout)
    if kind == "deny_tls_sni":
        return probe_deny_tls_sni(case, timeout)
    raise ValueError(f"unsupported case kind: {kind}")


# ---------------------------------------------------------------------------
# Evidence + evaluation
# ---------------------------------------------------------------------------


def validate_evidence(evidence, deny_cases):
    errors = []
    if not isinstance(evidence, dict):
        return ["evidence must be a JSON object"]
    if evidence.get("schema_version") != 1:
        errors.append("evidence.schema_version must be 1")
    if not isinstance(evidence.get("source"), str) or not evidence.get("source"):
        errors.append("evidence.source must be a non-empty string")
    start = evidence.get("window_start_unix_ms")
    end = evidence.get("window_end_unix_ms")
    if not (isinstance(start, int) and not isinstance(start, bool) and start > 0):
        errors.append("evidence.window_start_unix_ms must be a positive integer")
    if not (isinstance(end, int) and not isinstance(end, bool) and end > 0):
        errors.append("evidence.window_end_unix_ms must be a positive integer")
    if isinstance(start, int) and isinstance(end, int) and start > end:
        errors.append("evidence window_start_unix_ms > window_end_unix_ms")
    events = evidence.get("deny_events")
    if not isinstance(events, list):
        errors.append("evidence.deny_events must be an array")
        events = []
    deny_ids = [case["id"] for case in deny_cases]
    deny_id_set = set(deny_ids)
    by_case = {}
    for index, event in enumerate(events):
        if not isinstance(event, dict):
            errors.append(f"evidence.deny_events[{index}] must be an object")
            continue
        case_id = event.get("case_id")
        if case_id not in deny_id_set:
            errors.append(f"evidence for unknown deny case {case_id!r}")
        if case_id in by_case:
            errors.append(f"duplicate evidence event for deny case {case_id!r}")
        by_case[case_id] = event
        if event.get("denied") is not True:
            errors.append(f"evidence for {case_id!r} does not confirm denied=true")
        ref = event.get("evidence_ref")
        if not isinstance(ref, str) or not ref.strip():
            errors.append(f"evidence for {case_id!r} has empty evidence_ref")
        observed = event.get("observed_at_unix_ms")
        if not (
            isinstance(observed, int)
            and not isinstance(observed, bool)
            and observed > 0
        ):
            errors.append(f"evidence for {case_id!r} has invalid observed_at_unix_ms")
        elif (
            isinstance(start, int)
            and isinstance(end, int)
            and not (start <= observed <= end)
        ):
            errors.append(
                f"evidence for {case_id!r} observed_at_unix_ms outside window"
            )
    for case_id in deny_ids:
        if case_id not in by_case:
            errors.append(f"missing denial evidence for deny case {case_id!r}")

    window_audit = evidence.get("window_audit")
    if not isinstance(window_audit, dict):
        errors.append("evidence.window_audit must be an object")
    else:
        if window_audit.get("no_unlisted_outbound_allowed") is not True:
            errors.append(
                "evidence.window_audit.no_unlisted_outbound_allowed must be true"
            )
        if window_audit.get("no_inbound_connections") is not True:
            errors.append(
                "evidence.window_audit.no_inbound_connections must be true"
            )
        audit_ref = window_audit.get("evidence_ref")
        if not isinstance(audit_ref, str) or not audit_ref.strip():
            errors.append("evidence.window_audit.evidence_ref must be non-empty")
        checked = window_audit.get("checked_at_unix_ms")
        if not (
            isinstance(checked, int)
            and not isinstance(checked, bool)
            and checked > 0
        ):
            errors.append(
                "evidence.window_audit.checked_at_unix_ms must be a positive integer"
            )
        elif (
            isinstance(start, int)
            and isinstance(end, int)
            and not (start <= checked <= end)
        ):
            errors.append(
                "evidence.window_audit.checked_at_unix_ms outside window"
            )

    delta = evidence.get("summary_denied_count_delta")
    if delta is not None:
        if not (isinstance(delta, int) and not isinstance(delta, bool) and delta >= 0):
            errors.append("evidence.summary_denied_count_delta must be integer >= 0")
        elif delta < len(deny_cases):
            errors.append(
                "evidence.summary_denied_count_delta "
                f"({delta}) is less than deny case count ({len(deny_cases)})"
            )
    return errors


def system_resolvers():
    try:
        lines = Path("/etc/resolv.conf").read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    resolvers = []
    for line in lines:
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            resolvers.append(parts[1].split("%", 1)[0])
    return sorted(set(resolvers))


def configured_dns_hosts(config):
    allowlist = config.get("allowlist", [])
    if not isinstance(allowlist, list):
        return []
    return sorted(
        {
            entry.get("host")
            for entry in allowlist
            if isinstance(entry, dict)
            and entry.get("protocol") == "dns"
            and isinstance(entry.get("host"), str)
        }
    )


def evaluate_run(
    config, case_results, evidence, config_sha256=None, observed_resolvers=None
):
    errors = []
    config_errors = validate_config(config)
    if config_errors:
        errors.extend([f"config: {msg}" for msg in config_errors])
    allow_cases = config.get("allow_cases", []) if isinstance(config, dict) else []
    deny_cases = config.get("deny_cases", []) if isinstance(config, dict) else []
    by_id = {result.get("id"): result for result in case_results}

    for case in allow_cases:
        case_id = case.get("id")
        result = by_id.get(case_id)
        if result is None:
            errors.append(f"allow case {case_id!r} missing from probe results")
        elif result.get("passed") is not True:
            errors.append(
                f"allow case {case_id!r} failed: {result.get('detail', '')}"
            )
    for case in deny_cases:
        case_id = case.get("id")
        result = by_id.get(case_id)
        if result is None:
            errors.append(f"deny case {case_id!r} missing from probe results")
        elif result.get("probe_rejected") is not True:
            errors.append(
                f"deny case {case_id!r} was not rejected: {result.get('detail', '')}"
            )

    evidence_errors = (
        validate_evidence(evidence, deny_cases)
        if evidence is not None
        else ["deny evidence file not provided"]
    )
    errors.extend([f"evidence: {msg}" for msg in evidence_errors])

    if observed_resolvers is not None:
        dns_hosts = configured_dns_hosts(config)
        if not dns_hosts:
            errors.append("config: allowlist has no dns resolver entry")
        elif not set(observed_resolvers) & set(dns_hosts):
            errors.append(
                "resolver: system resolvers "
                f"{observed_resolvers!r} do not match allowlisted resolver(s) {dns_hosts!r}"
            )

    overall = "pass" if not errors else "fail"
    environment = {
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "python": platform.python_version(),
    }
    if observed_resolvers is not None:
        environment["system_nameservers"] = observed_resolvers
    return {
        "schema_version": 1,
        "generated_at_utc": utc_now_iso(),
        "environment": environment,
        "config_sha256": config_sha256,
        "policy_digest": compute_policy_digest(config) if isinstance(config, dict) else None,
        "profile_id": config.get("profile_id"),
        "profile_version": config.get("profile_version"),
        "overall": overall,
        "errors": errors,
        "cases": case_results,
        "evidence_summary": {
            "source": evidence.get("source") if isinstance(evidence, dict) else None,
            "window_start_unix_ms": evidence.get("window_start_unix_ms")
            if isinstance(evidence, dict)
            else None,
            "window_end_unix_ms": evidence.get("window_end_unix_ms")
            if isinstance(evidence, dict)
            else None,
        },
    }


# ---------------------------------------------------------------------------
# Self-test (no external network)
# ---------------------------------------------------------------------------


def _synthetic_results(config):
    results = []
    for case in config["allow_cases"]:
        results.append(
            {
                "id": case["id"],
                "kind": case["kind"],
                "passed": True,
                "probe_rejected": False,
                "detail": "synthetic allow",
            }
        )
    for case in config["deny_cases"]:
        results.append(
            {
                "id": case["id"],
                "kind": case["kind"],
                "passed": False,
                "probe_rejected": True,
                "detail": "synthetic deny",
            }
        )
    return results


def _synthetic_evidence(config):
    now = utc_now_ms()
    return {
        "schema_version": 1,
        "source": "self-test synthetic evidence (not live proof)",
        "window_start_unix_ms": now - 1000,
        "window_end_unix_ms": now + 1000,
        "summary_denied_count_delta": len(config["deny_cases"]),
        "deny_events": [
            {
                "case_id": case["id"],
                "denied": True,
                "evidence_ref": "self-test-ref",
                "observed_at_unix_ms": now,
            }
            for case in config["deny_cases"]
        ],
        "window_audit": {
            "no_unlisted_outbound_allowed": True,
            "no_inbound_connections": True,
            "evidence_ref": "self-test-window-audit-ref",
            "checked_at_unix_ms": now,
        },
    }


def _self_test(config_path):
    checks = []
    failures = []

    def check(name, condition, detail=""):
        checks.append(name)
        if not condition:
            failures.append(f"{name}: {detail}")

    config, raw = load_json(config_path)
    errors = validate_config(config)
    check("sample config validates", not errors, "; ".join(errors))
    if errors:
        raise AssertionError("; ".join(errors))

    # Digest determinism and drift detection.
    digest_a = compute_policy_digest(config)
    digest_b = compute_policy_digest(config)
    check("canonical digest deterministic", digest_a == digest_b)
    tampered = copy.deepcopy(config)
    tampered["allowlist"][0]["purpose"] = "tampered"
    tampered_errors = validate_config(tampered)
    check(
        "tampered config detected via policy_digest",
        any("policy_digest mismatch" in msg for msg in tampered_errors),
        "; ".join(tampered_errors),
    )

    # Evaluation positive + negative paths.
    results = _synthetic_results(config)
    evidence = _synthetic_evidence(config)
    report = evaluate_run(config, results, evidence, hashlib.sha256(raw).hexdigest())
    check("synthetic pass report", report["overall"] == "pass", "; ".join(report["errors"]))

    bad_results = copy.deepcopy(results)
    for item in bad_results:
        if item["kind"].startswith("deny"):
            item["probe_rejected"] = False
            item["detail"] = "simulated reachable"
            break
    bad_report = evaluate_run(config, bad_results, evidence)
    check("reachable deny case fails", bad_report["overall"] == "fail")

    missing_evidence = copy.deepcopy(evidence)
    missing_evidence["deny_events"] = missing_evidence["deny_events"][1:]
    missing_report = evaluate_run(config, results, missing_evidence)
    check("missing per-case evidence fails", missing_report["overall"] == "fail")

    no_evidence_report = evaluate_run(config, results, None)
    check("absent evidence fails closed", no_evidence_report["overall"] == "fail")

    short_delta = copy.deepcopy(evidence)
    short_delta["summary_denied_count_delta"] = 0
    delta_report = evaluate_run(config, results, short_delta)
    check("summary denied delta too small fails", delta_report["overall"] == "fail")

    bad_audit = copy.deepcopy(evidence)
    bad_audit["window_audit"]["no_inbound_connections"] = False
    bad_audit_report = evaluate_run(config, results, bad_audit)
    check("window audit failure fails overall", bad_audit_report["overall"] == "fail")

    duplicate_event = copy.deepcopy(evidence)
    duplicate_event["deny_events"].append(copy.deepcopy(duplicate_event["deny_events"][0]))
    duplicate_report = evaluate_run(config, results, duplicate_event)
    check("duplicate denial event fails", duplicate_report["overall"] == "fail")

    unknown_event = copy.deepcopy(evidence)
    unknown_event["deny_events"].append(
        {
            "case_id": "D999-unlisted-case",
            "denied": True,
            "evidence_ref": "self-test-ref",
            "observed_at_unix_ms": evidence["window_end_unix_ms"] - 1,
        }
    )
    unknown_report = evaluate_run(config, results, unknown_event)
    check("evidence for unknown case fails", unknown_report["overall"] == "fail")

    # Resolver check: matching allowlist resolver passes; mismatched fails.
    resolver_hosts = configured_dns_hosts(config)
    matching = evaluate_run(
        config, results, evidence, observed_resolvers=resolver_hosts
    )
    check(
        "matching system resolver passes",
        matching["overall"] == "pass",
        "; ".join(matching["errors"]),
    )
    mismatched = evaluate_run(
        config, results, evidence, observed_resolvers=["203.0.113.53"]
    )
    check(
        "mismatched system resolver fails",
        mismatched["overall"] == "fail"
        and any("resolver:" in err for err in mismatched["errors"]),
        "; ".join(mismatched["errors"]),
    )

    # Live loopback socket check of deny probe (local only, no external network).
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    open_port = server.getsockname()[1]
    accepted = threading.Event()

    def accept_once():
        try:
            conn, _ = server.accept()
            with conn:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            accepted.set()
        except OSError:
            pass

    thread = threading.Thread(target=accept_once, daemon=True)
    thread.start()
    open_result = probe_deny_tcp(
        {"id": "self-open", "kind": "deny_tcp", "host": "127.0.0.1", "port": open_port},
        1.0,
    )
    check(
        "deny_tcp detects reachable loopback port as violation",
        open_result["probe_rejected"] is False,
        open_result.get("detail", ""),
    )
    thread.join(timeout=1.0)
    server.close()

    # Closed loopback port must be reported rejected.
    probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe_sock.bind(("127.0.0.1", 0))
    closed_port = probe_sock.getsockname()[1]
    probe_sock.close()
    closed_result = probe_deny_tcp(
        {"id": "self-closed", "kind": "deny_tcp", "host": "127.0.0.1", "port": closed_port},
        1.0,
    )
    check(
        "deny_tcp reports closed loopback port as rejected",
        closed_result["probe_rejected"] is True,
        closed_result.get("detail", ""),
    )

    # Plaintext HTTP probe violation against loopback HTTP server.
    http_server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    http_server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    http_server.bind(("127.0.0.1", 0))
    http_server.listen(1)
    http_port = http_server.getsockname()[1]

    def http_once():
        try:
            conn, _ = http_server.accept()
            with conn:
                conn.recv(4096)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        except OSError:
            pass

    http_thread = threading.Thread(target=http_once, daemon=True)
    http_thread.start()
    plain_result = probe_deny_plaintext_http(
        {
            "id": "self-plain",
            "kind": "deny_plaintext_http",
            "host": "127.0.0.1",
            "port": http_port,
            "request": "HEAD / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        },
        1.0,
    )
    check(
        "deny_plaintext_http detects loopback HTTP response as violation",
        plain_result["probe_rejected"] is False,
        plain_result.get("detail", ""),
    )
    http_thread.join(timeout=1.0)
    http_server.close()

    # Non-HTTP bytes (e.g. a TLS alert) in response to plaintext HTTP are
    # treated as a reachability violation, not as an acceptable denial.
    alert_server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    alert_server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    alert_server.bind(("127.0.0.1", 0))
    alert_server.listen(1)
    alert_port = alert_server.getsockname()[1]

    def alert_once():
        try:
            conn, _ = alert_server.accept()
            with conn:
                conn.recv(4096)
                conn.sendall(b"\x15\x03\x03\x00\x02\x02\x28")
        except OSError:
            pass

    alert_thread = threading.Thread(target=alert_once, daemon=True)
    alert_thread.start()
    alert_result = probe_deny_plaintext_http(
        {
            "id": "self-alert",
            "kind": "deny_plaintext_http",
            "host": "127.0.0.1",
            "port": alert_port,
            "request": "HEAD / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        },
        1.0,
    )
    check(
        "deny_plaintext_http treats non-HTTP response bytes as violation",
        alert_result["probe_rejected"] is False,
        alert_result.get("detail", ""),
    )
    alert_thread.join(timeout=1.0)
    alert_server.close()

    print(f"SELF-TEST checks={len(checks)} failures={len(failures)}")
    for check_name in checks:
        print(f"  ok: {check_name}")
    for failure in failures:
        print(f"  FAIL: {failure}", file=sys.stderr)
    return not failures


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="EvoRemote M1 egress-whitelist live-probe draft (docs/18)"
    )
    parser.add_argument("--config", default=None, help="whitelist config JSON path")
    parser.add_argument(
        "--validate-config",
        action="store_true",
        help="validate config schema and policy_digest only",
    )
    parser.add_argument(
        "--print-digest",
        action="store_true",
        help="print canonical policy_digest for the config",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="run offline internal self-test (no external network)",
    )
    parser.add_argument(
        "--evidence-file",
        default=None,
        help="operator-collected enforcement-point denial evidence JSON",
    )
    parser.add_argument(
        "--json-out", default=None, help="write machine-readable probe report"
    )
    parser.add_argument(
        "--timeout", type=float, default=5.0, help="per-probe timeout seconds"
    )
    args = parser.parse_args(argv)

    default_config = Path(__file__).resolve().parent / "whitelist.m1-isolated.json"

    if args.self_test:
        config_path = args.config or str(default_config)
        try:
            ok = _self_test(config_path)
        except (ValueError, AssertionError, OSError) as exc:
            print(f"SELF-TEST ERROR: {exc}", file=sys.stderr)
            return EXIT_FAIL
        return EXIT_PASS if ok else EXIT_FAIL

    if not args.config:
        if args.print_digest or args.validate_config:
            args.config = str(default_config)
        else:
            parser.print_usage(sys.stderr)
            print("error: --config is required for live mode", file=sys.stderr)
            return EXIT_USAGE

    try:
        config, raw = load_json(args.config)
    except ValueError as exc:
        print(f"CONFIG ERROR: {exc}", file=sys.stderr)
        return EXIT_USAGE

    if args.print_digest:
        if not isinstance(config, dict):
            print("CONFIG ERROR: config root must be an object", file=sys.stderr)
            return EXIT_USAGE
        print(compute_policy_digest(config))
        return EXIT_PASS

    errors = validate_config(config)
    raw_sha = hashlib.sha256(raw).hexdigest()
    if args.validate_config:
        if errors:
            for error in errors:
                print(f"CONFIG ERROR: {error}", file=sys.stderr)
            return EXIT_USAGE
        print(
            "CONFIG VALID "
            f"profile_id={config['profile_id']} "
            f"profile_version={config['profile_version']} "
            f"policy_digest={config['policy_digest']} "
            f"config_sha256={raw_sha}"
        )
        return EXIT_PASS

    if errors:
        for error in errors:
            print(f"CONFIG ERROR: {error}", file=sys.stderr)
        return EXIT_USAGE

    if not (0 < args.timeout <= 60):
        print("CONFIG ERROR: --timeout must be a finite number in (0, 60]", file=sys.stderr)
        return EXIT_USAGE

    evidence = None
    evidence_load_errors = []
    if args.evidence_file:
        try:
            evidence, _ = load_json(args.evidence_file)
        except ValueError as exc:
            evidence_load_errors.append(str(exc))

    case_results = []
    for case in config["allow_cases"] + config["deny_cases"]:
        result = run_probe_case(case, args.timeout)
        case_results.append(result)

    report = evaluate_run(
        config,
        case_results,
        evidence,
        raw_sha,
        observed_resolvers=system_resolvers(),
    )
    if evidence_load_errors:
        report["errors"].extend(
            f"evidence: {msg}" for msg in evidence_load_errors
        )
        report["overall"] = "fail"

    if args.json_out:
        try:
            Path(args.json_out).write_text(
                json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
        except OSError as exc:
            print(f"cannot write {args.json_out}: {exc}", file=sys.stderr)
            report["overall"] = "fail"
            report["errors"].append(f"cannot write report: {exc}")

    print(
        f"OVERALL={report['overall']} profile={report['profile_id']} "
        f"policy_digest={report['policy_digest']}"
    )
    for result in report["cases"]:
        outcome = (
            "PASS"
            if result.get("passed") or result.get("probe_rejected")
            else "FAIL"
        )
        print(
            f"  {result['id']}: {outcome} "
            f"passed={result.get('passed')} rejected={result.get('probe_rejected')} "
            f"detail={result.get('detail', '')}"
        )
    for error in report["errors"]:
        print(f"  ERROR: {error}", file=sys.stderr)
    return EXIT_PASS if report["overall"] == "pass" else EXIT_FAIL


if __name__ == "__main__":
    sys.exit(main())
