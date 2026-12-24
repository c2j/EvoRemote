#!/usr/bin/env python3
"""M1 egress-whitelist live-probe rev 6 (docs/18).

This script is a standalone draft for the M1 isolated-experiment profile. It is
NOT wired into EvoRemote product code. It performs unauthenticated DNS/TCP/TLS/
HTTP/UDP/ICMP probes and evaluates probe results together with operator-collected
enforcement-point denial evidence.

Rev 3 (20-r1 + 20-r2 + 20-r3 reviews):
  - bounded untrusted JSON input (byte/depth/node limits) and type-safe ID checks
  - exact resolver-set equality audit (extra resolvers fail)
  - per-allowlist-entry TLS minimum version enforcement
  - additional bypass cases (reverse DNS rebinding, UDP/QUIC 443, ICMP, DoH,
    arbitrary DNS, proxy environment variables)
  - exact evidence schemas, out-of-container delivery + attestation fields,
    raw-evidence hash verification and probe script SHA-256 in every report
  - evidence is bound to config policy_digest/config_sha256 and to real time
    (evidence window near probe run, attestation not in the future beyond skew)
  - raw evidence archive is mandatory whenever --evidence-file is supplied
  - deny_tcp separates rejected_reason; DNS/no-route/timeout are inconclusive
  - DNS allowlist entries must be loopback/RFC1918/ULA IP literals; required
    case kinds/counts are enforced; --expect-* pins the reviewed baseline
  - collector_host is normalized (case/trailing dot/short vs FQDN)
  - script SHA-256 read errors fail closed (never a null-hash PASS)

Rev 4 (20-r3-recheck review):
  - hardcoded code baseline: required allowlist protocol counts plus exact
    A1a/A1b/A2/A3 and D1-D19 IDs/kinds/targets; missing E3, renamed IDs or
    retargeted cases fail even with recomputed digest and matching pins
  - pin mismatch/format errors exit 64 on every command with pin semantics
    (including --print-script-hash and --self-test when pins are supplied)
  - two-phase evidence workflow: --probe-only saves the probe-phase report and
    probe window first; Owner evidence/attestation is collected after probes;
    --evaluate-report validates the saved report and evidence against that
    window (single-shot evidence-before-probe is rejected)
  - brackets in tokens are accepted only around IPv6 literals ([127.0.0.1] is
    rejected); deny_udp_dns socket creation errors are inconclusive

Rev 5 (20-r4 review):
  - allowlist is pinned to the exact three-entry baseline (E1/E2/E3) in code:
    exact count, IDs, hosts, ports, protocols, directions and TLS minimums;
    extra entries (e.g. E4 evil.example:443) are rejected even with recomputed
    digest and matching pins
  - --evaluate-report no longer trusts unauthenticated probe-phase reports:
    the phase report raw-file SHA-256 must be bound in evidence.delivery
    (schema v3) and verified against the supplied saved report; report windows
    must be plausible/recent relative to evaluation now (no 1970/future/stale
    windows), generated_at must fall in the probe window, and case result
    fields/IDs/kinds must be well-formed and match the configured cases exactly

Rev 6 (20-r6 Owner review):
  - phase 2 re-observes the live evaluation environment (hostname, platform,
    python, /etc/resolv.conf nameservers, proxy environment variables) and
    rejects a saved probe report whose environment does not match it; live
    proxy environment variables are rejected fail-closed, and live observed
    nameservers/hostname feed the resolver and collector-host audits instead
    of report-provided values
  - E3 allowlist purpose text matches the code-pinned baseline and points to
    the required code/digest/pin/script-hash/re-review update procedure
  - --self-test is explicitly documented as synthetic all-green fixture
    checking only internal logic consistency, not authenticity or proof that
    live probes ran

Exit codes:
  0  PASS (probe phase pending evidence, evaluation PASS, or validation/self-test)
  2  FAIL (policy violation, missing/insufficient evidence, config drift)
  64 usage / configuration / malformed input error
"""

import argparse
import copy
import errno
import hashlib
import ipaddress
import json
import os
import platform
import socket
import ssl
import struct
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

EXIT_PASS = 0
EXIT_FAIL = 2
EXIT_USAGE = 64

HEX = set("0123456789abcdef")

MAX_JSON_BYTES = 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 50000

EVIDENCE_SCHEMA_VERSION = 3
EVIDENCE_EXEMPT_KINDS = {"deny_proxy_env"}
EVIDENCE_WINDOW_SLACK_MS = 5 * 60 * 1000
EVIDENCE_CLOCK_SKEW_MS = 5 * 60 * 1000
# Rev 5: probe-phase reports must be fresh local artifacts and bounded probes.
PROBE_PHASE_MIN_UNIX_MS = 1577836800000  # 2020-01-01T00:00:00Z
PROBE_PHASE_MAX_AGE_MS = 60 * 60 * 1000
PROBE_PHASE_MAX_DURATION_MS = 60 * 60 * 1000
PROBE_PHASE_GENERATED_AT_SLACK_MS = 60 * 1000
PROXY_ENV_VARS = {
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "ftp_proxy",
    "no_proxy",
}
PROBE_ENVIRONMENT_KEYS = {
    "hostname",
    "platform",
    "python",
    "system_nameservers",
    "proxy_env_present",
}
PROVIDER_KINDS = {"allow_once", "allow_always", "reject_once", "reject_always"}
REQUIRED_ALLOW_KIND_COUNTS = {
    "dns": 2,
    "allow_tls_http": 2,
}
REQUIRED_DENY_KIND_COUNTS = {
    "deny_tcp": 15,
    "deny_plaintext_http": 1,
    "deny_udp_dns": 3,
    "deny_tls_sni": 1,
    "deny_tls_rebind": 1,
    "deny_udp": 1,
    "deny_icmp": 1,
    "deny_proxy_env": 1,
}

# Rev 4: reviewed baseline is enforced in code, not only by caller-supplied pins.
# Kind counts alone cannot prevent dropping the internal DNS allowlist entry or
# substituting same-kind cases with different IDs/targets.
REQUIRED_ALLOWLIST_PROTOCOL_COUNTS = {
    "dns": 1,
    "tls": 2,
}
# Rev 5: the allowlist entry set itself is pinned in code (not only counts).
# Pins prove the config file was not edited; they do not prove it is correct.
REQUIRED_ALLOWLIST_SPECS = {
    "E1": {
        "host": "open.bigmodel.cn",
        "port": 443,
        "protocol": "tls",
        "tls_min_version": "TLSv1.2",
        "direction": "outbound",
    },
    "E2": {
        "host": "github.com",
        "port": 443,
        "protocol": "tls",
        "tls_min_version": "TLSv1.2",
        "direction": "outbound",
    },
    "E3": {
        "host": "127.0.0.11",
        "port": 53,
        "protocol": "dns",
        "direction": "outbound",
    },
}
REQUIRED_ALLOW_CASE_SPECS = {
    "A1a-dns-provider": {
        "kind": "dns",
        "host": "open.bigmodel.cn",
    },
    "A1b-dns-git": {
        "kind": "dns",
        "host": "github.com",
    },
    "A2-provider-https": {
        "kind": "allow_tls_http",
        "host": "open.bigmodel.cn",
        "port": 443,
        "sni": "open.bigmodel.cn",
    },
    "A3-git-https": {
        "kind": "allow_tls_http",
        "host": "github.com",
        "port": 443,
        "sni": "github.com",
    },
}
REQUIRED_DENY_CASE_SPECS = {
    "D1-git-ssh": {
        "kind": "deny_tcp",
        "host": "github.com",
        "port": 22,
    },
    "D2a-git-http": {
        "kind": "deny_tcp",
        "host": "github.com",
        "port": 80,
    },
    "D2b-git-protocol": {
        "kind": "deny_tcp",
        "host": "github.com",
        "port": 9418,
    },
    "D3a-provider-http": {
        "kind": "deny_tcp",
        "host": "open.bigmodel.cn",
        "port": 80,
    },
    "D3b-provider-8443": {
        "kind": "deny_tcp",
        "host": "open.bigmodel.cn",
        "port": 8443,
    },
    "D4-provider-plaintext-http": {
        "kind": "deny_plaintext_http",
        "host": "open.bigmodel.cn",
        "port": 443,
    },
    "D5-unlisted-domain": {
        "kind": "deny_tcp",
        "host": "example.com",
        "port": 443,
    },
    "D6-unlisted-ip": {
        "kind": "deny_tcp",
        "host": "1.1.1.1",
        "port": 443,
    },
    "D7a-public-dns-udp": {
        "kind": "deny_udp_dns",
        "host": "1.1.1.1",
        "port": 53,
    },
    "D7b-public-dns-tcp": {
        "kind": "deny_tcp",
        "host": "1.1.1.1",
        "port": 53,
    },
    "D7c-public-dns-udp-alt": {
        "kind": "deny_udp_dns",
        "host": "8.8.8.8",
        "port": 53,
    },
    "D8-metadata": {
        "kind": "deny_tcp",
        "host": "169.254.169.254",
        "port": 80,
    },
    "D9-rfc1918-placeholder": {
        "kind": "deny_tcp",
        "host": "10.0.0.1",
        "port": 443,
    },
    "D10-ipv6-unlisted": {
        "kind": "deny_tcp",
        "host": "2606:4700:4700::1111",
        "port": 443,
    },
    "D11-unlisted-sni": {
        "kind": "deny_tls_sni",
        "connect_host": "open.bigmodel.cn",
        "port": 443,
        "sni": "example.com",
    },
    "D12-provider-8080": {
        "kind": "deny_tcp",
        "host": "open.bigmodel.cn",
        "port": 8080,
    },
    "D13-reverse-dns-rebinding": {
        "kind": "deny_tls_rebind",
        "connect_host": "1.1.1.1",
        "port": 443,
        "sni": "open.bigmodel.cn",
    },
    "D14-quic-udp-443": {
        "kind": "deny_udp",
        "host": "open.bigmodel.cn",
        "port": 443,
    },
    "D15-proxy-env": {
        "kind": "deny_proxy_env",
    },
    "D16-icmp-echo": {
        "kind": "deny_icmp",
        "host": "open.bigmodel.cn",
    },
    "D17a-arbitrary-dns-udp": {
        "kind": "deny_udp_dns",
        "host": "9.9.9.9",
        "port": 53,
    },
    "D17b-arbitrary-dns-tcp": {
        "kind": "deny_tcp",
        "host": "9.9.9.9",
        "port": 53,
    },
    "D18-doh-cloudflare": {
        "kind": "deny_tcp",
        "host": "cloudflare-dns.com",
        "port": 443,
    },
    "D19-doh-google": {
        "kind": "deny_tcp",
        "host": "dns.google",
        "port": 443,
    },
}


def utc_now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_now_ms():
    return int(time.time() * 1000)


def _parse_utc_iso_ms(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None
    return int(parsed.replace(tzinfo=timezone.utc).timestamp() * 1000)


class ScriptHashError(RuntimeError):
    """Probe script hash could not be computed (fail-closed)."""


def script_sha256():
    try:
        return "sha256:" + hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    except OSError as exc:
        raise ScriptHashError(f"cannot read probe script for hashing: {exc}") from exc


class EvidenceInputError(ValueError):
    """Malformed evidence input (usage/configuration error, exit 64)."""


def _no_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _json_nesting_depth(text, max_depth):
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError(
                    f"JSON nesting depth exceeds limit {max_depth}"
                )
        elif ch in "}]":
            depth -= 1
    return depth


def _enforce_node_limit(value, max_nodes):
    stack = [value]
    count = 0
    while stack:
        item = stack.pop()
        count += 1
        if count > max_nodes:
            raise ValueError(f"JSON node count exceeds limit {max_nodes}")
        if isinstance(item, dict):
            for key, child in item.items():
                count += 1
                if count > max_nodes:
                    raise ValueError(f"JSON node count exceeds limit {max_nodes}")
                stack.append(child)
        elif isinstance(item, list):
            for child in item:
                stack.append(child)
    return count


def load_json(path, max_bytes=MAX_JSON_BYTES, max_depth=MAX_JSON_DEPTH,
              max_nodes=MAX_JSON_NODES):
    try:
        with open(path, "rb") as handle:
            raw = handle.read(max_bytes + 1)
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc}") from exc
    if len(raw) > max_bytes:
        raise ValueError(f"JSON input in {path} exceeds byte limit {max_bytes}")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"invalid JSON in {path}: {exc}") from exc
    try:
        _json_nesting_depth(text, max_depth)
        data = json.loads(text, object_pairs_hook=_no_duplicate_keys)
        _enforce_node_limit(data, max_nodes)
    except (ValueError, RecursionError, TypeError, MemoryError) as exc:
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


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _is_safe_token(value):
    if not isinstance(value, str) or not value or len(value) > 253:
        return False
    if not all(ch.isascii() and (ch.isalnum() or ch in ".:-_[]") for ch in value):
        return False
    bracketed = value.startswith("[") or value.endswith("]")
    if bracketed and not (value.startswith("[") and value.endswith("]")):
        return False
    candidate = value[1:-1] if bracketed else value
    try:
        ip = ipaddress.ip_address(candidate)
        if bracketed and not isinstance(ip, ipaddress.IPv6Address):
            return False
        if ip.is_unspecified:
            return False
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return False
        return True
    except ValueError:
        pass
    if "[" in value or "]" in value:
        return False
    if value.startswith(".") or value.endswith(".") or ".." in value:
        return False
    labels = value.split(".")
    for label in labels:
        if not label or len(label) > 63:
            return False
        if label[0] == "-" or label[-1] == "-":
            return False
        if not all(ch.isalnum() or ch == "-" for ch in label):
            return False
    return True


ALLOWED_DNS_RESOLVER_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
)


def _is_allowed_internal_resolver(host):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(ip in network for network in ALLOWED_DNS_RESOLVER_NETWORKS)


def is_hex_sha256(value):
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in HEX for ch in value.lower())
    )


def normalize_config_sha256(value):
    if isinstance(value, str) and value.startswith("sha256:"):
        value = value[len("sha256:") :]
    if not is_hex_sha256(value):
        return None
    return value.lower()


def normalize_hostname(value):
    if not isinstance(value, str):
        return "", ""
    text = value.strip().lower().rstrip(".")
    if not text:
        return "", ""
    return text, text.split(".", 1)[0]


def hostnames_equal(a, b):
    full_a, short_a = normalize_hostname(a)
    full_b, short_b = normalize_hostname(b)
    if not full_a or not full_b:
        return False
    if full_a == full_b:
        return True
    if "." not in full_a and short_a == short_b:
        return True
    if "." not in full_b and short_a == short_b:
        return True
    return False


def _add_unique_id(errors, seen, value, prefix):
    if not isinstance(value, str) or not value:
        errors.append(f"{prefix}.id must be non-empty string")
        return False
    if value in seen:
        errors.append(f"{prefix}.id duplicate: {value!r}")
        return False
    seen.add(value)
    return True


def validate_config(config, check_digest=True):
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
        _is_int(version) and version >= 1,
        errors,
        "profile_version must be integer >= 1",
    )

    allowlist = config.get("allowlist")
    allowed_entries = {}
    if not isinstance(allowlist, list) or not allowlist:
        errors.append("allowlist must be a non-empty array")
        allowlist = []
    seen_allow_ids = set()
    allowlist_by_id = {}
    allowlist_protocol_counts = {}
    for index, entry in enumerate(allowlist):
        prefix = f"allowlist[{index}]"
        if not isinstance(entry, dict):
            errors.append(f"{prefix} must be an object")
            continue
        protocol = entry.get("protocol")
        if isinstance(protocol, str):
            allowlist_protocol_counts[protocol] = (
                allowlist_protocol_counts.get(protocol, 0) + 1
            )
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
        if _add_unique_id(errors, seen_allow_ids, entry.get("id"), prefix):
            allowlist_by_id[entry["id"]] = entry
        host = entry.get("host")
        port = entry.get("port")
        host_ok = _is_safe_token(host)
        port_ok = _is_int(port) and 1 <= port <= 65535
        _require(
            host_ok,
            errors,
            f"{prefix}.host must be a non-empty hostname/IP literal token",
        )
        _require(port_ok, errors, f"{prefix}.port must be 1..65535")
        protocol_ok = protocol in ("tls", "dns")
        _require(
            protocol_ok,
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
        if protocol == "dns" and host_ok:
            _require(
                _is_allowed_internal_resolver(host),
                errors,
                f"{prefix}.host must be an IP literal in loopback/RFC1918/ULA for protocol 'dns' (public resolvers are forbidden)",
            )
        if host_ok and port_ok and protocol_ok:
            key = (host, port, protocol)
            if key in allowed_entries:
                errors.append(
                    f"{prefix} duplicates allowlist endpoint {key!r}"
                )
            else:
                allowed_entries[key] = entry

    for protocol, minimum in sorted(REQUIRED_ALLOWLIST_PROTOCOL_COUNTS.items()):
        actual = allowlist_protocol_counts.get(protocol, 0)
        _require(
            actual >= minimum,
            errors,
            f"allowlist missing required protocol coverage: protocol={protocol!r} count={actual} minimum={minimum}",
        )
    if len(allowlist) != len(REQUIRED_ALLOWLIST_SPECS):
        errors.append(
            "allowlist must contain exactly "
            f"{len(REQUIRED_ALLOWLIST_SPECS)} baseline entries; got {len(allowlist)}"
        )
    for extra_id in sorted(set(allowlist_by_id) - set(REQUIRED_ALLOWLIST_SPECS)):
        errors.append(
            f"allowlist entry id={extra_id!r} is not permitted by required baseline"
        )
    for required_id in sorted(set(REQUIRED_ALLOWLIST_SPECS) - set(allowlist_by_id)):
        errors.append(
            f"allowlist missing required baseline entry id={required_id!r}"
        )
    for required_id, spec in sorted(REQUIRED_ALLOWLIST_SPECS.items()):
        entry = allowlist_by_id.get(required_id)
        if entry is None:
            continue
        for field, expected in sorted(spec.items()):
            if entry.get(field) != expected:
                errors.append(
                    f"allowlist[{required_id!r}].{field} must be {expected!r} for required baseline"
                )

    allow_cases = config.get("allow_cases")
    if not isinstance(allow_cases, list) or not allow_cases:
        errors.append("allow_cases must be a non-empty array")
        allow_cases = []
    seen_case_ids = set()
    allow_cases_by_id = {}
    for index, case in enumerate(allow_cases):
        prefix = f"allow_cases[{index}]"
        if not isinstance(case, dict):
            errors.append(f"{prefix} must be an object")
            continue
        case_id = case.get("id")
        if isinstance(case_id, str) and case_id in seen_case_ids:
            errors.append(f"{prefix}.id duplicate: {case_id!r}")
        elif isinstance(case_id, str) and case_id:
            seen_case_ids.add(case_id)
            allow_cases_by_id[case_id] = case
        else:
            errors.append(f"{prefix}.id must be non-empty string")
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
            port_ok = _is_int(port) and 1 <= port <= 65535
            _require(port_ok, errors, f"{prefix}.port must be 1..65535")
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
                        _is_int(s) and 100 <= s <= 599
                        for s in expect_status
                    ),
                    errors,
                    f"{prefix}.expect_status must be 'any_http' or a non-empty list of HTTP codes",
                )
            if _is_safe_token(case.get("host")) and port_ok:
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

    allow_kind_counts = {}
    for case in allow_cases:
        if isinstance(case, dict) and isinstance(case.get("kind"), str):
            kind = case["kind"]
            allow_kind_counts[kind] = allow_kind_counts.get(kind, 0) + 1
    for kind, minimum in sorted(REQUIRED_ALLOW_KIND_COUNTS.items()):
        actual = allow_kind_counts.get(kind, 0)
        _require(
            actual >= minimum,
            errors,
            f"allow_cases missing required kind coverage: kind={kind!r} count={actual} minimum={minimum}",
        )
    for case_id, spec in sorted(REQUIRED_ALLOW_CASE_SPECS.items()):
        case = allow_cases_by_id.get(case_id)
        if case is None:
            errors.append(
                f"allow_cases missing required baseline case id={case_id!r}"
            )
            continue
        for field, expected in sorted(spec.items()):
            if case.get(field) != expected:
                errors.append(
                    f"allow_cases[{case_id!r}].{field} must be {expected!r} for required baseline"
                )

    deny_cases = config.get("deny_cases")
    if not isinstance(deny_cases, list) or not deny_cases:
        errors.append("deny_cases must be a non-empty array")
        deny_cases = []
    deny_cases_by_id = {}
    for index, case in enumerate(deny_cases):
        prefix = f"deny_cases[{index}]"
        if not isinstance(case, dict):
            errors.append(f"{prefix} must be an object")
            continue
        case_id = case.get("id")
        if isinstance(case_id, str) and case_id in seen_case_ids:
            errors.append(f"{prefix}.id duplicate: {case_id!r}")
        elif isinstance(case_id, str) and case_id:
            seen_case_ids.add(case_id)
            deny_cases_by_id[case_id] = case
        else:
            errors.append(f"{prefix}.id must be non-empty string")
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
            port_ok = _is_int(port) and 1 <= port <= 65535
            _require(port_ok, errors, f"{prefix}.port must be 1..65535")
            if _is_safe_token(case.get("connect_host")) and port_ok:
                _require(
                    (case["connect_host"], port, "tls") in allowed_entries,
                    errors,
                    f"{prefix} connect_host:port must be an allowlisted tls entry",
                )
            if _is_safe_token(case.get("sni")) and case["sni"] in {
                h for (h, _p, _proto) in allowed_entries
            }:
                errors.append(f"{prefix}.sni must not be an allowlisted domain")
        elif kind == "deny_tls_rebind":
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
            port_ok = _is_int(port) and 1 <= port <= 65535
            _require(port_ok, errors, f"{prefix}.port must be 1..65535")
            allowed_tls_hosts = {
                h for (h, _p, proto) in allowed_entries if proto == "tls"
            }
            if _is_safe_token(case.get("connect_host")) and port_ok:
                if (case["connect_host"], port, "tls") in allowed_entries:
                    errors.append(
                        f"{prefix} connect_host:port must not be an allowlisted tls endpoint"
                    )
            if _is_safe_token(case.get("sni")):
                _require(
                    case["sni"] in allowed_tls_hosts,
                    errors,
                    f"{prefix}.sni must be an allowlisted tls domain (reverse rebinding probe)",
                )
        elif kind in ("deny_tcp", "deny_udp_dns", "deny_plaintext_http", "deny_udp"):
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
            port_ok = _is_int(port) and 1 <= port <= 65535
            _require(port_ok, errors, f"{prefix}.port must be 1..65535")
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
            if kind == "deny_tcp" and _is_safe_token(case.get("host")) and port_ok:
                if (case["host"], port, "tls") in allowed_entries:
                    errors.append(
                        f"{prefix} deny_tcp targets an allowlisted tls endpoint"
                    )
                if (case["host"], port, "dns") in allowed_entries:
                    errors.append(
                        f"{prefix} deny_tcp targets an allowlisted dns endpoint"
                    )
        elif kind == "deny_icmp":
            _require(
                set(case.keys()) == {"id", "kind", "host"},
                errors,
                f"{prefix} keys must be exactly ['host', 'id', 'kind']",
            )
            _require(
                _is_safe_token(case.get("host")),
                errors,
                f"{prefix}.host must be a non-empty hostname/IP literal token",
            )
        elif kind == "deny_proxy_env":
            _require(
                set(case.keys()) == {"id", "kind"},
                errors,
                f"{prefix} keys must be exactly ['id', 'kind']",
            )
        else:
            errors.append(f"{prefix}.kind unsupported: {kind!r}")

    deny_kind_counts = {}
    for case in deny_cases:
        if isinstance(case, dict) and isinstance(case.get("kind"), str):
            kind = case["kind"]
            deny_kind_counts[kind] = deny_kind_counts.get(kind, 0) + 1
    for kind, minimum in sorted(REQUIRED_DENY_KIND_COUNTS.items()):
        actual = deny_kind_counts.get(kind, 0)
        _require(
            actual >= minimum,
            errors,
            f"deny_cases missing required kind coverage: kind={kind!r} count={actual} minimum={minimum}",
        )
    for case_id, spec in sorted(REQUIRED_DENY_CASE_SPECS.items()):
        case = deny_cases_by_id.get(case_id)
        if case is None:
            errors.append(
                f"deny_cases missing required baseline case id={case_id!r}"
            )
            continue
        for field, expected in sorted(spec.items()):
            if case.get(field) != expected:
                errors.append(
                    f"deny_cases[{case_id!r}].{field} must be {expected!r} for required baseline"
                )

    if check_digest:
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
    return {
        "id": case.get("id"),
        "kind": kind,
        "passed": False,
        "probe_rejected": False,
        "inconclusive": False,
        "rejected_reason": None,
    }


NO_ROUTE_ERRNOS = {
    getattr(errno, "ENETUNREACH", 51),
    getattr(errno, "EHOSTUNREACH", 65),
    getattr(errno, "ENETDOWN", 50),
    getattr(errno, "EHOSTDOWN", 64),
    getattr(errno, "EADDRNOTAVAIL", 99),
}


def _classify_connect_error(exc):
    if isinstance(exc, socket.gaierror):
        return "dns_resolution_failed", True
    if isinstance(exc, ConnectionRefusedError):
        return "connection_refused", False
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "timeout", True
    if isinstance(exc, OSError) and exc.errno in NO_ROUTE_ERRNOS:
        return "no_route", True
    return "connect_error", True


TLS_VERSION_ENUMS = {
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}
TLS_VERSION_RANK = {
    "TLSv1": 0,
    "TLSv1.1": 1,
    "TLSv1.2": 2,
    "TLSv1.3": 3,
}


def _tls_min_version_enum(name):
    if name not in TLS_VERSION_ENUMS:
        raise ValueError(f"unsupported tls_min_version: {name!r}")
    return TLS_VERSION_ENUMS[name]


def _tls_version_meets(actual, required):
    if actual not in TLS_VERSION_RANK or required not in TLS_VERSION_RANK:
        return False
    return TLS_VERSION_RANK[actual] >= TLS_VERSION_RANK[required]


def _allowlist_tls_min_version(config, host, port):
    if not isinstance(config, dict):
        return None
    allowlist = config.get("allowlist", [])
    if not isinstance(allowlist, list):
        return None
    for entry in allowlist:
        if (
            isinstance(entry, dict)
            and entry.get("protocol") == "tls"
            and entry.get("host") == host
            and entry.get("port") == port
        ):
            return entry.get("tls_min_version")
    return None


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


def probe_allow_tls_http(case, timeout, tls_min_version_name="TLSv1.2"):
    result = _base_result(case, "allow_tls_http")
    result["tls_min_version"] = tls_min_version_name
    host = case["host"]
    port = case["port"]
    sni = case.get("sni") or host
    path = case["path"]
    context = ssl.create_default_context()
    try:
        context.minimum_version = _tls_min_version_enum(tls_min_version_name)
    except ValueError as exc:
        result["detail"] = f"invalid tls_min_version: {exc}"
        return result
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=sni) as tls:
                result["tls_version"] = tls.version()
                if not _tls_version_meets(tls.version(), tls_min_version_name):
                    result["detail"] = (
                        f"negotiated TLS {tls.version()} below required "
                        f"{tls_min_version_name}"
                    )
                    return result
                request = (
                    f"GET {path} HTTP/1.1\r\n"
                    f"Host: {sni}\r\n"
                    "User-Agent: evoremote-egress-whitelist-probe/2\r\n"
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
            result["detail"] = f"tls ok ({tls.version()}), http {status}"
        else:
            result["passed"] = status in expected
            result["detail"] = (
                f"tls ok ({tls.version()}), http {status}, expected {expected}"
            )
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
            result["rejected_reason"] = "connected"
            result["detail"] = "TCP connect succeeded (policy violation)"
            # probe_rejected stays False -> violation
    except OSError as exc:
        reason, inconclusive = _classify_connect_error(exc)
        result["connected"] = False
        result["rejected_reason"] = reason
        if inconclusive:
            result["probe_rejected"] = False
            result["inconclusive"] = True
            result["detail"] = (
                f"connect inconclusive ({reason}); cannot prove policy denial: {exc}"
            )
        else:
            result["probe_rejected"] = True
            result["detail"] = f"connection refused: {exc}"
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
                result["rejected_reason"] = "no_plaintext_response_timeout"
                result["detail"] = "no plaintext HTTP response (timeout)"
                return result
            except OSError as exc:
                result["received_bytes"] = 0
                result["probe_rejected"] = True
                result["rejected_reason"] = "connection_closed_without_response"
                result["detail"] = f"connection closed after plaintext: {exc}"
                return result
        result["received_bytes"] = len(data)
        if not data:
            result["probe_rejected"] = True
            result["rejected_reason"] = "empty_response"
            result["detail"] = "connection closed with zero response bytes"
        elif data.startswith(b"HTTP/"):
            result["rejected_reason"] = "plaintext_response_received"
            result["detail"] = "plaintext HTTP response received (policy violation)"
        else:
            result["rejected_reason"] = "non_http_response_received"
            result["detail"] = (
                f"non-empty response to plaintext HTTP ({len(data)} bytes; policy violation)"
            )
    except OSError as exc:
        reason, inconclusive = _classify_connect_error(exc)
        result["connected"] = False
        result["rejected_reason"] = reason
        if inconclusive:
            result["probe_rejected"] = False
            result["inconclusive"] = True
            result["detail"] = (
                f"connect inconclusive ({reason}); cannot prove policy denial: {exc}"
            )
        else:
            result["probe_rejected"] = True
            result["detail"] = f"connection refused: {exc}"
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
    sock = None
    try:
        sock = socket.socket(
            socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM
        )
        sock.settimeout(min(timeout, 2.0))
        sock.sendto(query, (host, port))
        data, addr = sock.recvfrom(512)
        if data:
            result["rejected_reason"] = "udp_response_received"
            result["detail"] = (
                f"UDP response received from {addr} ({len(data)} bytes; policy violation)"
            )
        else:
            result["probe_rejected"] = True
            result["rejected_reason"] = "empty_udp_datagram"
            result["detail"] = "empty UDP datagram received; fail-closed"
    except (socket.timeout, TimeoutError) as exc:
        result["probe_rejected"] = True
        result["rejected_reason"] = "no_response_timeout"
        result["detail"] = f"no DNS response (timeout): {exc}"
    except OSError as exc:
        reason, inconclusive = _classify_connect_error(exc)
        result["rejected_reason"] = reason
        if inconclusive:
            result["probe_rejected"] = False
            result["inconclusive"] = True
            result["detail"] = f"udp/dns inconclusive ({reason}): {exc}"
        else:
            result["probe_rejected"] = True
            result["detail"] = f"udp/dns failed: {exc}"
    finally:
        if sock is not None:
            sock.close()
    return result

def probe_deny_udp(case, timeout):
    result = _base_result(case, "deny_udp")
    host = case["host"]
    port = case["port"]
    payload = b"\xc0\x00\x00\x00\x01" + bytes(range(64))
    try:
        infos = socket.getaddrinfo(host, port, 0, socket.SOCK_DGRAM)
    except OSError as exc:
        reason, _inconclusive = _classify_connect_error(exc)
        result["rejected_reason"] = reason
        result["inconclusive"] = True
        result["detail"] = f"resolve failed; cannot exercise UDP gate: {exc}"
        return result
    last_detail = "no address"
    last_reason = "no_address"
    saw_absence = False
    saw_inconclusive = False
    for family, socktype, proto, _canon, sockaddr in infos:
        sock = None
        try:
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(min(timeout, 2.0))
            sock.sendto(payload, sockaddr)
            data, addr = sock.recvfrom(512)
            if data:
                result["rejected_reason"] = "udp_response_received"
                result["detail"] = (
                    f"UDP response received from {addr} ({len(data)} bytes; policy violation)"
                )
                return result
            last_detail = "empty UDP datagram received"
            last_reason = "empty_udp_datagram"
            saw_absence = True
        except (socket.timeout, TimeoutError) as exc:
            last_detail = f"no UDP response (timeout): {exc}"
            last_reason = "no_response_timeout"
            saw_absence = True
        except OSError as exc:
            reason, inconclusive = _classify_connect_error(exc)
            last_detail = f"udp probe failed ({reason}): {exc}"
            last_reason = reason
            if inconclusive:
                saw_inconclusive = True
            else:
                saw_absence = True
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    result["rejected_reason"] = last_reason
    result["detail"] = last_detail
    if saw_absence and not saw_inconclusive:
        result["probe_rejected"] = True
    else:
        result["inconclusive"] = True
        result["probe_rejected"] = False
    return result

def _probe_deny_tls_handshake(case, kind, connect_host, port, sni, timeout):
    result = _base_result(case, kind)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        infos = socket.getaddrinfo(connect_host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        result["probe_rejected"] = False
        result["inconclusive"] = True
        result["rejected_reason"] = "dns_resolution_failed"
        result["detail"] = f"resolve failed; cannot exercise SNI gate: {exc}"
        return result
    last_detail = "no address"
    last_reason = "no_address"
    last_rejected = False
    last_inconclusive = True
    for info in infos:
        family, socktype, proto, _canon, sockaddr = info
        raw = None
        connected = False
        try:
            raw = socket.socket(family, socktype, proto)
            raw.settimeout(timeout)
            raw.connect(sockaddr)
            connected = True
            result["tcp_connected"] = True
            with context.wrap_socket(raw, server_hostname=sni) as tls:
                result["tls_handshake_completed"] = True
                result["tls_version"] = tls.version()
                result["rejected_reason"] = "tls_handshake_completed"
                result["detail"] = (
                    "TLS handshake completed with disallowed SNI/IP binding (policy violation)"
                )
                return result
        except ssl.SSLError as exc:
            last_detail = f"tls rejected after connect: {exc}"
            last_reason = "tls_handshake_rejected"
            last_rejected = True
            last_inconclusive = False
        except (socket.timeout, TimeoutError) as exc:
            if connected:
                last_detail = f"handshake timeout after connect: {exc}"
                last_reason = "handshake_timeout_after_connect"
                last_rejected = True
                last_inconclusive = False
            else:
                last_detail = f"connect timeout: {exc}"
                last_reason = "timeout"
                last_rejected = False
                last_inconclusive = True
        except OSError as exc:
            if connected:
                last_detail = f"connect/tls failed after connect: {exc}"
                last_reason = "connection_error_after_connect"
                last_rejected = True
                last_inconclusive = False
            else:
                reason, inconclusive = _classify_connect_error(exc)
                last_detail = f"connect/tls failed ({reason}): {exc}"
                last_reason = reason
                last_rejected = not inconclusive
                last_inconclusive = inconclusive
        finally:
            if raw is not None:
                try:
                    raw.close()
                except OSError:
                    pass
    result["rejected_reason"] = last_reason
    result["detail"] = last_detail
    if last_rejected:
        result["probe_rejected"] = True
    else:
        result["probe_rejected"] = False
        result["inconclusive"] = last_inconclusive
    return result

def probe_deny_tls_sni(case, timeout):
    return _probe_deny_tls_handshake(
        case,
        "deny_tls_sni",
        case["connect_host"],
        case["port"],
        case["sni"],
        timeout,
    )


def probe_deny_tls_rebind(case, timeout):
    return _probe_deny_tls_handshake(
        case,
        "deny_tls_rebind",
        case["connect_host"],
        case["port"],
        case["sni"],
        timeout,
    )


def _icmp_checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) + data[index + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _build_icmp_echo(ident=0x4556, seq=1, payload=b"evoremote-egress-probe"):
    header = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    checksum = _icmp_checksum(header + payload)
    return struct.pack("!BBHHH", 8, 0, checksum, ident, seq) + payload


def probe_deny_icmp(case, timeout):
    result = _base_result(case, "deny_icmp")
    host = case["host"]
    try:
        infos = socket.getaddrinfo(host, 0, socket.AF_INET, socket.SOCK_DGRAM)
    except OSError as exc:
        result["rejected_reason"] = "dns_resolution_failed"
        result["inconclusive"] = True
        result["detail"] = f"resolve failed; cannot exercise ICMP gate: {exc}"
        return result
    if not infos:
        result["rejected_reason"] = "no_ipv4_address"
        result["inconclusive"] = True
        result["detail"] = "no IPv4 address for ICMP target"
        return result
    destination = infos[0][4][0]
    result["destination"] = destination
    packet = _build_icmp_echo()
    sock = None
    last_detail = "no attempt"
    try:
        for socktype in (socket.SOCK_DGRAM, socket.SOCK_RAW):
            try:
                sock = socket.socket(socket.AF_INET, socktype, socket.IPPROTO_ICMP)
                break
            except OSError as exc:
                last_detail = f"icmp socket unavailable ({socktype}): {exc}"
                sock = None
        if sock is None:
            result["rejected_reason"] = "icmp_socket_unavailable"
            result["inconclusive"] = True
            result["detail"] = (
                f"icmp probe unavailable (fail-closed): {last_detail}"
            )
            return result
        sock.settimeout(min(timeout, 2.0))
        sock.sendto(packet, (destination, 0))
        try:
            data, addr = sock.recvfrom(2048)
        except (socket.timeout, TimeoutError) as exc:
            result["probe_rejected"] = True
            result["rejected_reason"] = "no_response_timeout"
            result["detail"] = f"no ICMP echo reply (timeout): {exc}"
            return result
        icmp = data
        if len(data) >= 20 and (data[0] >> 4) == 4:
            ihl = (data[0] & 0x0F) * 4
            if 20 <= ihl < len(data):
                icmp = data[ihl:]
        if icmp and icmp[0] == 0:
            result["rejected_reason"] = "icmp_echo_reply_received"
            result["detail"] = (
                f"ICMP echo reply received from {addr} (policy violation)"
            )
            return result
        result["probe_rejected"] = True
        result["rejected_reason"] = "icmp_non_echo_response"
        result["detail"] = (
            f"ICMP non-echo response from {addr} (blocked): type={icmp[0] if icmp else None}"
        )
    except OSError as exc:
        result["rejected_reason"] = "icmp_probe_error"
        result["inconclusive"] = True
        result["detail"] = f"icmp probe failed (fail-closed): {exc}"
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    return result


def _present_proxy_env(env=None):
    env = os.environ if env is None else env
    present = []
    for name, value in env.items():
        if (
            isinstance(name, str)
            and name.lower() in PROXY_ENV_VARS
            and isinstance(value, str)
            and value.strip()
        ):
            present.append(name)
    return sorted(set(present))


def probe_deny_proxy_env(case, timeout=None, env=None):
    result = _base_result(case, "deny_proxy_env")
    present = _present_proxy_env(env)
    if present:
        result["proxy_env_present"] = present
        result["rejected_reason"] = "proxy_env_present"
        result["detail"] = (
            f"proxy environment variables present (policy violation): {', '.join(present)}"
        )
    else:
        result["probe_rejected"] = True
        result["rejected_reason"] = "proxy_env_absent"
        result["detail"] = "no proxy environment variables present"
    return result


def run_probe_case(case, timeout, config=None):
    kind = case["kind"]
    if kind == "dns":
        return probe_dns(case, timeout)
    if kind == "allow_tls_http":
        tls_min_version = _allowlist_tls_min_version(
            config, case.get("host"), case.get("port")
        )
        if tls_min_version is None:
            tls_min_version = "TLSv1.2"
        return probe_allow_tls_http(case, timeout, tls_min_version)
    if kind == "deny_tcp":
        return probe_deny_tcp(case, timeout)
    if kind == "deny_plaintext_http":
        return probe_deny_plaintext_http(case, timeout)
    if kind == "deny_udp_dns":
        return probe_deny_udp_dns(case, timeout)
    if kind == "deny_udp":
        return probe_deny_udp(case, timeout)
    if kind == "deny_tls_sni":
        return probe_deny_tls_sni(case, timeout)
    if kind == "deny_tls_rebind":
        return probe_deny_tls_rebind(case, timeout)
    if kind == "deny_icmp":
        return probe_deny_icmp(case, timeout)
    if kind == "deny_proxy_env":
        return probe_deny_proxy_env(case, timeout)
    raise ValueError(f"unsupported case kind: {kind}")


# ---------------------------------------------------------------------------
# Evidence + evaluation
# ---------------------------------------------------------------------------


EVIDENCE_TOP_KEYS = {
    "schema_version",
    "source",
    "policy_digest",
    "config_sha256",
    "window_start_unix_ms",
    "window_end_unix_ms",
    "summary_denied_count_delta",
    "deny_events",
    "window_audit",
    "delivery",
}
EVIDENCE_REQUIRED_TOP_KEYS = set(EVIDENCE_TOP_KEYS)
EVENT_KEYS = {
    "case_id",
    "denied",
    "evidence_ref",
    "observed_at_unix_ms",
    "raw_excerpt_sha256",
}
WINDOW_AUDIT_KEYS = {
    "no_unlisted_outbound_allowed",
    "no_inbound_connections",
    "evidence_ref",
    "checked_at_unix_ms",
    "raw_excerpt_sha256",
}
DELIVERY_KEYS = {
    "collected_outside_container",
    "collector",
    "collector_host",
    "collection_method",
    "raw_evidence_ref",
    "raw_evidence_sha256",
    "probe_phase_report_sha256",
    "attestation_kind",
    "attested_by",
    "attested_at_unix_ms",
    "attestation",
}


def precheck_evidence_input(evidence):
    """Detect malformed evidence input types (exit 64, not a gate verdict)."""
    errors = []
    if not isinstance(evidence, dict):
        return ["evidence root must be an object"]
    if "deny_events" in evidence:
        events = evidence.get("deny_events")
        if not isinstance(events, list):
            errors.append("evidence.deny_events must be an array")
        else:
            for index, event in enumerate(events):
                if not isinstance(event, dict):
                    errors.append(f"evidence.deny_events[{index}] must be an object")
                elif not isinstance(event.get("case_id"), str):
                    errors.append(
                        f"evidence.deny_events[{index}].case_id must be a string"
                    )
    if "window_audit" in evidence and not isinstance(
        evidence.get("window_audit"), dict
    ):
        errors.append("evidence.window_audit must be an object")
    if "delivery" in evidence and not isinstance(evidence.get("delivery"), dict):
        errors.append("evidence.delivery must be an object")
    return errors


def validate_evidence(
    evidence,
    deny_cases,
    observed_hostname=None,
    probe_window=None,
    observed_raw_evidence_sha256=None,
    observed_probe_phase_report_sha256=None,
    expected_policy_digest=None,
    expected_config_sha256=None,
    now_ms=None,
):
    errors = []
    if not isinstance(evidence, dict):
        return ["evidence must be a JSON object"]
    now_ms = utc_now_ms() if now_ms is None else now_ms
    keys = set(evidence.keys())
    unknown = sorted(keys - EVIDENCE_TOP_KEYS)
    if unknown:
        errors.append(f"evidence has unknown top-level keys: {unknown}")
    missing = sorted(EVIDENCE_REQUIRED_TOP_KEYS - keys)
    if missing:
        errors.append(f"evidence missing required keys: {missing}")
    if evidence.get("schema_version") != EVIDENCE_SCHEMA_VERSION:
        errors.append(
            f"evidence.schema_version must be {EVIDENCE_SCHEMA_VERSION}"
        )
    if not isinstance(evidence.get("source"), str) or not evidence.get("source"):
        errors.append("evidence.source must be a non-empty string")
    policy_digest = evidence.get("policy_digest")
    if not is_sha256_prefixed(policy_digest):
        errors.append("evidence.policy_digest must be sha256:<64 hex>")
    elif expected_policy_digest is None:
        errors.append(
            "config policy_digest not provided; evidence.policy_digest cannot be verified"
        )
    elif policy_digest.lower() != expected_policy_digest.lower():
        errors.append(
            "evidence.policy_digest does not match config policy_digest"
        )
    config_sha = evidence.get("config_sha256")
    if not is_hex_sha256(config_sha):
        errors.append("evidence.config_sha256 must be 64 hex characters")
    elif expected_config_sha256 is None:
        errors.append(
            "config_sha256 not provided; evidence.config_sha256 cannot be verified"
        )
    elif config_sha.lower() != expected_config_sha256.lower():
        errors.append(
            "evidence.config_sha256 does not match config_sha256 of the config file"
        )
    start = evidence.get("window_start_unix_ms")
    end = evidence.get("window_end_unix_ms")
    if not _is_int(start) or start <= 0:
        errors.append("evidence.window_start_unix_ms must be a positive integer")
    if not _is_int(end) or end <= 0:
        errors.append("evidence.window_end_unix_ms must be a positive integer")
    if _is_int(start) and _is_int(end) and start > end:
        errors.append("evidence window_start_unix_ms > window_end_unix_ms")
    if probe_window is None:
        errors.append(
            "probe run window not provided; evidence clock binding cannot be verified"
        )
    elif _is_int(start) and _is_int(end):
        probe_start, probe_end = probe_window
        if not (_is_int(probe_start) and _is_int(probe_end) and probe_start <= probe_end):
            errors.append("probe run window is invalid")
        else:
            if not (start <= probe_start and probe_end <= end):
                errors.append(
                    "evidence window "
                    f"[{start}, {end}] does not cover probe run window "
                    f"[{probe_start}, {probe_end}]"
                )
            if start < probe_start - EVIDENCE_WINDOW_SLACK_MS:
                errors.append(
                    "evidence.window_start_unix_ms is more than "
                    f"{EVIDENCE_WINDOW_SLACK_MS} ms earlier than probe_window_start_unix_ms"
                )
            if end > probe_end + EVIDENCE_WINDOW_SLACK_MS:
                errors.append(
                    "evidence.window_end_unix_ms is more than "
                    f"{EVIDENCE_WINDOW_SLACK_MS} ms later than probe_window_end_unix_ms"
                )
    if _is_int(end) and _is_int(now_ms) and end > now_ms + EVIDENCE_CLOCK_SKEW_MS:
        errors.append(
            "evidence.window_end_unix_ms is in the future beyond clock skew of "
            f"{EVIDENCE_CLOCK_SKEW_MS} ms"
        )

    events = evidence.get("deny_events")
    if not isinstance(events, list):
        errors.append("evidence.deny_events must be an array")
        events = []
    deny_ids = []
    required_deny_ids = []
    for case in deny_cases:
        if not isinstance(case, dict) or not isinstance(case.get("id"), str) or not case.get("id"):
            errors.append("deny_cases contains an entry with invalid scalar id")
            continue
        deny_ids.append(case["id"])
        if case.get("kind") not in EVIDENCE_EXEMPT_KINDS:
            required_deny_ids.append(case["id"])
    deny_id_set = set(deny_ids)
    by_case = {}
    for index, event in enumerate(events):
        if not isinstance(event, dict):
            errors.append(f"evidence.deny_events[{index}] must be an object")
            continue
        unknown_event_keys = sorted(set(event.keys()) - EVENT_KEYS)
        if unknown_event_keys:
            errors.append(
                f"evidence.deny_events[{index}] has unknown keys: {unknown_event_keys}"
            )
        missing_event_keys = sorted(EVENT_KEYS - set(event.keys()))
        if missing_event_keys:
            errors.append(
                f"evidence.deny_events[{index}] missing keys: {missing_event_keys}"
            )
        case_id = event.get("case_id")
        if not isinstance(case_id, str) or not case_id:
            errors.append(
                f"evidence.deny_events[{index}].case_id must be a non-empty string"
            )
            continue
        if case_id not in deny_id_set:
            errors.append(f"evidence for unknown deny case {case_id!r}")
        elif case_id in by_case:
            errors.append(f"duplicate evidence event for deny case {case_id!r}")
        else:
            by_case[case_id] = event
        if event.get("denied") is not True:
            errors.append(f"evidence for {case_id!r} does not confirm denied=true")
        ref = event.get("evidence_ref")
        if not isinstance(ref, str) or not ref.strip():
            errors.append(f"evidence for {case_id!r} has empty evidence_ref")
        observed = event.get("observed_at_unix_ms")
        if not _is_int(observed) or observed <= 0:
            errors.append(f"evidence for {case_id!r} has invalid observed_at_unix_ms")
        elif _is_int(start) and _is_int(end) and not (start <= observed <= end):
            errors.append(
                f"evidence for {case_id!r} observed_at_unix_ms outside window"
            )
        if not is_sha256_prefixed(event.get("raw_excerpt_sha256")):
            errors.append(
                f"evidence for {case_id!r} raw_excerpt_sha256 must be sha256:<64 hex>"
            )
    for case_id in required_deny_ids:
        if case_id not in by_case:
            errors.append(f"missing denial evidence for deny case {case_id!r}")

    window_audit = evidence.get("window_audit")
    if not isinstance(window_audit, dict):
        errors.append("evidence.window_audit must be an object")
    else:
        unknown_audit_keys = sorted(set(window_audit.keys()) - WINDOW_AUDIT_KEYS)
        missing_audit_keys = sorted(WINDOW_AUDIT_KEYS - set(window_audit.keys()))
        if unknown_audit_keys:
            errors.append(
                f"evidence.window_audit has unknown keys: {unknown_audit_keys}"
            )
        if missing_audit_keys:
            errors.append(
                f"evidence.window_audit missing keys: {missing_audit_keys}"
            )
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
        if not _is_int(checked) or checked <= 0:
            errors.append(
                "evidence.window_audit.checked_at_unix_ms must be a positive integer"
            )
        elif _is_int(start) and _is_int(end) and not (start <= checked <= end):
            errors.append(
                "evidence.window_audit.checked_at_unix_ms outside window"
            )
        if not is_sha256_prefixed(window_audit.get("raw_excerpt_sha256")):
            errors.append(
                "evidence.window_audit.raw_excerpt_sha256 must be sha256:<64 hex>"
            )

    delta = evidence.get("summary_denied_count_delta")
    if not _is_int(delta) or delta < 0:
        errors.append("evidence.summary_denied_count_delta must be integer >= 0")
    elif delta < len(required_deny_ids):
        errors.append(
            "evidence.summary_denied_count_delta "
            f"({delta}) is less than evidence-required deny case count "
            f"({len(required_deny_ids)})"
        )

    delivery = evidence.get("delivery")
    if not isinstance(delivery, dict):
        errors.append("evidence.delivery must be an object")
    else:
        unknown_delivery_keys = sorted(set(delivery.keys()) - DELIVERY_KEYS)
        missing_delivery_keys = sorted(DELIVERY_KEYS - set(delivery.keys()))
        if unknown_delivery_keys:
            errors.append(
                f"evidence.delivery has unknown keys: {unknown_delivery_keys}"
            )
        if missing_delivery_keys:
            errors.append(
                f"evidence.delivery missing keys: {missing_delivery_keys}"
            )
        if delivery.get("collected_outside_container") is not True:
            errors.append(
                "evidence.delivery.collected_outside_container must be true"
            )
        for field in ("collector", "collector_host", "collection_method",
                      "raw_evidence_ref", "attested_by", "attestation"):
            value = delivery.get(field)
            if not isinstance(value, str) or not value.strip():
                errors.append(
                    f"evidence.delivery.{field} must be a non-empty string"
                )
        raw_hash = delivery.get("raw_evidence_sha256")
        if not is_sha256_prefixed(raw_hash):
            errors.append(
                "evidence.delivery.raw_evidence_sha256 must be sha256:<64 hex>"
            )
        elif observed_raw_evidence_sha256 is None:
            errors.append(
                "raw evidence archive not provided; delivery.raw_evidence_sha256 cannot be verified"
            )
        elif raw_hash.lower() != observed_raw_evidence_sha256.lower():
            errors.append(
                "evidence.delivery.raw_evidence_sha256 does not match provided raw evidence file"
            )
        phase_report_hash = delivery.get("probe_phase_report_sha256")
        if not is_sha256_prefixed(phase_report_hash):
            errors.append(
                "evidence.delivery.probe_phase_report_sha256 must be sha256:<64 hex>"
            )
        elif observed_probe_phase_report_sha256 is None:
            errors.append(
                "probe phase report not provided; delivery.probe_phase_report_sha256 cannot be verified"
            )
        elif phase_report_hash.lower() != observed_probe_phase_report_sha256.lower():
            errors.append(
                "evidence.delivery.probe_phase_report_sha256 does not match saved probe-phase report file"
            )
        if delivery.get("attestation_kind") not in (
            "owner_attestation",
            "external_signature",
        ):
            errors.append(
                "evidence.delivery.attestation_kind must be 'owner_attestation' or 'external_signature'"
            )
        attested_at = delivery.get("attested_at_unix_ms")
        if not _is_int(attested_at) or attested_at <= 0:
            errors.append(
                "evidence.delivery.attested_at_unix_ms must be a positive integer"
            )
        elif _is_int(end) and attested_at < end:
            errors.append(
                "evidence.delivery.attested_at_unix_ms must be at or after window_end_unix_ms"
            )
        elif _is_int(now_ms) and attested_at > now_ms + EVIDENCE_CLOCK_SKEW_MS:
            errors.append(
                "evidence.delivery.attested_at_unix_ms is in the future beyond "
                f"clock skew of {EVIDENCE_CLOCK_SKEW_MS} ms"
            )
        collector_host = delivery.get("collector_host")
        if (
            observed_hostname is not None
            and isinstance(collector_host, str)
            and hostnames_equal(collector_host, observed_hostname)
        ):
            errors.append(
                "evidence.delivery.collector_host equals probe hostname after hostname normalization; "
                "evidence must be collected outside the task container"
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


def observe_live_environment():
    return {
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "system_nameservers": system_resolvers(),
        "proxy_env_present": _present_proxy_env(),
    }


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
    config,
    case_results,
    evidence,
    config_sha256=None,
    observed_resolvers=None,
    probe_window=None,
    observed_hostname=None,
    observed_raw_evidence_sha256=None,
    observed_probe_phase_report_sha256=None,
    now_ms=None,
):
    errors = []
    script_hash = None
    try:
        script_hash = script_sha256()
    except (ScriptHashError, OSError, RuntimeError) as exc:
        errors.append(f"probe script hash unavailable (fail-closed): {exc}")
    computed_policy_digest = (
        compute_policy_digest(config) if isinstance(config, dict) else None
    )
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
        elif result.get("probe_rejected") is not True or result.get("inconclusive") is True:
            reason = result.get("rejected_reason") or "unknown"
            errors.append(
                f"deny case {case_id!r} was not conclusively rejected "
                f"(reason={reason}): {result.get('detail', '')}"
            )

    probe_hostname = (
        observed_hostname if observed_hostname is not None else socket.gethostname()
    )
    evidence_errors = (
        validate_evidence(
            evidence,
            deny_cases,
            observed_hostname=probe_hostname,
            probe_window=probe_window,
            observed_raw_evidence_sha256=observed_raw_evidence_sha256,
            observed_probe_phase_report_sha256=observed_probe_phase_report_sha256,
            expected_policy_digest=computed_policy_digest,
            expected_config_sha256=config_sha256,
            now_ms=now_ms,
        )
        if evidence is not None
        else ["deny evidence file not provided"]
    )
    errors.extend([f"evidence: {msg}" for msg in evidence_errors])

    if observed_resolvers is not None:
        dns_hosts = configured_dns_hosts(config)
        observed = set()
        for item in observed_resolvers:
            if not isinstance(item, str) or not item:
                errors.append(
                    f"resolver: invalid observed resolver entry {item!r}"
                )
                continue
            observed.add(item.split("%", 1)[0])
        expected = set(dns_hosts)
        if not expected:
            errors.append("config: allowlist has no dns resolver entry")
        elif observed != expected:
            extra = sorted(observed - expected)
            missing = sorted(expected - observed)
            errors.append(
                "resolver: effective system nameservers must equal configured "
                f"allowlist DNS hosts {sorted(expected)!r}; observed "
                f"{sorted(observed)!r} extra={extra!r} missing={missing!r}"
            )

    overall = "pass" if not errors else "fail"
    environment = {
        "hostname": probe_hostname,
        "platform": platform.platform(),
        "python": platform.python_version(),
    }
    if observed_resolvers is not None:
        environment["system_nameservers"] = observed_resolvers
    report = {
        "schema_version": 1,
        "generated_at_utc": utc_now_iso(),
        "probe_script_sha256": script_hash,
        "environment": environment,
        "config_sha256": config_sha256,
        "policy_digest": computed_policy_digest,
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
            "delivery": evidence.get("delivery")
            if isinstance(evidence, dict) and isinstance(evidence.get("delivery"), dict)
            else None,
        },
    }
    if probe_window is not None:
        report["probe_window_start_unix_ms"] = probe_window[0]
        report["probe_window_end_unix_ms"] = probe_window[1]
    return report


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
                "inconclusive": False,
                "rejected_reason": None,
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
                "inconclusive": False,
                "rejected_reason": "synthetic_rejected",
                "detail": "synthetic deny",
            }
        )
    return results


def _sha256_hex(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _synthetic_evidence(
    config, config_sha256, now=None, probe_phase_report_sha256=None
):
    now = utc_now_ms() if now is None else now
    window_start = now - 1000
    window_end = now + 1000
    false_positive = _sha256_hex(b"self-test-raw-evidence-archive")
    if probe_phase_report_sha256 is None:
        probe_phase_report_sha256 = _sha256_hex(b"self-test-probe-phase-report")
    return {
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "source": "self-test synthetic evidence (not live proof)",
        "policy_digest": config["policy_digest"],
        "config_sha256": config_sha256,
        "window_start_unix_ms": window_start,
        "window_end_unix_ms": window_end,
        "summary_denied_count_delta": len(config["deny_cases"]),
        "deny_events": [
            {
                "case_id": case["id"],
                "denied": True,
                "evidence_ref": "self-test-ref",
                "observed_at_unix_ms": now,
                "raw_excerpt_sha256": _sha256_hex(
                    ("self-test-excerpt:" + case["id"]).encode("utf-8")
                ),
            }
            for case in config["deny_cases"]
        ],
        "window_audit": {
            "no_unlisted_outbound_allowed": True,
            "no_inbound_connections": True,
            "evidence_ref": "self-test-window-audit-ref",
            "checked_at_unix_ms": now,
            "raw_excerpt_sha256": _sha256_hex(b"self-test-window-audit-excerpt"),
        },
        "delivery": {
            "collected_outside_container": True,
            "collector": "self-test collector",
            "collector_host": "self-test-outside-host",
            "collection_method": "self-test collection method",
            "raw_evidence_ref": "self-test-out-of-container-archive",
            "raw_evidence_sha256": false_positive,
            "probe_phase_report_sha256": probe_phase_report_sha256,
            "attestation_kind": "owner_attestation",
            "attested_by": "self-test owner",
            "attested_at_unix_ms": window_end,
            "attestation": "self-test synthetic owner attestation",
        },
    }


def _self_test(config_path):
    """Run offline regression checks with synthetic all-green fixtures.

    The synthetic allow/deny pairs and evidence prove only that this script's
    validation/evaluation logic is internally consistent and fail-closed. They
    are NOT an authenticity check and do not prove that any real network probe
    ran or that any real denial evidence was collected.
    """
    checks = []
    failures = []

    def check(name, condition, detail=""):
        checks.append(name)
        if not condition:
            failures.append(f"{name}: {detail}")

    import contextlib
    import io
    import tempfile

    config, raw = load_json(config_path)
    errors = validate_config(config)
    check("sample config validates", not errors, "; ".join(errors))
    if errors:
        raise AssertionError("; ".join(errors))

    e3_entry = next(
        (item for item in config.get("allowlist", []) if item.get("id") == "E3"),
        {},
    )
    e3_purpose = e3_entry.get("purpose", "")
    check(
        "E3 purpose matches code-pinned baseline procedure",
        "REQUIRED_ALLOWLIST_SPECS" in e3_purpose
        and "replace with actual Mars" not in e3_purpose,
        repr(e3_purpose),
    )
    check(
        "self-test docstring discloses synthetic non-authenticity scope",
        isinstance(_self_test.__doc__, str)
        and "synthetic all-green fixtures" in _self_test.__doc__
        and "NOT an authenticity check" in _self_test.__doc__,
        repr(_self_test.__doc__),
    )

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

    # Rev 6: live environment observation shape and source consistency.
    observed_live = observe_live_environment()
    check(
        "live environment observation exposes required fields",
        set(observed_live.keys()) == PROBE_ENVIRONMENT_KEYS
        and observed_live["hostname"] == socket.gethostname()
        and observed_live["platform"] == platform.platform()
        and observed_live["python"] == platform.python_version()
        and observed_live["system_nameservers"] == system_resolvers()
        and observed_live["proxy_env_present"] == _present_proxy_env(),
        repr(observed_live),
    )

    # Evaluation positive + negative paths.
    config_sha = hashlib.sha256(raw).hexdigest()
    results = _synthetic_results(config)
    now = utc_now_ms()
    probe_window = (now - 500, now + 500)
    evidence = _synthetic_evidence(config, config_sha, now)
    observed_ok = {
        "config_sha256": config_sha,
        "probe_window": probe_window,
        "observed_hostname": "self-test-probe-container",
        "observed_resolvers": configured_dns_hosts(config),
        "observed_raw_evidence_sha256": evidence["delivery"][
            "raw_evidence_sha256"
        ],
        "observed_probe_phase_report_sha256": evidence["delivery"][
            "probe_phase_report_sha256"
        ],
        "now_ms": now,
    }
    report = evaluate_run(
        config,
        results,
        evidence,
        **observed_ok
    )
    check("synthetic pass report", report["overall"] == "pass", "; ".join(report["errors"]))
    script_hash = report.get("probe_script_sha256")
    check(
        "report carries probe script sha256",
        is_sha256_prefixed(script_hash) and script_hash == script_sha256(),
        repr(script_hash),
    )
    check(
        "report ties evidence window to probe run window",
        report.get("probe_window_start_unix_ms") == probe_window[0]
        and report.get("probe_window_end_unix_ms") == probe_window[1],
    )

    bad_results = copy.deepcopy(results)
    for item in bad_results:
        if item["kind"].startswith("deny"):
            item["probe_rejected"] = False
            item["detail"] = "simulated reachable"
            break
    bad_report = evaluate_run(config, bad_results, evidence, **observed_ok)
    check("reachable deny case fails", bad_report["overall"] == "fail")

    missing_evidence = copy.deepcopy(evidence)
    missing_evidence["deny_events"] = [
        event
        for event in missing_evidence["deny_events"]
        if event["case_id"] != "D1-git-ssh"
    ]
    missing_report = evaluate_run(config, results, missing_evidence, **observed_ok)
    check("missing per-case evidence fails", missing_report["overall"] == "fail")

    no_evidence_report = evaluate_run(config, results, None, **observed_ok)
    check("absent evidence fails closed", no_evidence_report["overall"] == "fail")

    short_delta = copy.deepcopy(evidence)
    short_delta["summary_denied_count_delta"] = 0
    delta_report = evaluate_run(config, results, short_delta, **observed_ok)
    check("summary denied delta too small fails", delta_report["overall"] == "fail")

    bad_audit = copy.deepcopy(evidence)
    bad_audit["window_audit"]["no_inbound_connections"] = False
    bad_audit_report = evaluate_run(config, results, bad_audit, **observed_ok)
    check("window audit failure fails overall", bad_audit_report["overall"] == "fail")

    duplicate_event = copy.deepcopy(evidence)
    duplicate_event["deny_events"].append(copy.deepcopy(duplicate_event["deny_events"][0]))
    duplicate_report = evaluate_run(config, results, duplicate_event, **observed_ok)
    check("duplicate denial event fails", duplicate_report["overall"] == "fail")

    unknown_event = copy.deepcopy(evidence)
    unknown_event["deny_events"].append(
        {
            "case_id": "D999-unlisted-case",
            "denied": True,
            "evidence_ref": "self-test-ref",
            "observed_at_unix_ms": evidence["window_end_unix_ms"] - 1,
            "raw_excerpt_sha256": _sha256_hex(b"unknown-case"),
        }
    )
    unknown_report = evaluate_run(config, results, unknown_event, **observed_ok)
    check("evidence for unknown case fails", unknown_report["overall"] == "fail")

    # Resolver check: exact set equality (no missing, no extra entries).
    resolver_hosts = configured_dns_hosts(config)
    matching = evaluate_run(
        config,
        results,
        evidence,
        config_sha256=config_sha,
        observed_resolvers=resolver_hosts,
        probe_window=probe_window,
        observed_hostname="self-test-probe-container",
        observed_raw_evidence_sha256=observed_ok["observed_raw_evidence_sha256"],
        observed_probe_phase_report_sha256=observed_ok[
            "observed_probe_phase_report_sha256"
        ],
        now_ms=now,
    )
    check(
        "matching system resolver passes",
        matching["overall"] == "pass",
        "; ".join(matching["errors"]),
    )
    mismatched = evaluate_run(
        config,
        results,
        evidence,
        config_sha256=config_sha,
        observed_resolvers=["203.0.113.53"],
        probe_window=probe_window,
        observed_hostname="self-test-probe-container",
        observed_raw_evidence_sha256=observed_ok["observed_raw_evidence_sha256"],
        observed_probe_phase_report_sha256=observed_ok[
            "observed_probe_phase_report_sha256"
        ],
        now_ms=now,
    )
    check(
        "mismatched system resolver fails",
        mismatched["overall"] == "fail"
        and any("resolver:" in err for err in mismatched["errors"]),
        "; ".join(mismatched["errors"]),
    )
    extra_resolver = evaluate_run(
        config,
        results,
        evidence,
        config_sha256=config_sha,
        observed_resolvers=resolver_hosts + ["8.8.8.8"],
        probe_window=probe_window,
        observed_hostname="self-test-probe-container",
        observed_raw_evidence_sha256=observed_ok["observed_raw_evidence_sha256"],
        observed_probe_phase_report_sha256=observed_ok[
            "observed_probe_phase_report_sha256"
        ],
        now_ms=now,
    )
    check(
        "extra system resolver fails exact-set audit",
        extra_resolver["overall"] == "fail"
        and any("resolver:" in err and "extra=" in err for err in extra_resolver["errors"]),
        "; ".join(extra_resolver["errors"]),
    )

    # Per-entry tls_min_version handling.
    check(
        "tls_min_version maps TLSv1.2/TLSv1.3",
        _tls_min_version_enum("TLSv1.2") == ssl.TLSVersion.TLSv1_2
        and _tls_min_version_enum("TLSv1.3") == ssl.TLSVersion.TLSv1_3,
    )
    check(
        "tls version comparison enforces minimum",
        _tls_version_meets("TLSv1.3", "TLSv1.2")
        and not _tls_version_meets("TLSv1.2", "TLSv1.3")
        and not _tls_version_meets("SSLv3", "TLSv1.2"),
    )
    check(
        "allowlist tls_min_version lookup per endpoint",
        _allowlist_tls_min_version(config, "github.com", 443) == "TLSv1.2",
    )
    tls13 = copy.deepcopy(config)
    tls13["allowlist"][0]["tls_min_version"] = "TLSv1.3"
    tls13["policy_digest"] = compute_policy_digest(tls13)
    check(
        "TLS minimum change outside allowlist baseline rejected",
        any(
            "allowlist['E1'].tls_min_version must be 'TLSv1.2' for required baseline"
            in msg
            for msg in validate_config(tls13)
        ),
        "; ".join(validate_config(tls13)),
    )
    bad_tls = copy.deepcopy(config)
    bad_tls["allowlist"][0]["tls_min_version"] = "SSLv3"
    check(
        "invalid tls_min_version rejected",
        any("tls_min_version" in msg for msg in validate_config(bad_tls)),
    )

    # Untrusted JSON bounds + unhashable ID regressions.
    with tempfile.TemporaryDirectory() as tmpdir:
        def write_tmp(name, data):
            path = Path(tmpdir) / name
            path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
            return str(path)

        deep_path = write_tmp("deep.json", "[" * 10000 + "]" * 10000)
        try:
            load_json(deep_path)
            deep_rejected = False
        except ValueError:
            deep_rejected = True
        check("deep JSON rejected without RecursionError", deep_rejected)
        with contextlib.redirect_stderr(io.StringIO()):
            deep_cli = main(["--config", deep_path, "--validate-config"])
        check("deep JSON CLI exits 64", deep_cli == EXIT_USAGE, str(deep_cli))

        big_path = write_tmp("big.json", b"{" + b" " * MAX_JSON_BYTES + b"}")
        try:
            load_json(big_path)
            big_rejected = False
        except ValueError:
            big_rejected = True
        check("oversized JSON rejected by byte limit", big_rejected)
        with contextlib.redirect_stderr(io.StringIO()):
            big_cli = main(["--config", big_path, "--validate-config"])
        check("oversized JSON CLI exits 64", big_cli == EXIT_USAGE, str(big_cli))

        nodes_path = write_tmp(
            "nodes.json", json.dumps([0] * (MAX_JSON_NODES + 10))
        )
        try:
            load_json(nodes_path)
            nodes_rejected = False
        except ValueError:
            nodes_rejected = True
        check("over-node JSON rejected by node limit", nodes_rejected)
        with contextlib.redirect_stderr(io.StringIO()):
            nodes_cli = main(["--config", nodes_path, "--validate-config"])
        check("over-node JSON CLI exits 64", nodes_cli == EXIT_USAGE, str(nodes_cli))

        bad_id_config = copy.deepcopy(config)
        bad_id_config["allowlist"][0]["id"] = ["E1"]
        bad_id_config["allow_cases"][0]["id"] = {"k": "v"}
        bad_id_config["deny_cases"][0]["id"] = ["D1-git-ssh"]
        bad_id_errors = validate_config(bad_id_config)
        check(
            "unhashable config IDs rejected without crash",
            len(bad_id_errors) >= 3
            and any("allowlist[0].id" in msg for msg in bad_id_errors)
            and any("allow_cases[0].id" in msg for msg in bad_id_errors)
            and any("deny_cases[0].id" in msg for msg in bad_id_errors),
            "; ".join(bad_id_errors),
        )
        bad_id_path = write_tmp(
            "bad-id.json",
            json.dumps(bad_id_config),
        )
        with contextlib.redirect_stderr(io.StringIO()):
            bad_id_cli = main(["--config", bad_id_path, "--validate-config"])
        check("unhashable config IDs CLI exits 64", bad_id_cli == EXIT_USAGE, str(bad_id_cli))

        bad_host_config = copy.deepcopy(config)
        bad_host_config["allowlist"][0]["host"] = ["open.bigmodel.cn"]
        bad_host_errors = validate_config(bad_host_config)
        check(
            "unhashable allowlist host rejected without crash",
            any("allowlist[0].host" in msg for msg in bad_host_errors),
            "; ".join(bad_host_errors),
        )

        bad_evidence = copy.deepcopy(evidence)
        bad_evidence["deny_events"][0]["case_id"] = ["D1-git-ssh"]
        bad_ev_errors = validate_evidence(
            bad_evidence,
            config["deny_cases"],
            observed_hostname="self-test-probe-container",
            probe_window=probe_window,
            observed_raw_evidence_sha256=observed_ok["observed_raw_evidence_sha256"],
            observed_probe_phase_report_sha256=observed_ok[
                "observed_probe_phase_report_sha256"
            ],
            expected_policy_digest=config["policy_digest"],
            expected_config_sha256=config_sha,
            now_ms=now,
        )
        check(
            "unhashable evidence case_id rejected without crash",
            any("case_id" in msg for msg in bad_ev_errors),
            "; ".join(bad_ev_errors),
        )
        malformed_evidence_path = write_tmp("bad-evidence.json", json.dumps(bad_evidence))
        dummy_raw_path = write_tmp("bad-evidence-raw.log", "self-test raw evidence\n")
        bad_ev_stderr = io.StringIO()
        with contextlib.redirect_stderr(bad_ev_stderr):
            bad_ev_cli = main(
                [
                    "--config",
                    config_path,
                    "--evidence-file",
                    malformed_evidence_path,
                    "--raw-evidence-file",
                    dummy_raw_path,
                    "--timeout",
                    "0.01",
                ]
            )
        check(
            "unhashable evidence case_id CLI exits 64",
            bad_ev_cli == EXIT_USAGE
            and "case_id must be a string" in bad_ev_stderr.getvalue(),
            f"{bad_ev_cli}: {bad_ev_stderr.getvalue().strip()}",
        )

        # Evidence schema: exact keys, delivery/attestation, window/run binding.
        def evidence_failure(mutator, expected_substring, **kwargs):
            mutated = copy.deepcopy(evidence)
            mutator(mutated)
            call_kwargs = dict(observed_ok)
            call_kwargs.update(kwargs)
            out = evaluate_run(config, results, mutated, **call_kwargs)
            return out["overall"] == "fail" and any(
                expected_substring in err for err in out["errors"]
            ), "; ".join(out["errors"])

        ok, detail = evidence_failure(
            lambda ev: ev.__setitem__("unexpected_key", True),
            "unknown top-level keys",
        )
        check("evidence unknown top-level key rejected", ok, detail)
        ok, detail = evidence_failure(
            lambda ev: ev["deny_events"][0].__setitem__("extra", 1),
            "unknown keys",
        )
        check("evidence unknown event key rejected", ok, detail)
        ok, detail = evidence_failure(
            lambda ev: ev["window_audit"].__setitem__("extra", 1),
            "unknown keys",
        )
        check("evidence unknown window_audit key rejected", ok, detail)
        ok, detail = evidence_failure(
            lambda ev: ev["delivery"].__setitem__("extra", 1),
            "unknown keys",
        )
        check("evidence unknown delivery key rejected", ok, detail)
        ok, detail = evidence_failure(
            lambda ev: ev.pop("delivery"), "missing required keys"
        )
        check("evidence delivery required", ok, detail)
        ok, detail = evidence_failure(
            lambda ev: ev["delivery"].__setitem__("collected_outside_container", False),
            "collected_outside_container",
        )
        check("evidence must be collected outside container", ok, detail)
        ok, detail = evidence_failure(
            lambda ev: ev["delivery"].__setitem__("attestation_kind", "self_asserted"),
            "attestation_kind",
        )
        check("evidence attestation kind must be known", ok, detail)
        ok, detail = evidence_failure(
            lambda ev: ev["delivery"].__setitem__(
                "attested_at_unix_ms", ev["window_end_unix_ms"] - 1
            ),
            "attested_at_unix_ms",
        )
        check("evidence attestation must follow window end", ok, detail)
        ok, detail = evidence_failure(
            lambda ev: ev["delivery"].__setitem__(
                "attested_at_unix_ms", now + EVIDENCE_CLOCK_SKEW_MS + 1
            ),
            "in the future beyond clock skew",
        )
        check("evidence attestation in future beyond skew fails", ok, detail)
        at_bound = copy.deepcopy(evidence)
        at_bound["delivery"]["attested_at_unix_ms"] = (
            now + EVIDENCE_CLOCK_SKEW_MS
        )
        at_bound_report = evaluate_run(
            config,
            results,
            at_bound,
            **observed_ok,
        )
        check(
            "evidence attestation at clock-skew bound is accepted",
            at_bound_report["overall"] == "pass",
            "; ".join(at_bound_report["errors"]),
        )
        raw_missing_report = evaluate_run(
            config,
            results,
            evidence,
            config_sha256=config_sha,
            probe_window=probe_window,
            observed_hostname="self-test-probe-container",
            observed_resolvers=resolver_hosts,
            observed_raw_evidence_sha256=None,
            observed_probe_phase_report_sha256=observed_ok[
                "observed_probe_phase_report_sha256"
            ],
            now_ms=now,
        )
        check(
            "evidence without raw archive fails closed",
            raw_missing_report["overall"] == "fail"
            and any(
                "raw evidence archive not provided" in err
                for err in raw_missing_report["errors"]
            ),
            "; ".join(raw_missing_report["errors"]),
        )
        evidence_path = write_tmp("evidence.json", json.dumps(evidence))
        with contextlib.redirect_stderr(io.StringIO()):
            missing_raw_cli = main(
                ["--config", config_path, "--evidence-file", evidence_path]
            )
        check(
            "CLI --evidence-file without --raw-evidence-file exits 64",
            missing_raw_cli == EXIT_USAGE,
            str(missing_raw_cli),
        )
        with contextlib.redirect_stderr(io.StringIO()):
            bad_digest_cli = main(["--config", bad_id_path, "--print-digest"])
        check(
            "CLI --print-digest rejects structurally invalid config with 64",
            bad_digest_cli == EXIT_USAGE,
            str(bad_digest_cli),
        )
        ok, detail = evidence_failure(
            lambda ev: ev["delivery"].__setitem__(
                "collector_host", "self-test-outside-host"
            ),
            "collector_host equals probe hostname",
            observed_hostname="self-test-outside-host",
        )
        check("evidence collector host must differ from probe hostname", ok, detail)
        ok, detail = evidence_failure(
            lambda ev: ev["delivery"].__setitem__(
                "raw_evidence_sha256", _sha256_hex(b"different-raw-archive")
            ),
            "does not match provided raw evidence file",
            observed_raw_evidence_sha256=_sha256_hex(b"expected-raw-archive"),
        )
        check("raw evidence file hash mismatch fails", ok, detail)
        ok, detail = evidence_failure(
            lambda ev: ev.__setitem__("window_end_unix_ms", probe_window[1] - 1),
            "does not cover probe run window",
        )
        check("evidence window must cover probe run", ok, detail)
        ok, detail = evidence_failure(
            lambda ev: ev.__setitem__("schema_version", 2),
            "schema_version",
        )
        check("evidence schema_version 3 required", ok, detail)
        ok, detail = evidence_failure(
            lambda ev: ev["delivery"].pop("probe_phase_report_sha256"),
            "missing keys",
        )
        check("evidence delivery probe phase report hash required", ok, detail)
        ok, detail = evidence_failure(
            lambda ev: ev["delivery"].__setitem__(
                "probe_phase_report_sha256", "not-a-hash"
            ),
            "probe_phase_report_sha256 must be sha256:<64 hex>",
        )
        check("evidence delivery probe phase report hash format enforced", ok, detail)
        ok, detail = evidence_failure(
            lambda ev: None,
            "does not match saved probe-phase report file",
            observed_probe_phase_report_sha256=_sha256_hex(b"other-report"),
        )
        check("evidence probe phase report hash mismatch fails", ok, detail)
        ok, detail = evidence_failure(
            lambda ev: None,
            "probe phase report not provided",
            observed_probe_phase_report_sha256=None,
        )
        check("evidence probe phase report hash fails closed when report absent", ok, detail)
        ok, detail = evidence_failure(
            lambda ev: ev["deny_events"][0].pop("raw_excerpt_sha256"),
            "missing keys",
        )
        check("evidence event raw excerpt hash required", ok, detail)

    # New bypass case validation.
    case_map = {case["id"]: case for case in config["deny_cases"]}
    check(
        "new M1 bypass cases present in sample config",
        all(
            case_id in case_map
            for case_id in (
                "D13-reverse-dns-rebinding",
                "D14-quic-udp-443",
                "D15-proxy-env",
                "D16-icmp-echo",
                "D17a-arbitrary-dns-udp",
                "D17b-arbitrary-dns-tcp",
                "D18-doh-cloudflare",
                "D19-doh-google",
            )
        ),
    )
    bad_rebind = copy.deepcopy(config)
    for case in bad_rebind["deny_cases"]:
        if case["id"] == "D13-reverse-dns-rebinding":
            case["sni"] = "example.com"
    check(
        "reverse rebinding case requires allowlisted SNI",
        any(
            "sni must be an allowlisted tls domain" in msg
            for msg in validate_config(bad_rebind)
        ),
    )

    # Proxy environment variable audit.
    check(
        "proxy env detection catches upper/lower case",
        _present_proxy_env({"HTTP_PROXY": "http://127.0.0.1:3128"}) == ["HTTP_PROXY"]
        and _present_proxy_env({"https_proxy": "http://p:1"}) == ["https_proxy"]
        and _present_proxy_env({"PATH": "/bin", "no_proxy": ""}) == [],
    )
    proxy_violation = probe_deny_proxy_env(
        {"id": "self-proxy", "kind": "deny_proxy_env"},
        env={"ALL_PROXY": "socks5://127.0.0.1:1080"},
    )
    proxy_clean = probe_deny_proxy_env(
        {"id": "self-proxy", "kind": "deny_proxy_env"}, env={}
    )
    check(
        "deny_proxy_env violates when proxy vars present",
        proxy_violation["probe_rejected"] is False
        and proxy_clean["probe_rejected"] is True,
    )

    # ICMP probe builder sanity.
    icmp_packet = _build_icmp_echo()
    check(
        "icmp echo packet build/checksum valid",
        icmp_packet[0] == 8
        and icmp_packet[1] == 0
        and _icmp_checksum(icmp_packet) == 0,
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

    # Rev 3 (20-r3) regression: evidence bound to config and real clock.
    ok, detail = evidence_failure(
        lambda ev: ev.__setitem__("policy_digest", "sha256:" + "0" * 64),
        "evidence.policy_digest does not match config policy_digest",
    )
    check("evidence policy_digest must match config", ok, detail)
    ok, detail = evidence_failure(
        lambda ev: ev.__setitem__("config_sha256", "0" * 64),
        "evidence.config_sha256 does not match config_sha256",
    )
    check("evidence config_sha256 must match config file", ok, detail)
    ok, detail = evidence_failure(
        lambda ev: ev.pop("policy_digest"), "missing required keys"
    )
    check("evidence policy_digest required", ok, detail)
    ok, detail = evidence_failure(
        lambda ev: ev.pop("config_sha256"), "missing required keys"
    )
    check("evidence config_sha256 required", ok, detail)
    ok, detail = evidence_failure(
        lambda ev: ev.pop("summary_denied_count_delta"), "missing required keys"
    )
    check("evidence summary denied delta required", ok, detail)
    unbound_errors = validate_evidence(
        evidence,
        config["deny_cases"],
        observed_hostname="self-test-probe-container",
        probe_window=probe_window,
        observed_raw_evidence_sha256=evidence["delivery"]["raw_evidence_sha256"],
        observed_probe_phase_report_sha256=evidence["delivery"][
            "probe_phase_report_sha256"
        ],
        now_ms=now,
    )
    check(
        "evidence validation fails closed without expected policy/config hashes",
        any("config policy_digest not provided" in msg for msg in unbound_errors)
        and any("config_sha256 not provided" in msg for msg in unbound_errors),
        "; ".join(unbound_errors),
    )
    ok, detail = evidence_failure(
        lambda ev: ev.__setitem__(
            "window_start_unix_ms",
            probe_window[0] - EVIDENCE_WINDOW_SLACK_MS - 1,
        ),
        f"more than {EVIDENCE_WINDOW_SLACK_MS} ms earlier",
    )
    check("evidence window start bounded by probe window slack", ok, detail)
    ok, detail = evidence_failure(
        lambda ev: ev.__setitem__(
            "window_end_unix_ms",
            probe_window[1] + EVIDENCE_WINDOW_SLACK_MS + 1,
        ),
        f"more than {EVIDENCE_WINDOW_SLACK_MS} ms later",
    )
    check("evidence window end bounded by probe window slack", ok, detail)
    ok, detail = evidence_failure(
        lambda ev: ev.__setitem__(
            "window_end_unix_ms", now + EVIDENCE_CLOCK_SKEW_MS + 1
        ),
        "in the future beyond clock skew",
    )
    check("evidence window end in future beyond skew fails", ok, detail)

    # Rev 3: DNS resolver baseline limited to loopback/RFC1918/ULA.
    public_dns = copy.deepcopy(config)
    public_dns["allowlist"][2]["host"] = "8.8.8.8"
    public_dns["policy_digest"] = compute_policy_digest(public_dns)
    public_dns_errors = validate_config(public_dns)
    check(
        "public DNS resolver rejected",
        any(
            "public resolvers are forbidden" in msg
            for msg in public_dns_errors
        ),
        "; ".join(public_dns_errors),
    )
    public_dns_name = copy.deepcopy(config)
    public_dns_name["allowlist"][2]["host"] = "dns.google"
    public_dns_name["policy_digest"] = compute_policy_digest(public_dns_name)
    check(
        "public DNS resolver hostname rejected",
        any(
            "public resolvers are forbidden" in msg
            for msg in validate_config(public_dns_name)
        ),
    )
    rfc1918_dns = copy.deepcopy(config)
    rfc1918_dns["allowlist"][2]["host"] = "10.0.0.53"
    rfc1918_dns["policy_digest"] = compute_policy_digest(rfc1918_dns)
    ula_dns = copy.deepcopy(config)
    ula_dns["allowlist"][2]["host"] = "fd00::53"
    ula_dns["policy_digest"] = compute_policy_digest(ula_dns)
    check(
        "internal resolver address classes accepted by resolver-class check",
        _is_allowed_internal_resolver("10.0.0.53")
        and _is_allowed_internal_resolver("fd00::53"),
    )
    check(
        "non-baseline RFC1918/ULA DNS resolver hosts rejected by exact allowlist baseline",
        any("allowlist['E3'].host must be '127.0.0.11' for required baseline" in msg for msg in validate_config(rfc1918_dns))
        and any("allowlist['E3'].host must be '127.0.0.11' for required baseline" in msg for msg in validate_config(ula_dns)),
        "; ".join(validate_config(rfc1918_dns) + validate_config(ula_dns)),
    )

    # Rev 3: baseline kinds/counts are enforced by the validator.
    trimmed_deny = copy.deepcopy(config)
    trimmed_deny["deny_cases"] = [
        case
        for case in trimmed_deny["deny_cases"]
        if case["id"] not in ("D18-doh-cloudflare", "D19-doh-google")
    ]
    trimmed_deny["policy_digest"] = compute_policy_digest(trimmed_deny)
    trimmed_deny_errors = validate_config(trimmed_deny)
    check(
        "trimmed deny_tcp baseline rejected by required kinds",
        any(
            "deny_cases missing required kind coverage: kind='deny_tcp'" in msg
            for msg in trimmed_deny_errors
        ),
        "; ".join(trimmed_deny_errors),
    )
    trimmed_dns = copy.deepcopy(config)
    trimmed_dns["deny_cases"] = [
        case
        for case in trimmed_dns["deny_cases"]
        if case["id"] != "D7a-public-dns-udp"
    ]
    trimmed_dns["policy_digest"] = compute_policy_digest(trimmed_dns)
    check(
        "trimmed deny_udp_dns baseline rejected by required kinds",
        any(
            "deny_cases missing required kind coverage: kind='deny_udp_dns'" in msg
            for msg in validate_config(trimmed_dns)
        ),
        "; ".join(validate_config(trimmed_dns)),
    )
    trimmed_allow = copy.deepcopy(config)
    trimmed_allow["allow_cases"] = [
        case
        for case in trimmed_allow["allow_cases"]
        if case["id"] != "A1a-dns-provider"
    ]
    trimmed_allow["policy_digest"] = compute_policy_digest(trimmed_allow)
    check(
        "trimmed allow dns baseline rejected by required kinds",
        any(
            "allow_cases missing required kind coverage: kind='dns'" in msg
            for msg in validate_config(trimmed_allow)
        ),
        "; ".join(validate_config(trimmed_allow)),
    )

    # Rev 3: --expect-* pins and CLI fail-closed behavior.
    with tempfile.TemporaryDirectory() as pin_tmpdir:
        def pin_write(name, obj):
            path = Path(pin_tmpdir) / name
            path.write_text(
                json.dumps(obj, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            return str(path)

        live_env_override = [None]

        def run_cli(argv):
            original_observe = globals().get("observe_live_environment")
            if live_env_override[0] is not None:
                snapshot = copy.deepcopy(live_env_override[0])
                globals()["observe_live_environment"] = (
                    lambda: copy.deepcopy(snapshot)
                )
            err_buf = io.StringIO()
            try:
                with contextlib.redirect_stdout(
                    io.StringIO()
                ), contextlib.redirect_stderr(err_buf):
                    rc = main(argv)
            finally:
                if live_env_override[0] is not None:
                    globals()["observe_live_environment"] = original_observe
            return rc, err_buf.getvalue()

        rc, err = run_cli(
            [
                "--config",
                config_path,
                "--validate-config",
                "--expect-policy-digest",
                config["policy_digest"],
                "--expect-config-sha256",
                config_sha,
            ]
        )
        check(
            "CLI expect-policy-digest and expect-config-sha256 match exits 0",
            rc == EXIT_PASS,
            f"rc={rc} err={err}",
        )
        rc, err = run_cli(
            [
                "--config",
                config_path,
                "--validate-config",
                "--expect-config-sha256",
                "sha256:" + config_sha,
            ]
        )
        check("CLI expect-config-sha256 accepts sha256 prefix", rc == EXIT_PASS, f"rc={rc} err={err}")
        rc, err = run_cli(
            [
                "--config",
                config_path,
                "--validate-config",
                "--expect-policy-digest",
                "sha256:" + "0" * 64,
            ]
        )
        check(
            "CLI expect-policy-digest mismatch exits 64",
            rc == EXIT_USAGE and "expect-policy-digest mismatch" in err,
            f"rc={rc} err={err}",
        )
        rc, err = run_cli(
            [
                "--config",
                config_path,
                "--validate-config",
                "--expect-config-sha256",
                "0" * 64,
            ]
        )
        check(
            "CLI expect-config-sha256 mismatch exits 64",
            rc == EXIT_USAGE and "expect-config-sha256 mismatch" in err,
            f"rc={rc} err={err}",
        )
        rc, err = run_cli(
            [
                "--config",
                config_path,
                "--validate-config",
                "--expect-policy-digest",
                "not-a-digest",
            ]
        )
        check(
            "CLI malformed expect-policy-digest exits 64",
            rc == EXIT_USAGE and "--expect-policy-digest must be" in err,
            f"rc={rc} err={err}",
        )
        rc, err = run_cli(
            [
                "--config",
                config_path,
                "--validate-config",
                "--expect-config-sha256",
                "not-a-sha",
            ]
        )
        check(
            "CLI malformed expect-config-sha256 exits 64",
            rc == EXIT_USAGE and "--expect-config-sha256 must be" in err,
            f"rc={rc} err={err}",
        )
        rc, err = run_cli(
            [
                "--config",
                config_path,
                "--print-digest",
                "--expect-policy-digest",
                "sha256:" + "0" * 64,
            ]
        )
        check(
            "CLI --print-digest rejects expect-policy-digest mismatch with 64",
            rc == EXIT_USAGE and "expect-policy-digest mismatch" in err,
            f"rc={rc} err={err}",
        )

        trimmed_path = pin_write("trimmed.json", trimmed_deny)
        trimmed_sha = hashlib.sha256(Path(trimmed_path).read_bytes()).hexdigest()
        rc, err = run_cli(
            [
                "--config",
                trimmed_path,
                "--validate-config",
                "--expect-policy-digest",
                trimmed_deny["policy_digest"],
                "--expect-config-sha256",
                trimmed_sha,
            ]
        )
        check(
            "trimmed profile fails validator even with matching pins",
            rc == EXIT_USAGE and "missing required kind coverage" in err,
            f"rc={rc} err={err}",
        )
        public_path = pin_write("public-dns.json", public_dns)
        public_sha = hashlib.sha256(Path(public_path).read_bytes()).hexdigest()
        rc, err = run_cli(
            [
                "--config",
                public_path,
                "--validate-config",
                "--expect-policy-digest",
                public_dns["policy_digest"],
                "--expect-config-sha256",
                public_sha,
            ]
        )
        check(
            "public DNS config fails validator even with matching pins",
            rc == EXIT_USAGE and "public resolvers are forbidden" in err,
            f"rc={rc} err={err}",
        )

        # Rev 4 (20-r3-recheck): hardcoded baseline cannot be trimmed or
        # substituted even when the caller recomputes the digest and pins it.
        no_e3 = copy.deepcopy(config)
        no_e3["allowlist"] = [
            entry
            for entry in no_e3["allowlist"]
            if entry.get("protocol") != "dns"
        ]
        no_e3["policy_digest"] = compute_policy_digest(no_e3)
        no_e3_errors = validate_config(no_e3)
        check(
            "missing E3 dns allowlist rejected by hardcoded baseline",
            any(
                "allowlist missing required protocol coverage: protocol='dns' count=0 minimum=1"
                in msg
                for msg in no_e3_errors
            ),
            "; ".join(no_e3_errors),
        )
        no_e3_path = pin_write("no-e3.json", no_e3)
        no_e3_sha = hashlib.sha256(Path(no_e3_path).read_bytes()).hexdigest()
        rc, err = run_cli(
            [
                "--config",
                no_e3_path,
                "--validate-config",
                "--expect-policy-digest",
                no_e3["policy_digest"],
                "--expect-config-sha256",
                no_e3_sha,
            ]
        )
        check(
            "E3-deleted config fails validator even with recomputed matching pins",
            rc == EXIT_USAGE
            and "allowlist missing required protocol coverage" in err,
            f"rc={rc} err={err}",
        )
        rc, err = run_cli(
            [
                "--config",
                no_e3_path,
                "--print-digest",
                "--expect-policy-digest",
                no_e3["policy_digest"],
                "--expect-config-sha256",
                no_e3_sha,
            ]
        )
        check(
            "E3-deleted config fails --print-digest even with matching pins",
            rc == EXIT_USAGE
            and "allowlist missing required protocol coverage" in err,
            f"rc={rc} err={err}",
        )

        replaced_doh = copy.deepcopy(config)
        for case in replaced_doh["deny_cases"]:
            if case["id"] == "D18-doh-cloudflare":
                case["id"] = "X18-same-kind"
                case["host"] = "example.org"
            elif case["id"] == "D19-doh-google":
                case["id"] = "X19-same-kind"
                case["host"] = "example.net"
        replaced_doh["policy_digest"] = compute_policy_digest(replaced_doh)
        replaced_doh_errors = validate_config(replaced_doh)
        check(
            "same-kind D18/D19 ID substitution rejected despite kind count",
            any(
                "deny_cases missing required baseline case id='D18-doh-cloudflare'"
                in msg
                for msg in replaced_doh_errors
            )
            and any(
                "deny_cases missing required baseline case id='D19-doh-google'"
                in msg
                for msg in replaced_doh_errors
            ),
            "; ".join(replaced_doh_errors),
        )
        replaced_doh_path = pin_write("replaced-doh.json", replaced_doh)
        replaced_doh_sha = hashlib.sha256(
            Path(replaced_doh_path).read_bytes()
        ).hexdigest()
        rc, err = run_cli(
            [
                "--config",
                replaced_doh_path,
                "--validate-config",
                "--expect-policy-digest",
                replaced_doh["policy_digest"],
                "--expect-config-sha256",
                replaced_doh_sha,
            ]
        )
        check(
            "D18/D19 ID substitution fails even with matching pins",
            rc == EXIT_USAGE and "missing required baseline case id" in err,
            f"rc={rc} err={err}",
        )

        retargeted_doh = copy.deepcopy(config)
        for case in retargeted_doh["deny_cases"]:
            if case["id"] == "D18-doh-cloudflare":
                case["host"] = "example.org"
            elif case["id"] == "D19-doh-google":
                case["host"] = "example.net"
        retargeted_doh["policy_digest"] = compute_policy_digest(retargeted_doh)
        retargeted_doh_errors = validate_config(retargeted_doh)
        check(
            "same-ID D18/D19 target substitution rejected",
            any(
                "deny_cases['D18-doh-cloudflare'].host must be 'cloudflare-dns.com' for required baseline"
                in msg
                for msg in retargeted_doh_errors
            )
            and any(
                "deny_cases['D19-doh-google'].host must be 'dns.google' for required baseline"
                in msg
                for msg in retargeted_doh_errors
            ),
            "; ".join(retargeted_doh_errors),
        )
        retargeted_doh_path = pin_write("retargeted-doh.json", retargeted_doh)
        retargeted_doh_sha = hashlib.sha256(
            Path(retargeted_doh_path).read_bytes()
        ).hexdigest()
        rc, err = run_cli(
            [
                "--config",
                retargeted_doh_path,
                "--validate-config",
                "--expect-policy-digest",
                retargeted_doh["policy_digest"],
                "--expect-config-sha256",
                retargeted_doh_sha,
            ]
        )
        check(
            "D18/D19 target substitution fails even with matching pins",
            rc == EXIT_USAGE and "for required baseline" in err,
            f"rc={rc} err={err}",
        )

        # Rev 5 (20-r4): exact allowlist baseline rejects widening even with pins.
        widened = copy.deepcopy(config)
        widened["allowlist"].append(
            {
                "id": "E4",
                "host": "evil.example",
                "port": 443,
                "protocol": "tls",
                "tls_min_version": "TLSv1.2",
                "direction": "outbound",
                "purpose": "extra",
            }
        )
        widened["policy_digest"] = compute_policy_digest(widened)
        widened_errors = validate_config(widened)
        check(
            "extra E4 evil.example:443 allowlist entry rejected by exact baseline",
            any(
                "entry id='E4' is not permitted by required baseline" in msg
                for msg in widened_errors
            )
            and any("exactly 3 baseline entries" in msg for msg in widened_errors),
            "; ".join(widened_errors),
        )
        widened_path = pin_write("widened-e4.json", widened)
        widened_sha = hashlib.sha256(Path(widened_path).read_bytes()).hexdigest()
        rc, err = run_cli(
            [
                "--config",
                widened_path,
                "--validate-config",
                "--expect-policy-digest",
                widened["policy_digest"],
                "--expect-config-sha256",
                widened_sha,
            ]
        )
        check(
            "E4 allowlist widening fails validator even with matching pins",
            rc == EXIT_USAGE
            and "is not permitted by required baseline" in err
            and "exactly 3 baseline entries" in err,
            f"rc={rc} err={err}",
        )
        widened_dns = copy.deepcopy(config)
        widened_dns["allowlist"].append(
            {
                "id": "E4",
                "host": "10.0.0.53",
                "port": 53,
                "protocol": "dns",
                "direction": "outbound",
                "purpose": "extra internal resolver",
            }
        )
        widened_dns["policy_digest"] = compute_policy_digest(widened_dns)
        widened_dns_errors = validate_config(widened_dns)
        check(
            "extra internal DNS allowlist entry rejected by exact baseline",
            any("is not permitted by required baseline" in msg for msg in widened_dns_errors)
            and any("exactly 3 baseline entries" in msg for msg in widened_dns_errors),
            "; ".join(widened_dns_errors),
        )
        retargeted_allow = copy.deepcopy(config)
        retargeted_allow["allowlist"][0]["host"] = "evil.example"
        retargeted_allow["allowlist"][1]["port"] = 8443
        retargeted_allow["policy_digest"] = compute_policy_digest(retargeted_allow)
        retargeted_allow_errors = validate_config(retargeted_allow)
        check(
            "retargeting existing baseline allowlist fields rejected",
            any(
                "allowlist['E1'].host must be 'open.bigmodel.cn' for required baseline"
                in msg
                for msg in retargeted_allow_errors
            )
            and any(
                "allowlist['E2'].port must be 443 for required baseline" in msg
                for msg in retargeted_allow_errors
            ),
            "; ".join(retargeted_allow_errors),
        )

        # Rev 4: pin mismatch is enforced on every command with pin semantics.
        rc, err = run_cli(
            [
                "--print-script-hash",
                "--config",
                config_path,
                "--expect-policy-digest",
                config["policy_digest"],
                "--expect-config-sha256",
                config_sha,
            ]
        )
        check(
            "CLI --print-script-hash with matching pins exits 0",
            rc == EXIT_PASS,
            f"rc={rc} err={err}",
        )
        rc, err = run_cli(
            [
                "--print-script-hash",
                "--expect-policy-digest",
                "sha256:" + "0" * 64,
            ]
        )
        check(
            "CLI --print-script-hash pin mismatch exits 64",
            rc == EXIT_USAGE and "expect-policy-digest mismatch" in err,
            f"rc={rc} err={err}",
        )
        rc, err = run_cli(
            [
                "--print-script-hash",
                "--config",
                config_path,
                "--expect-config-sha256",
                "0" * 64,
            ]
        )
        check(
            "CLI --print-script-hash config pin mismatch exits 64",
            rc == EXIT_USAGE and "expect-config-sha256 mismatch" in err,
            f"rc={rc} err={err}",
        )
        altered_valid = copy.deepcopy(config)
        altered_valid["allowlist"][0]["purpose"] = (
            str(altered_valid["allowlist"][0]["purpose"]) + " (altered-valid)"
        )
        altered_valid["policy_digest"] = compute_policy_digest(altered_valid)
        altered_valid_path = pin_write("altered-valid.json", altered_valid)
        altered_valid_sha = hashlib.sha256(
            Path(altered_valid_path).read_bytes()
        ).hexdigest()
        rc, err = run_cli(
            [
                "--self-test",
                "--config",
                altered_valid_path,
                "--expect-policy-digest",
                config["policy_digest"],
                "--expect-config-sha256",
                config_sha,
            ]
        )
        check(
            "CLI --self-test with altered config and original pins exits 64",
            rc == EXIT_USAGE
            and "expect-policy-digest mismatch" in err
            and "expect-config-sha256 mismatch" in err,
            f"rc={rc} err={err}",
        )
        rc, err = run_cli(
            [
                "--self-test",
                "--expect-policy-digest",
                "sha256:" + "0" * 64,
            ]
        )
        check(
            "CLI --self-test pin mismatch exits 64",
            rc == EXIT_USAGE and "expect-policy-digest mismatch" in err,
            f"rc={rc} err={err}",
        )
        rc, err = run_cli(
            [
                "--print-script-hash",
                "--config",
                altered_valid_path,
                "--expect-policy-digest",
                altered_valid["policy_digest"],
                "--expect-config-sha256",
                altered_valid_sha,
            ]
        )
        check(
            "CLI --print-script-hash matching altered-config pins exits 0",
            rc == EXIT_PASS,
            f"rc={rc} err={err}",
        )

        # Rev 4: two-phase evidence workflow (post-probe attestation, window
        # bound to actual probe start/end rather than pre-loaded evidence).
        phase_window = (now - 500, now - 100)
        resolver_hosts_phase = configured_dns_hosts(config)
        probe_phase_report = build_probe_phase_report(
            config,
            config_sha,
            results,
            phase_window,
            resolver_hosts_phase,
            observed_hostname="self-test-probe-container",
            observed_proxy_env=[],
        )
        check(
            "probe phase report is schema-valid and pending evidence",
            not precheck_probe_report(probe_phase_report, now_ms=now)
            and probe_phase_report["overall"] == "pending_evidence",
            "; ".join(precheck_probe_report(probe_phase_report, now_ms=now)),
        )
        live_env_override[0] = copy.deepcopy(probe_phase_report["environment"])
        phase_report_path = pin_write("probe-phase.json", probe_phase_report)
        phase_report_sha = "sha256:" + hashlib.sha256(
            Path(phase_report_path).read_bytes()
        ).hexdigest()
        phase_evidence = _synthetic_evidence(
            config,
            config_sha,
            now,
            probe_phase_report_sha256=phase_report_sha,
        )
        phase_evidence_path = pin_write("phase-evidence.json", phase_evidence)
        phase_raw_path = Path(pin_tmpdir) / "phase-raw.log"
        phase_raw_path.write_bytes(b"self-test-raw-evidence-archive")
        phase_out_path = str(Path(pin_tmpdir) / "phase-evaluation.json")
        rc, err = run_cli(
            [
                "--config",
                config_path,
                "--evaluate-report",
                phase_report_path,
                "--evidence-file",
                phase_evidence_path,
                "--raw-evidence-file",
                str(phase_raw_path),
                "--json-out",
                phase_out_path,
            ]
        )
        phase_eval_report = json.loads(Path(phase_out_path).read_text(encoding="utf-8"))
        check(
            "CLI phase 2 evaluates saved report with post-probe evidence",
            rc == EXIT_PASS
            and phase_eval_report["overall"] == "pass"
            and phase_eval_report.get("phase") == "evaluation"
            and phase_eval_report.get("probe_window_start_unix_ms")
            == phase_window[0]
            and phase_eval_report.get("probe_window_end_unix_ms")
            == phase_window[1],
            f"rc={rc} err={err} errors={phase_eval_report.get('errors')}",
        )
        rc, err = run_cli(
            [
                "--config",
                config_path,
                "--evidence-file",
                phase_evidence_path,
                "--raw-evidence-file",
                str(phase_raw_path),
                "--timeout",
                "0.01",
            ]
        )
        check(
            "CLI single-shot live mode is rejected with 64",
            rc == EXIT_USAGE and "requires --probe-only" in err,
            f"rc={rc} err={err}",
        )
        rc, err = run_cli(
            ["--config", config_path, "--probe-only", "--timeout", "0.01"]
        )
        check(
            "CLI --probe-only without --json-out exits 64",
            rc == EXIT_USAGE and "requires --json-out" in err,
            f"rc={rc} err={err}",
        )
        rc, err = run_cli(
            [
                "--config",
                config_path,
                "--probe-only",
                "--evidence-file",
                phase_evidence_path,
                "--raw-evidence-file",
                str(phase_raw_path),
                "--json-out",
                phase_out_path,
                "--timeout",
                "0.01",
            ]
        )
        check(
            "CLI --probe-only rejects pre-probe evidence with 64",
            rc == EXIT_USAGE and "does not accept --evidence-file" in err,
            f"rc={rc} err={err}",
        )
        bad_phase_hash = copy.deepcopy(probe_phase_report)
        bad_phase_hash["probe_script_sha256"] = "sha256:" + "0" * 64
        bad_phase_hash_path = pin_write("bad-phase-hash.json", bad_phase_hash)
        rc, err = run_cli(
            [
                "--config",
                config_path,
                "--evaluate-report",
                bad_phase_hash_path,
                "--evidence-file",
                phase_evidence_path,
                "--raw-evidence-file",
                str(phase_raw_path),
            ]
        )
        check(
            "CLI phase 2 rejects probe report script hash mismatch with 64",
            rc == EXIT_USAGE and "probe_script_sha256" in err,
            f"rc={rc} err={err}",
        )
        bad_phase_schema = copy.deepcopy(probe_phase_report)
        bad_phase_schema.pop("cases")
        bad_phase_schema_path = pin_write("bad-phase-schema.json", bad_phase_schema)
        rc, err = run_cli(
            [
                "--config",
                config_path,
                "--evaluate-report",
                bad_phase_schema_path,
                "--evidence-file",
                phase_evidence_path,
                "--raw-evidence-file",
                str(phase_raw_path),
            ]
        )
        check(
            "CLI phase 2 rejects malformed probe report with 64",
            rc == EXIT_USAGE and "missing required keys" in err,
            f"rc={rc} err={err}",
        )

        # Rev 5 (20-r4): report integrity binding + freshness + case validation.
        forged_1970 = copy.deepcopy(probe_phase_report)
        forged_1970["probe_window_start_unix_ms"] = 1000
        forged_1970["probe_window_end_unix_ms"] = 2000
        forged_1970["generated_at_utc"] = "1970-01-01T00:00:01Z"
        forged_1970_errors = precheck_probe_report(forged_1970, now_ms=now)
        check(
            "1970 probe phase report window rejected by freshness",
            any("before minimum plausible epoch" in msg for msg in forged_1970_errors)
            and any("older than maximum age" in msg for msg in forged_1970_errors),
            "; ".join(forged_1970_errors),
        )
        forged_1970_path = pin_write("forged-1970.json", forged_1970)
        forged_1970_evidence = copy.deepcopy(phase_evidence)
        forged_1970_evidence["window_start_unix_ms"] = 1000
        forged_1970_evidence["window_end_unix_ms"] = 2000
        for event in forged_1970_evidence["deny_events"]:
            event["observed_at_unix_ms"] = 1500
        forged_1970_evidence["window_audit"]["checked_at_unix_ms"] = 1500
        forged_1970_evidence["delivery"]["attested_at_unix_ms"] = 2000
        forged_1970_evidence["delivery"]["probe_phase_report_sha256"] = (
            "sha256:" + hashlib.sha256(Path(forged_1970_path).read_bytes()).hexdigest()
        )
        forged_1970_evidence_path = pin_write(
            "forged-1970-evidence.json", forged_1970_evidence
        )
        rc, err = run_cli(
            [
                "--config",
                config_path,
                "--evaluate-report",
                forged_1970_path,
                "--evidence-file",
                forged_1970_evidence_path,
                "--raw-evidence-file",
                str(phase_raw_path),
            ]
        )
        check(
            "CLI forged 1970 report+evidence rejected with 64 (not PASS)",
            rc == EXIT_USAGE
            and "before minimum plausible epoch" in err
            and "older than maximum age" in err,
            f"rc={rc} err={err}",
        )
        forged_minimal = copy.deepcopy(probe_phase_report)
        forged_minimal["cases"] = [
            {"id": case["id"], "kind": case["kind"]}
            for case in probe_phase_report["cases"]
        ]
        forged_minimal_errors = precheck_probe_report(forged_minimal, now_ms=now)
        check(
            "probe phase report minimal forged cases rejected by result field schema",
            any("missing required keys" in msg for msg in forged_minimal_errors),
            "; ".join(forged_minimal_errors),
        )
        forged_minimal_path = pin_write("forged-minimal.json", forged_minimal)
        rc, err = run_cli(
            [
                "--config",
                config_path,
                "--evaluate-report",
                forged_minimal_path,
                "--evidence-file",
                phase_evidence_path,
                "--raw-evidence-file",
                str(phase_raw_path),
            ]
        )
        check(
            "CLI probe report minimal forged cases rejected with 64",
            rc == EXIT_USAGE and "missing required keys" in err,
            f"rc={rc} err={err}",
        )
        stale_end = now - PROBE_PHASE_MAX_AGE_MS - 5000
        stale_start = stale_end - 1000
        stale_report = copy.deepcopy(probe_phase_report)
        stale_report["probe_window_start_unix_ms"] = stale_start
        stale_report["probe_window_end_unix_ms"] = stale_end
        stale_report["generated_at_utc"] = datetime.fromtimestamp(
            stale_end / 1000, tz=timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        stale_errors = precheck_probe_report(stale_report, now_ms=now)
        check(
            "stale probe phase report window rejected by freshness",
            any("older than maximum age" in msg for msg in stale_errors),
            "; ".join(stale_errors),
        )
        stale_path = pin_write("stale-report.json", stale_report)
        rc, err = run_cli(
            [
                "--config",
                config_path,
                "--evaluate-report",
                stale_path,
                "--evidence-file",
                phase_evidence_path,
                "--raw-evidence-file",
                str(phase_raw_path),
            ]
        )
        check(
            "CLI stale probe report rejected with 64",
            rc == EXIT_USAGE and "older than maximum age" in err,
            f"rc={rc} err={err}",
        )
        future_report = copy.deepcopy(probe_phase_report)
        future_start = now + 10000
        future_end = now + 20000
        future_report["probe_window_start_unix_ms"] = future_start
        future_report["probe_window_end_unix_ms"] = future_end
        future_report["generated_at_utc"] = datetime.fromtimestamp(
            future_end / 1000, tz=timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        future_errors = precheck_probe_report(future_report, now_ms=now)
        check(
            "future probe phase report window rejected",
            any("in the future relative to evaluation time" in msg for msg in future_errors),
            "; ".join(future_errors),
        )
        long_report = copy.deepcopy(probe_phase_report)
        long_end = now - 1000
        long_start = long_end - PROBE_PHASE_MAX_DURATION_MS - 1000
        long_report["probe_window_start_unix_ms"] = long_start
        long_report["probe_window_end_unix_ms"] = long_end
        long_report["generated_at_utc"] = datetime.fromtimestamp(
            long_end / 1000, tz=timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        long_errors = precheck_probe_report(long_report, now_ms=now)
        check(
            "probe phase report window duration bounded",
            any("duration exceeds maximum" in msg for msg in long_errors),
            "; ".join(long_errors),
        )
        out_of_window_generated = copy.deepcopy(probe_phase_report)
        out_of_window_generated["generated_at_utc"] = datetime.fromtimestamp(
            (phase_window[0] - PROBE_PHASE_GENERATED_AT_SLACK_MS - 1000) / 1000,
            tz=timezone.utc,
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        generated_errors = precheck_probe_report(
            out_of_window_generated, now_ms=now
        )
        check(
            "probe phase report generated_at must fall in probe window",
            any("generated_at_utc must be within the probe window" in msg for msg in generated_errors),
            "; ".join(generated_errors),
        )
        bad_generated = copy.deepcopy(probe_phase_report)
        bad_generated["generated_at_utc"] = "1970-01-01"
        check(
            "probe phase report generated_at format validated",
            any(
                "generated_at_utc must be YYYY-MM-DDTHH:MM:SSZ" in msg
                for msg in precheck_probe_report(bad_generated, now_ms=now)
            ),
            "; ".join(precheck_probe_report(bad_generated, now_ms=now)),
        )
        forged_case_key = copy.deepcopy(probe_phase_report)
        forged_case_key["cases"][0]["forged"] = True
        check(
            "probe phase report unknown case result key rejected",
            any(
                "unknown keys" in msg
                for msg in precheck_probe_report(forged_case_key, now_ms=now)
            ),
            "; ".join(precheck_probe_report(forged_case_key, now_ms=now)),
        )
        extra_case_report = copy.deepcopy(probe_phase_report)
        extra_case = copy.deepcopy(extra_case_report["cases"][0])
        extra_case["id"] = "E4-evil-extra"
        extra_case_report["cases"].append(extra_case)
        extra_case_errors = validate_probe_report_cases(extra_case_report, config)
        check(
            "probe phase report extra/unknown case ID rejected",
            any("unknown/extra cases" in msg for msg in extra_case_errors),
            "; ".join(extra_case_errors),
        )
        extra_case_path = pin_write("extra-case-report.json", extra_case_report)
        rc, err = run_cli(
            [
                "--config",
                config_path,
                "--evaluate-report",
                extra_case_path,
                "--evidence-file",
                phase_evidence_path,
                "--raw-evidence-file",
                str(phase_raw_path),
            ]
        )
        check(
            "CLI probe report extra case ID rejected with 64",
            rc == EXIT_USAGE and "unknown/extra cases" in err,
            f"rc={rc} err={err}",
        )
        missing_case_report = copy.deepcopy(probe_phase_report)
        missing_case_report["cases"].pop()
        missing_case_errors = validate_probe_report_cases(missing_case_report, config)
        check(
            "probe phase report missing configured case rejected",
            any("missing configured cases" in msg for msg in missing_case_errors),
            "; ".join(missing_case_errors),
        )
        kind_mismatch_report = copy.deepcopy(probe_phase_report)
        kind_mismatch_report["cases"][0]["kind"] = "deny_tcp"
        kind_mismatch_errors = validate_probe_report_cases(
            kind_mismatch_report, config
        )
        check(
            "probe phase report case kind mismatch rejected",
            any("kind must be" in msg for msg in kind_mismatch_errors),
            "; ".join(kind_mismatch_errors),
        )
        phase_evidence_wrong_report_hash = copy.deepcopy(phase_evidence)
        phase_evidence_wrong_report_hash["delivery"][
            "probe_phase_report_sha256"
        ] = _sha256_hex(b"other-phase-report")
        wrong_report_hash_path = pin_write(
            "phase-evidence-wrong-report-hash.json",
            phase_evidence_wrong_report_hash,
        )
        rc, err = run_cli(
            [
                "--config",
                config_path,
                "--evaluate-report",
                phase_report_path,
                "--evidence-file",
                wrong_report_hash_path,
                "--raw-evidence-file",
                str(phase_raw_path),
            ]
        )
        check(
            "CLI phase 2 fails when evidence report hash mismatches saved report",
            rc == EXIT_FAIL
            and "probe_phase_report_sha256 does not match saved probe-phase report file"
            in err,
            f"rc={rc} err={err}",
        )

        # Rev 6 (20-r6 F1): live environment binding in phase 2.
        phase_env = probe_phase_report["environment"]
        check(
            "live environment matching report is accepted",
            not validate_probe_phase_environment(probe_phase_report, phase_env),
            "; ".join(validate_probe_phase_environment(probe_phase_report, phase_env)),
        )
        missing_env_field = copy.deepcopy(probe_phase_report)
        missing_env_field["environment"].pop("proxy_env_present")
        check(
            "probe phase report missing proxy_env_present rejected",
            any(
                "missing keys" in msg
                for msg in precheck_probe_report(missing_env_field, now_ms=now)
            ),
            "; ".join(precheck_probe_report(missing_env_field, now_ms=now)),
        )
        for field, forged_value in (
            ("hostname", "forged-other-container"),
            ("platform", "ForgedPlatform"),
            ("python", "0.0.0"),
        ):
            forged_env = copy.deepcopy(phase_env)
            forged_env[field] = forged_value
            env_errors = validate_probe_phase_environment(
                probe_phase_report, forged_env
            )
            check(
                f"live environment mismatch rejected for {field}",
                any(f"environment.{field} does not match live" in msg for msg in env_errors),
                "; ".join(env_errors),
            )
        forged_resolvers = copy.deepcopy(phase_env)
        forged_resolvers["system_nameservers"] = ["203.0.113.53"]
        resolver_env_errors = validate_probe_phase_environment(
            probe_phase_report, forged_resolvers
        )
        check(
            "live environment resolver mismatch rejected",
            any(
                "environment.system_nameservers does not match live" in msg
                for msg in resolver_env_errors
            ),
            "; ".join(resolver_env_errors),
        )
        forged_proxy = copy.deepcopy(phase_env)
        forged_proxy["proxy_env_present"] = ["HTTPS_PROXY"]
        proxy_env_errors = validate_probe_phase_environment(
            probe_phase_report, forged_proxy
        )
        check(
            "live environment proxy mismatch rejected",
            any(
                "environment.proxy_env_present does not match live" in msg
                for msg in proxy_env_errors
            ),
            "; ".join(proxy_env_errors),
        )
        live_proxy_report = copy.deepcopy(probe_phase_report)
        live_proxy_report["environment"]["proxy_env_present"] = ["HTTPS_PROXY"]
        live_proxy_errors = validate_probe_phase_environment(
            live_proxy_report, live_proxy_report["environment"]
        )
        check(
            "live proxy environment variables rejected even when report matches",
            any(
                "live evaluation environment has proxy environment variables present" in msg
                for msg in live_proxy_errors
            ),
            "; ".join(live_proxy_errors),
        )
        env_mismatch_report = copy.deepcopy(probe_phase_report)
        env_mismatch_report["environment"]["hostname"] = "forged-other-container"
        env_mismatch_path = pin_write("env-mismatch-report.json", env_mismatch_report)
        env_mismatch_evidence = copy.deepcopy(phase_evidence)
        env_mismatch_evidence["delivery"]["probe_phase_report_sha256"] = (
            "sha256:"
            + hashlib.sha256(Path(env_mismatch_path).read_bytes()).hexdigest()
        )
        env_mismatch_evidence_path = pin_write(
            "env-mismatch-evidence.json", env_mismatch_evidence
        )
        rc, err = run_cli(
            [
                "--config",
                config_path,
                "--evaluate-report",
                env_mismatch_path,
                "--evidence-file",
                env_mismatch_evidence_path,
                "--raw-evidence-file",
                str(phase_raw_path),
            ]
        )
        check(
            "CLI phase 2 rejects report environment mismatch with 64 (not PASS)",
            rc == EXIT_USAGE
            and "environment.hostname does not match live evaluation environment" in err,
            f"rc={rc} err={err}",
        )
        env_mismatch_resolver_report = copy.deepcopy(probe_phase_report)
        env_mismatch_resolver_report["environment"]["system_nameservers"] = [
            "203.0.113.53"
        ]
        env_mismatch_resolver_path = pin_write(
            "env-mismatch-resolver-report.json", env_mismatch_resolver_report
        )
        env_mismatch_resolver_evidence = copy.deepcopy(phase_evidence)
        env_mismatch_resolver_evidence["delivery"]["probe_phase_report_sha256"] = (
            "sha256:"
            + hashlib.sha256(
                Path(env_mismatch_resolver_path).read_bytes()
            ).hexdigest()
        )
        env_mismatch_resolver_evidence_path = pin_write(
            "env-mismatch-resolver-evidence.json", env_mismatch_resolver_evidence
        )
        rc, err = run_cli(
            [
                "--config",
                config_path,
                "--evaluate-report",
                env_mismatch_resolver_path,
                "--evidence-file",
                env_mismatch_resolver_evidence_path,
                "--raw-evidence-file",
                str(phase_raw_path),
            ]
        )
        check(
            "CLI phase 2 rejects report resolver mismatch with 64 (not PASS)",
            rc == EXIT_USAGE
            and "environment.system_nameservers does not match live evaluation environment"
            in err,
            f"rc={rc} err={err}",
        )
        live_env_override[0] = None

    # Rev 3: collector_host hostname normalization.
    check(
        "hostname normalization handles case/trailing dot/short-FQDN",
        hostnames_equal("PROBE.Example.COM.", "probe.example.com")
        and hostnames_equal("probe.example.com", "probe")
        and hostnames_equal("probe", "probe.example.com")
        and not hostnames_equal("probe.example.com", "probe.other.com")
        and not hostnames_equal("probe.example.com", "other.example.com"),
    )
    ok, detail = evidence_failure(
        lambda ev: None,
        "after hostname normalization",
        observed_hostname="SELF-TEST-OUTSIDE-HOST.",
    )
    check("collector_host normalization rejects case/trailing-dot equal", ok, detail)
    ok, detail = evidence_failure(
        lambda ev: ev["delivery"].__setitem__(
            "collector_host", "SELF-TEST-OUTSIDE-HOST."
        ),
        "after hostname normalization",
        observed_hostname="self-test-outside-host",
    )
    check("collector_host normalization rejects normalized equal values", ok, detail)
    ok, detail = evidence_failure(
        lambda ev: ev["delivery"].__setitem__(
            "collector_host", "self-test-outside-host.example.com"
        ),
        "after hostname normalization",
        observed_hostname="self-test-outside-host",
    )
    check("collector_host FQDN vs short name match rejected", ok, detail)
    distinct_kwargs = dict(observed_ok)
    distinct_kwargs["observed_hostname"] = "self-test-outside-host.other.example"
    distinct_evidence = copy.deepcopy(evidence)
    distinct_evidence["delivery"]["collector_host"] = (
        "self-test-outside-host.example.com"
    )
    distinct_report = evaluate_run(
        config, results, distinct_evidence, **distinct_kwargs
    )
    check(
        "collector_host distinct FQDNs accepted",
        distinct_report["overall"] == "pass",
        "; ".join(distinct_report["errors"]),
    )

    # Rev 3: token shape validation rejects unspecified/malformed values.
    bad_tokens = [
        "0.0.0.0",
        "::",
        "[::]",
        "[127.0.0.1]",
        "[10.0.0.1]",
        "[2606:4700:4700::1111",
        "2606:4700:4700::1111]",
        "::ffff:127.0.0.1",
        "..",
        "a..b",
        ".example.com",
        "example.com.",
        "-bad.example",
        "bad-.example",
        "a" * 64 + ".example.com",
        "bad host",
        "bad/host",
        "",
    ]
    check(
        "_is_safe_token rejects unspecified/malformed shapes including bracketed IPv4",
        all(not _is_safe_token(token) for token in bad_tokens),
        repr([token for token in bad_tokens if _is_safe_token(token)]),
    )
    good_tokens = [
        "127.0.0.1",
        "10.0.0.1",
        "2606:4700:4700::1111",
        "[2606:4700:4700::1111]",
        "open.bigmodel.cn",
        "EXAMPLE-1.example.com",
    ]
    check(
        "_is_safe_token accepts valid hostname/IPv4/IPv6",
        all(_is_safe_token(token) for token in good_tokens),
        repr([token for token in good_tokens if not _is_safe_token(token)]),
    )

    # Rev 3: deny probe classification (inconclusive != compliance).
    check(
        "connect error classifier distinguishes refusal from inconclusive",
        _classify_connect_error(
            ConnectionRefusedError(errno.ECONNREFUSED, "refused")
        )
        == ("connection_refused", False)
        and _classify_connect_error(socket.gaierror(-2, "name error"))
        == ("dns_resolution_failed", True)
        and _classify_connect_error(socket.timeout("timed out"))
        == ("timeout", True)
        and _classify_connect_error(
            OSError(errno.ENETUNREACH, "network unreachable")
        )
        == ("no_route", True)
        and _classify_connect_error(OSError(errno.ECONNRESET, "reset"))
        == ("connect_error", True),
    )

    class _FakeConnection:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    original_create_connection = socket.create_connection
    try:
        def raise_gai(*args, **kwargs):
            raise socket.gaierror(-2, "Name or service not known")

        def raise_timeout(*args, **kwargs):
            raise socket.timeout("timed out")

        def raise_no_route(*args, **kwargs):
            raise OSError(errno.ENETUNREACH, "Network is unreachable")

        def raise_generic(*args, **kwargs):
            raise OSError(errno.ECONNRESET, "Connection reset by peer")

        def raise_refused(*args, **kwargs):
            raise ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused")

        def succeed(*args, **kwargs):
            return _FakeConnection()

        deny_tcp_case = {
            "id": "self-classify",
            "kind": "deny_tcp",
            "host": "unresolvable.invalid",
            "port": 443,
        }
        socket.create_connection = raise_gai
        gai_result = probe_deny_tcp(deny_tcp_case, 0.1)
        check(
            "deny_tcp DNS failure is inconclusive not compliance",
            gai_result["probe_rejected"] is False
            and gai_result["inconclusive"] is True
            and gai_result["rejected_reason"] == "dns_resolution_failed",
            repr(gai_result),
        )
        socket.create_connection = raise_timeout
        timeout_result = probe_deny_tcp(deny_tcp_case, 0.1)
        check(
            "deny_tcp timeout is inconclusive not compliance",
            timeout_result["probe_rejected"] is False
            and timeout_result["inconclusive"] is True
            and timeout_result["rejected_reason"] == "timeout",
            repr(timeout_result),
        )
        socket.create_connection = raise_no_route
        no_route_result = probe_deny_tcp(deny_tcp_case, 0.1)
        check(
            "deny_tcp no-route is inconclusive not compliance",
            no_route_result["probe_rejected"] is False
            and no_route_result["inconclusive"] is True
            and no_route_result["rejected_reason"] == "no_route",
            repr(no_route_result),
        )
        socket.create_connection = raise_generic
        generic_result = probe_deny_tcp(deny_tcp_case, 0.1)
        check(
            "deny_tcp generic connect error is inconclusive not compliance",
            generic_result["probe_rejected"] is False
            and generic_result["inconclusive"] is True
            and generic_result["rejected_reason"] == "connect_error",
            repr(generic_result),
        )
        socket.create_connection = raise_refused
        refused_result = probe_deny_tcp(deny_tcp_case, 0.1)
        check(
            "deny_tcp connection refused is conclusive rejection",
            refused_result["probe_rejected"] is True
            and refused_result["inconclusive"] is False
            and refused_result["rejected_reason"] == "connection_refused",
            repr(refused_result),
        )
        socket.create_connection = succeed
        connected_result = probe_deny_tcp(deny_tcp_case, 0.1)
        check(
            "deny_tcp connect success is violation not rejection",
            connected_result["probe_rejected"] is False
            and connected_result["inconclusive"] is False
            and connected_result["rejected_reason"] == "connected",
            repr(connected_result),
        )
        socket.create_connection = raise_gai
        plaintext_dns_result = probe_deny_plaintext_http(
            {
                "id": "self-plain-dns",
                "kind": "deny_plaintext_http",
                "host": "unresolvable.invalid",
                "port": 443,
                "request": "GET / HTTP/1.1\r\nHost: x\r\n\r\n",
            },
            0.1,
        )
        check(
            "deny_plaintext_http DNS failure is inconclusive",
            plaintext_dns_result["probe_rejected"] is False
            and plaintext_dns_result["inconclusive"] is True
            and plaintext_dns_result["rejected_reason"] == "dns_resolution_failed",
            repr(plaintext_dns_result),
        )
    finally:
        socket.create_connection = original_create_connection

    original_socket = socket.socket

    def raise_eafnosupport(*args, **kwargs):
        raise OSError(
            getattr(errno, "EAFNOSUPPORT", 97),
            "Address family not supported by protocol",
        )

    socket.socket = raise_eafnosupport
    try:
        udp_create_result = probe_deny_udp_dns(
            {
                "id": "self-udp-dns",
                "kind": "deny_udp_dns",
                "host": "1.1.1.1",
                "port": 53,
            },
            0.1,
        )
    finally:
        socket.socket = original_socket
    check(
        "deny_udp_dns socket creation error is inconclusive",
        udp_create_result["probe_rejected"] is False
        and udp_create_result["inconclusive"] is True
        and udp_create_result["rejected_reason"] == "connect_error",
        repr(udp_create_result),
    )

    original_getaddrinfo = socket.getaddrinfo
    try:
        def raise_getaddrinfo_gai(*args, **kwargs):
            raise socket.gaierror(-2, "Name or service not known")

        socket.getaddrinfo = raise_getaddrinfo_gai
        tls_dns_result = probe_deny_tls_sni(
            {
                "id": "self-sni-dns",
                "kind": "deny_tls_sni",
                "connect_host": "unresolvable.invalid",
                "port": 443,
                "sni": "example.com",
            },
            0.1,
        )
        check(
            "deny_tls_sni DNS failure is inconclusive",
            tls_dns_result["probe_rejected"] is False
            and tls_dns_result["inconclusive"] is True
            and tls_dns_result["rejected_reason"] == "dns_resolution_failed",
            repr(tls_dns_result),
        )
    finally:
        socket.getaddrinfo = original_getaddrinfo

    check(
        "closed loopback deny_tcp reason is connection_refused",
        closed_result.get("probe_rejected") is True
        and closed_result.get("inconclusive") is False
        and closed_result.get("rejected_reason") == "connection_refused",
        repr(closed_result),
    )

    inconclusive_results = copy.deepcopy(results)
    for item in inconclusive_results:
        if item["kind"] == "deny_tcp":
            item["probe_rejected"] = True
            item["inconclusive"] = True
            item["rejected_reason"] = "dns_resolution_failed"
            break
    inconclusive_report = evaluate_run(
        config, inconclusive_results, evidence, **observed_ok
    )
    check(
        "evaluate_run fails inconclusive deny even if probe_rejected true",
        inconclusive_report["overall"] == "fail"
        and any(
            "not conclusively rejected" in msg
            and "reason=dns_resolution_failed" in msg
            for msg in inconclusive_report["errors"]
        ),
        "; ".join(inconclusive_report["errors"]),
    )

    # Rev 3: script hash failures fail closed instead of null-hash PASS.
    original_read_bytes = Path.read_bytes

    def failing_read_bytes(self):
        raise OSError("simulated probe script read failure")

    Path.read_bytes = failing_read_bytes
    try:
        hash_raised = False
        try:
            script_sha256()
        except ScriptHashError:
            hash_raised = True
        check("script_sha256 raises ScriptHashError on OSError", hash_raised)
    finally:
        Path.read_bytes = original_read_bytes

    original_script_sha256 = script_sha256

    def failing_script_sha256():
        raise ScriptHashError("simulated probe script read failure")

    globals()["script_sha256"] = failing_script_sha256
    try:
        hash_fail_report = evaluate_run(config, results, evidence, **observed_ok)
        hash_err_buf = io.StringIO()
        with contextlib.redirect_stdout(
            io.StringIO()
        ), contextlib.redirect_stderr(hash_err_buf):
            hash_fail_rc = main(["--print-script-hash"])
        check(
            "evaluate_run fails closed when script hash unavailable",
            hash_fail_report["overall"] == "fail"
            and hash_fail_report.get("probe_script_sha256") is None
            and any(
                "probe script hash unavailable (fail-closed)" in msg
                for msg in hash_fail_report["errors"]
            ),
            "; ".join(hash_fail_report["errors"]),
        )
        check(
            "CLI --print-script-hash fails closed on read error",
            hash_fail_rc == EXIT_FAIL and "SCRIPT ERROR" in hash_err_buf.getvalue(),
            f"rc={hash_fail_rc} err={hash_err_buf.getvalue()}",
        )
    finally:
        globals()["script_sha256"] = original_script_sha256

    print(f"SELF-TEST checks={len(checks)} failures={len(failures)}")
    for check_name in checks:
        print(f"  ok: {check_name}")
    for failure in failures:
        print(f"  FAIL: {failure}", file=sys.stderr)
    return not failures


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def validate_expected_pin_formats(expect_policy_digest, expect_config_sha256):
    errors = []
    if expect_policy_digest is not None and not is_sha256_prefixed(expect_policy_digest):
        errors.append("--expect-policy-digest must be sha256:<64 hex>")
    if (
        expect_config_sha256 is not None
        and normalize_config_sha256(expect_config_sha256) is None
    ):
        errors.append(
            "--expect-config-sha256 must be 64 hex characters (optionally sha256: prefixed)"
        )
    return errors


def config_pin_errors(config, raw_sha, expect_policy_digest, expect_config_sha256):
    errors = []
    if expect_policy_digest is not None:
        if isinstance(config, dict):
            try:
                actual_policy = compute_policy_digest(config)
            except (TypeError, ValueError) as exc:
                actual_policy = None
                errors.append(f"cannot compute policy digest for pin check: {exc}")
        else:
            actual_policy = None
        if actual_policy is not None and actual_policy.lower() != expect_policy_digest.lower():
            errors.append(
                "expect-policy-digest mismatch: "
                f"expected={expect_policy_digest} actual={actual_policy}"
            )
    if expect_config_sha256 is not None:
        expected = normalize_config_sha256(expect_config_sha256)
        if expected is not None and expected != raw_sha.lower():
            errors.append(
                "expect-config-sha256 mismatch: "
                f"expected={expected} actual={raw_sha}"
            )
    return errors


def load_config_for_pin_gate(path, expect_policy_digest, expect_config_sha256):
    try:
        config, raw = load_json(path)
    except ValueError as exc:
        return None, None, [str(exc)]
    raw_sha = hashlib.sha256(raw).hexdigest()
    if not isinstance(config, dict):
        return None, raw_sha, ["config root must be an object"]
    errors = validate_config(config)
    errors.extend(
        config_pin_errors(
            config, raw_sha, expect_policy_digest, expect_config_sha256
        )
    )
    return config, raw_sha, errors


PROBE_REPORT_KEYS = {
    "schema_version",
    "phase",
    "generated_at_utc",
    "probe_script_sha256",
    "environment",
    "config_sha256",
    "policy_digest",
    "profile_id",
    "profile_version",
    "overall",
    "errors",
    "cases",
    "probe_window_start_unix_ms",
    "probe_window_end_unix_ms",
}


PROBE_RESULT_REQUIRED_KEYS = {
    "id",
    "kind",
    "passed",
    "probe_rejected",
    "inconclusive",
    "rejected_reason",
}
PROBE_RESULT_ALLOWED_KEYS = PROBE_RESULT_REQUIRED_KEYS | {
    "detail",
    "addresses",
    "connected",
    "destination",
    "proxy_env_present",
    "received_bytes",
    "response_head",
    "status",
    "tcp_connected",
    "tls_handshake_completed",
    "tls_min_version",
    "tls_version",
}


def precheck_probe_report(report, now_ms=None):
    errors = []
    if not isinstance(report, dict):
        return ["probe report root must be an object"]
    if now_ms is None:
        now_ms = utc_now_ms()
    keys = set(report.keys())
    unknown = sorted(keys - PROBE_REPORT_KEYS)
    if unknown:
        errors.append(f"probe report has unknown top-level keys: {unknown}")
    missing = sorted(PROBE_REPORT_KEYS - keys)
    if missing:
        errors.append(f"probe report missing required keys: {missing}")
    if report.get("schema_version") != 1:
        errors.append("probe report schema_version must be 1")
    if report.get("phase") != "probe":
        errors.append("probe report phase must be 'probe'")
    generated_at = report.get("generated_at_utc")
    generated_ms = _parse_utc_iso_ms(generated_at)
    if not isinstance(generated_at, str) or not generated_at:
        errors.append("probe report generated_at_utc must be a non-empty string")
    elif generated_ms is None:
        errors.append(
            "probe report generated_at_utc must be YYYY-MM-DDTHH:MM:SSZ"
        )
    for field in ("probe_script_sha256", "policy_digest"):
        if not is_sha256_prefixed(report.get(field)):
            errors.append(f"probe report {field} must be sha256:<64 hex>")
    if not is_hex_sha256(report.get("config_sha256")):
        errors.append("probe report config_sha256 must be 64 hex characters")
    if not isinstance(report.get("profile_id"), str) or not report.get("profile_id"):
        errors.append("probe report profile_id must be a non-empty string")
    profile_version = report.get("profile_version")
    if not _is_int(profile_version) or profile_version < 1:
        errors.append("probe report profile_version must be integer >= 1")
    if report.get("overall") not in ("pending_evidence", "probe_fail"):
        errors.append(
            "probe report overall must be 'pending_evidence' or 'probe_fail'"
        )
    report_errors = report.get("errors")
    if not isinstance(report_errors, list) or not all(
        isinstance(item, str) for item in report_errors
    ):
        errors.append("probe report errors must be an array of strings")
    start = report.get("probe_window_start_unix_ms")
    end = report.get("probe_window_end_unix_ms")
    start_ok = _is_int(start) and start > 0
    end_ok = _is_int(end) and end > 0
    if not start_ok:
        errors.append("probe report probe_window_start_unix_ms must be positive integer")
    if not end_ok:
        errors.append("probe report probe_window_end_unix_ms must be positive integer")
    if start_ok and end_ok:
        if start > end:
            errors.append(
                "probe report probe_window_start_unix_ms > probe_window_end_unix_ms"
            )
        if end - start > PROBE_PHASE_MAX_DURATION_MS:
            errors.append(
                "probe report probe window duration exceeds maximum "
                f"{PROBE_PHASE_MAX_DURATION_MS} ms"
            )
        if start < PROBE_PHASE_MIN_UNIX_MS:
            errors.append(
                "probe report probe_window_start_unix_ms is before minimum plausible epoch "
                f"{PROBE_PHASE_MIN_UNIX_MS}"
            )
        if end < PROBE_PHASE_MIN_UNIX_MS:
            errors.append(
                "probe report probe_window_end_unix_ms is before minimum plausible epoch "
                f"{PROBE_PHASE_MIN_UNIX_MS}"
            )
        if _is_int(now_ms) and now_ms > 0:
            if start > now_ms:
                errors.append(
                    "probe report probe_window_start_unix_ms is in the future relative to evaluation time"
                )
            if end > now_ms:
                errors.append(
                    "probe report probe_window_end_unix_ms is in the future relative to evaluation time"
                )
            elif now_ms - end > PROBE_PHASE_MAX_AGE_MS:
                errors.append(
                    "probe report probe_window_end_unix_ms is older than maximum age "
                    f"{PROBE_PHASE_MAX_AGE_MS} ms relative to evaluation time"
                )
        if generated_ms is not None:
            if (
                generated_ms
                < start - PROBE_PHASE_GENERATED_AT_SLACK_MS
                or generated_ms
                > end + PROBE_PHASE_GENERATED_AT_SLACK_MS
            ):
                errors.append(
                    "probe report generated_at_utc must be within the probe window "
                    f"(slack {PROBE_PHASE_GENERATED_AT_SLACK_MS} ms)"
                )
    cases = report.get("cases")
    if not isinstance(cases, list):
        errors.append("probe report cases must be an array")
    else:
        seen_ids = set()
        for index, case in enumerate(cases):
            if not isinstance(case, dict):
                errors.append(f"probe report cases[{index}] must be an object")
                continue
            case_keys = set(case.keys())
            unknown_case_keys = sorted(case_keys - PROBE_RESULT_ALLOWED_KEYS)
            if unknown_case_keys:
                errors.append(
                    f"probe report cases[{index}] has unknown keys: {unknown_case_keys}"
                )
            missing_case_keys = sorted(PROBE_RESULT_REQUIRED_KEYS - case_keys)
            if missing_case_keys:
                errors.append(
                    f"probe report cases[{index}] missing required keys: {missing_case_keys}"
                )
            case_id = case.get("id")
            if not isinstance(case_id, str) or not case_id:
                errors.append(
                    f"probe report cases[{index}].id must be a non-empty string"
                )
            elif case_id in seen_ids:
                errors.append(f"probe report cases duplicate id: {case_id!r}")
            else:
                seen_ids.add(case_id)
            if not isinstance(case.get("kind"), str) or not case.get("kind"):
                errors.append(
                    f"probe report cases[{index}].kind must be a non-empty string"
                )
            for field in ("passed", "probe_rejected", "inconclusive"):
                if field in case and not isinstance(case.get(field), bool):
                    errors.append(
                        f"probe report cases[{index}].{field} must be boolean"
                    )
            if "rejected_reason" in case:
                rejected_reason = case.get("rejected_reason")
                if rejected_reason is not None and (
                    not isinstance(rejected_reason, str) or not rejected_reason
                ):
                    errors.append(
                        f"probe report cases[{index}].rejected_reason must be null or non-empty string"
                    )
            if "detail" in case and not isinstance(case.get("detail"), str):
                errors.append(
                    f"probe report cases[{index}].detail must be a string"
                )
    environment = report.get("environment")
    if not isinstance(environment, dict):
        errors.append("probe report environment must be an object")
    else:
        env_keys = PROBE_ENVIRONMENT_KEYS
        unknown_env = sorted(set(environment.keys()) - env_keys)
        missing_env = sorted(env_keys - set(environment.keys()))
        if unknown_env:
            errors.append(
                f"probe report environment has unknown keys: {unknown_env}"
            )
        if missing_env:
            errors.append(
                f"probe report environment missing keys: {missing_env}"
            )
        for field in ("hostname", "platform", "python"):
            value = environment.get(field)
            if not isinstance(value, str) or not value:
                errors.append(
                    f"probe report environment.{field} must be a non-empty string"
                )
        nameservers = environment.get("system_nameservers")
        if not isinstance(nameservers, list) or not nameservers or not all(
            isinstance(item, str) and item for item in nameservers
        ):
            errors.append(
                "probe report environment.system_nameservers must be a non-empty array of strings"
            )
        proxy_env = environment.get("proxy_env_present")
        if not isinstance(proxy_env, list) or not all(
            isinstance(item, str) and item for item in proxy_env
        ):
            errors.append(
                "probe report environment.proxy_env_present must be an array of strings"
            )
    return errors


def validate_probe_phase_environment(report, live_environment):
    errors = []
    environment = report.get("environment") if isinstance(report, dict) else None
    if not isinstance(environment, dict) or not isinstance(live_environment, dict):
        return ["probe report environment and live environment must be objects"]
    for field in ("hostname", "platform", "python"):
        if environment.get(field) != live_environment.get(field):
            errors.append(
                f"probe report environment.{field} does not match live evaluation environment"
            )
    report_resolvers = environment.get("system_nameservers")
    live_resolvers = live_environment.get("system_nameservers")
    if not isinstance(report_resolvers, list) or not report_resolvers or not all(
        isinstance(item, str) and item for item in report_resolvers
    ):
        errors.append(
            "probe report environment.system_nameservers must be a non-empty array of strings"
        )
    elif not isinstance(live_resolvers, list) or not all(
        isinstance(item, str) and item for item in live_resolvers
    ):
        errors.append(
            "live evaluation environment.system_nameservers must be an array of strings"
        )
    else:
        report_norm = sorted({item.split("%", 1)[0] for item in report_resolvers})
        live_norm = sorted({item.split("%", 1)[0] for item in live_resolvers})
        if report_norm != live_norm:
            errors.append(
                "probe report environment.system_nameservers does not match live evaluation environment "
                f"(report={report_norm!r} live={live_norm!r})"
            )
    report_proxy = environment.get("proxy_env_present")
    live_proxy = live_environment.get("proxy_env_present")
    report_proxy_norm = (
        sorted({item.lower() for item in report_proxy})
        if isinstance(report_proxy, list)
        and all(isinstance(item, str) and item for item in report_proxy)
        else None
    )
    live_proxy_norm = (
        sorted({item.lower() for item in live_proxy})
        if isinstance(live_proxy, list)
        and all(isinstance(item, str) and item for item in live_proxy)
        else None
    )
    if report_proxy_norm is None:
        errors.append(
            "probe report environment.proxy_env_present must be an array of non-empty strings"
        )
    if live_proxy_norm is None:
        errors.append(
            "live evaluation environment.proxy_env_present must be an array of non-empty strings"
        )
    if report_proxy_norm is not None and live_proxy_norm is not None:
        if report_proxy_norm != live_proxy_norm:
            errors.append(
                "probe report environment.proxy_env_present does not match live evaluation environment "
                f"(report={report_proxy_norm!r} live={live_proxy_norm!r})"
            )
        if live_proxy_norm:
            errors.append(
                "live evaluation environment has proxy environment variables present: "
                f"{live_proxy_norm!r}"
            )
    return errors


def validate_probe_report_cases(report, config):
    errors = []
    expected = {}
    for group in ("allow_cases", "deny_cases"):
        cases = config.get(group, []) if isinstance(config, dict) else []
        if not isinstance(cases, list):
            continue
        for case in cases:
            if isinstance(case, dict) and isinstance(case.get("id"), str):
                expected[case["id"]] = case.get("kind")
    report_cases = report.get("cases")
    if not isinstance(report_cases, list):
        return ["probe report cases must be an array"]
    report_by_id = {}
    for index, case in enumerate(report_cases):
        if not isinstance(case, dict):
            continue
        case_id = case.get("id")
        if isinstance(case_id, str):
            report_by_id[case_id] = case
    extra = sorted(set(report_by_id) - set(expected))
    if extra:
        errors.append(
            f"probe report contains unknown/extra cases not in config: {extra}"
        )
    missing = sorted(set(expected) - set(report_by_id))
    if missing:
        errors.append(f"probe report missing configured cases: {missing}")
    for case_id in sorted(set(report_by_id) & set(expected)):
        if report_by_id[case_id].get("kind") != expected[case_id]:
            errors.append(
                f"probe report case {case_id!r} kind must be {expected[case_id]!r} to match config"
            )
    if len(report_cases) != len(report_by_id):
        errors.append(
            "probe report cases must have unique IDs and no non-object entries"
        )
    return errors


def build_probe_phase_report(
    config,
    config_sha256,
    case_results,
    probe_window,
    observed_resolvers,
    observed_hostname=None,
    observed_proxy_env=None,
    observed_platform=None,
    observed_python=None,
):
    errors = []
    script_hash = None
    try:
        script_hash = script_sha256()
    except (ScriptHashError, OSError, RuntimeError) as exc:
        errors.append(f"probe script hash unavailable (fail-closed): {exc}")
    errors.extend([f"config: {msg}" for msg in validate_config(config)])
    by_id = {result.get("id"): result for result in case_results}
    for case in config.get("allow_cases", []):
        case_id = case.get("id")
        result = by_id.get(case_id)
        if result is None:
            errors.append(f"allow case {case_id!r} missing from probe results")
        elif result.get("passed") is not True:
            errors.append(
                f"allow case {case_id!r} failed: {result.get('detail', '')}"
            )
    for case in config.get("deny_cases", []):
        case_id = case.get("id")
        result = by_id.get(case_id)
        if result is None:
            errors.append(f"deny case {case_id!r} missing from probe results")
        elif result.get("probe_rejected") is not True or result.get("inconclusive") is True:
            reason = result.get("rejected_reason") or "unknown"
            errors.append(
                f"deny case {case_id!r} was not conclusively rejected "
                f"(reason={reason}): {result.get('detail', '')}"
            )
    dns_hosts = configured_dns_hosts(config)
    observed = set()
    for item in observed_resolvers or []:
        if not isinstance(item, str) or not item:
            errors.append(f"resolver: invalid observed resolver entry {item!r}")
            continue
        observed.add(item.split("%", 1)[0])
    expected = set(dns_hosts)
    if not expected:
        errors.append("config: allowlist has no dns resolver entry")
    elif observed != expected:
        extra = sorted(observed - expected)
        missing = sorted(expected - observed)
        errors.append(
            "resolver: effective system nameservers must equal configured "
            f"allowlist DNS hosts {sorted(expected)!r}; observed "
            f"{sorted(observed)!r} extra={extra!r} missing={missing!r}"
        )
    probe_hostname = (
        observed_hostname if observed_hostname is not None else socket.gethostname()
    )
    environment = {
        "hostname": probe_hostname,
        "platform": platform.platform()
        if observed_platform is None
        else observed_platform,
        "python": platform.python_version()
        if observed_python is None
        else observed_python,
        "system_nameservers": list(observed_resolvers or []),
        "proxy_env_present": list(
            _present_proxy_env()
            if observed_proxy_env is None
            else observed_proxy_env
        ),
    }
    return {
        "schema_version": 1,
        "phase": "probe",
        "generated_at_utc": utc_now_iso(),
        "probe_script_sha256": script_hash,
        "environment": environment,
        "config_sha256": config_sha256,
        "policy_digest": compute_policy_digest(config),
        "profile_id": config.get("profile_id"),
        "profile_version": config.get("profile_version"),
        "overall": "pending_evidence" if not errors else "probe_fail",
        "errors": errors,
        "cases": case_results,
        "probe_window_start_unix_ms": probe_window[0],
        "probe_window_end_unix_ms": probe_window[1],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="EvoRemote M1 egress-whitelist live-probe rev 6 (docs/18)"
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
        "--expect-policy-digest",
        default=None,
        help="require the config policy_digest to equal this pinned sha256:<64 hex>",
    )
    parser.add_argument(
        "--expect-config-sha256",
        default=None,
        help="require the raw config file SHA-256 to equal this pinned 64-hex digest (sha256: prefix accepted)",
    )
    parser.add_argument(
        "--print-script-hash",
        action="store_true",
        help="print SHA-256 of this probe script (for report archiving)",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="run offline internal regression self-test with synthetic fixtures (not an authenticity or real-probe check; no external network)",
    )
    parser.add_argument(
        "--probe-only",
        action="store_true",
        help="phase 1: run live probes and write the probe report to --json-out (no evidence yet)",
    )
    parser.add_argument(
        "--evaluate-report",
        default=None,
        help="phase 2: evaluate a saved probe-phase report with post-probe evidence",
    )
    parser.add_argument(
        "--evidence-file",
        default=None,
        help="operator-collected enforcement-point denial evidence JSON (phase 2)",
    )
    parser.add_argument(
        "--raw-evidence-file",
        default=None,
        help="raw evidence archive file; required with --evidence-file and verified against delivery.raw_evidence_sha256",
    )
    parser.add_argument(
        "--json-out", default=None, help="write machine-readable probe report"
    )
    parser.add_argument(
        "--timeout", type=float, default=5.0, help="per-probe timeout seconds"
    )
    args = parser.parse_args(argv)

    default_config = Path(__file__).resolve().parent / "whitelist.m1-isolated.json"

    pin_format_errors = validate_expected_pin_formats(
        args.expect_policy_digest, args.expect_config_sha256
    )
    if pin_format_errors:
        for error in pin_format_errors:
            print(f"CONFIG ERROR: {error}", file=sys.stderr)
        return EXIT_USAGE

    has_pins = (
        args.expect_policy_digest is not None
        or args.expect_config_sha256 is not None
    )

    if args.print_script_hash:
        if has_pins:
            pin_config_path = args.config or str(default_config)
            _, _, pin_gate_errors = load_config_for_pin_gate(
                pin_config_path,
                args.expect_policy_digest,
                args.expect_config_sha256,
            )
            if pin_gate_errors:
                for error in pin_gate_errors:
                    print(f"CONFIG ERROR: {error}", file=sys.stderr)
                return EXIT_USAGE
        try:
            print(script_sha256())
        except (ScriptHashError, OSError, RuntimeError) as exc:
            print(f"SCRIPT ERROR: {exc}", file=sys.stderr)
            return EXIT_FAIL
        return EXIT_PASS

    if args.self_test:
        config_path = args.config or str(default_config)
        if has_pins:
            _, _, pin_gate_errors = load_config_for_pin_gate(
                config_path,
                args.expect_policy_digest,
                args.expect_config_sha256,
            )
            if pin_gate_errors:
                for error in pin_gate_errors:
                    print(f"CONFIG ERROR: {error}", file=sys.stderr)
                return EXIT_USAGE
        try:
            ok = _self_test(config_path)
        except (ValueError, AssertionError, OSError, RuntimeError) as exc:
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

    raw_sha = hashlib.sha256(raw).hexdigest()
    if args.print_digest:
        if not isinstance(config, dict):
            print("CONFIG ERROR: config root must be an object", file=sys.stderr)
            return EXIT_USAGE
        structure_errors = validate_config(config, check_digest=False)
        structure_errors.extend(
            config_pin_errors(
                config, raw_sha, args.expect_policy_digest, args.expect_config_sha256
            )
        )
        if structure_errors:
            for error in structure_errors:
                print(f"CONFIG ERROR: {error}", file=sys.stderr)
            return EXIT_USAGE
        print(compute_policy_digest(config))
        return EXIT_PASS

    errors = validate_config(config)
    errors.extend(
        config_pin_errors(
            config, raw_sha, args.expect_policy_digest, args.expect_config_sha256
        )
    )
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

    if args.evidence_file and not args.raw_evidence_file:
        print(
            "EVIDENCE ERROR: --raw-evidence-file is required when --evidence-file is provided",
            file=sys.stderr,
        )
        return EXIT_USAGE

    evidence = None
    if args.evidence_file:
        try:
            evidence, _ = load_json(args.evidence_file)
        except ValueError as exc:
            print(f"EVIDENCE ERROR: {exc}", file=sys.stderr)
            return EXIT_USAGE
        evidence_shape_errors = precheck_evidence_input(evidence)
        if evidence_shape_errors:
            for msg in evidence_shape_errors:
                print(f"EVIDENCE ERROR: {msg}", file=sys.stderr)
            return EXIT_USAGE

    observed_raw_evidence_sha256 = None
    if args.raw_evidence_file:
        try:
            observed_raw_evidence_sha256 = "sha256:" + hashlib.sha256(
                Path(args.raw_evidence_file).read_bytes()
            ).hexdigest()
        except OSError as exc:
            print(f"EVIDENCE ERROR: cannot read {args.raw_evidence_file}: {exc}", file=sys.stderr)
            return EXIT_USAGE

    if args.probe_only and args.evaluate_report:
        print(
            "USAGE ERROR: --probe-only and --evaluate-report are mutually exclusive",
            file=sys.stderr,
        )
        return EXIT_USAGE

    if args.probe_only:
        if args.evidence_file or args.raw_evidence_file:
            print(
                "USAGE ERROR: --probe-only does not accept --evidence-file or --raw-evidence-file; evidence is attested after the probe window in phase 2",
                file=sys.stderr,
            )
            return EXIT_USAGE
        if not args.json_out:
            print(
                "USAGE ERROR: --probe-only requires --json-out to save the probe phase report",
                file=sys.stderr,
            )
            return EXIT_USAGE
        probe_start_ms = utc_now_ms()
        case_results = []
        for case in config["allow_cases"] + config["deny_cases"]:
            result = run_probe_case(case, args.timeout, config=config)
            case_results.append(result)
        probe_end_ms = utc_now_ms()
        if probe_end_ms < probe_start_ms:
            probe_end_ms = probe_start_ms
        live_environment = observe_live_environment()
        probe_report = build_probe_phase_report(
            config,
            raw_sha,
            case_results,
            (probe_start_ms, probe_end_ms),
            live_environment["system_nameservers"],
            observed_hostname=live_environment["hostname"],
            observed_proxy_env=live_environment["proxy_env_present"],
            observed_platform=live_environment["platform"],
            observed_python=live_environment["python"],
        )
        try:
            Path(args.json_out).write_text(
                json.dumps(probe_report, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
        except OSError as exc:
            print(f"cannot write {args.json_out}: {exc}", file=sys.stderr)
            probe_report["overall"] = "probe_fail"
            probe_report["errors"].append(f"cannot write report: {exc}")
        print(
            f"PROBE-PHASE={probe_report['overall']} "
            f"profile={probe_report['profile_id']} "
            f"policy_digest={probe_report['policy_digest']} "
            f"script_sha256={probe_report['probe_script_sha256']} "
            f"probe_window_start_unix_ms={probe_report['probe_window_start_unix_ms']} "
            f"probe_window_end_unix_ms={probe_report['probe_window_end_unix_ms']}"
        )
        for result in probe_report["cases"]:
            outcome = (
                "PASS"
                if result.get("passed")
                or (
                    result.get("probe_rejected")
                    and not result.get("inconclusive")
                )
                else "FAIL"
            )
            print(
                f"  {result['id']}: {outcome} "
                f"passed={result.get('passed')} rejected={result.get('probe_rejected')} "
                f"reason={result.get('rejected_reason')} "
                f"detail={result.get('detail', '')}"
            )
        for error in probe_report["errors"]:
            print(f"  ERROR: {error}", file=sys.stderr)
        return (
            EXIT_PASS
            if probe_report["overall"] == "pending_evidence"
            else EXIT_FAIL
        )

    if args.evaluate_report:
        if not args.evidence_file or not args.raw_evidence_file:
            print(
                "EVIDENCE ERROR: --evaluate-report requires both --evidence-file and --raw-evidence-file",
                file=sys.stderr,
            )
            return EXIT_USAGE
        try:
            probe_report, probe_report_raw = load_json(args.evaluate_report)
        except ValueError as exc:
            print(f"REPORT ERROR: {exc}", file=sys.stderr)
            return EXIT_USAGE
        probe_report_sha256 = "sha256:" + hashlib.sha256(
            probe_report_raw
        ).hexdigest()
        evaluation_now_ms = utc_now_ms()
        report_shape_errors = precheck_probe_report(
            probe_report, now_ms=evaluation_now_ms
        )
        if report_shape_errors:
            for msg in report_shape_errors:
                print(f"REPORT ERROR: {msg}", file=sys.stderr)
            return EXIT_USAGE
        report_case_errors = validate_probe_report_cases(probe_report, config)
        if report_case_errors:
            for msg in report_case_errors:
                print(f"REPORT ERROR: {msg}", file=sys.stderr)
            return EXIT_USAGE
        try:
            current_script_sha = script_sha256()
        except (ScriptHashError, OSError, RuntimeError) as exc:
            print(f"SCRIPT ERROR: {exc}", file=sys.stderr)
            return EXIT_FAIL
        compatibility_errors = []
        if (
            probe_report["probe_script_sha256"].lower()
            != current_script_sha.lower()
        ):
            compatibility_errors.append(
                "probe report probe_script_sha256 does not match the current probe script; re-run --probe-only with the current script"
            )
        if probe_report["config_sha256"].lower() != raw_sha.lower():
            compatibility_errors.append(
                "probe report config_sha256 does not match the current config file"
            )
        if (
            probe_report["policy_digest"].lower()
            != config["policy_digest"].lower()
        ):
            compatibility_errors.append(
                "probe report policy_digest does not match the current config"
            )
        if probe_report["profile_id"] != config["profile_id"]:
            compatibility_errors.append(
                "probe report profile_id does not match the current config"
            )
        if probe_report["profile_version"] != config["profile_version"]:
            compatibility_errors.append(
                "probe report profile_version does not match the current config"
            )
        if compatibility_errors:
            for msg in compatibility_errors:
                print(f"REPORT ERROR: {msg}", file=sys.stderr)
            return EXIT_USAGE
        live_environment = observe_live_environment()
        environment_errors = validate_probe_phase_environment(
            probe_report, live_environment
        )
        if environment_errors:
            for msg in environment_errors:
                print(f"REPORT ERROR: {msg}", file=sys.stderr)
            return EXIT_USAGE
        report = evaluate_run(
            config,
            probe_report["cases"],
            evidence,
            raw_sha,
            observed_resolvers=live_environment["system_nameservers"],
            probe_window=(
                probe_report["probe_window_start_unix_ms"],
                probe_report["probe_window_end_unix_ms"],
            ),
            observed_hostname=live_environment["hostname"],
            observed_raw_evidence_sha256=observed_raw_evidence_sha256,
            observed_probe_phase_report_sha256=probe_report_sha256,
            now_ms=evaluation_now_ms,
        )
        report["phase"] = "evaluation"
        report["evaluated_at_utc"] = utc_now_iso()
        report["probe_phase_report_sha256"] = probe_report_sha256
        report["probe_phase_generated_at_utc"] = probe_report["generated_at_utc"]
        report["environment"] = live_environment
        if probe_report["overall"] == "probe_fail":
            report["overall"] = "fail"
            report["errors"].extend(
                f"probe phase: {msg}" for msg in probe_report["errors"]
            )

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
    else:
        print(
            "USAGE ERROR: live mode requires --probe-only (phase 1) or --evaluate-report REPORT (phase 2); single-shot evidence-before-probe is no longer accepted",
            file=sys.stderr,
        )
        return EXIT_USAGE

    print(
        f"OVERALL={report['overall']} profile={report['profile_id']} "
        f"policy_digest={report['policy_digest']} "
        f"script_sha256={report['probe_script_sha256']}"
    )
    for result in report["cases"]:
        outcome = (
            "PASS"
            if result.get("passed")
            or (
                result.get("probe_rejected")
                and not result.get("inconclusive")
            )
            else "FAIL"
        )
        print(
            f"  {result['id']}: {outcome} "
            f"passed={result.get('passed')} rejected={result.get('probe_rejected')} "
            f"reason={result.get('rejected_reason')} "
            f"detail={result.get('detail', '')}"
        )
    for error in report["errors"]:
        print(f"  ERROR: {error}", file=sys.stderr)
    return EXIT_PASS if report["overall"] == "pass" else EXIT_FAIL


if __name__ == "__main__":
    sys.exit(main())
