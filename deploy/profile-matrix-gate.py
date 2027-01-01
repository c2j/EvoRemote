#!/usr/bin/env python3
"""Fail-closed offline validator for M3-B1 profile matrix and upgrade/rollback checklists.

Matches Rust validation rules in crates/evoremote-controller/src/profile.rs.
Usage:
  python3 deploy/profile-matrix-gate.py --matrix deploy/profile-matrix.json
  python3 deploy/profile-matrix-gate.py --matrix deploy/profile-matrix.json --admit opencode-v1
  python3 deploy/profile-matrix-gate.py --upgrade deploy/upgrade-rollback-checklist.json
  python3 deploy/profile-matrix-gate.py --self-test
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import sys
from pathlib import Path
from typing import Any

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
U32_MAX = 4294967295
SECRET_DOC_REF = "docs/24-m2-security-gates.md"

CONDITIONAL_ASCII = (
    "as appropriate",
    "as needed",
    "as necessary",
    "conditional",
    "depending on",
    "if available",
    "if needed",
    "if necessary",
    "if required",
    "if so",
    "only if",
    "optional",
    "when needed",
    "when necessary",
    "when required",
)

CONDITIONAL_CJK = (
    "条件",
    "允许时",
    "如果需要",
    "如需",
    "必要时",
    "需要时",
    "可选",
    "视情况",
)

MATRIX_TOP_KEYS = {"schema_version", "profiles"}
PROFILE_KEYS = {
    "profile_id",
    "image_digest",
    "base_os",
    "arch",
    "runner_version",
    "protocol_version",
    "agent_version",
    "adapter_version",
    "toolchain_version",
    "user",
    "locale",
    "path",
    "directories",
    "container_policy",
    "capabilities",
    "egress_profile_id",
    "egress_whitelist",
    "secret_injection_scope",
    "admission_status",
}
DIR_KEYS = {"workspace", "state", "tmp"}
CONTAINER_KEYS = {
    "non_root",
    "read_only_root",
    "no_new_privileges",
    "docker_socket_mounted",
    "host_home_mounted",
    "host_pid_namespace",
    "privileged",
}
CAP_KEYS = {
    "native_resume",
    "pause_quiesce",
    "cancel_ack",
    "exit_probe",
    "max_concurrency",
    "freeze_capability_evidence",
}
EVIDENCE_KEYS = {
    "status",
    "reference",
    "sha256_digest",
    "terminal_wait_and_kill_verified",
    "process_tree_stop_verified",
}
SECRET_KEYS = {
    "doc_ref",
    "refs_only",
    "bundle_values_forbidden",
    "allowed_secret_namespaces",
}
UPGRADE_KEYS = {
    "schema_version",
    "profile_id",
    "from_digest",
    "to_digest",
    "quiesce_required",
    "preserve_authoritative_state",
    "upgrade_steps",
    "rollback_steps",
    "verification_checks",
}


class ValidationError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _require_exact_keys(obj: Any, expected: set[str], label: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ValidationError("malformed_object", f"{label} must be an object")
    actual = set(obj.keys())
    missing = sorted(expected - actual)
    extra = sorted(actual - expected)
    if missing:
        raise ValidationError("missing_required_field", f"{label} missing keys: {missing}")
    if extra:
        raise ValidationError("unknown_field", f"{label} has unknown keys: {extra}")
    return obj


def _strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _loads_no_dups(text: str) -> Any:
    def _pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, val in pairs:
            if key in obj:
                raise ValidationError("duplicate_json_key", f"duplicate JSON key: {key!r}")
            obj[key] = val
        return obj

    return json.loads(text, object_pairs_hook=_pairs_hook)


def _is_root_user(value: str) -> bool:
    trimmed = value.strip()
    if trimmed.lower() == "root":
        return True
    uid = trimmed.split(":", 1)[0]
    return bool(uid) and all(ch == "0" for ch in uid)


def _is_valid_protocol_version(value: str) -> bool:
    return bool(value) and value.isascii() and value.isdigit() and int(value) >= 1


def _is_valid_egress_entry(value: str) -> bool:
    if value != value.strip() or "*" in value or "/" in value or any(ch.isspace() for ch in value):
        return False
    if ":" not in value:
        return False
    host, port_str = value.rsplit(":", 1)
    if not host or ":" in host or not port_str or not port_str.isascii() or not port_str.isdigit():
        return False
    port = int(port_str)
    return 1 <= port <= 65535


def _dirs_are_nested(a: str, b: str) -> bool:
    return a.startswith(b + "/") or b.startswith(a + "/")


def _is_canonical_abs_dir(value: Any) -> bool:
    if not isinstance(value, str) or not value or len(value.encode("utf-8")) > 4096 or "\x00" in value:
        return False
    if not value.startswith("/") or value == "/" or value.endswith("/") or "//" in value:
        return False
    return all(seg not in ("", ".", "..") for seg in value.split("/")[1:])


def _reject_conditional(label: str, value: Any) -> None:
    if not isinstance(value, str) or not value.strip() or len(value.encode("utf-8")) > 2048:
        raise ValidationError(
            "invalid_upgrade_rollback_step",
            f"{label} must be a non-empty fixed procedure (1..=2048 bytes)",
        )
    normalized = " ".join(value.lower().split())
    if any(p in normalized for p in CONDITIONAL_ASCII) or any(p in value for p in CONDITIONAL_CJK):
        raise ValidationError(
            "conditional_upgrade_rollback_step",
            f"{label} must not contain conditional wording",
        )


def validate_admission(profile: dict[str, Any]) -> None:
    pid = profile["profile_id"]
    caps = profile["capabilities"]
    if not (
        caps["native_resume"] is True
        and caps["pause_quiesce"] is True
        and caps["cancel_ack"] is True
        and caps["exit_probe"] is True
    ):
        raise ValidationError(
            "missing_required_capability",
            f"profile {pid} is missing required capabilities",
        )
    ev = caps["freeze_capability_evidence"]
    if (
        ev["status"] != "verified"
        or ev["terminal_wait_and_kill_verified"] is not True
        or ev["process_tree_stop_verified"] is not True
    ):
        raise ValidationError(
            "missing_freeze_capability_evidence",
            f"profile {pid} requires verified E4 spike freeze capability evidence for admission",
        )
    if not isinstance(ev["reference"], str) or not ev["reference"].strip():
        raise ValidationError(
            "missing_freeze_capability_evidence",
            f"profile {pid} freeze_capability_evidence.reference must be non-empty",
        )
    if not isinstance(ev["sha256_digest"], str) or not DIGEST_RE.match(ev["sha256_digest"]):
        raise ValidationError(
            "invalid_evidence_digest",
            f"profile {pid} freeze_capability_evidence.sha256_digest must be sha256:<64 hex>",
        )


def validate_profile_matrix(data: Any, admit_profile: str | None = None) -> None:
    top = _require_exact_keys(data, MATRIX_TOP_KEYS, "profile_matrix")
    if not _strict_int(top["schema_version"]) or top["schema_version"] != 1:
        raise ValidationError("unsupported_schema_version", "schema_version must be integer 1")
    profiles = top["profiles"]
    if not isinstance(profiles, list) or not profiles:
        raise ValidationError("empty_profile_matrix", "profiles must be a non-empty list")
    seen: dict[str, dict[str, Any]] = {}
    for idx, raw in enumerate(profiles):
        p = _require_exact_keys(raw, PROFILE_KEYS, f"profiles[{idx}]")
        pid = p["profile_id"]
        if not isinstance(pid, str) or not ID_RE.match(pid):
            raise ValidationError("invalid_profile_id", f"invalid profile_id: {pid!r}")
        if pid in seen:
            raise ValidationError("duplicate_profile_id", f"duplicate profile_id: {pid}")
        seen[pid] = p
        if not isinstance(p["image_digest"], str) or not DIGEST_RE.match(p["image_digest"]):
            raise ValidationError("invalid_image_digest", f"profile {pid} invalid image_digest")
        for key in (
            "base_os",
            "arch",
            "runner_version",
            "protocol_version",
            "agent_version",
            "adapter_version",
            "toolchain_version",
            "user",
            "locale",
            "path",
            "egress_profile_id",
        ):
            if not isinstance(p[key], str) or not p[key].strip():
                raise ValidationError("missing_required_field", f"profile {pid} {key} must be non-empty")
        if not _is_valid_protocol_version(p["protocol_version"]):
            raise ValidationError("invalid_protocol_version", f"profile {pid} protocol_version must be positive integer string")
        if _is_root_user(p["user"]):
            raise ValidationError("root_user_denied", f"profile {pid} must not run as root")
        dirs = _require_exact_keys(p["directories"], DIR_KEYS, f"profiles[{idx}].directories")
        for dkey in ("workspace", "state", "tmp"):
            if not _is_canonical_abs_dir(dirs[dkey]):
                raise ValidationError("invalid_profile_directory", f"{dkey} invalid path")
        dvals = (dirs["workspace"], dirs["state"], dirs["tmp"])
        if len(set(dvals)) != 3:
            raise ValidationError("duplicate_profile_directory", "directories must be distinct")
        if _dirs_are_nested(dvals[0], dvals[1]) or _dirs_are_nested(dvals[0], dvals[2]) or _dirs_are_nested(dvals[1], dvals[2]):
            raise ValidationError("nested_profile_directory", "directories must not be nested")
        cp = _require_exact_keys(p["container_policy"], CONTAINER_KEYS, f"profiles[{idx}].container_policy")
        if not (
            cp["non_root"] is True
            and cp["read_only_root"] is True
            and cp["no_new_privileges"] is True
            and cp["docker_socket_mounted"] is False
            and cp["host_home_mounted"] is False
            and cp["host_pid_namespace"] is False
            and cp["privileged"] is False
        ):
            raise ValidationError("insecure_container_policy", f"profile {pid} violates container contract")
        caps = _require_exact_keys(p["capabilities"], CAP_KEYS, f"profiles[{idx}].capabilities")
        if not _strict_int(caps["max_concurrency"]) or not (1 <= caps["max_concurrency"] <= U32_MAX):
            raise ValidationError("invalid_max_concurrency", "max_concurrency must be integer in 1..=u32::MAX")
        ev = _require_exact_keys(
            caps["freeze_capability_evidence"],
            EVIDENCE_KEYS,
            f"profiles[{idx}].capabilities.freeze_capability_evidence",
        )
        if ev["status"] not in ("verified", "pending_e4_spike", "missing"):
            raise ValidationError("invalid_evidence_status", f"invalid status: {ev['status']!r}")
        wl = p["egress_whitelist"]
        if not isinstance(wl, list) or not wl or not all(isinstance(x, str) and _is_valid_egress_entry(x) for x in wl):
            raise ValidationError("invalid_egress_whitelist", "egress_whitelist must be non-empty host:port entries")
        sec = _require_exact_keys(
            p["secret_injection_scope"],
            SECRET_KEYS,
            f"profiles[{idx}].secret_injection_scope",
        )
        if sec["doc_ref"] != SECRET_DOC_REF:
            raise ValidationError("missing_secret_doc_ref", f"secret_injection_scope.doc_ref must be {SECRET_DOC_REF}")
        if sec["refs_only"] is not True or sec["bundle_values_forbidden"] is not True:
            raise ValidationError("insecure_secret_injection_scope", "refs_only and bundle_values_forbidden must be true")
        ns = sec["allowed_secret_namespaces"]
        if not isinstance(ns, list) or not ns or not all(isinstance(x, str) and x.strip() and x.strip() != "*" for x in ns):
            raise ValidationError("invalid_secret_namespaces", "allowed_secret_namespaces must be non-empty list without '*'")
        if p["admission_status"] not in ("admitted", "blocked_pending_evidence"):
            raise ValidationError("invalid_admission_status", f"invalid status: {p['admission_status']!r}")
        if p["admission_status"] == "admitted":
            validate_admission(p)
    if admit_profile is not None:
        if admit_profile not in seen:
            raise ValidationError("profile_not_found", f"profile {admit_profile} not found")
        entry = seen[admit_profile]
        validate_admission(entry)
        if entry["admission_status"] != "admitted":
            raise ValidationError("profile_not_admitted", f"profile {admit_profile} admission_status must be admitted")


def validate_upgrade_rollback(data: Any) -> None:
    top = _require_exact_keys(data, UPGRADE_KEYS, "upgrade_rollback_checklist")
    if not _strict_int(top["schema_version"]) or top["schema_version"] != 1:
        raise ValidationError("unsupported_schema_version", "schema_version must be integer 1")
    if not isinstance(top["profile_id"], str) or not ID_RE.match(top["profile_id"]):
        raise ValidationError("invalid_profile_id", "invalid profile_id")
    if not isinstance(top["from_digest"], str) or not DIGEST_RE.match(top["from_digest"]):
        raise ValidationError("invalid_image_digest", "invalid from_digest")
    if not isinstance(top["to_digest"], str) or not DIGEST_RE.match(top["to_digest"]):
        raise ValidationError("invalid_image_digest", "invalid to_digest")
    if top["from_digest"] == top["to_digest"]:
        raise ValidationError("digest_drift_invalid", "from_digest and to_digest must differ")
    if top["quiesce_required"] is not True:
        raise ValidationError("quiesce_required", "quiesce_required must be true")
    if top["preserve_authoritative_state"] is not True:
        raise ValidationError("preserve_authoritative_state_required", "preserve_authoritative_state must be true")
    for field in ("upgrade_steps", "rollback_steps", "verification_checks"):
        steps = top[field]
        if not isinstance(steps, list) or not steps:
            raise ValidationError(f"missing_{field}", f"{field} must be a non-empty list")
        for i, step in enumerate(steps):
            _reject_conditional(f"{field}[{i}]", step)


def _expect_fail(fn, expected_code: str, label: str) -> None:
    try:
        fn()
    except ValidationError as err:
        if err.code != expected_code:
            raise AssertionError(f"{label}: expected {expected_code}, got {err.code} ({err.message})")
        return
    raise AssertionError(f"{label}: expected failure {expected_code}, but passed")


def _self_test() -> None:
    base_dir = Path(__file__).resolve().parent
    matrix = _loads_no_dups((base_dir / "profile-matrix.json").read_text(encoding="utf-8"))
    upgrade = _loads_no_dups((base_dir / "upgrade-rollback-checklist.json").read_text(encoding="utf-8"))
    checks = 0

    # Canonical matrix passes schema validation, but admission rejects pending E4 evidence.
    validate_profile_matrix(matrix)
    checks += 1
    _expect_fail(
        lambda: validate_profile_matrix(matrix, admit_profile="opencode-v1"),
        "missing_freeze_capability_evidence",
        "pending evidence admission rejected",
    )
    checks += 1

    # Admitted profile with verified evidence passes.
    admitted = copy.deepcopy(matrix)
    p = admitted["profiles"][0]
    p["admission_status"] = "admitted"
    p["capabilities"]["freeze_capability_evidence"] = {
        "status": "verified",
        "reference": "docs/e4-spike-freeze-evidence.md",
        "sha256_digest": "sha256:" + "a" * 64,
        "terminal_wait_and_kill_verified": True,
        "process_tree_stop_verified": True,
    }
    validate_profile_matrix(admitted, admit_profile="opencode-v1")
    checks += 1

    # Verified evidence but admission_status blocked_pending_evidence rejected on --admit.
    bad = copy.deepcopy(admitted)
    bad["profiles"][0]["admission_status"] = "blocked_pending_evidence"
    _expect_fail(
        lambda: validate_profile_matrix(bad, admit_profile="opencode-v1"),
        "profile_not_admitted",
        "blocked_pending_evidence rejected on admit",
    )
    checks += 1

    # Bad digest rejected.
    bad = copy.deepcopy(admitted)
    bad["profiles"][0]["image_digest"] = "opencode:latest"
    _expect_fail(lambda: validate_profile_matrix(bad), "invalid_image_digest", "mutable tag rejected")
    checks += 1

    # Privileged container rejected.
    bad = copy.deepcopy(admitted)
    bad["profiles"][0]["container_policy"]["privileged"] = True
    _expect_fail(lambda: validate_profile_matrix(bad), "insecure_container_policy", "privileged rejected")
    checks += 1

    # Missing/imprecise docs/24 reference rejected.
    bad = copy.deepcopy(admitted)
    bad["profiles"][0]["secret_injection_scope"]["doc_ref"] = "docs/2400"
    _expect_fail(lambda: validate_profile_matrix(bad), "missing_secret_doc_ref", "imprecise docs/2400 rejected")
    checks += 1

    # Missing capability rejected.
    bad = copy.deepcopy(admitted)
    bad["profiles"][0]["capabilities"]["cancel_ack"] = False
    _expect_fail(lambda: validate_profile_matrix(bad), "missing_required_capability", "missing cap rejected")
    checks += 1

    # Cross-check divergences closed: float/bool schema_version, u32 overflow, byte len, ns type/wildcard, dup keys.
    for bad_sv in (1.0, True):
        bad = copy.deepcopy(admitted)
        bad["schema_version"] = bad_sv
        _expect_fail(lambda b=bad: validate_profile_matrix(b), "unsupported_schema_version", f"matrix schema_version={bad_sv!r}")
        checks += 1
        bad_u = copy.deepcopy(upgrade)
        bad_u["schema_version"] = bad_sv
        _expect_fail(lambda b=bad_u: validate_upgrade_rollback(b), "unsupported_schema_version", f"upgrade schema_version={bad_sv!r}")
        checks += 1

    bad = copy.deepcopy(admitted)
    bad["profiles"][0]["capabilities"]["max_concurrency"] = U32_MAX + 1
    _expect_fail(lambda: validate_profile_matrix(bad), "invalid_max_concurrency", "max_concurrency u32 overflow")
    checks += 1

    bad = copy.deepcopy(admitted)
    bad["profiles"][0]["directories"]["workspace"] = "/" + ("é" * 2049)
    _expect_fail(lambda: validate_profile_matrix(bad), "invalid_profile_directory", "dir byte length > 4096")
    checks += 1

    bad = copy.deepcopy(admitted)
    bad["profiles"][0]["directories"]["workspace"] = "/work/state/ws"
    _expect_fail(lambda: validate_profile_matrix(bad), "nested_profile_directory", "nested directories rejected")
    checks += 1

    bad = copy.deepcopy(admitted)
    bad["profiles"][0]["secret_injection_scope"]["allowed_secret_namespaces"] = "evoremote/*"
    _expect_fail(lambda: validate_profile_matrix(bad), "invalid_secret_namespaces", "namespaces string rejected")
    checks += 1

    bad = copy.deepcopy(admitted)
    bad["profiles"][0]["secret_injection_scope"]["allowed_secret_namespaces"] = ["*"]
    _expect_fail(lambda: validate_profile_matrix(bad), "invalid_secret_namespaces", "namespaces wildcard rejected")
    checks += 1

    bad = copy.deepcopy(admitted)
    bad["profiles"][0]["user"] = "Root"
    _expect_fail(lambda: validate_profile_matrix(bad), "root_user_denied", "Root user rejected")
    checks += 1

    bad = copy.deepcopy(admitted)
    bad["profiles"][0]["protocol_version"] = "banana"
    _expect_fail(lambda: validate_profile_matrix(bad), "invalid_protocol_version", "non-numeric protocol_version rejected")
    checks += 1

    bad = copy.deepcopy(admitted)
    bad["profiles"][0]["egress_whitelist"] = ["*:*"]
    _expect_fail(lambda: validate_profile_matrix(bad), "invalid_egress_whitelist", "wildcard egress rejected")
    checks += 1

    _expect_fail(
        lambda: _loads_no_dups('{"a": 1, "a": 2}'),
        "duplicate_json_key",
        "duplicate JSON key rejected",
    )
    checks += 1

    # Upgrade/rollback canonical passes.
    validate_upgrade_rollback(upgrade)
    checks += 1

    # Conditional wording rejected.
    bad_u = copy.deepcopy(upgrade)
    bad_u["rollback_steps"][0] = "If needed, restore manifest to from_digest."
    _expect_fail(lambda: validate_upgrade_rollback(bad_u), "conditional_upgrade_rollback_step", "ascii conditional rejected")
    checks += 1

    bad_u = copy.deepcopy(upgrade)
    bad_u["upgrade_steps"][0] = "必要时停止旧 runner。"
    _expect_fail(lambda: validate_upgrade_rollback(bad_u), "conditional_upgrade_rollback_step", "cjk conditional rejected")
    checks += 1

    # Same digest rejected.
    bad_u = copy.deepcopy(upgrade)
    bad_u["to_digest"] = bad_u["from_digest"]
    _expect_fail(lambda: validate_upgrade_rollback(bad_u), "digest_drift_invalid", "same digest rejected")
    checks += 1

    print(f"profile-matrix-gate self-test: PASS ({checks} assertions)")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--matrix", type=Path)
    parser.add_argument("--admit", type=str)
    parser.add_argument("--upgrade", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    try:
        if args.self_test:
            _self_test()
            return 0
        if args.matrix:
            data = _loads_no_dups(args.matrix.read_text(encoding="utf-8"))
            validate_profile_matrix(data, admit_profile=args.admit)
            print(f"profile-matrix OK: {args.matrix}")
        if args.upgrade:
            data = _loads_no_dups(args.upgrade.read_text(encoding="utf-8"))
            validate_upgrade_rollback(data)
            print(f"upgrade-rollback OK: {args.upgrade}")
        if not args.matrix and not args.upgrade:
            parser.error("provide --matrix, --upgrade, or --self-test")
    except (ValidationError, json.JSONDecodeError, OSError) as exc:
        print(f"GATE FAILED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
