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
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

# Patterns are matched with ``fullmatch`` only. They deliberately carry no
# ``$`` anchor: Python's ``$`` also matches right before a trailing newline,
# which let ``"sha256:<64 hex>\n"`` and ``"opencode-v1\n"`` pass here while the
# Rust side (byte-exact) rejected them (r2 Minor-R2-6).
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
ID_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")
HOST_LABEL_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?")
USER_RE = re.compile(r"[A-Za-z0-9_.-]{1,32}(:[A-Za-z0-9_.-]{1,32})?")
U32_MAX = 4294967295
U64_MAX = 18446744073709551615
SECRET_DOC_REF = "docs/24-m2-security-gates.md"
GLOB_METACHARS = ("*", "?", "[", "]", "\\")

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


def _is_valid_user_syntax(value: str) -> bool:
    """``user`` is ``account[:group]``, each part 1..=32 bytes of ``[A-Za-z0-9_.-]``
    (POSIX/Docker account name or numeric id). The positive ASCII grammar rejects every
    other spelling outright (whitespace, control / format characters, ``@``, empty group,
    extra colons), so ``root :wheel`` or ``root\\u200b`` can never pass the account
    comparison below and resolve to root in a consumer that normalises components."""
    return USER_RE.fullmatch(value) is not None


def _is_root_user(value: str) -> bool:
    """The account is the part before the first colon; root is denied however it is spelled."""
    account = value.split(":", 1)[0]
    if account.lower() == "root":
        return True
    return all(ch == "0" for ch in account)


def _is_valid_protocol_version(value: str) -> bool:
    """Positive integer string fitting a ``u64`` (same bound as Rust ``parse::<u64>``)."""
    if not value or not value.isascii() or not value.isdigit():
        return False
    digits = value.lstrip("0") or "0"
    if len(digits) > len(str(U64_MAX)):
        # Bounded before int(): never builds a huge integer and never trips the
        # int/str digit limit Python >= 3.11 enforces (a ValueError, not a verdict).
        return False
    return 1 <= int(digits) <= U64_MAX


def _is_valid_host(host: str) -> bool:
    """ASCII host syntax (RFC 1123): dot-separated labels of letters, digits and inner
    hyphens (1..=63 bytes each, 253 bytes total). No IPv6. A host whose last label is
    all digits can only be a canonical dotted-quad IPv4 literal, which rejects the
    abbreviated / octal / hexadecimal spellings (``127.1``, ``0177.0.0.1``, ``0x7f.1``)
    that inet_aton-style resolvers fold into loopback."""
    if not host or len(host) > 253:
        return False
    labels = host.split(".")
    if any(len(label) > 63 or HOST_LABEL_RE.fullmatch(label) is None for label in labels):
        return False
    if labels[-1].isdigit():
        return len(labels) == 4 and all(
            label.isdigit() and label == str(int(label)) and int(label) <= 255 for label in labels
        )
    return True


def _is_valid_egress_entry(value: str) -> bool:
    if value != value.strip() or "/" in value or any(ch in value for ch in GLOB_METACHARS):
        return False
    if any(ch.isspace() for ch in value):
        return False
    if ":" not in value:
        return False
    host, port_str = value.rsplit(":", 1)
    if not _is_valid_host(host) or not port_str or not port_str.isascii() or not port_str.isdigit():
        return False
    digits = port_str.lstrip("0") or "0"
    return len(digits) <= 5 and 1 <= int(digits) <= 65535


def _is_valid_secret_namespace(value: str) -> bool:
    """A literal path such as ``evoremote/provider/opencode``: non-empty, no glob
    metacharacters anywhere (``evoremote/*``, ``**``, ``*/*``, ``evoremote/?``)."""
    stripped = value.strip()
    return bool(stripped) and not any(ch in value for ch in GLOB_METACHARS)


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
    if not isinstance(ev["sha256_digest"], str) or DIGEST_RE.fullmatch(ev["sha256_digest"]) is None:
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
        if not isinstance(pid, str) or ID_RE.fullmatch(pid) is None:
            raise ValidationError("invalid_profile_id", f"invalid profile_id: {pid!r}")
        if pid in seen:
            raise ValidationError("duplicate_profile_id", f"duplicate profile_id: {pid}")
        seen[pid] = p
        if not isinstance(p["image_digest"], str) or DIGEST_RE.fullmatch(p["image_digest"]) is None:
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
            raise ValidationError(
                "invalid_protocol_version",
                f"profile {pid} protocol_version must be a positive integer string <= u64::MAX",
            )
        if not _is_valid_user_syntax(p["user"]):
            raise ValidationError(
                "invalid_user",
                f"profile {pid} user must be name[:group] or uid[:gid] with 1..=32 bytes of [A-Za-z0-9_.-] per part",
            )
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
            raise ValidationError(
                "invalid_egress_whitelist",
                "egress_whitelist must be non-empty host:port entries (ASCII hostname or canonical IPv4; no wildcards, userinfo, IPv6 or CIDRs)",
            )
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
        if not isinstance(ns, list) or not ns or not all(isinstance(x, str) and _is_valid_secret_namespace(x) for x in ns):
            raise ValidationError(
                "invalid_secret_namespaces",
                "allowed_secret_namespaces must be non-empty literal paths without empty entries or glob metacharacters (* ? [ ] \\)",
            )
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
    if not isinstance(top["profile_id"], str) or ID_RE.fullmatch(top["profile_id"]) is None:
        raise ValidationError("invalid_profile_id", "invalid profile_id")
    if not isinstance(top["from_digest"], str) or DIGEST_RE.fullmatch(top["from_digest"]) is None:
        raise ValidationError("invalid_image_digest", "invalid from_digest")
    if not isinstance(top["to_digest"], str) or DIGEST_RE.fullmatch(top["to_digest"]) is None:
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


def _admitted(matrix: dict[str, Any]) -> dict[str, Any]:
    m = copy.deepcopy(matrix)
    p = m["profiles"][0]
    p["admission_status"] = "admitted"
    p["capabilities"]["freeze_capability_evidence"] = {
        "status": "verified",
        "reference": "docs/e4-spike-freeze-evidence.md",
        "sha256_digest": "sha256:" + "a" * 64,
        "terminal_wait_and_kill_verified": True,
        "process_tree_stop_verified": True,
    }
    return m


def _self_test_cli_errors() -> int:
    """Runs the CLI on hostile inputs in a subprocess and asserts a structured
    ``GATE FAILED: <code>: ...`` on stderr with a non-zero exit and no traceback."""
    gate = Path(__file__).resolve()
    good_digest = "sha256:" + "a" * 64
    deep_arrays = '{"schema_version": 1, "profiles": ' + "[" * 100000 + "]" * 100000 + "}"
    deep_objects = '{"a": ' * 100000 + "1" + "}" * 100000
    cases = [
        ("deep nesting (arrays)", "matrix", deep_arrays.encode("utf-8"), "nesting_too_deep"),
        ("deep nesting (objects)", "matrix", deep_objects.encode("utf-8"), "nesting_too_deep"),
        ("invalid utf-8", "matrix", b"\xff\xfe{", "invalid_utf8"),
        ("malformed json", "matrix", b'{"schema_version": 1,', "malformed_json"),
        ("duplicate key", "matrix", b'{"schema_version": 1, "schema_version": 2, "profiles": []}', "duplicate_json_key"),
        ("huge integer literal", "matrix", ('{"schema_version": 1, "profiles": [], "x": ' + "9" * 5000 + "}").encode("utf-8"), None),
        ("schema violation", "matrix", b'{"schema_version": 1, "profiles": []}', "empty_profile_matrix"),
        (
            "upgrade duplicate key",
            "upgrade",
            b'{"schema_version": 1, "from_digest": "' + good_digest.encode() + b'", "from_digest": "' + good_digest.encode() + b'"}',
            "duplicate_json_key",
        ),
        ("upgrade missing file", "upgrade", None, "io_error"),
    ]
    checks = 0
    with tempfile.TemporaryDirectory() as tmp:
        for label, flag, payload, expected_code in cases:
            # A case without a payload must point at a path that does not exist.
            path = Path(tmp) / ("input.json" if payload is not None else "missing.json")
            if payload is not None:
                path.write_bytes(payload)
            proc = subprocess.run(
                [sys.executable, str(gate), f"--{flag}", str(path)],
                capture_output=True,
                text=True,
                timeout=120,
            )
            stderr = proc.stderr.strip()
            assert proc.returncode == 1, f"{label}: expected exit 1, got {proc.returncode} ({stderr[:200]})"
            assert stderr.startswith("GATE FAILED: "), f"{label}: unstructured stderr: {stderr[:200]!r}"
            assert "Traceback" not in proc.stderr, f"{label}: traceback leaked:\n{proc.stderr}"
            if expected_code is not None:
                assert stderr.startswith(f"GATE FAILED: {expected_code}: "), f"{label}: expected {expected_code}, got {stderr[:200]!r}"
            checks += 1
    return checks


def _self_test() -> None:
    base_dir = Path(__file__).resolve().parent
    matrix = _loads_no_dups((base_dir / "profile-matrix.json").read_text(encoding="utf-8"))
    upgrade = _loads_no_dups((base_dir / "upgrade-rollback-checklist.json").read_text(encoding="utf-8"))
    checks = 0

    def profile_field(key: str, value: Any) -> Callable[[dict[str, Any]], None]:
        return lambda m: m["profiles"][0].__setitem__(key, value)

    def expect_matrix_fail(
        mutate: Callable[[dict[str, Any]], None],
        expected_code: str,
        label: str,
        base: dict[str, Any] | None = None,
        admit: bool = False,
    ) -> None:
        nonlocal checks
        bad = copy.deepcopy(base if base is not None else matrix)
        mutate(bad)
        _expect_fail(
            lambda: validate_profile_matrix(bad, admit_profile="opencode-v1" if admit else None),
            expected_code,
            label,
        )
        checks += 1

    def expect_matrix_pass(
        mutate: Callable[[dict[str, Any]], None],
        label: str,
        base: dict[str, Any] | None = None,
        admit: bool = False,
    ) -> None:
        nonlocal checks
        good = copy.deepcopy(base if base is not None else matrix)
        mutate(good)
        try:
            validate_profile_matrix(good, admit_profile="opencode-v1" if admit else None)
        except ValidationError as err:
            raise AssertionError(f"{label}: expected pass, got {err.code} ({err.message})") from None
        checks += 1

    def expect_upgrade_fail(mutate: Callable[[dict[str, Any]], None], expected_code: str, label: str) -> None:
        nonlocal checks
        bad_u = copy.deepcopy(upgrade)
        mutate(bad_u)
        _expect_fail(lambda: validate_upgrade_rollback(bad_u), expected_code, label)
        checks += 1

    def set_key(key: str, value: Any) -> Callable[[dict[str, Any]], None]:
        return lambda top: top.__setitem__(key, value)

    admitted = _admitted(matrix)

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
    validate_profile_matrix(admitted, admit_profile="opencode-v1")
    checks += 1

    # Verified evidence but admission_status blocked_pending_evidence rejected on --admit.
    expect_matrix_fail(profile_field("admission_status", "blocked_pending_evidence"), "profile_not_admitted", "blocked_pending_evidence rejected on admit", admitted, admit=True)

    # Bad digest rejected.
    expect_matrix_fail(profile_field("image_digest", "opencode:latest"), "invalid_image_digest", "mutable tag rejected")
    # Privileged container rejected.
    expect_matrix_fail(lambda m: m["profiles"][0]["container_policy"].__setitem__("privileged", True), "insecure_container_policy", "privileged rejected")
    # Missing/imprecise docs/24 reference rejected.
    expect_matrix_fail(lambda m: m["profiles"][0]["secret_injection_scope"].__setitem__("doc_ref", "docs/2400"), "missing_secret_doc_ref", "imprecise docs/2400 rejected")
    # Missing capability rejected.
    expect_matrix_fail(lambda m: m["profiles"][0]["capabilities"].__setitem__("cancel_ack", False), "missing_required_capability", "missing cap rejected", admitted, admit=True)

    # Cross-check divergences closed: float/bool schema_version, u32 overflow, byte len, ns type/wildcard, dup keys.
    for bad_sv in (1.0, True):
        expect_matrix_fail(set_key("schema_version", bad_sv), "unsupported_schema_version", f"matrix schema_version={bad_sv!r}")
        expect_upgrade_fail(set_key("schema_version", bad_sv), "unsupported_schema_version", f"upgrade schema_version={bad_sv!r}")

    expect_matrix_fail(lambda m: m["profiles"][0]["capabilities"].__setitem__("max_concurrency", U32_MAX + 1), "invalid_max_concurrency", "max_concurrency u32 overflow")
    expect_matrix_fail(lambda m: m["profiles"][0]["directories"].__setitem__("workspace", "/" + ("é" * 2049)), "invalid_profile_directory", "dir byte length > 4096")
    expect_matrix_fail(lambda m: m["profiles"][0]["directories"].__setitem__("workspace", "/work/state/ws"), "nested_profile_directory", "nested directories rejected")
    expect_matrix_fail(lambda m: m["profiles"][0]["secret_injection_scope"].__setitem__("allowed_secret_namespaces", "evoremote/*"), "invalid_secret_namespaces", "namespaces string rejected")
    expect_matrix_fail(lambda m: m["profiles"][0]["secret_injection_scope"].__setitem__("allowed_secret_namespaces", ["*"]), "invalid_secret_namespaces", "namespaces wildcard rejected")
    expect_matrix_fail(profile_field("user", "Root"), "root_user_denied", "Root user rejected")
    expect_matrix_fail(profile_field("protocol_version", "banana"), "invalid_protocol_version", "non-numeric protocol_version rejected")
    expect_matrix_fail(profile_field("egress_whitelist", ["*:*"]), "invalid_egress_whitelist", "wildcard egress rejected")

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
    expect_upgrade_fail(lambda u: u["rollback_steps"].__setitem__(0, "If needed, restore manifest to from_digest."), "conditional_upgrade_rollback_step", "ascii conditional rejected")
    expect_upgrade_fail(lambda u: u["upgrade_steps"].__setitem__(0, "必要时停止旧 runner。"), "conditional_upgrade_rollback_step", "cjk conditional rejected")
    # Same digest rejected.
    expect_upgrade_fail(lambda u: u.__setitem__("to_digest", u["from_digest"]), "digest_drift_invalid", "same digest rejected")

    # ---- r2 Minor-R2-6: a trailing newline no longer slips past `$` ----------------------
    good_digest = "sha256:" + "a" * 64
    expect_matrix_fail(profile_field("image_digest", good_digest + "\n"), "invalid_image_digest", "image_digest trailing newline rejected", admitted, admit=True)
    expect_matrix_fail(profile_field("profile_id", "opencode-v1\n"), "invalid_profile_id", "profile_id trailing newline rejected", admitted, admit=True)
    expect_matrix_fail(
        lambda m: m["profiles"][0]["capabilities"]["freeze_capability_evidence"].__setitem__("sha256_digest", good_digest + "\n"),
        "invalid_evidence_digest",
        "evidence digest trailing newline rejected",
        admitted,
        admit=True,
    )
    expect_upgrade_fail(set_key("from_digest", good_digest + "\n"), "invalid_image_digest", "from_digest trailing newline rejected")
    expect_upgrade_fail(set_key("to_digest", good_digest + "\n"), "invalid_image_digest", "to_digest trailing newline rejected")
    expect_upgrade_fail(set_key("profile_id", "opencode-v1\n"), "invalid_profile_id", "upgrade profile_id trailing newline rejected")

    # ---- r2 Minor-R2-6: protocol_version bounded by u64::MAX like Rust parse::<u64> -----
    expect_matrix_pass(profile_field("protocol_version", str(U64_MAX)), "protocol_version u64::MAX accepted", admitted, admit=True)
    expect_matrix_pass(profile_field("protocol_version", "0" * 40 + "7"), "protocol_version leading zeros accepted", admitted, admit=True)
    for label, value in (
        ("u64::MAX + 1", str(U64_MAX + 1)),
        ("32 digits", "9" * 32),
        ("5000 digits", "9" * 5000),
        ("leading zeros then overflow", "0" * 40 + str(U64_MAX + 1)),
        ("zero", "0"),
        ("leading zeros only", "0" * 40),
    ):
        expect_matrix_fail(profile_field("protocol_version", value), "invalid_protocol_version", f"protocol_version {label} rejected", admitted, admit=True)

    # ---- r2 Minor-R2-7: root spelled as user:group -----------------------------------------
    for user in ("root:root", "root:0", "root:x", "ROOT:wheel", "Root:root", "root:wheel", "0:0", "00:wheel", "000:000", "ROOT", "0", "00"):
        expect_matrix_fail(profile_field("user", user), "root_user_denied", f"user {user!r} rejected as root", admitted, admit=True)
    for user in (" root:wheel", "root :wheel", "root\t:wheel", "root\n", "evoremote ", "root\u200b", "root\u0000", "root:", "root:root:root", ":wheel", "user@host", "a" * 33, "evoremote:", "evoremote: "):
        expect_matrix_fail(profile_field("user", user), "invalid_user", f"user {user!r} rejected by the user grammar", admitted, admit=True)
    for user in ("evoremote", "evoremote:evoremote", "1000:1000", "root0", "sudo", "0root", "r0ot", "wheel:root", "_svc", "a" * 32, "0" * 31 + "1"):
        expect_matrix_pass(profile_field("user", user), f"user {user!r} accepted", admitted, admit=True)

    # ---- r2 Minor-R2-7: glob variants in allowed_secret_namespaces ------------------------
    def namespaces(value: Any) -> Callable[[dict[str, Any]], None]:
        return lambda m: m["profiles"][0]["secret_injection_scope"].__setitem__("allowed_secret_namespaces", value)

    for ns in (["evoremote/*"], ["evoremote/provider/*"], ["evoremote/provider/opencode/*"], ["**"], ["*.*"], ["*/*"], ["*evoremote"], ["evoremote/**"], ["evoremote/?"], ["evoremote/[a]"], ["evoremote\\x"], ["evoremote/provider/opencode", "*"], [" *"], ["* "], [""], [" "]):
        expect_matrix_fail(namespaces(ns), "invalid_secret_namespaces", f"namespaces {ns} rejected")
    expect_matrix_pass(namespaces(["evoremote/provider/opencode", "evoremote/provider/shared"]), "literal namespaces accepted")

    # ---- r2 Minor-R2-7: egress host syntax ------------------------------------------------
    def egress(value: Any) -> Callable[[dict[str, Any]], None]:
        return lambda m: m["profiles"][0].__setitem__("egress_whitelist", value)

    for entry in (
        "user@host:443", "host..:443", "-host:443", "host-:443", ".host:443", "host.:443", "host_:443", "api?.com:443",
        "a" * 64 + ".com:443", "127.1:443", "0177.0.0.1:443", "0x7f.0.0.1:443", "2130706433:443", "01.2.3.4:443", "10.0.0.256:443",
        "host:443?", "host:443#", "host:443,other:443", "münchen.de:443", "host:１", "host:1e3", "host:0", "host:65536", "host:\u200b443",
        "bad host:443", "host :443",
    ):
        expect_matrix_fail(egress([entry]), "invalid_egress_whitelist", f"egress {entry!r} rejected")
    for wl in (["api.openai.com:443"], ["10.0.0.1:443"], ["h:1"], ["HOST.Example.COM:443", "api.anthropic.com:8443"], ["host:65535"], ["host:000443"]):
        expect_matrix_pass(egress(wl), f"egress {wl} accepted", admitted, admit=True)
    expect_matrix_fail(egress(["host:443", "bad host:443"]), "invalid_egress_whitelist", "one bad entry rejects the list")

    # ---- r2 Minor-R2-6: structured CLI failures, never a traceback ------------------------
    checks += _self_test_cli_errors()

    print(f"profile-matrix-gate self-test: PASS ({checks} assertions)")


def run(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--matrix", type=Path)
    parser.add_argument("--admit", type=str)
    parser.add_argument("--upgrade", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    def failed(code: str, detail: str) -> int:
        print(f"GATE FAILED: {code}: {detail}", file=sys.stderr)
        return 1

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
    # Every failure below is fail-closed and reported as one structured
    # ``GATE FAILED: <code>: <detail>`` line, never a traceback (r2 Minor-R2-6).
    # Order matters: JSONDecodeError / UnicodeDecodeError are ValueError subclasses.
    except ValidationError as exc:
        return failed(exc.code, exc.message)
    except json.JSONDecodeError as exc:
        return failed("malformed_json", str(exc))
    except UnicodeDecodeError as exc:
        return failed("invalid_utf8", str(exc))
    except RecursionError as exc:
        return failed("nesting_too_deep", str(exc))
    except OSError as exc:
        return failed("io_error", str(exc))
    except ValueError as exc:
        # e.g. Python >= 3.11 refuses int() on > 4300-digit literals inside json.loads.
        return failed("malformed_json", f"{type(exc).__name__}: {exc}")
    return 0


def main() -> int:
    return run()


if __name__ == "__main__":
    raise SystemExit(main())
