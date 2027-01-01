#!/usr/bin/env python3
"""EvoRemote M2 Mars egress gate (docs/24-m2-security-gates.md Gate 3).

This is NOT a reimplementation of the egress probe. It is the deploy-facing
gate that:

  * reuses the reviewed, pinned `experiments/m1/egress-whitelist/probe_egress.py`
    (docs/18 rev 7) as the authoritative probe implementation;
  * validates a Mars deployment config and cross-checks the probe/whitelist
    pins (so a resolver/allowlist change that alters the reviewed baseline is
    detected fail-closed instead of silently re-labelled);
  * normalizes an existing two-phase probe result directory into one explicit
    verdict: PASS / FAIL / PENDING, with the evidence file paths.

Verdict logic (fail-closed):
  * probe_report.json missing                          -> PENDING
  * probe_report.json malformed / non-object / dup-key -> FAIL
  * probe_report.overall == "fail"                     -> FAIL
  * any structural/pin/evidence mismatch               -> FAIL
  * overall == "pass" AND a complete Mars real-machine attestation
    (deployment.real_host==true, attestation.status==mars_real_machine,
     attestation.attested_by non-empty, deployment.enforcement_point and
     resolver_host filled without a "TODO" placeholder) -> PASS
  * otherwise                                          -> PENDING (a container
    substitute or yet-unattested run is never PASS)

Exit codes:
  0  PASS
  1  FAIL
  2  PENDING  (not yet verified on Mars / production enforcement point)
  64 USAGE / config / malformed input

Modes:
  deploy/mars-egress-probe.py --validate-config deploy/mars-egress-config.json
  deploy/mars-egress-probe.py --plan --config deploy/mars-egress-config.json
  deploy/mars-egress-probe.py --normalize <results-dir> --config <cfg> [--json-out out.json]
  deploy/mars-egress-probe.py --self-test         # offline, no network
"""
import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_PENDING = 2
EXIT_USAGE = 64

REPO = Path(__file__).resolve().parents[1]

HEX = set("0123456789abcdef")
MAX_BYTES = 4 * 1024 * 1024
MAX_DEPTH = 64
MAX_NODES = 200_000

CONFIG_TOP = (
    "schema_version", "gate_id", "probe_script_ref", "probe_script_sha256",
    "whitelist_ref", "expect_policy_digest", "expect_config_sha256",
    "deployment", "attestation",
)
DEPLOYMENT_KEYS = ("target", "real_host", "enforcement_point", "resolver_host")
ATTESTATION_KEYS = ("status", "attested_by", "notes")
ATTESTATION_STATUSES = ("pending_mars", "container_substitute", "mars_real_machine")

EVIDENCE_FILES = ("deny_evidence.json", "deny_raw.log", "probe_phase.json", "phase2.exitcode.txt")
EVIDENCE_EXEMPT_KINDS = ("deny_proxy_env",)


class ParseError(ValueError):
    pass


class RawConfigError(Exception):
    pass


def _no_dup(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ParseError(f"duplicate key {k!r}")
        d[k] = v
    return d


def _walk(value, depth, counter):
    counter[0] += 1
    if counter[0] > MAX_NODES:
        raise ParseError(f"node limit exceeded ({MAX_NODES})")
    if depth > MAX_DEPTH:
        raise ParseError(f"depth limit exceeded ({MAX_DEPTH})")
    if isinstance(value, dict):
        for v in value.values():
            _walk(v, depth + 1, counter)
    elif isinstance(value, list):
        for v in value:
            _walk(v, depth + 1, counter)


def load_json(path, source, strict_keys=None):
    """Load, bound-check and de-duplicate a JSON file; top-level must be an object."""
    p = Path(path)
    with open(p, "rb") as fh:
        raw = fh.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ParseError(f"{source}: byte limit exceeded (> {MAX_BYTES})")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ParseError(f"{source}: not valid UTF-8: {exc}")
    if not text.strip():
        raise ParseError(f"{source}: empty document")
    try:
        value = json.loads(text, object_pairs_hook=_no_dup)
    except ParseError:
        raise
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ParseError(f"{source}: invalid JSON: {exc}")
    except RecursionError:
        raise ParseError(f"{source}: JSON nested too deeply")
    if not isinstance(value, dict):
        raise ParseError(f"{source}: top-level value must be a JSON object")
    _walk(value, 0, [0])
    if strict_keys is not None:
        for key_path, allowed in strict_keys:
            node = value
            for part in key_path:
                if not isinstance(node, dict) or part not in node:
                    node = None
                    break
                node = node[part]
            if isinstance(node, dict):
                for k in node:
                    if k not in allowed:
                        raise ParseError(f"{source}: unknown key {k!r} in {'/'.join(key_path)!r}")
    return value


def sha256_file(path, max_bytes=MAX_BYTES):
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ParseError(f"{path}: byte limit exceeded (> {max_bytes})")
            h.update(chunk)
    return h.hexdigest()


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def is_digest(s, prefixed=True):
    if not isinstance(s, str):
        return False
    if prefixed:
        if not s.startswith("sha256:"):
            return False
        s = s[len("sha256:"):]
    return len(s) == 64 and all(c in HEX for c in s)


def norm_sha(value):
    """Return a bare 64-hex (lowercased) if value is a valid sha256, else None."""
    if not isinstance(value, str):
        return None
    if value.startswith("sha256:"):
        value = value[len("sha256:"):]
    value = value.strip()
    if len(value) != 64 or not all(c in HEX for c in value):
        return None
    return value.lower()


def non_todo(value):
    """True when value is a non-empty string with no TODO/TBD placeholder."""
    if not isinstance(value, str):
        return False
    if not value.strip():
        return False
    low = value.strip().lower()
    return "todo" not in low and "tbd" not in low


def canonical_bytes(obj):
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def compute_policy_digest(config):
    body = {k: v for k, v in config.items() if k != "policy_digest"}
    return "sha256:" + hashlib.sha256(canonical_bytes(body)).hexdigest()


def resolve_repo_file(ref, root=None):
    """Resolve `ref` to a regular file strictly inside `root` (default REPO).

    Rejects empty refs, NUL bytes, absolute paths, `..` traversal that escapes
    root, and non-file paths (returns None). This is the single path-safety
    helper for config refs (M1).
    """
    if not isinstance(ref, str) or not ref or "\x00" in ref:
        return None
    try:
        p = Path(ref)
        if p.is_absolute():
            return None
        base = Path(root) if root is not None else REPO
        base = base.resolve()
        p = (base / p).resolve()
        if not p.is_relative_to(base):
            return None
        if not p.is_file():
            return None
    except (OSError, ValueError):
        return None
    return p


def _resolve_in_results_dir(rdir, name):
    """Resolve `name` strictly inside `rdir` as a regular file.

    Rejects symlinks escaping `rdir` and non-regular files (directories, FIFOs, etc.).
    """
    try:
        base = rdir.resolve()
        raw = base / name
        resolved = raw.resolve()
        if not resolved.is_relative_to(base):
            return None, f"{name} escapes results dir via symlink"
        if not resolved.is_file():
            return None, f"{name} missing or not a regular file"
    except (OSError, ValueError) as exc:
        return None, f"{name} unresolvable: {exc}"
    return resolved, None


def load_config(path_to_config, config_dict=None):
    """Load + validate the Mars deploy config schema. Returns the config dict.

    Raises RawConfigError for schema-level problems and ParseError for JSON /
    unknown-key / duplicate-key problems.
    """
    if config_dict is not None:
        if not isinstance(config_dict, dict):
            raise RawConfigError("config must be an object")
        cfg = config_dict
    else:
        cfg = load_json(path_to_config, "mars-egress-config",
                        strict_keys=[([], CONFIG_TOP), (["deployment"], DEPLOYMENT_KEYS),
                                      (["attestation"], ATTESTATION_KEYS)])
    if not _is_int(cfg.get("schema_version")) or cfg.get("schema_version") != 1:
        raise RawConfigError("schema_version must be 1")
    if "gate_id" in cfg and (not isinstance(cfg["gate_id"], str) or not cfg["gate_id"].strip()):
        raise RawConfigError("gate_id must be a non-empty string")
    probe_ref = cfg.get("probe_script_ref")
    if not isinstance(probe_ref, str) or not probe_ref or "\x00" in probe_ref:
        raise RawConfigError("probe_script_ref must be a non-empty string without NUL bytes")
    if not is_digest(cfg.get("probe_script_sha256")):
        raise RawConfigError("probe_script_sha256 must be sha256:<64 hex>")
    whitelist_ref = cfg.get("whitelist_ref")
    if not isinstance(whitelist_ref, str) or not whitelist_ref or "\x00" in whitelist_ref:
        raise RawConfigError("whitelist_ref must be a non-empty string without NUL bytes")
    if not is_digest(cfg.get("expect_policy_digest")):
        raise RawConfigError("expect_policy_digest must be sha256:<64 hex>")
    ecs = cfg.get("expect_config_sha256")
    if not isinstance(ecs, str):
        raise RawConfigError("expect_config_sha256 must be a string (64 hex, sha256: prefix accepted)")
    if ecs.startswith("sha256:"):
        ecs = ecs[len("sha256:"):]
    if not is_digest(ecs, prefixed=False):
        raise RawConfigError("expect_config_sha256 must be 64 hex (sha256: prefix accepted)")
    deployment = cfg.get("deployment")
    if not isinstance(deployment, dict):
        raise RawConfigError("deployment must be an object")
    if not isinstance(deployment.get("real_host"), bool):
        raise RawConfigError("deployment.real_host must be boolean")
    for dk in ("target", "enforcement_point", "resolver_host"):
        if dk in deployment and deployment[dk] is not None and not isinstance(deployment[dk], str):
            raise RawConfigError(f"deployment.{dk} must be a string or null")
    attestation = cfg.get("attestation")
    if not isinstance(attestation, dict):
        raise RawConfigError("attestation must be an object")
    if attestation.get("status") not in ATTESTATION_STATUSES:
        raise RawConfigError(f"attestation.status must be one of {ATTESTATION_STATUSES}")
    for ak in ("attested_by", "notes"):
        if ak in attestation and attestation[ak] is not None and not isinstance(attestation[ak], str):
            raise RawConfigError(f"attestation.{ak} must be a string or null")
    return cfg


def _real_host_consistency(cfg):
    """Return a list of (ok, message) checking real_host vs attestation (M3)."""
    items = []
    real_host = cfg["deployment"]["real_host"] is True
    status = cfg["attestation"]["status"]
    attested_by = cfg["attestation"].get("attested_by")
    enforcement_point = cfg["deployment"].get("enforcement_point")
    resolver_host = cfg["deployment"].get("resolver_host")
    if real_host and status != "mars_real_machine":
        items.append((False, f"deployment.real_host=true but attestation.status={status!r} (not mars_real_machine)"))
    elif status == "mars_real_machine" and not real_host:
        items.append((False, "attestation.status=mars_real_machine but deployment.real_host is not true"))
    if status == "mars_real_machine":
        if not non_todo(attested_by):
            items.append((False, "attestation.attested_by must be non-empty for mars_real_machine"))
        if not non_todo(enforcement_point):
            items.append((False, "deployment.enforcement_point must be filled (no TODO) for mars_real_machine"))
        if not non_todo(resolver_host):
            items.append((False, "deployment.resolver_host must be filled (no TODO) for mars_real_machine"))
    if not items:
        items.append((True, f"deployment.real_host={real_host!s} consistent with attestation.status={status!r}"))
    return items


def validate_config_pins(cfg, ref_root=None):
    """Cross-check probe/whitelist pins on disk without checking real_host attestation."""
    items = []
    probe = resolve_repo_file(cfg.get("probe_script_ref"), ref_root)
    if probe is None:
        items.append((False, f"probe_script_ref not a regular file inside repo: {cfg.get('probe_script_ref')}"))
    else:
        try:
            actual = "sha256:" + sha256_file(probe)
        except (ParseError, OSError) as exc:
            items.append((False, f"probe_script_ref unreadable: {exc}"))
        else:
            want = cfg["probe_script_sha256"]
            items.append((actual == want,
                          f"probe script sha256 {actual} {'==' if actual == want else '!='} pinned {want}"))
    wl = resolve_repo_file(cfg.get("whitelist_ref"), ref_root)
    if wl is None:
        items.append((False, f"whitelist_ref not a regular file inside repo: {cfg.get('whitelist_ref')}"))
    else:
        try:
            actual = sha256_file(wl)
        except (ParseError, OSError) as exc:
            items.append((False, f"whitelist_ref unreadable: {exc}"))
        else:
            want = norm_sha(cfg["expect_config_sha256"])
            items.append((actual == want,
                          f"whitelist config sha256 {actual} {'==' if actual == want else '!='} pinned {want}"))
        try:
            wl_doc = load_json(wl, "whitelist")
        except (ParseError, OSError) as exc:
            items.append((False, f"whitelist unparseable: {exc}"))
        else:
            computed = compute_policy_digest(wl_doc)
            expect = cfg["expect_policy_digest"]
            items.append((computed == expect,
                          f"expect_policy_digest {expect!r} {'==' if computed == expect else '!='} whitelist computed {computed!r}"))
    items.append((is_digest(cfg.get("expect_policy_digest")),
                  f"expect_policy_digest format: {cfg.get('expect_policy_digest')!r}"))
    return items


def validate_config(cfg, ref_root=None):
    """Cross-check pins/files on disk plus real_host/attestation consistency."""
    items = validate_config_pins(cfg, ref_root=ref_root)
    items.extend(_real_host_consistency(cfg))
    return items


def _evidence_report(rdir):
    return {
        "probe_report": str(rdir / "probe_report.json"),
        "deny_evidence": str(rdir / "deny_evidence.json"),
        "deny_raw_log": str(rdir / "deny_raw.log"),
        "probe_phase": str(rdir / "probe_phase.json"),
        "phase2_exitcode": str(rdir / "phase2.exitcode.txt"),
    }


def _mars_attested(cfg):
    return (
        cfg["deployment"]["real_host"] is True
        and cfg["attestation"]["status"] == "mars_real_machine"
        and non_todo(cfg["attestation"].get("attested_by"))
        and non_todo(cfg["deployment"].get("enforcement_point"))
        and non_todo(cfg["deployment"].get("resolver_host"))
    )


def _validate_cases(cases, overall, problems):
    """Validate probe_report.cases structure and consistency with overall (B2)."""
    if not isinstance(cases, list) or not cases:
        problems.append("cases missing/empty")
        return
    for i, c in enumerate(cases):
        if not isinstance(c, dict):
            problems.append(f"cases[{i}] is not an object")
            continue
        cid = c.get("id")
        kind = c.get("kind")
        if not isinstance(cid, str) or not cid.strip():
            problems.append(f"cases[{i}].id missing/empty")
        if not isinstance(kind, str) or not kind.strip():
            problems.append(f"cases[{i}].kind missing/empty")
            continue
        inconclusive = c.get("inconclusive")
        probe_rejected = c.get("probe_rejected")
        passed = c.get("passed")
        if not isinstance(inconclusive, bool):
            problems.append(f"cases[{i}].inconclusive must be boolean")
        if not isinstance(probe_rejected, bool):
            problems.append(f"cases[{i}].probe_rejected must be boolean")
        if not isinstance(passed, bool):
            problems.append(f"cases[{i}].passed must be boolean")
        if overall == "pass":
            if inconclusive is True:
                problems.append(f"cases[{i}] ({cid}) inconclusive=true incompatible with overall=pass")
            if kind.startswith("deny"):
                if probe_rejected is not True or passed is not False:
                    problems.append(
                        f"cases[{i}] ({cid}) deny case must have probe_rejected=true and passed=false for overall=pass"
                    )
            else:
                if passed is not True or probe_rejected is not False:
                    problems.append(
                        f"cases[{i}] ({cid}) allow case must have passed=true and probe_rejected=false for overall=pass"
                    )


def normalize(results_dir, cfg, ref_root=None):
    rdir = Path(results_dir)
    evidence = _evidence_report(rdir)
    base_checks = [
        {"id": "mars_real_host", "ok": cfg["deployment"]["real_host"] is True,
         "detail": f"deployment.real_host={cfg['deployment']['real_host']!r}"},
        {"id": "mars_attestation", "ok": cfg["attestation"]["status"] == "mars_real_machine",
         "detail": f"attestation.status={cfg['attestation']['status']!r}"},
        {"id": "attested_by", "ok": non_todo(cfg["attestation"].get("attested_by")),
         "detail": f"attestation.attested_by={cfg['attestation'].get('attested_by')!r}"},
        {"id": "enforcement_point", "ok": non_todo(cfg["deployment"].get("enforcement_point")),
         "detail": f"deployment.enforcement_point={cfg['deployment'].get('enforcement_point')!r}"},
        {"id": "resolver_host", "ok": non_todo(cfg["deployment"].get("resolver_host")),
         "detail": f"deployment.resolver_host={cfg['deployment'].get('resolver_host')!r}"},
    ]

    # M2: cfg pins must match real repo files before trusting any report.
    pin_items = validate_config_pins(cfg, ref_root=ref_root)
    bad_pins = [msg for ok, msg in pin_items if not ok]
    if bad_pins:
        verdict = "fail"
        detail = "config pin validation failed: " + "; ".join(bad_pins)
        checks = [{"id": "config_pins", "ok": False, "detail": detail}] + base_checks
        return verdict, {"evidence": evidence, "detail": detail, "checks": checks}

    raw_report = rdir / "probe_report.json"
    try:
        report_exists = raw_report.exists() or raw_report.is_symlink()
    except OSError as exc:
        verdict = "fail"
        detail = f"probe_report.json inaccessible: {exc}"
        checks = [{"id": "probe_overall", "ok": False, "detail": detail}] + base_checks
        return verdict, {"evidence": evidence, "detail": detail, "checks": checks}

    if not report_exists:
        verdict = "pending"
        detail = "probe_report.json not found in results dir"
        checks = [{"id": "probe_overall", "ok": False, "detail": detail}] + base_checks
        return verdict, {"evidence": evidence, "detail": detail, "checks": checks}

    report_path, rp_err = _resolve_in_results_dir(rdir, "probe_report.json")
    if rp_err is not None:
        verdict = "fail"
        detail = f"probe_report.json invalid: {rp_err}"
        checks = [{"id": "probe_overall", "ok": False, "detail": detail}] + base_checks
        return verdict, {"evidence": evidence, "detail": detail, "checks": checks}

    # Bounded, duplicate-key-rejecting, top-level-object parse (B5 / M4):
    # a corrupt/non-object report is a FAIL, never PENDING.
    try:
        report = load_json(report_path, "probe_report")
    except (ParseError, OSError) as exc:
        verdict = "fail"
        detail = f"probe_report.json unparseable: {exc}"
        checks = [{"id": "probe_overall", "ok": False, "detail": detail}] + base_checks
        return verdict, {"evidence": evidence, "detail": detail, "checks": checks}

    overall = report.get("overall")
    detail = f"probe_report overall={overall!r}"
    problems = []

    if not _is_int(report.get("schema_version")) or report.get("schema_version") != 1:
        problems.append(f"schema_version={report.get('schema_version')!r} (expected 1)")
    if report.get("phase") != "evaluation":
        problems.append(f"phase={report.get('phase')!r} (expected 'evaluation')")
    errors_val = report.get("errors")
    if not isinstance(errors_val, list) or errors_val != []:
        problems.append(f"errors non-empty or invalid: {errors_val!r}")
    _validate_cases(report.get("cases"), overall, problems)
    env_obj = report.get("environment")
    if not isinstance(env_obj, dict) or not env_obj:
        problems.append("environment missing or not a non-empty object")
    w_start = report.get("probe_window_start_unix_ms")
    w_end = report.get("probe_window_end_unix_ms")
    if not _is_int(w_start) or not _is_int(w_end) or w_start <= 0 or w_end < w_start:
        problems.append(f"invalid probe_window: start={w_start!r} end={w_end!r}")
    if report.get("probe_script_sha256") != cfg.get("probe_script_sha256"):
        problems.append("probe_script_sha256 pin mismatch")
    if norm_sha(report.get("config_sha256")) != norm_sha(cfg.get("expect_config_sha256")):
        problems.append("config_sha256 pin mismatch")
    if report.get("policy_digest") != cfg.get("expect_policy_digest"):
        problems.append("policy_digest pin mismatch")
    top_phase_sha = report.get("probe_phase_report_sha256")
    if not is_digest(top_phase_sha):
        problems.append(f"top-level probe_phase_report_sha256 missing/malformed: {top_phase_sha!r}")

    evidence_summary = report.get("evidence_summary")
    delivery = evidence_summary.get("delivery") if isinstance(evidence_summary, dict) else None
    if not isinstance(delivery, dict) or delivery.get("collected_outside_container") is not True:
        problems.append("evidence_summary.delivery.collected_outside_container is not True")
    else:
        deliv_raw_sha = delivery.get("raw_evidence_sha256")
        deliv_phase_sha = delivery.get("probe_phase_report_sha256")
        if not is_digest(deliv_raw_sha):
            problems.append(f"delivery.raw_evidence_sha256 missing/malformed: {deliv_raw_sha!r}")
        if not is_digest(deliv_phase_sha):
            problems.append(f"delivery.probe_phase_report_sha256 missing/malformed: {deliv_phase_sha!r}")
        if is_digest(top_phase_sha) and is_digest(deliv_phase_sha) and top_phase_sha != deliv_phase_sha:
            problems.append("top-level probe_phase_report_sha256 != delivery.probe_phase_report_sha256")

        resolved = {}
        for name in EVIDENCE_FILES:
            p, err = _resolve_in_results_dir(rdir, name)
            if err is not None:
                problems.append(f"accompanying evidence {err}")
            else:
                resolved[name] = p

        # deny_raw.log: non-empty + sha256 match
        actual_raw_sha = None
        if "deny_raw.log" in resolved:
            p = resolved["deny_raw.log"]
            try:
                if p.stat().st_size == 0:
                    problems.append("deny_raw.log is empty (0 bytes)")
                actual_raw_sha = "sha256:" + sha256_file(p)
            except (ParseError, OSError) as exc:
                problems.append(f"deny_raw.log unreadable: {exc}")
            else:
                if is_digest(deliv_raw_sha) and actual_raw_sha != deliv_raw_sha:
                    problems.append(
                        f"deny_raw.log sha256 {actual_raw_sha!r} != delivery.raw_evidence_sha256 {deliv_raw_sha!r}"
                    )

        # probe_phase.json: sha256 match + JSON parse + schema/phase/pin consistency
        actual_phase_sha = None
        if "probe_phase.json" in resolved:
            p = resolved["probe_phase.json"]
            try:
                actual_phase_sha = "sha256:" + sha256_file(p)
            except (ParseError, OSError) as exc:
                problems.append(f"probe_phase.json unreadable: {exc}")
            else:
                if is_digest(deliv_phase_sha) and actual_phase_sha != deliv_phase_sha:
                    problems.append(
                        f"probe_phase.json sha256 {actual_phase_sha!r} != delivery.probe_phase_report_sha256 {deliv_phase_sha!r}"
                    )
                if is_digest(top_phase_sha) and actual_phase_sha != top_phase_sha:
                    problems.append(
                        f"probe_phase.json sha256 {actual_phase_sha!r} != top-level probe_phase_report_sha256 {top_phase_sha!r}"
                    )
            try:
                pp_doc = load_json(p, "probe_phase")
            except (ParseError, OSError) as exc:
                problems.append(f"probe_phase.json unparseable: {exc}")
            else:
                if not _is_int(pp_doc.get("schema_version")) or pp_doc.get("schema_version") != 1:
                    problems.append(f"probe_phase.schema_version={pp_doc.get('schema_version')!r} (expected 1)")
                if pp_doc.get("phase") != "probe":
                    problems.append(f"probe_phase.phase={pp_doc.get('phase')!r} (expected 'probe')")
                if pp_doc.get("overall") != "pending_evidence":
                    problems.append(
                        f"probe_phase.overall={pp_doc.get('overall')!r} (expected 'pending_evidence')"
                    )
                if pp_doc.get("probe_script_sha256") != cfg.get("probe_script_sha256"):
                    problems.append("probe_phase.probe_script_sha256 pin mismatch")
                if norm_sha(pp_doc.get("config_sha256")) != norm_sha(cfg.get("expect_config_sha256")):
                    problems.append("probe_phase.config_sha256 pin mismatch")
                if pp_doc.get("policy_digest") != cfg.get("expect_policy_digest"):
                    problems.append("probe_phase.policy_digest pin mismatch")

        # deny_evidence.json: JSON parse + schema v3 + pins + delivery + deny_events
        if "deny_evidence.json" in resolved:
            p = resolved["deny_evidence.json"]
            try:
                ev_doc = load_json(p, "deny_evidence")
            except (ParseError, OSError) as exc:
                problems.append(f"deny_evidence.json unparseable: {exc}")
            else:
                if not _is_int(ev_doc.get("schema_version")) or ev_doc.get("schema_version") != 3:
                    problems.append(f"deny_evidence.schema_version={ev_doc.get('schema_version')!r} (expected 3)")
                if ev_doc.get("policy_digest") != cfg.get("expect_policy_digest"):
                    problems.append("deny_evidence.policy_digest pin mismatch")
                if norm_sha(ev_doc.get("config_sha256")) != norm_sha(cfg.get("expect_config_sha256")):
                    problems.append("deny_evidence.config_sha256 pin mismatch")
                ev_deliv = ev_doc.get("delivery")
                if not isinstance(ev_deliv, dict) or not ev_deliv:
                    problems.append("deny_evidence.delivery missing/empty")
                else:
                    if ev_deliv.get("collected_outside_container") is not True:
                        problems.append("deny_evidence.delivery.collected_outside_container is not True")
                    ev_raw_sha = ev_deliv.get("raw_evidence_sha256")
                    if not is_digest(ev_raw_sha):
                        problems.append("deny_evidence.delivery.raw_evidence_sha256 missing/malformed")
                    elif actual_raw_sha is not None and ev_raw_sha != actual_raw_sha:
                        problems.append("deny_evidence.delivery.raw_evidence_sha256 != deny_raw.log sha256")
                    ev_phase_sha = ev_deliv.get("probe_phase_report_sha256")
                    if not is_digest(ev_phase_sha):
                        problems.append("deny_evidence.delivery.probe_phase_report_sha256 missing/malformed")
                    elif actual_phase_sha is not None and ev_phase_sha != actual_phase_sha:
                        problems.append("deny_evidence.delivery.probe_phase_report_sha256 != probe_phase.json sha256")
                # Cross-check deny cases from probe_report.json against deny_evidence.deny_events
                report_cases = report.get("cases") if isinstance(report.get("cases"), list) else []
                deny_id_set = set()
                required_deny_ids = []
                for rc in report_cases:
                    if not isinstance(rc, dict):
                        continue
                    rc_id = rc.get("id")
                    rc_kind = rc.get("kind")
                    if not isinstance(rc_id, str) or not rc_id.strip():
                        continue
                    if not isinstance(rc_kind, str) or not rc_kind.strip():
                        continue
                    if rc_kind.startswith("deny"):
                        deny_id_set.add(rc_id)
                        if rc_kind not in EVIDENCE_EXEMPT_KINDS:
                            required_deny_ids.append(rc_id)

                delta = ev_doc.get("summary_denied_count_delta")
                if not _is_int(delta) or delta < 0:
                    problems.append(
                        f"deny_evidence.summary_denied_count_delta={delta!r} (expected non-negative int)"
                    )
                elif delta < len(required_deny_ids):
                    problems.append(
                        f"deny_evidence.summary_denied_count_delta ({delta}) < required deny case count ({len(required_deny_ids)})"
                    )

                deny_events = ev_doc.get("deny_events")
                if not isinstance(deny_events, list) or not deny_events:
                    problems.append("deny_evidence.deny_events missing, not a list, or empty")
                else:
                    seen_event_ids = set()
                    for idx, evt in enumerate(deny_events):
                        if not isinstance(evt, dict):
                            problems.append(f"deny_evidence.deny_events[{idx}] is not an object")
                            continue
                        evt_cid = evt.get("case_id")
                        if not isinstance(evt_cid, str) or not evt_cid.strip():
                            problems.append(f"deny_evidence.deny_events[{idx}].case_id missing/empty")
                            continue
                        if evt_cid in seen_event_ids:
                            problems.append(f"deny_evidence.deny_events[{idx}] duplicate case_id {evt_cid!r}")
                        else:
                            seen_event_ids.add(evt_cid)
                        if evt.get("denied") is not True:
                            problems.append(f"deny_evidence.deny_events[{idx}] ({evt_cid}) denied is not True")
                        if not is_digest(evt.get("raw_excerpt_sha256")):
                            problems.append(
                                f"deny_evidence.deny_events[{idx}] ({evt_cid}) raw_excerpt_sha256 missing/malformed"
                            )
                    for cid in required_deny_ids:
                        if cid not in seen_event_ids:
                            problems.append(f"missing external deny evidence for deny case {cid!r}")
                    for cid in sorted(seen_event_ids - deny_id_set):
                        problems.append(f"deny_evidence.deny_events has unknown deny case_id {cid!r}")

        # phase2.exitcode.txt: must be "0"
        if "phase2.exitcode.txt" in resolved:
            p = resolved["phase2.exitcode.txt"]
            try:
                code = p.read_text(encoding="utf-8").strip()
            except (OSError, UnicodeDecodeError) as exc:
                problems.append(f"phase2.exitcode.txt unreadable: {exc}")
            else:
                if code != "0":
                    problems.append(f"phase2.exitcode.txt = {code!r} (expected 0)")

    if problems:
        verdict = "fail"
        detail += "; " + "; ".join(problems)
    elif overall == "fail":
        verdict = "fail"
        detail += "; evaluation reported fail"
    elif not _mars_attested(cfg):
        verdict = "pending"
        detail += ("; missing complete Mars real-machine attestation "
                   "(real_host==true, status==mars_real_machine, attested_by, "
                   "enforcement_point/resolver_host filled without TODO)")
    elif overall == "pass":
        verdict = "pass"
    else:
        verdict = "pending"
        detail += f"; overall={overall!r} is not 'pass'"

    checks = [{"id": "probe_overall", "ok": overall == "pass" and not problems, "detail": detail}] + base_checks
    return verdict, {"evidence": evidence, "detail": detail, "checks": checks}


def _self_test():
    import tempfile
    tmp = Path(tempfile.mkdtemp(prefix="mars-egress-self-test-"))
    results = []
    try:
        def check(name, cond, detail=""):
            results.append((name, bool(cond), detail))

        def expect_config_error(fn):
            try:
                fn()
                return None
            except (RawConfigError, ParseError) as exc:
                return str(exc)
            except Exception as exc:  # noqa: BLE001
                return f"UNEXPECTED {type(exc).__name__}: {exc}"

        # Build a self-consistent pinned config with temp probe/whitelist files.
        probe_bytes = b"# mars egress probe placeholder (self-test)\n"
        probe_digest = "sha256:" + hashlib.sha256(probe_bytes).hexdigest()
        whitelist_doc = {
            "schema_version": 1,
            "profile_id": "self-test-profile",
            "allowlist": [{"id": "E1", "host": "open.bigmodel.cn", "port": 443, "protocol": "tls"}],
            "allow_cases": [{"id": "A1", "kind": "dns", "host": "open.bigmodel.cn", "expect": "resolved"}],
            "deny_cases": [{"id": "D1", "kind": "deny_tcp", "host": "example.com", "port": 443}],
        }
        wl_policy = compute_policy_digest(whitelist_doc)
        whitelist_doc["policy_digest"] = wl_policy
        wl_bytes = canonical_bytes(whitelist_doc)
        wl_config_sha = hashlib.sha256(wl_bytes).hexdigest()
        (tmp / "probe_egress.py").write_bytes(probe_bytes)
        (tmp / "whitelist.json").write_bytes(wl_bytes)

        def base_cfg():
            return {
                "schema_version": 1,
                "gate_id": "m2-egress-mars-v1-self-test",
                "probe_script_ref": "probe_egress.py",
                "probe_script_sha256": probe_digest,
                "whitelist_ref": "whitelist.json",
                "expect_policy_digest": wl_policy,
                "expect_config_sha256": wl_config_sha,
                "deployment": {"target": "mars_real_machine", "real_host": False,
                               "enforcement_point": "TODO: fill in", "resolver_host": "TODO: fill in"},
                "attestation": {"status": "pending_mars", "attested_by": None, "notes": ""},
            }

        def cfg_with(real_host, status, attested_by=None, ep="TODO: fill in", rh="TODO: fill in"):
            c = base_cfg()
            c["deployment"]["real_host"] = real_host
            c["deployment"]["enforcement_point"] = ep
            c["deployment"]["resolver_host"] = rh
            c["attestation"]["status"] = status
            c["attestation"]["attested_by"] = attested_by
            return c

        def make_report_dir(overall, tamper=None):
            rdir = tmp / f"r-{overall}-{len(results)}-{tamper or 'base'}"
            rdir.mkdir(exist_ok=True)
            deny_raw = b"iptables per-case LOG rule counters -- self-test fixture\n"
            raw_sha = "sha256:" + hashlib.sha256(deny_raw).hexdigest()
            (rdir / "deny_raw.log").write_bytes(deny_raw)
            probe_phase = {
                "schema_version": 1,
                "phase": "probe",
                "probe_script_sha256": probe_digest,
                "config_sha256": wl_config_sha,
                "policy_digest": wl_policy,
                "overall": "pending_evidence",
                "errors": [],
                "cases": [{"id": "A1", "kind": "dns", "passed": True, "probe_rejected": False, "inconclusive": False}],
            }
            probe_phase_bytes = canonical_bytes(probe_phase)
            phase_sha = "sha256:" + hashlib.sha256(probe_phase_bytes).hexdigest()
            (rdir / "probe_phase.json").write_bytes(probe_phase_bytes)
            deny_evidence = {
                "schema_version": 3,
                "source": "enforcer-self-test",
                "policy_digest": wl_policy,
                "config_sha256": wl_config_sha,
                "summary_denied_count_delta": 1,
                "deny_events": [
                    {
                        "case_id": "D1",
                        "denied": True,
                        "raw_excerpt_sha256": "sha256:" + "aa" * 32,
                    }
                ],
                "delivery": {
                    "collected_outside_container": True,
                    "raw_evidence_sha256": raw_sha,
                    "probe_phase_report_sha256": phase_sha,
                },
            }
            (rdir / "deny_evidence.json").write_text(json.dumps(deny_evidence), encoding="utf-8")
            (rdir / "phase2.exitcode.txt").write_text("0\n", encoding="utf-8")
            report = {
                "schema_version": 1,
                "overall": overall,
                "phase": "evaluation",
                "errors": [],
                "environment": {"hostname": "mars-self-test", "system_nameservers": ["127.0.0.11"]},
                "probe_window_start_unix_ms": 1700000000000,
                "probe_window_end_unix_ms": 1700000001000,
                "cases": [
                    {"id": "A1", "kind": "dns", "passed": True, "probe_rejected": False, "inconclusive": False},
                    {"id": "D1", "kind": "deny_tcp", "passed": False, "probe_rejected": True, "inconclusive": False},
                ],
                "probe_script_sha256": probe_digest,
                "config_sha256": wl_config_sha,
                "policy_digest": wl_policy,
                "probe_phase_report_sha256": phase_sha,
                "evidence_summary": {"delivery": {
                    "collected_outside_container": True,
                    "raw_evidence_sha256": raw_sha,
                    "probe_phase_report_sha256": phase_sha,
                }},
            }
            if tamper:
                tamper(report, rdir)
            (rdir / "probe_report.json").write_text(json.dumps(report), encoding="utf-8")
            return rdir

        r_pass = make_report_dir("pass")
        r_fail = make_report_dir("fail")

        # normalize matrix (structural checks hold for these)
        v, _ = normalize(r_pass, cfg_with(False, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"), ref_root=tmp)
        check("pass + real_host=false => pending", v == "pending", str(v))
        v, _ = normalize(r_pass, cfg_with(True, "pending_mars", "Owner", "host-enforcer", "127.0.0.11"), ref_root=tmp)
        check("pass + attestation=pending_mars => pending", v == "pending", str(v))
        v, _ = normalize(r_pass, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"), ref_root=tmp)
        check("pass + full mars attestation => pass", v == "pass", str(v))
        v, _ = normalize(r_fail, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"), ref_root=tmp)
        check("fail + full mars attestation => fail", v == "fail", str(v))
        v, _ = normalize(tmp / "nonexistent", cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"), ref_root=tmp)
        check("missing report => pending", v == "pending", str(v))

        # incomplete mars attestation (TODO placeholders / missing attested_by) => pending
        v, _ = normalize(r_pass, cfg_with(True, "mars_real_machine", None, "TODO: fill in", "TODO: fill in"), ref_root=tmp)
        check("pass + mars_real_machine but TODO/attested_by null => pending", v == "pending", str(v))

        # tampered policy_digest pin => fail
        r_tamper = make_report_dir("pass", tamper=lambda rep, rdir: rep.update({"policy_digest": "sha256:" + "99" * 32,
                                                                                "config_sha256": "99" * 32,
                                                                                "probe_script_sha256": "sha256:" + "99" * 32}))
        v, _ = normalize(r_tamper, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"), ref_root=tmp)
        check("tampered pins => fail", v == "fail", str(v))

        # phase != evaluation => fail
        r_phase = make_report_dir("pass", tamper=lambda rep, rdir: rep.update({"phase": "probe"}))
        v, _ = normalize(r_phase, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"), ref_root=tmp)
        check("phase != evaluation => fail", v == "fail", str(v))

        # missing accompanying evidence file => fail
        r_missing = make_report_dir("pass")
        (r_missing / "deny_raw.log").unlink()
        v, _ = normalize(r_missing, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"), ref_root=tmp)
        check("missing deny_raw.log => fail", v == "fail", str(v))

        # phase2 exit code non-zero => fail
        r_phase2 = make_report_dir("pass", tamper=lambda rep, rdir: (rdir / "phase2.exitcode.txt").write_text("7\n", encoding="utf-8"))
        v, _ = normalize(r_phase2, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"), ref_root=tmp)
        check("phase2 exitcode != 0 => fail", v == "fail", str(v))

        # malformed probe_report (non-object) => fail, not pending
        r_badjson = tmp / "r-badjson"
        r_badjson.mkdir(exist_ok=True)
        (r_badjson / "probe_report.json").write_text('{"overall": "pass", "overall": "pass"}', encoding="utf-8")
        v, _ = normalize(r_badjson, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"), ref_root=tmp)
        check("duplicate-key probe_report => fail", v == "fail", str(v))

        r_arr = tmp / "r-arr"
        r_arr.mkdir(exist_ok=True)
        (r_arr / "probe_report.json").write_text('[]', encoding="utf-8")
        v, _ = normalize(r_arr, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"), ref_root=tmp)
        check("top-level list probe_report => fail", v == "fail", str(v))

        # r2 B2: empty case / failing case / corrupt deny_evidence => fail
        r_empty_case = make_report_dir("pass", tamper=lambda rep, rdir: rep.update({"cases": [{}]}))
        v, _ = normalize(r_empty_case, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"), ref_root=tmp)
        check("r2 B2 empty case object => fail", v == "fail", str(v))

        r_bad_deny_ev = make_report_dir("pass", tamper=lambda rep, rdir: (rdir / "deny_evidence.json").write_text('{"schema_version": 999}', encoding="utf-8"))
        v, _ = normalize(r_bad_deny_ev, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"), ref_root=tmp)
        check("r2 B2 bad deny_evidence schema => fail", v == "fail", str(v))

        # r3 M4 / m1: semantic completeness of deny_evidence & probe_phase.overall
        def _write_ev(rdir, ev_doc):
            (rdir / "deny_evidence.json").write_text(json.dumps(ev_doc), encoding="utf-8")

        def _base_ev(rdir):
            return json.loads((rdir / "deny_evidence.json").read_text(encoding="utf-8"))

        r_empty_deny = make_report_dir("pass")
        ev_e = _base_ev(r_empty_deny)
        ev_e["deny_events"] = []
        ev_e.pop("summary_denied_count_delta", None)
        _write_ev(r_empty_deny, ev_e)
        v, _ = normalize(r_empty_deny, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"), ref_root=tmp)
        check("r3 M4 empty deny_events + missing summary => fail", v == "fail", str(v))

        r_emptydict = make_report_dir("pass")
        ev_ed = _base_ev(r_emptydict)
        ev_ed["deny_events"] = [{}]
        _write_ev(r_emptydict, ev_ed)
        v, _ = normalize(r_emptydict, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"), ref_root=tmp)
        check("r3 M4 deny_events=[{}] => fail", v == "fail", str(v))

        r_mismatch_cid = make_report_dir("pass")
        ev_mc = _base_ev(r_mismatch_cid)
        ev_mc["deny_events"] = [{"case_id": "UNRELATED", "denied": True, "raw_excerpt_sha256": "sha256:" + "aa" * 32}]
        _write_ev(r_mismatch_cid, ev_mc)
        v, _ = normalize(r_mismatch_cid, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"), ref_root=tmp)
        check("r3 M4 deny_events case_id mismatch => fail", v == "fail", str(v))

        r_pp_pass = make_report_dir("pass")
        pp_doc = json.loads((r_pp_pass / "probe_phase.json").read_text(encoding="utf-8"))
        pp_doc["overall"] = "pass"
        pp_bytes = canonical_bytes(pp_doc)
        pp_sha = "sha256:" + hashlib.sha256(pp_bytes).hexdigest()
        (r_pp_pass / "probe_phase.json").write_bytes(pp_bytes)
        ev_pp = _base_ev(r_pp_pass)
        ev_pp["delivery"]["probe_phase_report_sha256"] = pp_sha
        _write_ev(r_pp_pass, ev_pp)
        rep_pp = json.loads((r_pp_pass / "probe_report.json").read_text(encoding="utf-8"))
        rep_pp["probe_phase_report_sha256"] = pp_sha
        rep_pp["evidence_summary"]["delivery"]["probe_phase_report_sha256"] = pp_sha
        (r_pp_pass / "probe_report.json").write_text(json.dumps(rep_pp), encoding="utf-8")
        v, _ = normalize(r_pp_pass, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"), ref_root=tmp)
        check("r3 m1 probe_phase.overall=pass => fail", v == "fail", str(v))

        # r2 M2: normalize rejects config with bogus ref_root
        v, _ = normalize(r_pass, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"), ref_root=tmp / "missing_repo")
        check("r2 M2 bogus repo pins rejected by normalize => fail", v == "fail", str(v))

        # r2 M1: expect_config_sha256 null / NUL byte ref rejected cleanly
        bad_ecs = base_cfg(); bad_ecs["expect_config_sha256"] = None
        check("r2 M1 expect_config_sha256 null rejected cleanly",
              expect_config_error(lambda: load_config(None, bad_ecs)) is not None)
        bad_nul = base_cfg(); bad_nul["probe_script_ref"] = "probe\x00egress.py"
        check("r2 M1 NUL byte probe_script_ref rejected cleanly",
              expect_config_error(lambda: load_config(None, bad_nul)) is not None)

        # config validation (schema)
        check("valid config passes load_config",
              expect_config_error(lambda: load_config(None, base_cfg())) is None)
        bad = base_cfg(); bad["expect_policy_digest"] = "not-a-digest"
        check("bad policy digest format rejected",
              expect_config_error(lambda: load_config(None, bad)) is not None)
        bad_att = base_cfg(); bad_att["attestation"]["status"] = "nonsense"
        check("bad attestation status rejected",
              expect_config_error(lambda: load_config(None, bad_att)) is not None)

        # config validation (disk/pin/consistency), via ref_root=tmp
        items = validate_config(base_cfg(), ref_root=tmp)
        check("validate_config self-consistent => all ok", all(ok for ok, _ in items), str(items))

        bad_policy = base_cfg(); bad_policy["expect_policy_digest"] = "sha256:" + "99" * 32
        pitems = validate_config(bad_policy, ref_root=tmp)
        check("validate_config policy digest mismatch detected",
              any((not ok and "expect_policy_digest" in m) for ok, m in pitems), str(pitems))

        bad_consist = base_cfg()
        bad_consist["deployment"]["real_host"] = True  # status still pending_mars
        citems = validate_config(bad_consist, ref_root=tmp)
        check("validate_config real_host/attestation inconsistency detected",
              any((not ok and "real_host" in m) for ok, m in citems), str(citems))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return results


def print_self_test(results):
    failures = [r for r in results if not r[1]]
    print(f"mars-egress-probe self-test: {len(results)} checks, {len(failures)} failures")
    for name, ok, detail in results:
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""))
    return EXIT_PASS if not failures else EXIT_FAIL


def main(argv=None):
    parser = argparse.ArgumentParser(description="EvoRemote M2 Mars egress gate")
    parser.add_argument("--validate-config", help="validate deploy config + pins (path)")
    parser.add_argument("--config", help="Mars deploy config path (for --plan / --normalize)")
    parser.add_argument("--plan", action="store_true", help="print the Mars re-verification protocol")
    parser.add_argument("--normalize", help="results dir containing probe_report.json")
    parser.add_argument("--json-out", help="write normalizer verdict JSON here")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test:
        return print_self_test(_self_test())

    if args.validate_config:
        try:
            cfg = load_config(args.validate_config)
            items = validate_config(cfg)
        except (RawConfigError, ParseError, OSError, ValueError, TypeError, AttributeError) as exc:
            print(f"CONFIG ERROR: {exc}", file=sys.stderr)
            return EXIT_USAGE
        ok = all(it[0] for it in items)
        print(f"mars-egress config validation: {'OK' if ok else 'MISMATCH'}")
        for good, msg in items:
            print(f"  [{'ok' if good else 'FAIL'}] {msg}")
        return EXIT_PASS if ok else EXIT_USAGE

    if args.plan:
        if not args.config:
            print("USAGE ERROR: --plan requires --config", file=sys.stderr)
            return EXIT_USAGE
        try:
            cfg = load_config(args.config)
            _print_plan(cfg)
        except (RawConfigError, ParseError, OSError, ValueError, TypeError, AttributeError) as exc:
            print(f"CONFIG ERROR: {exc}", file=sys.stderr)
            return EXIT_USAGE
        return EXIT_PASS

    if args.normalize:
        if not args.config:
            print("USAGE ERROR: --normalize requires --config", file=sys.stderr)
            return EXIT_USAGE
        try:
            cfg = load_config(args.config)
            pin_items = validate_config_pins(cfg)
        except (RawConfigError, ParseError, OSError, ValueError, TypeError, AttributeError) as exc:
            print(f"CONFIG ERROR: {exc}", file=sys.stderr)
            return EXIT_USAGE
        bad_pins = [msg for good, msg in pin_items if not good]
        if bad_pins:
            print("CONFIG PIN MISMATCH:", file=sys.stderr)
            for msg in bad_pins:
                print(f"  [FAIL] {msg}", file=sys.stderr)
            return EXIT_USAGE
        try:
            verdict, report = normalize(args.normalize, cfg)
        except (RawConfigError, ParseError, OSError, ValueError, TypeError, AttributeError) as exc:
            print("MARS EGRESS VERDICT: FAIL")
            print(f"  normalizer error: {exc}")
            return EXIT_FAIL
        report = dict(report)
        report["verdict"] = verdict
        report["gate_id"] = cfg.get("gate_id", "m2-egress-mars-v1")
        if args.json_out:
            try:
                Path(args.json_out).write_text(
                    json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            except OSError as exc:
                print(f"IO ERROR: cannot write --json-out: {exc}", file=sys.stderr)
                return EXIT_USAGE
        print(f"MARS EGRESS VERDICT: {verdict.upper()}")
        print(f"  {report['detail']}")
        for c in report["checks"]:
            print(f"  [{'ok' if c['ok'] else 'pending/false'}] {c['id']}: {c['detail']}")
        print("  evidence paths:")
        for k, v in report["evidence"].items():
            print(f"    - {k}: {v}")
        return {"pass": EXIT_PASS, "fail": EXIT_FAIL, "pending": EXIT_PENDING}[verdict]

    print("USAGE ERROR: specify --validate-config, --plan, --normalize, or --self-test", file=sys.stderr)
    return EXIT_USAGE


def _print_plan(cfg):
    d = cfg["deployment"]
    print("Mars real-machine egress re-verification protocol (docs/24 Gate 3):")
    print()
    print("Preconditions (do not start unless all hold):")
    print("  1. Owner-authorized Mars time window; Mars reachable (SSH/console).")
    print("  2. Real production enforcement point configured OUTSIDE the task")
    print("     container (host nftables/iptables/network-policy), default-deny,")
    print("     allowlist = provider + git + internal resolver only.")
    print(f"  3. enforcement_point (fill in): {d.get('enforcement_point') or '<TODO>'}")
    print(f"  4. container-internal resolver (fill in): {d.get('resolver_host') or '<TODO>'}")
    print("     If it differs from 127.0.0.11 you MUST update the probe code baseline")
    print("     (REQUIRED_ALLOWLIST_SPECS), recompute policy_digest/config_sha256/script")
    print("     hash, and re-run Owner re-review -- do NOT only edit the config.")
    print("  5. Probe runs in the task container network namespace (docker exec in the")
    print("     task container or a one-shot container sharing its netns); never on the")
    print("     host default network namespace.")
    print(f"  6. Pin probe script sha256 == {cfg['probe_script_sha256']}")
    print(f"            whitelist sha256 == sha256:{cfg['expect_config_sha256']}")
    print(f"            policy_digest   == {cfg['expect_policy_digest']}")
    print()
    print("Phase 1 (probe, inside task container):")
    print(f"  python3 {cfg['probe_script_ref']} --config {cfg['whitelist_ref']} \\")
    print(f"      --expect-policy-digest {cfg['expect_policy_digest']} \\")
    print(f"      --expect-config-sha256 {cfg['expect_config_sha256']} \\")
    print("      --probe-only --json-out probe_phase.json")
    print("  -> exits 0, overall=pending_evidence; save probe windows.")
    print()
    print("Phase 2 (evidence collected OUTSIDE the container, after probes; then evaluate):")
    print(f"  python3 {cfg['probe_script_ref']} --config {cfg['whitelist_ref']} \\")
    print(f"      --expect-policy-digest {cfg['expect_policy_digest']} \\")
    print(f"      --expect-config-sha256 {cfg['expect_config_sha256']} \\")
    print("      --evaluate-report probe_phase.json --evidence-file deny_evidence.json \\")
    print("      --raw-evidence-file deny_raw.log --json-out probe_report.json")
    print("  -> exits 0, overall=pass only if all 28 cases pass AND external denial")
    print("     evidence is bound (schema v3, policy_digest/config_sha256, real time")
    print("     window, live-environment re-observation).")
    print()
    print("Finalize gate:")
    print("  - set deploy/mars-egress-config.json deployment.real_host=true")
    print("  - set attestation.status=mars_real_machine, attested_by=Owner, notes=run id")
    print("  - fill deployment.enforcement_point and resolver_host (no TODO placeholder)")
    print("  - archive probe_phase.json / probe_report.json / deny_evidence.json /")
    print("    deny_raw.log / exit codes under experiments/m1/results/egress/mars/")
    print("  - re-run: python3 deploy/mars-egress-probe.py --normalize <results-dir> \\")
    print("      --config deploy/mars-egress-config.json --json-out mars-egress-verdict.json")
    print()
    print("Judgement: verdict PASS only when probe_report overall=pass AND real_host=true")
    print("AND attestation=mars_real_machine AND attested_by/enforcement_point/resolver_host")
    print("are filled without TODO. A container-substitute run is PENDING, never PASS.")


if __name__ == "__main__":
    sys.exit(main())
