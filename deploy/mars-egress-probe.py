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
    raw = p.read_bytes()
    if len(raw) > MAX_BYTES:
        raise ParseError(f"{source}: byte limit exceeded ({len(raw)} > {MAX_BYTES})")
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


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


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

    Rejects empty refs, absolute paths outside root, `..` traversal that escapes
    root, and non-file paths (returns None). This is the single path-safety
    helper for config refs (M1).
    """
    if not isinstance(ref, str) or not ref:
        return None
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
    return p


def load_config(path_to_config, config_dict=None):
    """Load + validate the Mars deploy config schema. Returns the config dict.

    Raises RawConfigError for schema-level problems and ParseError for JSON /
    unknown-key / duplicate-key problems.
    """
    if config_dict is not None:
        cfg = config_dict
    else:
        cfg = load_json(path_to_config, "mars-egress-config",
                        strict_keys=[([], CONFIG_TOP), (["deployment"], DEPLOYMENT_KEYS),
                                      (["attestation"], ATTESTATION_KEYS)])
    if cfg.get("schema_version") != 1:
        raise RawConfigError("schema_version must be 1")
    probe_ref = cfg.get("probe_script_ref")
    if not isinstance(probe_ref, str) or not probe_ref:
        raise RawConfigError("probe_script_ref must be a non-empty string")
    if not is_digest(cfg.get("probe_script_sha256", "")):
        raise RawConfigError("probe_script_sha256 must be sha256:<64 hex>")
    whitelist_ref = cfg.get("whitelist_ref")
    if not isinstance(whitelist_ref, str) or not whitelist_ref:
        raise RawConfigError("whitelist_ref must be a non-empty string")
    if not is_digest(cfg.get("expect_policy_digest", "")):
        raise RawConfigError("expect_policy_digest must be sha256:<64 hex>")
    ecs = cfg.get("expect_config_sha256", "")
    if ecs.startswith("sha256:"):
        ecs = ecs[len("sha256:"):]
    if not is_digest(ecs, prefixed=False):
        raise RawConfigError("expect_config_sha256 must be 64 hex (sha256: prefix accepted)")
    deployment = cfg.get("deployment")
    if not isinstance(deployment, dict):
        raise RawConfigError("deployment must be an object")
    if not isinstance(deployment.get("real_host"), bool):
        raise RawConfigError("deployment.real_host must be boolean")
    attestation = cfg.get("attestation")
    if not isinstance(attestation, dict):
        raise RawConfigError("attestation must be an object")
    if attestation.get("status") not in ATTESTATION_STATUSES:
        raise RawConfigError(f"attestation.status must be one of {ATTESTATION_STATUSES}")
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


def validate_config(cfg, ref_root=None):
    """Cross-check pins/files on disk. Returns a list of (ok, message) items."""
    items = []
    probe = resolve_repo_file(cfg.get("probe_script_ref"), ref_root)
    if probe is None:
        items.append((False, f"probe_script_ref not a regular file inside repo: {cfg.get('probe_script_ref')}"))
    else:
        actual = "sha256:" + sha256_file(probe)
        want = cfg["probe_script_sha256"]
        items.append((actual == want,
                      f"probe script sha256 {actual} {'==' if actual == want else '!='} pinned {want}"))
    wl = resolve_repo_file(cfg.get("whitelist_ref"), ref_root)
    if wl is None:
        items.append((False, f"whitelist_ref not a regular file inside repo: {cfg.get('whitelist_ref')}"))
    else:
        actual = sha256_file(wl)
        want = norm_sha(cfg["expect_config_sha256"])
        items.append((actual == want,
                      f"whitelist config sha256 {actual} {'==' if actual == want else '!='} pinned {want}"))
    if wl is not None:
        try:
            wl_doc = load_json(wl, "whitelist")
        except ParseError as exc:
            items.append((False, f"whitelist unparseable: {exc}"))
        else:
            computed = compute_policy_digest(wl_doc)
            expect = cfg["expect_policy_digest"]
            items.append((computed == expect,
                          f"expect_policy_digest {expect!r} {'==' if computed == expect else '!='} whitelist computed {computed!r}"))
    items.append((is_digest(cfg.get("expect_policy_digest", "")),
                  f"expect_policy_digest format: {cfg.get('expect_policy_digest')!r}"))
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


def normalize(results_dir, cfg):
    rdir = Path(results_dir)
    report_path = rdir / "probe_report.json"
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

    if not report_path.exists():
        verdict = "pending"
        detail = "probe_report.json not found in results dir"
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

    if report.get("phase") != "evaluation":
        problems.append(f"phase={report.get('phase')!r} (expected 'evaluation')")
    if report.get("errors") != []:
        problems.append(f"errors non-empty: {report.get('errors')!r}")
    cases = report.get("cases")
    if not isinstance(cases, list) or not cases:
        problems.append("cases missing/empty")
    if report.get("probe_script_sha256") != cfg.get("probe_script_sha256"):
        problems.append("probe_script_sha256 pin mismatch")
    if norm_sha(report.get("config_sha256")) != norm_sha(cfg.get("expect_config_sha256")):
        problems.append("config_sha256 pin mismatch")
    if report.get("policy_digest") != cfg.get("expect_policy_digest"):
        problems.append("policy_digest pin mismatch")
    evidence_summary = report.get("evidence_summary")
    delivery = (evidence_summary or {}).get("delivery") if isinstance(evidence_summary, dict) else None
    if not isinstance(delivery, dict) or delivery.get("collected_outside_container") is not True:
        problems.append("evidence_summary.delivery.collected_outside_container is not True")
    else:
        # Accompanying evidence files must exist; deny_raw.log and probe_phase.json
        # must hash to the pinned SHA-256 recorded in the report (B5).
        deny_raw = rdir / "deny_raw.log"
        probe_phase = rdir / "probe_phase.json"
        deny_evidence = rdir / "deny_evidence.json"
        phase2 = rdir / "phase2.exitcode.txt"
        for name, p in (("deny_evidence.json", deny_evidence), ("deny_raw.log", deny_raw),
                        ("probe_phase.json", probe_phase), ("phase2.exitcode.txt", phase2)):
            if not p.is_file():
                problems.append(f"accompanying evidence {name} missing")
        if deny_raw.is_file():
            actual = "sha256:" + sha256_file(deny_raw)
            want = delivery.get("raw_evidence_sha256")
            if not isinstance(want, str) or actual != want:
                problems.append(f"deny_raw.log sha256 {actual!r} != delivery.raw_evidence_sha256 {want!r}")
        if probe_phase.is_file():
            actual = "sha256:" + sha256_file(probe_phase)
            want = delivery.get("probe_phase_report_sha256")
            if not isinstance(want, str) or actual != want:
                problems.append(f"probe_phase.json sha256 {actual!r} != delivery.probe_phase_report_sha256 {want!r}")
        if phase2.is_file():
            try:
                code = phase2.read_text(encoding="utf-8").strip()
            except OSError as exc:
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
            (rdir / "deny_raw.log").write_bytes(deny_raw)
            deny_evidence = {"schema_version": 3, "source": "enforcer-self-test",
                             "policy_digest": wl_policy, "config_sha256": wl_config_sha,
                             "deny_events": []}
            (rdir / "deny_evidence.json").write_text(json.dumps(deny_evidence), encoding="utf-8")
            probe_phase = {"schema_version": 1, "phase": "probe", "overall": "pending_evidence",
                           "errors": [], "cases": [{"id": "A1", "passed": True}]}
            probe_phase_bytes = canonical_bytes(probe_phase)
            (rdir / "probe_phase.json").write_bytes(probe_phase_bytes)
            (rdir / "phase2.exitcode.txt").write_text("0\n", encoding="utf-8")
            report = {
                "overall": overall,
                "phase": "evaluation",
                "errors": [],
                "cases": [{"id": "A1", "passed": True}],
                "probe_script_sha256": probe_digest,
                "config_sha256": wl_config_sha,
                "policy_digest": wl_policy,
                "evidence_summary": {"delivery": {
                    "collected_outside_container": True,
                    "raw_evidence_sha256": "sha256:" + hashlib.sha256(deny_raw).hexdigest(),
                    "probe_phase_report_sha256": "sha256:" + hashlib.sha256(probe_phase_bytes).hexdigest(),
                }},
            }
            if tamper:
                tamper(report, rdir)
            (rdir / "probe_report.json").write_text(json.dumps(report), encoding="utf-8")
            return rdir

        r_pass = make_report_dir("pass")
        r_fail = make_report_dir("fail")

        # normalize matrix (structural checks hold for these)
        v, _ = normalize(r_pass, cfg_with(False, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"))
        check("pass + real_host=false => pending", v == "pending", str(v))
        v, _ = normalize(r_pass, cfg_with(True, "pending_mars", "Owner", "host-enforcer", "127.0.0.11"))
        check("pass + attestation=pending_mars => pending", v == "pending", str(v))
        v, _ = normalize(r_pass, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"))
        check("pass + full mars attestation => pass", v == "pass", str(v))
        v, _ = normalize(r_fail, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"))
        check("fail + full mars attestation => fail", v == "fail", str(v))
        v, _ = normalize(tmp / "nonexistent", cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"))
        check("missing report => pending", v == "pending", str(v))

        # incomplete mars attestation (TODO placeholders / missing attested_by) => pending
        v, _ = normalize(r_pass, cfg_with(True, "mars_real_machine", None, "TODO: fill in", "TODO: fill in"))
        check("pass + mars_real_machine but TODO/attested_by null => pending", v == "pending", str(v))

        # tampered policy_digest pin => fail
        r_tamper = make_report_dir("pass", tamper=lambda rep, rdir: rep.update({"policy_digest": "sha256:" + "99" * 32,
                                                                                "config_sha256": "99" * 32,
                                                                                "probe_script_sha256": "sha256:" + "99" * 32}))
        v, _ = normalize(r_tamper, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"))
        check("tampered pins => fail", v == "fail", str(v))

        # phase != evaluation => fail
        r_phase = make_report_dir("pass", tamper=lambda rep, rdir: rep.update({"phase": "probe"}))
        v, _ = normalize(r_phase, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"))
        check("phase != evaluation => fail", v == "fail", str(v))

        # missing accompanying evidence file => fail
        r_missing = make_report_dir("pass")
        (r_missing / "deny_raw.log").unlink()
        v, _ = normalize(r_missing, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"))
        check("missing deny_raw.log => fail", v == "fail", str(v))

        # phase2 exit code non-zero => fail
        r_phase2 = make_report_dir("pass", tamper=lambda rep, rdir: (rdir / "phase2.exitcode.txt").write_text("7\n", encoding="utf-8"))
        v, _ = normalize(r_phase2, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"))
        check("phase2 exitcode != 0 => fail", v == "fail", str(v))

        # malformed probe_report (non-object) => fail, not pending
        r_badjson = tmp / "r-badjson"
        r_badjson.mkdir(exist_ok=True)
        (r_badjson / "probe_report.json").write_text('{"overall": "pass", "overall": "pass"}', encoding="utf-8")
        v, _ = normalize(r_badjson, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"))
        check("duplicate-key probe_report => fail", v == "fail", str(v))

        r_arr = tmp / "r-arr"
        r_arr.mkdir(exist_ok=True)
        (r_arr / "probe_report.json").write_text('[]', encoding="utf-8")
        v, _ = normalize(r_arr, cfg_with(True, "mars_real_machine", "Owner", "host-enforcer", "127.0.0.11"))
        check("top-level list probe_report => fail", v == "fail", str(v))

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
        except (RawConfigError, ParseError, OSError) as exc:
            print(f"CONFIG ERROR: {exc}", file=sys.stderr)
            return EXIT_USAGE
        items = validate_config(cfg)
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
        except (RawConfigError, ParseError, OSError) as exc:
            print(f"CONFIG ERROR: {exc}", file=sys.stderr)
            return EXIT_USAGE
        _print_plan(cfg)
        return EXIT_PASS

    if args.normalize:
        if not args.config:
            print("USAGE ERROR: --normalize requires --config", file=sys.stderr)
            return EXIT_USAGE
        try:
            cfg = load_config(args.config)
        except (RawConfigError, ParseError, OSError) as exc:
            print(f"CONFIG ERROR: {exc}", file=sys.stderr)
            return EXIT_USAGE
        verdict, report = normalize(args.normalize, cfg)
        report = dict(report)
        report["verdict"] = verdict
        report["gate_id"] = cfg.get("gate_id", "m2-egress-mars-v1")
        if args.json_out:
            Path(args.json_out).write_text(
                json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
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
