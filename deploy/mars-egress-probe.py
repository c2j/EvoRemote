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
  * probe_report.json `overall == "fail"`            -> FAIL
  * `deployment.real_host` is not true               -> PENDING (not yet a Mars
    real-machine run; a documented container substitute is never PASS)
  * `attestation.status != "mars_real_machine"`      -> PENDING
  * `probe_report.json` missing                      -> PENDING
  * `overall == "pass"` AND real host attested       -> PASS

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
import sys
from pathlib import Path

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_PENDING = 2
EXIT_USAGE = 64

REPO = Path(__file__).resolve().parents[1]

HEX = set("0123456789abcdef")
MAX_BYTES = 4 * 1024 * 1024

CONFIG_TOP = (
    "schema_version", "gate_id", "probe_script_ref", "probe_script_sha256",
    "whitelist_ref", "expect_policy_digest", "expect_config_sha256",
    "deployment", "attestation",
)
DEPLOYMENT_KEYS = ("target", "real_host", "enforcement_point", "resolver_host")
ATTESTATION_KEYS = ("status", "attested_by", "notes")
ATTESTATION_STATUSES = ("pending_mars", "container_substitute", "mars_real_machine")


class ParseError(ValueError):
    pass


def _no_dup(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ParseError(f"duplicate key {k!r}")
        d[k] = v
    return d


def load_json(path, source):
    p = Path(path)
    raw = p.read_bytes()
    if len(raw) > MAX_BYTES:
        raise ParseError(f"{source}: byte limit exceeded")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dup)
    except ParseError:
        raise
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ParseError(f"{source}: invalid JSON: {exc}")
    if isinstance(value, dict):
        for k in value:
            if k not in CONFIG_TOP:
                raise ParseError(f"{source}: unknown key {k!r}")
        for section, allowed in (("deployment", DEPLOYMENT_KEYS), ("attestation", ATTESTATION_KEYS)):
            if isinstance(value.get(section), dict):
                for k in value[section]:
                    if k not in allowed:
                        raise ParseError(f"{source}: unknown key {section}.{k!r}")
    return value


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def is_digest(s, prefixed=True):
    if prefixed:
        if not s.startswith("sha256:"):
            return False
        s = s[len("sha256:"):]
    return len(s) == 64 and all(c in HEX for c in s)


class RawConfigError(Exception):
    pass


def load_config(path_to_config, config_dict=None):
    """Load + validate the Mars deploy config. Returns the config dict."""
    if config_dict is not None:
        cfg = config_dict
    else:
        cfg = load_json(path_to_config, "mars-egress-config")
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
        raise RawConfigError(
            f"attestation.status must be one of {ATTESTATION_STATUSES}"
        )
    return cfg


def resolve_ref(ref):
    if not ref:
        return None
    p = Path(ref)
    if not p.is_absolute():
        p = REPO / p
    return p


def validate_config(cfg):
    """Cross-check pins/files on disk. Returns a list of (ok, message) items."""
    items = []
    probe = resolve_ref(cfg.get("probe_script_ref"))
    if probe is None or not probe.exists():
        items.append((False, f"probe_script_ref not found: {cfg.get('probe_script_ref')}"))
    else:
        actual = sha256_file(probe)
        expect = cfg["probe_script_sha256"]
        want = expect[len("sha256:"):] if expect.startswith("sha256:") else expect
        items.append((actual == want,
                      f"probe script sha256 {actual} {'==' if actual == want else '!='} pinned {want}"))
    wl = resolve_ref(cfg.get("whitelist_ref"))
    if wl is None or not wl.exists():
        items.append((False, f"whitelist_ref not found: {cfg.get('whitelist_ref')}"))
    else:
        actual = sha256_file(wl)
        want = cfg["expect_config_sha256"]
        want = want[len("sha256:"):] if want.startswith("sha256:") else want
        items.append((actual == want,
                      f"whitelist config sha256 {actual} {'==' if actual == want else '!='} pinned {want}"))
    items.append((is_digest(cfg.get("expect_policy_digest", "")),
                  f"expect_policy_digest format: {cfg.get('expect_policy_digest')!r}"))
    items.append((cfg["deployment"]["real_host"] is False,
                  "deployment.real_host currently false (expected: true only after a Mars real-machine run)"))
    return items


def normalize(results_dir, cfg):
    rdir = Path(results_dir)
    report_path = rdir / "probe_report.json"
    evidence = {
        "probe_report": str(report_path),
        "deny_evidence": str(rdir / "deny_evidence.json"),
        "deny_raw_log": str(rdir / "deny_raw.log"),
        "probe_phase": str(rdir / "probe_phase.json"),
        "phase2_exitcode": str(rdir / "phase2.exitcode.txt"),
    }
    if not report_path.exists():
        verdict = "pending"
        detail = "probe_report.json not found in results dir"
    else:
        try:
            with open(report_path, "r", encoding="utf-8") as fh:
                report = json.load(fh)
        except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
            verdict = "pending"
            detail = f"probe_report.json unreadable: {exc}"
            return verdict, {"evidence": evidence, "detail": detail, "checks": []}
        overall = report.get("overall")
        detail = f"probe_report overall={overall!r}"
        if overall == "fail":
            verdict = "fail"
        elif cfg["deployment"]["real_host"] is not True:
            verdict = "pending"
            detail += "; deployment.real_host is not true (not a Mars real-machine verification)"
        elif cfg["attestation"]["status"] != "mars_real_machine":
            verdict = "pending"
            detail += f"; attestation.status={cfg['attestation']['status']!r} (not mars_real_machine)"
        elif overall == "pass":
            verdict = "pass"
        else:
            verdict = "pending"
    checks = [
        {"id": "probe_overall", "ok": report_path.exists(), "detail": detail},
        {"id": "mars_real_host", "ok": cfg["deployment"]["real_host"] is True,
         "detail": f"deployment.real_host={cfg['deployment']['real_host']!r}"},
        {"id": "mars_attestation", "ok": cfg["attestation"]["status"] == "mars_real_machine",
         "detail": f"attestation.status={cfg['attestation']['status']!r}"},
    ]
    return verdict, {"evidence": evidence, "detail": detail, "checks": checks}


def _self_test():
    import tempfile
    tmp = Path(tempfile.mkdtemp(prefix="mars-egress-self-test-"))
    results = []

    def check(name, cond, detail=""):
        results.append((name, bool(cond), detail))

    base_cfg = {
        "schema_version": 1,
        "gate_id": "m2-egress-mars-v1",
        "probe_script_ref": "experiments/m1/egress-whitelist/probe_egress.py",
        "probe_script_sha256": "sha256:" + "11" * 32,
        "whitelist_ref": "experiments/m1/egress-whitelist/whitelist.m1-isolated.json",
        "expect_policy_digest": "sha256:" + "22" * 32,
        "expect_config_sha256": "33" * 32,
        "deployment": {"target": "mars_real_machine", "real_host": False,
                       "enforcement_point": "todo", "resolver_host": "todo"},
        "attestation": {"status": "pending_mars", "attested_by": None, "notes": ""},
    }

    def cfg_with(real_host, status):
        c = json.loads(json.dumps(base_cfg))
        c["deployment"]["real_host"] = real_host
        c["attestation"]["status"] = status
        return c

    def write_report(overall):
        rdir = tmp / f"r-{overall}"
        rdir.mkdir(exist_ok=True)
        (rdir / "probe_report.json").write_text(json.dumps({"overall": overall, "errors": []}), encoding="utf-8")
        return rdir

    # normalize matrix
    r_pass = write_report("pass")
    r_fail = write_report("fail")

    v, _ = normalize(r_pass, cfg_with(False, "mars_real_machine"))
    check("pass + real_host=false => pending", v == "pending", str(v))
    v, _ = normalize(r_pass, cfg_with(True, "pending_mars"))
    check("pass + attestation=pending_mars => pending", v == "pending", str(v))
    v, _ = normalize(r_pass, cfg_with(True, "mars_real_machine"))
    check("pass + real host attested => pass", v == "pass", str(v))
    v, _ = normalize(r_fail, cfg_with(True, "mars_real_machine"))
    check("fail + real host => fail", v == "fail", str(v))
    v, _ = normalize(tmp / "nonexistent", cfg_with(True, "mars_real_machine"))
    check("missing report => pending", v == "pending", str(v))

    # config validation
    try:
        load_config(None, base_cfg)
        cfg_ok = True
    except RawConfigError:
        cfg_ok = False
    check("valid config passes load_config", cfg_ok)

    bad = json.loads(json.dumps(base_cfg))
    bad["expect_policy_digest"] = "not-a-digest"
    try:
        load_config(None, bad)
        bad_rejected = False
    except RawConfigError:
        bad_rejected = True
    check("bad policy digest format rejected", bad_rejected)

    bad_att = json.loads(json.dumps(base_cfg))
    bad_att["attestation"]["status"] = "nonsense"
    try:
        load_config(None, bad_att)
        att_rejected = False
    except RawConfigError:
        att_rejected = True
    check("bad attestation status rejected", att_rejected)

    return results


def print_self_test(results):
    failures = [r for r in results if not r[1]]
    print(f"mars-egress-probe self-test: {len(results)} checks, {len(failures)} failures")
    for name, ok, detail in results:
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""))
    return EXIT_PASS if not failures else EXIT_FAIL


def plan(cfg):
    pass  # replaced below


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
        except RawConfigError as exc:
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
        except RawConfigError as exc:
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
        except RawConfigError as exc:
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
    print("  - archive probe_phase.json / probe_report.json / deny_evidence.json /")
    print("    deny_raw.log / exit codes under experiments/m1/results/egress/mars/")
    print("  - re-run: python3 deploy/mars-egress-probe.py --normalize <results-dir> \\")
    print("      --config deploy/mars-egress-config.json --json-out mars-egress-verdict.json")
    print()
    print("Judgement: verdict PASS only when probe_report overall=pass AND real_host=true")
    print("AND attestation=mars_real_machine. A container-substitute run is PENDING, never PASS.")


if __name__ == "__main__":
    sys.exit(main())
