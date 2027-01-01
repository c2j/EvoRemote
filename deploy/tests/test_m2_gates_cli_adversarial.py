#!/usr/bin/env python3
"""CLI-level adversarial regression suite for PR#26 r1 review fixes (B1-B5, M1-M5, Minor).

Runs both gate scripts as real subprocesses against temporary fixtures inside
tempfile.TemporaryDirectory(). Completely offline: no network, no real cosign,
no docker.

Exit 0 iff every adversarial probe produces the expected exit code and verdict
without leaking an unhandled Python traceback.
"""
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SC_GATE = REPO / "deploy" / "supply-chain-gate.py"
ME_GATE = REPO / "deploy" / "mars-egress-probe.py"
DIGEST = "sha256:" + "ab" * 32


def canonical_bytes(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_policy_digest(doc):
    body = {k: v for k, v in doc.items() if k != "policy_digest"}
    return "sha256:" + hashlib.sha256(canonical_bytes(body)).hexdigest()


def run_cli(script, args, env=None):
    proc = subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    has_tb = "Traceback (most recent call last):" in combined
    return proc.returncode, combined, has_tb


def write_json(path, obj):
    Path(path).write_text(json.dumps(obj, indent=2), encoding="utf-8")


def make_sc_base(d):
    d = Path(d)
    cfg = {
        "schema_version": 1,
        "gate_id": "m2-supply-chain-cli-test",
        "require": {"digest": True, "signature": True, "sbom": True, "vulnerabilities": True},
        "sbom_formats": ["spdx", "cyclonedx"],
        "vulnerability": {
            "scanners": ["grype", "trivy"],
            "thresholds": {"critical": 0, "high": 0, "medium": None, "low": None},
        },
    }
    good_sbom = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "evoremote-rust",
        "packages": [],
    }
    good_vuln = {"matches": [{"vulnerability": {"severity": "Low"}}]}
    attest = {"image_digest": DIGEST, "source": "registry", "observed_at": "2026-12-31T00:00:00Z"}
    rec = {
        "schema_version": 1,
        "image": {"name": "evoremote-rust", "tag": "bookworm"},
        "image_digest": DIGEST,
        "digest_evidence": {"kind": "attestation", "ref": "digest.attest.json", "source": "registry"},
        "signatures": [{"kind": "cosign_detached", "ref": "sig.cosign.sig"}],
        "sbom": {"ref": "sbom.spdx.json", "format": "spdx", "artifact_ref": DIGEST},
        "vulnerabilities": {"ref": "vulns.grype.json", "scanner": "grype"},
    }
    write_json(d / "config.json", cfg)
    write_json(d / "sbom.spdx.json", good_sbom)
    write_json(d / "vulns.grype.json", good_vuln)
    write_json(d / "digest.attest.json", attest)
    (d / "sig.cosign.sig").write_bytes(b"placeholder-sig-bytes")
    (d / "empty.sig").write_bytes(b"")
    write_json(d / "record.json", rec)
    return cfg, rec, good_sbom


def make_me_base(d):
    """Build a Mars config referencing the REAL reviewed repo pins (for M2)."""
    d = Path(d)
    cfg = json.loads((REPO / "deploy" / "mars-egress-config.json").read_text(encoding="utf-8"))
    cfg["deployment"]["real_host"] = True
    cfg["deployment"]["enforcement_point"] = "host-nftables-mars"
    cfg["deployment"]["resolver_host"] = "127.0.0.11"
    cfg["attestation"]["status"] = "mars_real_machine"
    cfg["attestation"]["attested_by"] = "Owner"
    cfg["attestation"]["notes"] = "cli-adversarial-test"
    write_json(d / "config.json", cfg)
    return cfg, cfg["probe_script_sha256"], cfg["expect_config_sha256"], cfg["expect_policy_digest"]


def make_me_results(rdir, probe_sha, wl_sha, pol, overall="pass", report_mutate=None, phase_mutate=None, ev_mutate=None):
    rdir = Path(rdir)
    rdir.mkdir(parents=True, exist_ok=True)
    deny_raw = b"nftables drop log fixture\n"
    raw_sha = "sha256:" + hashlib.sha256(deny_raw).hexdigest()
    (rdir / "deny_raw.log").write_bytes(deny_raw)
    phase = {
        "schema_version": 1,
        "phase": "probe",
        "probe_script_sha256": probe_sha,
        "config_sha256": wl_sha,
        "policy_digest": pol,
        "overall": "pending_evidence",
        "errors": [],
        "cases": [{"id": "A1", "kind": "dns", "passed": True, "probe_rejected": False, "inconclusive": False}],
    }
    if phase_mutate:
        phase_mutate(phase)
    phase_bytes = canonical_bytes(phase)
    phase_sha = "sha256:" + hashlib.sha256(phase_bytes).hexdigest()
    (rdir / "probe_phase.json").write_bytes(phase_bytes)
    ev = {
        "schema_version": 3,
        "policy_digest": pol,
        "config_sha256": wl_sha,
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
    if ev_mutate:
        ev_mutate(ev)
    write_json(rdir / "deny_evidence.json", ev)
    (rdir / "phase2.exitcode.txt").write_text("0\n", encoding="utf-8")
    report = {
        "schema_version": 1,
        "overall": overall,
        "phase": "evaluation",
        "errors": [],
        "environment": {"hostname": "mars-cli-test", "system_nameservers": ["127.0.0.11"]},
        "probe_window_start_unix_ms": 1700000000000,
        "probe_window_end_unix_ms": 1700000001000,
        "cases": [
            {"id": "A1", "kind": "dns", "passed": True, "probe_rejected": False, "inconclusive": False},
            {"id": "D1", "kind": "deny_tcp", "passed": False, "probe_rejected": True, "inconclusive": False},
        ],
        "probe_script_sha256": probe_sha,
        "config_sha256": wl_sha,
        "policy_digest": pol,
        "probe_phase_report_sha256": phase_sha,
        "evidence_summary": {
            "delivery": {
                "collected_outside_container": True,
                "raw_evidence_sha256": raw_sha,
                "probe_phase_report_sha256": phase_sha,
            }
        },
    }
    if report_mutate:
        report_mutate(report, rdir)
    write_json(rdir / "probe_report.json", report)
    return rdir


def main():
    results = []

    def check(name, rc, expect_rc, out, has_tb, must_contain=None):
        ok = (rc == expect_rc) and (not has_tb)
        if ok and must_contain:
            ok = must_contain in out
        detail = f"rc={rc} (expect {expect_rc})"
        if has_tb:
            detail += " UNEXPECTED_TRACEBACK"
        if must_contain and must_contain not in out:
            detail += f" missing {must_contain!r}"
        results.append((name, ok, detail))

    with tempfile.TemporaryDirectory(prefix="m2-cli-adv-") as tmp_str:
        tmp = Path(tmp_str)

        # ---- B1: SBOM artifact_ref omitted / null ----
        d = tmp / "b1"
        d.mkdir()
        _, rec, _ = make_sc_base(d)
        rec_omit = json.loads(json.dumps(rec))
        del rec_omit["sbom"]["artifact_ref"]
        write_json(d / "rec_omit.json", rec_omit)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d / "rec_omit.json"), "--config", str(d / "config.json")])
        check("P-SC-1a B1 sbom.artifact_ref omitted => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        rec_null = json.loads(json.dumps(rec))
        rec_null["sbom"]["artifact_ref"] = None
        write_json(d / "rec_null.json", rec_null)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d / "rec_null.json"), "--config", str(d / "config.json")])
        check("P-SC-1b B1 sbom.artifact_ref null => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        # ---- B2: Unknown / non-standard / missing vuln severity ----
        d = tmp / "b2"
        d.mkdir()
        _, rec, _ = make_sc_base(d)
        write_json(d / "vulns_grype_bad.json", {
            "matches": [
                {"vulnerability": {"severity": "Unknown"}},
                {"vulnerability": {"severity": "Catastrophic"}},
                {},
            ]
        })
        rec_g = json.loads(json.dumps(rec))
        rec_g["vulnerabilities"] = {"ref": "vulns_grype_bad.json", "scanner": "grype"}
        write_json(d / "rec_g.json", rec_g)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d / "rec_g.json"), "--config", str(d / "config.json")])
        check("P-SC-2a B2 grype Unknown/Catastrophic/empty => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        write_json(d / "vulns_trivy_bad.json", {
            "Results": [{"Vulnerabilities": [{"Severity": "UNKNOWN"}, {"Severity": "P0_BLOCKER"}]}]
        })
        rec_t = json.loads(json.dumps(rec))
        rec_t["vulnerabilities"] = {"ref": "vulns_trivy_bad.json", "scanner": "trivy"}
        write_json(d / "rec_t.json", rec_t)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d / "rec_t.json"), "--config", str(d / "config.json")])
        check("P-SC-2b B2 trivy UNKNOWN/P0_BLOCKER => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        # ---- B3: config scanners / thresholds / unknown threshold key ----
        d = tmp / "b3"
        d.mkdir()
        cfg, rec, _ = make_sc_base(d)

        c_evil = json.loads(json.dumps(cfg))
        c_evil["vulnerability"]["scanners"] = ["evil-scanner"]
        write_json(d / "c_evil.json", c_evil)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d / "record.json"), "--config", str(d / "c_evil.json")])
        check("P-SC-3a B3 evil-scanner => usage(64)", rc, 64, out, tb)

        c_null = json.loads(json.dumps(cfg))
        c_null["vulnerability"]["scanners"] = None
        write_json(d / "c_null.json", c_null)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d / "record.json"), "--config", str(d / "c_null.json")])
        check("P-SC-3c B3 scanners null => usage(64)", rc, 64, out, tb)

        c_bool = json.loads(json.dumps(cfg))
        c_bool["vulnerability"]["thresholds"]["critical"] = True
        write_json(d / "c_bool.json", c_bool)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d / "record.json"), "--config", str(d / "c_bool.json")])
        check("P-SC-4a B3 threshold critical=true => usage(64)", rc, 64, out, tb)

        c_typo = json.loads(json.dumps(cfg))
        c_typo["vulnerability"]["thresholds"]["critcal_typo"] = 0
        write_json(d / "c_typo.json", c_typo)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d / "record.json"), "--config", str(d / "c_typo.json")])
        check("P-SC-4b B3 threshold unknown typo key => usage(64)", rc, 64, out, tb)

        # ---- B4: signature empty / dir / 0-byte / aggregate / mock cosign unbound blob ----
        d = tmp / "b4"
        d.mkdir()
        cfg, rec, _ = make_sc_base(d)
        for ref, label in (("", "P-SC-5a empty ref"), (".", "P-SC-5b dir '.'"), ("empty.sig", "P-SC-5c 0-byte sig")):
            r = json.loads(json.dumps(rec))
            r["signatures"] = [{"kind": "cosign_detached", "ref": ref}]
            p = d / f"rec_{label.split()[0]}.json"
            write_json(p, r)
            rc, out, tb = run_cli(SC_GATE, ["--record", str(p), "--config", str(d / "config.json")])
            check(f"{label} B4 => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        r_agg = json.loads(json.dumps(rec))
        r_agg["signatures"] = [
            {"kind": "cosign_detached", "ref": "sig.cosign.sig"},
            {"kind": "invalid_kind", "ref": "missing.sig"},
        ]
        write_json(d / "rec_agg.json", r_agg)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d / "rec_agg.json"), "--config", str(d / "config.json")])
        check("P-SC-5d B4 aggregate second fail => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        # Mock cosign binary on PATH returning 0, with unbound blob + bogus 2nd sig
        mock_bin = d / "mockbin"
        mock_bin.mkdir()
        mock_cosign = mock_bin / "cosign"
        mock_cosign.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        mock_cosign.chmod(mock_cosign.stat().st_mode | stat.S_IXUSR)
        (d / "unrelated.txt").write_bytes(b"not-the-image-digest")
        r_mock = json.loads(json.dumps(rec))
        r_mock["signatures"] = [
            {"kind": "cosign_detached", "ref": "sig.cosign.sig", "key_ref": "sig.cosign.sig", "blob_ref": "unrelated.txt"},
            {"kind": "cosign_detached", "ref": "bogus_second.sig"},
        ]
        write_json(d / "rec_mock.json", r_mock)
        env = dict(os.environ)
        env["PATH"] = str(mock_bin) + os.pathsep + env.get("PATH", "")
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d / "rec_mock.json"), "--config", str(d / "config.json")], env=env)
        check("P-SC-5f B4 mock cosign unbound blob + 2nd bad => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        # ---- M1: path traversal & absolute path inside base_dir ----
        parent = tmp / "m1_parent"
        child = parent / "child"
        child.mkdir(parents=True)
        _, rec, good_sbom = make_sc_base(child)
        write_json(parent / "outside_secret_sbom.json", good_sbom)

        r_trav = json.loads(json.dumps(rec))
        r_trav["sbom"]["ref"] = "../outside_secret_sbom.json"
        write_json(child / "rec_trav.json", r_trav)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(child / "rec_trav.json"), "--config", str(child / "config.json")])
        check("P-SC-5e M1 sbom path traversal => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        r_abs = json.loads(json.dumps(rec))
        r_abs["sbom"]["ref"] = str(child / "sbom.spdx.json")
        write_json(child / "rec_abs.json", r_abs)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(child / "rec_abs.json"), "--config", str(child / "config.json")])
        check("M1 sbom absolute path inside base_dir => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        # ---- M2: digest_evidence non-dict & manifest_json unbound/missing ----
        d = tmp / "m2"
        d.mkdir()
        _, rec, _ = make_sc_base(d)
        r_de = json.loads(json.dumps(rec))
        r_de["digest_evidence"] = "not-an-object"
        write_json(d / "rec_de.json", r_de)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d / "rec_de.json"), "--config", str(d / "config.json")])
        check("P-SC-6a M2 digest_evidence non-dict => usage(64)", rc, 64, out, tb)

        write_json(d / "man.json", {"config": {}, "layers": []})
        r_man = json.loads(json.dumps(rec))
        r_man["digest_evidence"] = {"kind": "manifest_json", "ref": "man.json"}
        write_json(d / "rec_man.json", r_man)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d / "rec_man.json"), "--config", str(d / "config.json")])
        check("P-SC-6b M2 manifest_json unbound sha256 => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        r_man_miss = json.loads(json.dumps(rec))
        r_man_miss["digest_evidence"] = {"kind": "manifest_json", "ref": "missing_man.json"}
        write_json(d / "rec_man_miss.json", r_man_miss)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d / "rec_man_miss.json"), "--config", str(d / "config.json")])
        check("P-SC-6c M2 manifest_json missing => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        # ---- M4 / Minor m1: malformed JSON, top-level [], signatures null, bad digest ----
        d = tmp / "m4"
        d.mkdir()
        _, rec, _ = make_sc_base(d)
        (d / "sbom_bad.json").write_text("{broken json", encoding="utf-8")
        r_bad = json.loads(json.dumps(rec))
        r_bad["sbom"]["ref"] = "sbom_bad.json"
        write_json(d / "rec_bad_sbom.json", r_bad)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d / "rec_bad_sbom.json"), "--config", str(d / "config.json")])
        check("P-SC-7a M4 corrupt sbom JSON => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        (d / "rec_arr.json").write_text("[]", encoding="utf-8")
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d / "rec_arr.json"), "--config", str(d / "config.json")])
        check("P-SC-7b M4 top-level [] record => usage(64)", rc, 64, out, tb)

        r_snull = json.loads(json.dumps(rec))
        r_snull["signatures"] = None
        write_json(d / "rec_snull.json", r_snull)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d / "rec_snull.json"), "--config", str(d / "config.json")])
        check("P-SC-7c M4 signatures null => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        write_json(d / "vulns_elem.json", {"matches": ["not-a-dict"]})
        r_ve = json.loads(json.dumps(rec))
        r_ve["vulnerabilities"] = {"ref": "vulns_elem.json", "scanner": "grype"}
        write_json(d / "rec_ve.json", r_ve)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d / "rec_ve.json"), "--config", str(d / "config.json")])
        check("P-SC-7d M4 vuln matches non-dict element => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        r_dig = json.loads(json.dumps(rec))
        r_dig["image_digest"] = "not-a-digest"
        write_json(d / "rec_dig.json", r_dig)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d / "rec_dig.json"), "--config", str(d / "config.json")])
        check("P-SC-8 m1 malformed image_digest => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        # ---- M5: SBOM schema strictness ----
        d = tmp / "m5"
        d.mkdir()
        _, rec, _ = make_sc_base(d)
        write_json(d / "sbom_empty.json", {"spdxVersion": "", "SPDXID": "", "name": ""})
        r_se = json.loads(json.dumps(rec))
        r_se["sbom"]["ref"] = "sbom_empty.json"
        write_json(d / "rec_se.json", r_se)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d / "rec_se.json"), "--config", str(d / "config.json")])
        check("P-SC-9 M5 empty SPDX fields => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        # ---- B5 / M3 / M4 / m1: mars-egress-probe.py CLI probes ----
        d = tmp / "me"
        d.mkdir()
        cfg, probe_sha, wl_sha, pol = make_me_base(d)

        # P-ME-1a: forged 1-line {"overall": "pass"} with no companion files
        r1a = d / "r1a"
        r1a.mkdir()
        write_json(r1a / "probe_report.json", {"overall": "pass"})
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(r1a), "--config", str(d / "config.json")])
        check("P-ME-1a B5 forged 1-line pass => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        # P-ME-1b: tampered pins + phase=probe + errors non-empty
        r1b = make_me_results(
            d / "r1b", probe_sha, wl_sha, pol, overall="pass",
            report_mutate=lambda rep, _: rep.update({
                "policy_digest": "sha256:" + "99" * 32,
                "config_sha256": "99" * 32,
                "probe_script_sha256": "sha256:" + "99" * 32,
                "phase": "probe",
                "errors": ["tampered!"],
            }),
        )
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(r1b), "--config", str(d / "config.json")])
        check("P-ME-1b B5 tampered pins/phase/errors => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        # P-ME-1c: valid full evidence + full Mars attestation => PASS(0)
        r1c = make_me_results(d / "r1c", probe_sha, wl_sha, pol, overall="pass")
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(r1c), "--config", str(d / "config.json")])
        check("P-ME-1c B5 valid full evidence + attestation => pass(0)", rc, 0, out, tb, "VERDICT: PASS")

        # P-ME-4a/4b/4c/4d: config parse errors return 64 without traceback
        (d / "cfg_dup.json").write_text('{"schema_version": 1, "schema_version": 1}', encoding="utf-8")
        rc, out, tb = run_cli(ME_GATE, ["--validate-config", str(d / "cfg_dup.json")])
        check("P-ME-4a M4 dup-key config => usage(64)", rc, 64, out, tb)

        c_unk = json.loads(json.dumps(cfg))
        c_unk["unexpected"] = 123
        write_json(d / "cfg_unk.json", c_unk)
        rc, out, tb = run_cli(ME_GATE, ["--validate-config", str(d / "cfg_unk.json")])
        check("P-ME-4b M4 unknown-key config => usage(64)", rc, 64, out, tb)

        rc, out, tb = run_cli(ME_GATE, ["--validate-config", str(d / "does-not-exist.json")])
        check("P-ME-4c M4 missing config => usage(64)", rc, 64, out, tb)

        c_nullsha = json.loads(json.dumps(cfg))
        c_nullsha["probe_script_sha256"] = None
        write_json(d / "cfg_nullsha.json", c_nullsha)
        rc, out, tb = run_cli(ME_GATE, ["--validate-config", str(d / "cfg_nullsha.json")])
        check("P-ME-4d M4 probe_script_sha256 null => usage(64)", rc, 64, out, tb)

        # P-ME-4e/4f: malformed / list probe_report => fail(1), not pending(2)
        r4e = d / "r4e"
        r4e.mkdir()
        (r4e / "probe_report.json").write_text("{corrupt", encoding="utf-8")
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(r4e), "--config", str(d / "config.json")])
        check("P-ME-4e M4 corrupt probe_report => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        r4f = d / "r4f"
        r4f.mkdir()
        (r4f / "probe_report.json").write_text("[]", encoding="utf-8")
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(r4f), "--config", str(d / "config.json")])
        check("P-ME-4f M4 top-level [] probe_report => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        # P-ME-5 m1: overall="fail" must NOT report [ok] probe_overall
        r5 = make_me_results(d / "r5", probe_sha, wl_sha, pol, overall="fail")
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(r5), "--config", str(d / "config.json")])
        check("P-ME-5 m1 overall=fail prints pending/false probe_overall", rc, 1, out, tb, "[pending/false] probe_overall")

        # P-ME-7 M3: real repo config with zeroed expect_policy_digest => usage(64)
        real_cfg = json.loads((REPO / "deploy" / "mars-egress-config.json").read_text(encoding="utf-8"))
        real_cfg["expect_policy_digest"] = "sha256:" + "00" * 32
        write_json(d / "real_bad_pol.json", real_cfg)
        rc, out, tb = run_cli(ME_GATE, ["--validate-config", str(d / "real_bad_pol.json")])
        check("P-ME-7 M3 zeroed expect_policy_digest => usage(64)", rc, 64, out, tb, "MISMATCH")

        # P-ME-3 M3: real_host=true with full attestation passes validate-config (exit 0)
        real_cfg_ok = json.loads((REPO / "deploy" / "mars-egress-config.json").read_text(encoding="utf-8"))
        real_cfg_ok["deployment"]["real_host"] = True
        real_cfg_ok["deployment"]["enforcement_point"] = "host-nftables-mars"
        real_cfg_ok["deployment"]["resolver_host"] = "127.0.0.11"
        real_cfg_ok["attestation"]["status"] = "mars_real_machine"
        real_cfg_ok["attestation"]["attested_by"] = "Owner"
        write_json(d / "real_mars_ok.json", real_cfg_ok)
        rc, out, tb = run_cli(ME_GATE, ["--validate-config", str(d / "real_mars_ok.json")])
        check("P-ME-3 M3 real_host=true + full attestation => ok(0)", rc, 0, out, tb, "OK")

        # ====================================================================
        # r2 blind review regressions (B1, B2, M1, M2, M3, Minor)
        # ====================================================================

        # ---- r2 B1: supply-chain omitted / null / typed digest_evidence ----
        d_r2 = tmp / "r2_b1"
        d_r2.mkdir()
        cfg_r2, rec_r2, _ = make_sc_base(d_r2)
        cfg_sig_opt = json.loads(json.dumps(cfg_r2))
        cfg_sig_opt["require"]["signature"] = False
        write_json(d_r2 / "cfg_sig_opt.json", cfg_sig_opt)

        rec_omit_de = json.loads(json.dumps(rec_r2))
        del rec_omit_de["digest_evidence"]
        write_json(d_r2 / "rec_omit_de.json", rec_omit_de)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d_r2 / "rec_omit_de.json"), "--config", str(d_r2 / "cfg_sig_opt.json")])
        check("r2-B1a omitted digest_evidence => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        rec_null_de = json.loads(json.dumps(rec_r2))
        rec_null_de["digest_evidence"] = None
        write_json(d_r2 / "rec_null_de.json", rec_null_de)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d_r2 / "rec_null_de.json"), "--config", str(d_r2 / "cfg_sig_opt.json")])
        check("r2-B1b null digest_evidence => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        rec_str_de = json.loads(json.dumps(rec_r2))
        rec_str_de["digest_evidence"] = "not-a-dict"
        write_json(d_r2 / "rec_str_de.json", rec_str_de)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d_r2 / "rec_str_de.json"), "--config", str(d_r2 / "cfg_sig_opt.json")])
        check("r2-B1c string digest_evidence => usage(64)", rc, 64, out, tb)

        rc, out, tb = run_cli(SC_GATE, ["--record", str(d_r2 / "record.json"), "--config", str(d_r2 / "cfg_sig_opt.json")])
        check("r2-B1d valid digest_evidence + sig-opt => pass(0)", rc, 0, out, tb, "VERDICT: PASS")

        # ---- r2 M3: omitted thresholds default critical=0, high=0 ----
        write_json(d_r2 / "vulns_crit.json", {"matches": [{"vulnerability": {"severity": "Critical"}}]})
        rec_crit = json.loads(json.dumps(rec_r2))
        rec_crit["vulnerabilities"] = {"ref": "vulns_crit.json", "scanner": "grype"}
        write_json(d_r2 / "rec_crit.json", rec_crit)

        c_empty_th = json.loads(json.dumps(cfg_sig_opt))
        c_empty_th["vulnerability"]["thresholds"] = {}
        write_json(d_r2 / "c_empty_th.json", c_empty_th)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d_r2 / "rec_crit.json"), "--config", str(d_r2 / "c_empty_th.json")])
        check("r2-M3a thresholds={} + Critical => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        c_high_only = json.loads(json.dumps(cfg_sig_opt))
        c_high_only["vulnerability"]["thresholds"] = {"high": 0}
        write_json(d_r2 / "c_high_only.json", c_high_only)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d_r2 / "rec_crit.json"), "--config", str(d_r2 / "c_high_only.json")])
        check("r2-M3b thresholds={high:0} + Critical => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        c_crit_null = json.loads(json.dumps(cfg_sig_opt))
        c_crit_null["vulnerability"]["thresholds"] = {"critical": None, "high": 0}
        write_json(d_r2 / "c_crit_null.json", c_crit_null)
        rc, out, tb = run_cli(SC_GATE, ["--record", str(d_r2 / "rec_crit.json"), "--config", str(d_r2 / "c_crit_null.json")])
        check("r2-M3c explicit critical=null + Critical => pass(0)", rc, 0, out, tb, "VERDICT: PASS")

        # ---- r2 Minor 1: empty / non-string key_ref / blob_ref => FAIL(1) ----
        for sig_obj, label in (
            ({"kind": "cosign_detached", "ref": "sig.cosign.sig", "key_ref": ""}, "r2-m1a empty key_ref"),
            ({"kind": "cosign_detached", "ref": "sig.cosign.sig", "key_ref": 123}, "r2-m1b int key_ref"),
            ({"kind": "cosign_detached", "ref": "sig.cosign.sig", "key_ref": "sig.cosign.sig", "blob_ref": ""}, "r2-m1c empty blob_ref"),
        ):
            r_k = json.loads(json.dumps(rec_r2))
            r_k["signatures"] = [sig_obj]
            p_k = d_r2 / f"{label.split()[0]}.json"
            write_json(p_k, r_k)
            rc, out, tb = run_cli(SC_GATE, ["--record", str(p_k), "--config", str(d_r2 / "config.json")])
            check(f"{label} => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        # ---- r2 B2: Mars normalize rejects forged/corrupt reports & symlink escape ----
        rb2_empty = make_me_results(d / "rb2_empty", probe_sha, wl_sha, pol, report_mutate=lambda rep, _: rep.update({"cases": [{}]}))
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(rb2_empty), "--config", str(d / "config.json")])
        check("r2-B2a empty case [{}] => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        rb2_failcase = make_me_results(
            d / "rb2_failcase", probe_sha, wl_sha, pol,
            report_mutate=lambda rep, _: rep.update({
                "cases": [{"id": "A1", "kind": "dns", "passed": False, "probe_rejected": False, "inconclusive": True}]
            }),
        )
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(rb2_failcase), "--config", str(d / "config.json")])
        check("r2-B2b inconclusive case with overall=pass => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        rb2_missing_top = make_me_results(
            d / "rb2_missing_top", probe_sha, wl_sha, pol,
            report_mutate=lambda rep, _: [rep.pop(k, None) for k in ("schema_version", "environment", "probe_window_start_unix_ms", "probe_phase_report_sha256")],
        )
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(rb2_missing_top), "--config", str(d / "config.json")])
        check("r2-B2c missing top-level fields => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        rb2_bad_ev = make_me_results(
            d / "rb2_bad_ev", probe_sha, wl_sha, pol,
            ev_mutate=lambda ev: ev.update({"schema_version": 999}),
        )
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(rb2_bad_ev), "--config", str(d / "config.json")])
        check("r2-B2d deny_evidence schema 999 => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        rb2_bad_phase = make_me_results(
            d / "rb2_bad_phase", probe_sha, wl_sha, pol,
            report_mutate=lambda rep, rdir: (rdir / "probe_phase.json").write_bytes(b"NOT JSON {{{"),
        )
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(rb2_bad_phase), "--config", str(d / "config.json")])
        check("r2-B2e corrupt probe_phase.json => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        # Symlink escaping results_dir for companion evidence file
        outside_raw = d / "outside_deny_raw.log"
        outside_raw.write_bytes(b"outside raw log\n")
        outside_sha = "sha256:" + hashlib.sha256(b"outside raw log\n").hexdigest()
        rb2_sym = make_me_results(
            d / "rb2_sym", probe_sha, wl_sha, pol,
            report_mutate=lambda rep, rdir: (
                (rdir / "deny_raw.log").unlink(),
                os.symlink(outside_raw, rdir / "deny_raw.log"),
                rep["evidence_summary"]["delivery"].update({"raw_evidence_sha256": outside_sha}),
            ),
            ev_mutate=lambda ev: ev["delivery"].update({"raw_evidence_sha256": outside_sha}),
        )
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(rb2_sym), "--config", str(d / "config.json")])
        check("r2-B2f symlink escape deny_raw.log => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        # Real M1 container evidence MUST still normalize cleanly to PENDING(2)
        real_m1_dir = REPO / "experiments" / "m1" / "results" / "egress" / "container"
        if real_m1_dir.is_dir():
            rc, out, tb = run_cli(ME_GATE, ["--normalize", str(real_m1_dir), "--config", str(REPO / "deploy" / "mars-egress-config.json")])
            check("r2-B2g real M1 container evidence => pending(2)", rc, 2, out, tb, "VERDICT: PENDING")

        # ---- r2 M1: Mars type confusion, NUL byte, chmod 000 without traceback ----
        for bad_val, label in ((None, "null"), (123, "int"), (True, "bool"), ([], "list"), ({}, "dict")):
            c_ecs = json.loads(json.dumps(cfg))
            c_ecs["expect_config_sha256"] = bad_val
            p_ecs = d / f"cfg_ecs_{label}.json"
            write_json(p_ecs, c_ecs)
            rc, out, tb = run_cli(ME_GATE, ["--validate-config", str(p_ecs)])
            check(f"r2-M1a expect_config_sha256={label} => usage(64) no tb", rc, 64, out, tb)

        c_nul = json.loads(json.dumps(cfg))
        c_nul["probe_script_ref"] = "probe\u0000egress.py"
        write_json(d / "cfg_nul.json", c_nul)
        rc, out, tb = run_cli(ME_GATE, ["--validate-config", str(d / "cfg_nul.json")])
        check("r2-M1b NUL byte probe_script_ref => usage(64) no tb", rc, 64, out, tb)

        if os.geteuid() != 0:
            rb2_chmod = make_me_results(d / "rb2_chmod", probe_sha, wl_sha, pol)
            os.chmod(rb2_chmod / "deny_raw.log", 0o000)
            try:
                rc, out, tb = run_cli(ME_GATE, ["--normalize", str(rb2_chmod), "--config", str(d / "config.json")])
                check("r2-M1c chmod 000 deny_raw.log => fail(1) no tb", rc, 1, out, tb, "VERDICT: FAIL")
            finally:
                os.chmod(rb2_chmod / "deny_raw.log", 0o600)

        # ---- r2 M2: --normalize rejects fake / tampered cfg repo pins ----
        c_fake_ref = json.loads(json.dumps(cfg))
        c_fake_ref["probe_script_ref"] = "nonexistent_probe.py"
        c_fake_ref["whitelist_ref"] = "nonexistent_whitelist.json"
        write_json(d / "cfg_fake_ref.json", c_fake_ref)
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(r1c), "--config", str(d / "cfg_fake_ref.json")])
        check("r2-M2a --normalize fake repo refs => usage(64)", rc, 64, out, tb, "CONFIG PIN MISMATCH")

        c_bad_pin = json.loads(json.dumps(cfg))
        c_bad_pin["expect_policy_digest"] = "sha256:" + "00" * 32
        write_json(d / "cfg_bad_pin.json", c_bad_pin)
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(r1c), "--config", str(d / "cfg_bad_pin.json")])
        check("r2-M2b --normalize tampered policy pin => usage(64)", rc, 64, out, tb, "CONFIG PIN MISMATCH")

        # ====================================================================
        # r3 blind review regressions (M4, m1)
        # ====================================================================

        # r3-M4a: empty deny_events + missing summary_denied_count_delta => fail(1)
        r3_empty = make_me_results(
            d / "r3_empty", probe_sha, wl_sha, pol,
            ev_mutate=lambda ev: (ev.update({"deny_events": []}), ev.pop("summary_denied_count_delta", None)),
        )
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(r3_empty), "--config", str(d / "config.json")])
        check("r3-M4a empty deny_events + missing summary => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        # r3-M4b: deny_events=[{}] (empty object) => fail(1)
        r3_emptyobj = make_me_results(
            d / "r3_emptyobj", probe_sha, wl_sha, pol,
            ev_mutate=lambda ev: ev.update({"deny_events": [{}]}),
        )
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(r3_emptyobj), "--config", str(d / "config.json")])
        check("r3-M4b deny_events=[{}] => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        # r3-M4c: deny_events case_id unrelated to report deny cases => fail(1)
        r3_mismatch = make_me_results(
            d / "r3_mismatch", probe_sha, wl_sha, pol,
            ev_mutate=lambda ev: ev.update({
                "deny_events": [{"case_id": "UNRELATED", "denied": True, "raw_excerpt_sha256": "sha256:" + "aa" * 32}]
            }),
        )
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(r3_mismatch), "--config", str(d / "config.json")])
        check("r3-M4c deny_events case_id mismatch => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        # r3-M4d: denied=False / bad raw_excerpt_sha256 / summary_denied_count_delta bool or < count => fail(1)
        r3_denied_false = make_me_results(
            d / "r3_denied_false", probe_sha, wl_sha, pol,
            ev_mutate=lambda ev: ev["deny_events"][0].update({"denied": False}),
        )
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(r3_denied_false), "--config", str(d / "config.json")])
        check("r3-M4d deny_events denied=false => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        r3_bad_excerpt = make_me_results(
            d / "r3_bad_excerpt", probe_sha, wl_sha, pol,
            ev_mutate=lambda ev: ev["deny_events"][0].update({"raw_excerpt_sha256": "not-a-digest"}),
        )
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(r3_bad_excerpt), "--config", str(d / "config.json")])
        check("r3-M4e deny_events bad raw_excerpt_sha256 => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        r3_bool_delta = make_me_results(
            d / "r3_bool_delta", probe_sha, wl_sha, pol,
            ev_mutate=lambda ev: ev.update({"summary_denied_count_delta": True}),
        )
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(r3_bool_delta), "--config", str(d / "config.json")])
        check("r3-M4f summary_denied_count_delta bool => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        r3_short_delta = make_me_results(
            d / "r3_short_delta", probe_sha, wl_sha, pol,
            ev_mutate=lambda ev: ev.update({"summary_denied_count_delta": 0}),
        )
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(r3_short_delta), "--config", str(d / "config.json")])
        check("r3-M4g summary_denied_count_delta < required deny count => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

        # r3-M4h: deny_proxy_env is exempt from deny_events cross-check => pass(0)
        r3_exempt = make_me_results(
            d / "r3_exempt", probe_sha, wl_sha, pol,
            report_mutate=lambda rep, _: rep["cases"].append(
                {"id": "D15-proxy-env", "kind": "deny_proxy_env", "passed": False, "probe_rejected": True, "inconclusive": False}
            ),
        )
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(r3_exempt), "--config", str(d / "config.json")])
        check("r3-M4h deny_proxy_env exempt => pass(0)", rc, 0, out, tb, "VERDICT: PASS")

        # r3-m1: probe_phase.overall == "pass" (must be "pending_evidence") => fail(1)
        r3_pp_pass = make_me_results(
            d / "r3_pp_pass", probe_sha, wl_sha, pol,
            phase_mutate=lambda pp: pp.update({"overall": "pass"}),
        )
        rc, out, tb = run_cli(ME_GATE, ["--normalize", str(r3_pp_pass), "--config", str(d / "config.json")])
        check("r3-m1 probe_phase.overall=pass => fail(1)", rc, 1, out, tb, "VERDICT: FAIL")

    failures = [r for r in results if not r[1]]
    print(f"m2-gates CLI adversarial suite: {len(results)} checks, {len(failures)} failures")
    for name, ok, detail in results:
        print(f"  [{'ok' if ok else 'FAIL'}] {name} -- {detail}")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
