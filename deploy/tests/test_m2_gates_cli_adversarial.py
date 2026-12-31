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
    d = Path(d)
    probe_bytes = b"# cli test probe placeholder\n"
    probe_sha = "sha256:" + hashlib.sha256(probe_bytes).hexdigest()
    wl = {
        "schema_version": 1,
        "profile_id": "cli-test-profile",
        "allowlist": [{"id": "E1", "host": "open.bigmodel.cn", "port": 443, "protocol": "tls"}],
        "allow_cases": [{"id": "A1", "kind": "dns", "host": "open.bigmodel.cn", "expect": "resolved"}],
        "deny_cases": [{"id": "D1", "kind": "deny_tcp", "host": "example.com", "port": 443}],
    }
    pol = compute_policy_digest(wl)
    wl["policy_digest"] = pol
    wl_bytes = canonical_bytes(wl)
    wl_sha = hashlib.sha256(wl_bytes).hexdigest()
    (d / "probe_egress.py").write_bytes(probe_bytes)
    (d / "whitelist.json").write_bytes(wl_bytes)

    cfg = {
        "schema_version": 1,
        "gate_id": "m2-egress-cli-test",
        "probe_script_ref": str(d / "probe_egress.py"),  # overridden below for repo-relative test
        "probe_script_sha256": probe_sha,
        "whitelist_ref": "whitelist.json",
        "expect_policy_digest": pol,
        "expect_config_sha256": wl_sha,
        "deployment": {
            "target": "mars_real_machine",
            "real_host": True,
            "enforcement_point": "host-nftables-mars",
            "resolver_host": "127.0.0.11",
        },
        "attestation": {
            "status": "mars_real_machine",
            "attested_by": "Owner",
            "notes": "cli-adversarial-test",
        },
    }
    cfg["probe_script_ref"] = "probe_egress.py"
    write_json(d / "config.json", cfg)
    return cfg, probe_sha, wl_sha, pol


def make_me_results(rdir, probe_sha, wl_sha, pol, overall="pass", report_mutate=None):
    rdir = Path(rdir)
    rdir.mkdir(parents=True, exist_ok=True)
    deny_raw = b"nftables drop log fixture\n"
    (rdir / "deny_raw.log").write_bytes(deny_raw)
    write_json(rdir / "deny_evidence.json", {"schema_version": 3, "policy_digest": pol, "config_sha256": wl_sha})
    phase = {"schema_version": 1, "phase": "probe", "overall": "pending_evidence", "errors": [], "cases": []}
    phase_bytes = canonical_bytes(phase)
    (rdir / "probe_phase.json").write_bytes(phase_bytes)
    (rdir / "phase2.exitcode.txt").write_text("0\n", encoding="utf-8")
    report = {
        "overall": overall,
        "phase": "evaluation",
        "errors": [],
        "cases": [{"id": "A1", "passed": True}],
        "probe_script_sha256": probe_sha,
        "config_sha256": wl_sha,
        "policy_digest": pol,
        "evidence_summary": {
            "delivery": {
                "collected_outside_container": True,
                "raw_evidence_sha256": "sha256:" + hashlib.sha256(deny_raw).hexdigest(),
                "probe_phase_report_sha256": "sha256:" + hashlib.sha256(phase_bytes).hexdigest(),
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

    failures = [r for r in results if not r[1]]
    print(f"m2-gates CLI adversarial suite: {len(results)} checks, {len(failures)} failures")
    for name, ok, detail in results:
        print(f"  [{'ok' if ok else 'FAIL'}] {name} -- {detail}")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
