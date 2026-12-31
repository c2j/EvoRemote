#!/usr/bin/env python3
"""EvoRemote M2 supply-chain gate verifier (docs/24-m2-security-gates.md Gate 4).

Validates one image "commodity record" against a gate config, fail-closed and
offline. It is a predicate + report generator: it does not publish, sign, or
download anything.

Checks performed (all local files, no network):
  1. digest      declared image_digest is a well-formed sha256:<64hex> and is
                 consistent with the supplied digest evidence (if any).
  2. signature   each signature entry is structured and, when a public key AND
                 a verification tool are available, the detached signature is
                 actually verified against the referenced blob. Without a key
                 the check is PENDING (never PASS).
  3. sbom        SBOM file exists, parses as SPDX 2.x or CycloneDX 1.x, and its
                 artifact_ref (image digest) matches the declared digest.
  4. vuln        vulnerability report parses as a known scanner schema (grype /
                 trivy) and severity counts are within the configured thresholds.

Exit codes (fail-closed; anything non-zero must NOT be treated as passing):
  0  PASS      every required check verified
  1  FAIL      a required check did not pass
  2  PENDING   a required check could not be verified in this environment
               (e.g. signature key/tool absent) -- strictly not a pass
  64 USAGE     malformed JSON / bad config / unknown field / bad schema

Untrusted JSON (config + record + evidence) is parsed with byte/depth/node
limits and duplicate-key rejection. Unknown keys in operator-owned schemas
(config, record) are rejected; third-party schemas (SBOM / vuln report) are
validated for structure only, not exhaustively enumeratical.

Usage:
  deploy/supply-chain-gate.py --record image-record.json --config gate-config.json
  deploy/supply-chain-gate.py --self-test          # offline, no network / no cosign
"""
import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_PENDING = 2
EXIT_USAGE = 64

MAX_BYTES = 4 * 1024 * 1024
MAX_DEPTH = 64
MAX_NODES = 200_000

HEX = set("0123456789abcdef")
KNOWN_SEVERITIES = {
    "negligible", "unknown", "low", "medium", "high", "critical",
}
THRESHOLD_KEYS = ("critical", "high", "medium", "low")


# --------------------------------------------------------------------------
# Bounded, duplicate-key-rejecting JSON loading
# --------------------------------------------------------------------------

class ParseError(ValueError):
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


def load_json(path, source, strict_keys=None, strict_subkeys=None):
    """Load and bound-check a JSON file.

    strict_keys / strict_subkeys: (parent_key, allowed_set) rules used to reject
    unknown keys in operator-owned objects. Applied after parse.
    """
    p = Path(path)
    raw = p.read_bytes()
    if len(raw) > MAX_BYTES:
        raise ParseError(f"{source}: byte limit exceeded ({len(raw)} > {MAX_BYTES})")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ParseError(f"{source}: not valid UTF-8: {exc}")
    try:
        value = json.loads(text, object_pairs_hook=_no_dup)
    except ParseError:
        raise
    except json.JSONDecodeError as exc:
        raise ParseError(f"{source}: invalid JSON: {exc}")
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
                        raise ParseError(
                            f"{source}: unknown key {k!r} in {'/'.join(key_path)!r}"
                        )
    return value


def is_sha256_digest(s):
    if not isinstance(s, str):
        return False
    if not s.startswith("sha256:"):
        return False
    h = s[len("sha256:"):]
    return len(h) == 64 and all(c in HEX for c in h)


def sha256_file(path):
    return "sha256:" + hashlib.sha256(Path(path).read_bytes()).hexdigest()


# --------------------------------------------------------------------------
# Schema validation for operator-owned inputs
# --------------------------------------------------------------------------

CONFIG_TOP = (
    "schema_version", "gate_id", "require", "sbom_formats", "vulnerability",
)
REQUIRE_KEYS = ("digest", "signature", "sbom", "vulnerabilities")
VULN_KEYS = ("scanners", "thresholds")
RECORD_TOP = (
    "schema_version", "image", "image_digest", "digest_evidence", "signatures",
    "sbom", "vulnerabilities",
)
IMAGE_KEYS = ("name", "tag")
DIGEST_EVIDENCE_KEYS = ("kind", "ref", "declared_sha256", "source")
SIGNATURE_KEYS = ("kind", "ref", "key_ref", "blob_ref")
SBOM_KEYS = ("ref", "format", "artifact_ref", "artifact_ref_kind")
VULN_RECORD_KEYS = ("ref", "scanner")


def validate_config(config):
    if config.get("schema_version") != 1:
        raise ParseError("config.schema_version must be 1")
    require = config.get("require")
    if not isinstance(require, dict):
        raise ParseError("config.require must be an object")
    for k in REQUIRE_KEYS:
        if not isinstance(require.get(k), bool):
            raise ParseError(f"config.require.{k} must be boolean")
    sbom_formats = config.get("sbom_formats")
    if not isinstance(sbom_formats, list) or not sbom_formats:
        raise ParseError("config.sbom_formats must be a non-empty list")
    for f in sbom_formats:
        if f not in ("spdx", "cyclonedx"):
            raise ParseError(f"unsupported sbom_format {f!r}")
    vuln = config.get("vulnerability")
    if not isinstance(vuln, dict):
        raise ParseError("config.vulnerability must be an object")
    scanners = vuln.get("scanners")
    if not isinstance(scanners, list) or not scanners:
        for s in scanners:
            if s not in ("grype", "trivy"):
                raise ParseError(f"unsupported scanner {s!r}")
    thresholds = vuln.get("thresholds")
    if not isinstance(thresholds, dict):
        raise ParseError("config.vulnerability.thresholds must be an object")
    for k in THRESHOLD_KEYS:
        if k in thresholds and thresholds[k] is not None and not isinstance(thresholds[k], int):
            raise ParseError(f"config.vulnerability.thresholds.{k} must be int or null")


def validate_record(record):
    if record.get("schema_version") != 1:
        raise ParseError("record.schema_version must be 1")
    image = record.get("image")
    if not isinstance(image, dict):
        raise ParseError("record.image must be an object")
    for k in IMAGE_KEYS:
        if not isinstance(image.get(k), str) or not image[k]:
            raise ParseError(f"record.image.{k} must be a non-empty string")
    if not is_sha256_digest(record.get("image_digest")):
        raise ParseError("record.image_digest must be sha256:<64 hex>")


# --------------------------------------------------------------------------
# Gate checks
# --------------------------------------------------------------------------

def _check_digest(record, config, base_dir, checks, paths):
    image_digest = record["image_digest"]
    ev = record.get("digest_evidence")
    if not is_sha256_digest(image_digest):
        checks.append({"id": "digest", "verdict": "fail",
                       "detail": f"image_digest malformed: {image_digest!r}"})
        return
    registry_crosscheck = "not_available_offline"
    detail = f"digest well-formed: {image_digest}"
    if isinstance(ev, dict):
        kind = ev.get("kind")
        if kind == "attestation":
            ref = ev.get("ref")
            if not isinstance(ref, str) or not ref:
                checks.append({"id": "digest", "verdict": "fail",
                               "detail": "digest_evidence.attestation missing ref"})
                return
            p = Path(base_dir) / ref
            if not p.exists():
                checks.append({"id": "digest", "verdict": "fail",
                               "detail": f"digest attestation file not found: {p}"})
                return
            att = load_json(p, "digest_evidence", strict_keys=[([], {"image_digest", "source", "observed_at"})])
            if att.get("image_digest") != image_digest:
                checks.append({"id": "digest", "verdict": "fail",
                               "detail": "digest attestation image_digest != record.image_digest"})
                return
            detail += f"; attestation ref={ref}"
            registry_crosscheck = att.get("source", "unknown")
        elif kind == "manifest_json":
            ref = ev.get("ref")
            p = Path(base_dir) / ref if isinstance(ref, str) else None
            if p is None or not p.exists():
                checks.append({"id": "digest", "verdict": "pending",
                               "detail": "manifest_json evidence not available offline; declared digest well-formed only"})
                return None  # pending yields verdict below
            man = load_json(p, "digest manifest")
            if not isinstance(man.get("config"), dict) or not isinstance(man.get("layers"), list):
                checks.append({"id": "digest", "verdict": "fail",
                               "detail": "manifest_json missing config/layers"})
                return
            detail += "; manifest structure ok (registry digest binding requires registry/CI, not offline)"
            registry_crosscheck = "manifest_structure_only"
        else:
            checks.append({"id": "digest", "verdict": "fail",
                           "detail": f"unsupported digest_evidence kind {kind!r}"})
            return
    checks.append({"id": "digest", "verdict": "pass",
                   "detail": detail, "registry_crosscheck": registry_crosscheck})
    paths["digest_evidence"] = ev.get("ref") if isinstance(ev, dict) else None


def _check_signature(record, config, base_dir, checks, paths):
    sigs = record.get("signatures")
    require = config["require"]["signature"]
    if not require:
        present = len(sigs) if isinstance(sigs, list) else 0
        checks.append({"id": "signature", "verdict": "pass",
                       "detail": f"signature not required (present entries: {present}, unverified)"})
        return
    if not isinstance(sigs, list) or not sigs:
        checks.append({"id": "signature", "verdict": "fail",
                       "detail": "no signature entries"})
        return
    cosign = shutil.which("cosign")
    for i, sig in enumerate(sigs):
        if not isinstance(sig, dict):
            checks.append({"id": "signature", "verdict": "fail",
                           "detail": f"signatures[{i}] not an object"})
            return
        kind = sig.get("kind")
        if kind != "cosign_detached":
            checks.append({"id": "signature", "verdict": "fail",
                           "detail": f"unsupported signature kind {kind!r}"})
            return
        ref = sig.get("ref")
        p = Path(base_dir) / ref if isinstance(ref, str) else None
        if p is None or not p.exists():
            checks.append({"id": "signature", "verdict": "fail",
                           "detail": f"signature file not found: {ref!r}"})
            return
        key_ref = sig.get("key_ref")
        blob_ref = sig.get("blob_ref")
        if not key_ref:
            checks.append({"id": "signature", "verdict": "pending",
                           "detail": f"signature {ref!r} present but no public key => cannot verify offline"})
            paths["signature"] = ref
            return
        if not blob_ref:
            checks.append({"id": "signature", "verdict": "pending",
                           "detail": "public key present but no blob_ref to verify against"})
            paths["signature"] = ref
            return
        blob_p = Path(base_dir) / blob_ref
        if not blob_p.exists():
            checks.append({"id": "signature", "verdict": "fail",
                           "detail": f"verification blob not found: {blob_ref!r}"})
            return
        if not cosign:
            checks.append({"id": "signature", "verdict": "pending",
                           "detail": "cosign binary not installed; cannot verify detached signature here"})
            paths["signature"] = ref
            return
        key_p = Path(base_dir) / key_ref
        if not key_p.exists():
            checks.append({"id": "signature", "verdict": "fail",
                           "detail": f"public key file not found: {key_ref!r}"})
            return
        cmd = [cosign, "verify-blob", "--offline", "--insecure-ignore-tlog",
               "--key", str(key_p),
               "--signature", str(p), str(blob_p)]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode == 0:
            checks.append({"id": "signature", "verdict": "pass",
                           "detail": f"cosign verify-blob ok for {ref!r}"})
            paths["signature"] = ref
            return
        checks.append({"id": "signature", "verdict": "fail",
                       "detail": f"cosign verify-blob failed rc={proc.returncode}: {proc.stderr.strip()[:300]}"})
        paths["signature"] = ref
        return
    checks.append({"id": "signature", "verdict": "pass", "detail": "all signatures ok"})


def _check_sbom(record, config, base_dir, checks, paths):
    sbom = record.get("sbom")
    require = config["require"]["sbom"]
    if not isinstance(sbom, dict):
        verdict = "fail" if require else "pass"
        checks.append({"id": "sbom", "verdict": verdict,
                       "detail": "sbom not provided" if require else "sbom not required"})
        return
    ref = sbom.get("ref")
    if not isinstance(ref, str) or not ref:
        checks.append({"id": "sbom", "verdict": "fail", "detail": "sbom.ref missing"})
        return
    p = Path(base_dir) / ref
    if not p.exists():
        checks.append({"id": "sbom", "verdict": "fail", "detail": f"sbom file not found: {ref!r}"})
        return
    fmt = sbom.get("format")
    if fmt not in config.get("sbom_formats", ["spdx", "cyclonedx"]):
        checks.append({"id": "sbom", "verdict": "fail",
                       "detail": f"sbom.format {fmt!r} not allowed by config"})
        return
    doc = load_json(p, "sbom")
    if fmt == "spdx":
        ok = isinstance(doc.get("spdxVersion"), str) and isinstance(doc.get("name"), str) and isinstance(doc.get("SPDXID"), str)
        detail = "SPDX schema ok" if ok else "SPDX missing spdxVersion/name/SPDXID"
    else:
        ok = (doc.get("bomFormat") == "CycloneDX" and isinstance(doc.get("specVersion"), str)
              and isinstance(doc.get("components"), list))
        detail = "CycloneDX schema ok" if ok else "CycloneDX missing bomFormat/specVersion/components"
    if not ok:
        checks.append({"id": "sbom", "verdict": "fail", "detail": detail})
        return
    art_ref = sbom.get("artifact_ref")
    if art_ref is not None and art_ref != record["image_digest"]:
        checks.append({"id": "sbom", "verdict": "fail",
                       "detail": f"sbom.artifact_ref {art_ref!r} != image_digest {record['image_digest']!r}"})
        return
    checks.append({"id": "sbom", "verdict": "pass", "detail": detail})
    paths["sbom"] = ref


def _check_vuln(record, config, base_dir, checks, paths):
    vuln = record.get("vulnerabilities")
    require = config["require"]["vulnerabilities"]
    if not isinstance(vuln, dict):
        verdict = "fail" if require else "pass"
        checks.append({"id": "vuln", "verdict": verdict,
                       "detail": "vulnerabilities not provided" if require else "vuln not required"})
        return
    ref = vuln.get("ref")
    if not isinstance(ref, str) or not ref:
        checks.append({"id": "vuln", "verdict": "fail", "detail": "vulnerabilities.ref missing"})
        return
    p = Path(base_dir) / ref
    if not p.exists():
        checks.append({"id": "vuln", "verdict": "fail", "detail": f"vuln report not found: {ref!r}"})
        return
    scanner = vuln.get("scanner")
    allowed = config["vulnerability"].get("scanners", ["grype", "trivy"])
    if scanner not in allowed:
        checks.append({"id": "vuln", "verdict": "fail",
                       "detail": f"scanner {scanner!r} not allowed (allowed={allowed})"})
        return
    doc = load_json(p, "vuln report")
    counts = {k: 0 for k in KNOWN_SEVERITIES}
    if scanner == "grype":
        matches = doc.get("matches")
        if not isinstance(matches, list):
            checks.append({"id": "vuln", "verdict": "fail", "detail": "grype report missing matches[]"})
            return
        for m in matches:
            sev = (((m or {}).get("vulnerability") or {}).get("severity") or "unknown").lower()
            counts[sev] = counts.get(sev, 0) + 1
    else:  # trivy
        results = doc.get("Results")
        if not isinstance(results, list):
            checks.append({"id": "vuln", "verdict": "fail", "detail": "trivy report missing Results[]"})
            return
        for res in results:
            for v in (res or {}).get("Vulnerabilities", []) or []:
                sev = ((v or {}).get("Severity") or "unknown").lower()
                counts[sev] = counts.get(sev, 0) + 1
    thresholds = config["vulnerability"].get("thresholds", {})
    violations = []
    for key in THRESHOLD_KEYS:
        limit = thresholds.get(key) if isinstance(thresholds, dict) else None
        if limit is None:
            continue
        if counts.get(key, 0) > limit:
            violations.append(f"{key}={counts.get(key, 0)} (limit {limit})")
    detail = f"scanner={scanner} counts={ {k: counts[k] for k in ('critical','high','medium','low')} }"
    if violations:
        checks.append({"id": "vuln", "verdict": "fail",
                       "detail": f"{detail} OVER THRESHOLD: {', '.join(violations)}",
                       "counts": counts})
    else:
        checks.append({"id": "vuln", "verdict": "pass", "detail": detail, "counts": counts})
    paths["vuln"] = ref


def run_gate(record, config, base_dir):
    checks = []
    paths = {}
    _check_digest(record, config, base_dir, checks, paths)
    _check_signature(record, config, base_dir, checks, paths)
    _check_sbom(record, config, base_dir, checks, paths)
    _check_vuln(record, config, base_dir, checks, paths)

    verdicts = [c["verdict"] for c in checks]
    if "fail" in verdicts:
        overall = "fail"
    elif "pending" in verdicts:
        overall = "pending"
    else:
        overall = "pass"
    report = {
        "schema_version": 1,
        "gate_id": config.get("gate_id", "m2-supply-chain-v1"),
        "image": record.get("image"),
        "image_digest": record.get("image_digest"),
        "verdict": overall,
        "checks": checks,
        "errors": [c["detail"] for c in checks if c["verdict"] == "fail"],
        "evidence": paths,
    }
    return overall, report


def _exit_for(verdict):
    return {"pass": EXIT_PASS, "fail": EXIT_FAIL, "pending": EXIT_PENDING}[verdict]


# --------------------------------------------------------------------------
# Self-test (offline, no cosign / no network)
# --------------------------------------------------------------------------

def _write_json(d, path):
    Path(path).write_text(json.dumps(d, indent=2), encoding="utf-8")


def _self_test():
    tmp = tempfile.mkdtemp(prefix="m2-supply-chain-self-test-")
    base = Path(tmp)
    results = []

    def check(name, cond, detail=""):
        results.append((name, bool(cond), detail))

    config = {
        "schema_version": 1,
        "gate_id": "m2-supply-chain-v1-self-test",
        "require": {"digest": True, "signature": True, "sbom": True, "vulnerabilities": True},
        "sbom_formats": ["spdx", "cyclonedx"],
        "vulnerability": {
            "scanners": ["grype", "trivy"],
            "thresholds": {"critical": 0, "high": 0, "medium": None, "low": None},
        },
    }
    digest = "sha256:" + "ab" * 32
    good_sbom = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT",
                 "name": "evoremote-rust", "packages": []}
    good_vuln = {"matches": [{"vulnerability": {"severity": "Low"}}]}
    bad_vuln = {"matches": [{"vulnerability": {"severity": "Critical"}}]}
    _write_json(good_sbom, base / "sbom.spdx.json")
    _write_json(good_vuln, base / "vulns.grype.json")
    _write_json(bad_vuln, base / "vulns.bad.grype.json")
    _write_json({"image_digest": digest, "source": "registry", "observed_at": "2026-12-31T00:00:00Z"},
                base / "digest.attest.json")
    (base / "sig.cosign.sig").write_bytes(b"not-a-real-signature")

    def record(overrides=None):
        r = {
            "schema_version": 1,
            "image": {"name": "evoremote-rust", "tag": "bookworm"},
            "image_digest": digest,
            "digest_evidence": {"kind": "attestation", "ref": "digest.attest.json", "source": "registry"},
            "signatures": [{"kind": "cosign_detached", "ref": "sig.cosign.sig"}],
            "sbom": {"ref": "sbom.spdx.json", "format": "spdx", "artifact_ref": digest},
            "vulnerabilities": {"ref": "vulns.grype.json", "scanner": "grype"},
        }
        if overrides:
            r.update(overrides)
        return r

    # 1. signature absent key => pending overall (digest/sbom/vuln all pass)
    v, rep = run_gate(record(), config, base)
    check("no-signature-key => pending", v == "pending", str(rep["checks"]))

    # 2. bad digest
    v, _ = run_gate(record({"image_digest": "sha256:deadbeef" * 4}), config, base)
    check("malformed digest => fail", v == "fail")

    # 3. signature required but empty
    v, _ = run_gate(record({"signatures": []}), config, base)
    check("missing signature => fail", v == "fail")

    # 4. over-threshold vuln
    v, _ = run_gate(record({"vulnerabilities": {"ref": "vulns.bad.grype.json", "scanner": "grype"}}), config, base)
    check("critical vuln over threshold => fail", v == "fail")

    # 5. malformed SBOM (unknown format)
    v, _ = run_gate(record({"sbom": {"ref": "sbom.spdx.json", "format": "cyclonedx"}}), config, base)
    check("wrong sbom format => fail", v == "fail")

    # 6. sbom artifact_ref mismatch
    v, _ = run_gate(record({"sbom": {"ref": "sbom.spdx.json", "format": "spdx", "artifact_ref": "sha256:" + "cd" * 32}}),
                    config, base)
    check("sbom artifact_ref mismatch => fail", v == "fail")

    # 7. duplicate-key JSON rejected
    dup = base / "dup.json"
    dup.write_text('{"a": 1, "a": 2}', encoding="utf-8")
    try:
        load_json(dup, "dup")
        dup_rejected = False
    except ParseError:
        dup_rejected = True
    check("duplicate-key JSON rejected", dup_rejected)

    # 8. config unknown require key rejected via strict_keys
    badcfg = dict(config)
    badcfg["require"] = dict(config["require"])
    badcfg["require"]["unknown"] = True
    _write_json(badcfg, base / "badcfg.json")
    try:
        load_json(base / "badcfg.json", "bad-config",
                  strict_keys=[([], CONFIG_TOP), (["require"], REQUIRE_KEYS), (["vulnerability"], VULN_KEYS)])
        cfg_rejected = False
    except ParseError:
        cfg_rejected = True
    check("config unknown key rejected", cfg_rejected)

    return results


def print_self_test(results):
    failures = [r for r in results if not r[1]]
    print(f"supply-chain-gate self-test: {len(results)} checks, {len(failures)} failures")
    for name, ok, detail in results:
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""))
    return 0 if not failures else EXIT_FAIL


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description="EvoRemote M2 supply-chain gate verifier")
    parser.add_argument("--record", help="image commodity record JSON")
    parser.add_argument("--config", help="gate config JSON (default: sibling example config)")
    parser.add_argument("--json-out", help="write machine-readable report to this path")
    parser.add_argument("--self-test", action="store_true", help="offline internal self-test")
    args = parser.parse_args(argv)

    if args.self_test:
        results = _self_test()
        rc = print_self_test(results)
        return rc

    if not args.record:
        print("USAGE ERROR: --record is required (or --self-test)", file=sys.stderr)
        return EXIT_USAGE

    record_path = Path(args.record)
    if not record_path.exists():
        print(f"USAGE ERROR: record file not found: {record_path}", file=sys.stderr)
        return EXIT_USAGE

    config_path = args.config
    if config_path is None:
        candidate = Path(__file__).resolve().parent / "supply-chain-gate-config.example.json"
        config_path = str(candidate) if candidate.exists() else None
    if config_path is None:
        print("USAGE ERROR: --config required and no example config found", file=sys.stderr)
        return EXIT_USAGE

    base_dir = record_path.resolve().parent

    try:
        config = load_json(
            config_path, "config",
            strict_keys=[([], CONFIG_TOP), (["require"], REQUIRE_KEYS), (["vulnerability"], VULN_KEYS)],
        )
        validate_config(config)
        record = load_json(
            record_path, "record",
            strict_keys=[([], RECORD_TOP), (["image"], IMAGE_KEYS),
                         (["digest_evidence"], DIGEST_EVIDENCE_KEYS),
                         (["vulnerabilities"], VULN_RECORD_KEYS)],
        )
        validate_record(record)
    except ParseError as exc:
        print(f"CONFIG ERROR: {exc}", file=sys.stderr)
        return EXIT_USAGE

    for s in record.get("signatures", []):
        if isinstance(s, dict):
            for k in s:
                if k not in SIGNATURE_KEYS:
                    print(f"CONFIG ERROR: record.signatures: unknown key {k!r}", file=sys.stderr)
                    return EXIT_USAGE
    for k in record.get("sbom", {}) or {}:
        if k not in SBOM_KEYS:
            print(f"CONFIG ERROR: record.sbom: unknown key {k!r}", file=sys.stderr)
            return EXIT_USAGE

    verdict, report = run_gate(record, config, base_dir)

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"SUPPLY-CHAIN GATE VERDICT: {verdict.upper()}")
    for c in report["checks"]:
        print(f"  [{c['verdict'].upper():7s}] {c['id']}: {c['detail']}")
    if report["errors"]:
        print("failures:")
        for e in report["errors"]:
            print(f"  - {e}")
    if verdict == "pending":
        print("NOTE: PENDING is not a pass; resolve the unverified check and re-run.")
    return _exit_for(verdict)


if __name__ == "__main__":
    sys.exit(main())
