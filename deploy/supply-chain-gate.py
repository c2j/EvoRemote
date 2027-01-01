#!/usr/bin/env python3
"""EvoRemote M2 supply-chain gate verifier (docs/24-m2-security-gates.md Gate 4).

Validates one image "commodity record" against a gate config, fail-closed and
offline. It is a predicate + report generator: it does not publish, sign, or
download anything.

Checks performed (all local files, no network):
  1. digest      declared image_digest is a well-formed sha256:<64hex> and is
                 consistent with the supplied digest evidence (attestation or a
                 manifest whose bytes hash to image_digest).
  2. signature   every signature entry is structured and, when a public key AND
                 a verification tool are available, the detached signature is
                 actually verified against a blob whose content is bound to
                 image_digest. Without a key/tool the entry is PENDING (never
                 PASS). Any single entry that fails fails the whole check.
  3. sbom        SBOM file exists, parses as SPDX 2.x or CycloneDX 1.x, and its
                 artifact_ref (image digest) is a non-empty string equal to the
                 declared digest.
  4. vuln        vulnerability report parses as a known scanner schema (grype /
                 trivy); every severity must be a known value, and "unknown" /
                 missing / unrecognized severities fail-closed.

Known boundary (documented honestly, see docs/24 sections 4.2/4.6): the SBOM
content-level digest binding (SPDX packages[].checksums/externalRefs or
CycloneDX metadata.component.hashes) is NOT enforced by this script, because
the reviewed SBOM fixtures and real production SBOM do not yet carry those
fields. artifact_ref is enforced strictly; content digest binding remains a
documented pending item.

Exit codes (fail-closed; anything non-zero must NOT be treated as passing):
  0  PASS      every required check verified
  1  FAIL      a required check did not pass
  2  PENDING   a required check could not be verified in this environment
               (e.g. signature key/tool absent) -- strictly not a pass
  64 USAGE     malformed JSON / bad config / unknown field / bad schema

Untrusted JSON (config + record + evidence) is parsed with byte/depth/node
limits, duplicate-key rejection and top-level-object enforcement. Unknown keys
in operator-owned schemas (config, record) are rejected; third-party schemas
(SBOM / vuln report / manifest) are validated for structure and required
fields, not exhaustively enumeratical correctness.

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
COSIGN_TIMEOUT_S = 120

HEX = set("0123456789abcdef")
# Severities we accept and can count. "unknown" (and missing/unrecognized) are
# deliberately absent: they are fail-closed, never silently ignored.
KNOWN_SEVERITIES = {"negligible", "low", "medium", "high", "critical"}
THRESHOLD_KEYS = ("critical", "high", "medium", "low")
DEFAULT_THRESHOLDS = {"critical": 0, "high": 0, "medium": None, "low": None}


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


def load_json(path, source, strict_keys=None):
    """Load, bound-check and de-duplicate a JSON file. The parsed document must
    be a JSON object (top-level dict).

    strict_keys: iterable of (key_path, allowed_set) rules used to reject
    unknown keys in operator-owned objects. Applied after parse.
    """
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
    except json.JSONDecodeError as exc:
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


def normalize_digest(v):
    """Return a canonical 'sha256:<64 hex>', or None if v is not a digest."""
    if not isinstance(v, str):
        return None
    if v.startswith("sha256:"):
        v = v[len("sha256:"):]
    if len(v) == 64 and all(c in HEX for c in v):
        return "sha256:" + v
    return None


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
    return "sha256:" + h.hexdigest()


def resolve_file_in_base(base_dir, ref, source):
    """Resolve `ref` to a regular file strictly inside `base_dir`.

    Rejects (raises ParseError) empty refs, absolute paths, `..` traversal that
    escapes base_dir, and anything that is not an existing regular file. This is
    the single path-safety helper used by every check (M1).
    """
    if not isinstance(ref, str) or not ref:
        raise ParseError(f"{source}: ref must be a non-empty relative path")
    if Path(ref).is_absolute():
        raise ParseError(f"{source}: absolute ref path not allowed: {ref!r}")
    root = Path(base_dir).resolve()
    p = (root / ref).resolve()
    if not p.is_relative_to(root):
        raise ParseError(f"{source}: ref escapes base_dir: {ref!r}")
    if not p.is_file():
        raise ParseError(f"{source}: ref is not a regular file: {ref!r}")
    return p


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
        raise ParseError("config.vulnerability.scanners must be a non-empty list")
    for s in scanners:
        if not isinstance(s, str) or s not in ("grype", "trivy"):
            raise ParseError(f"unsupported scanner {s!r}")
    thresholds = vuln.get("thresholds")
    if not isinstance(thresholds, dict):
        raise ParseError("config.vulnerability.thresholds must be an object")
    for k in thresholds:
        if k not in THRESHOLD_KEYS:
            raise ParseError(f"config.vulnerability.thresholds: unknown key {k!r}")
    for k in THRESHOLD_KEYS:
        v = thresholds.get(k)
        if v is None:
            continue
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            raise ParseError(
                f"config.vulnerability.thresholds.{k} must be a non-negative int or null"
            )


def validate_record(record):
    if record.get("schema_version") != 1:
        raise ParseError("record.schema_version must be 1")
    image = record.get("image")
    if not isinstance(image, dict):
        raise ParseError("record.image must be an object")
    for k in IMAGE_KEYS:
        if not isinstance(image.get(k), str) or not image[k]:
            raise ParseError(f"record.image.{k} must be a non-empty string")
    de = record.get("digest_evidence")
    if de is not None and not isinstance(de, dict):
        raise ParseError("record.digest_evidence must be an object")
    sigs = record.get("signatures")
    if sigs is not None:
        if not isinstance(sigs, list):
            raise ParseError("record.signatures must be a list")
        for i, s in enumerate(sigs):
            if not isinstance(s, dict):
                raise ParseError(f"record.signatures[{i}] must be an object")
            for k in s:
                if k not in SIGNATURE_KEYS:
                    raise ParseError(f"record.signatures[{i}]: unknown key {k!r}")
    sbom = record.get("sbom")
    if sbom is not None:
        if not isinstance(sbom, dict):
            raise ParseError("record.sbom must be an object")
        for k in sbom:
            if k not in SBOM_KEYS:
                raise ParseError(f"record.sbom: unknown key {k!r}")
    vuln = record.get("vulnerabilities")
    if vuln is not None and not isinstance(vuln, dict):
        raise ParseError("record.vulnerabilities must be an object")


# --------------------------------------------------------------------------
# Gate checks
# --------------------------------------------------------------------------

def _record_severity(raw, where, counts, errors):
    """Fail-closed severity accounting (B2). Returns count updates in-place.

    Accepts only the known countables; "unknown", missing, non-string, empty or
    unrecognized severities all bump the error list (=> FAIL) and count as
    "unknown" (which is always treated over a hard 0 limit).
    """
    if not isinstance(raw, str) or not raw.strip():
        errors.append(f"{where} missing/non-string severity")
        counts["unknown"] = counts.get("unknown", 0) + 1
        return
    sev = raw.strip().lower()
    if sev == "unknown":
        errors.append(f"{where} severity 'unknown' is not acceptable (fail-closed)")
        counts["unknown"] = counts.get("unknown", 0) + 1
        return
    if sev not in KNOWN_SEVERITIES:
        errors.append(f"{where} unrecognized severity {raw!r}")
        counts["unknown"] = counts.get("unknown", 0) + 1
        return
    counts[sev] = counts.get(sev, 0) + 1


def _check_digest(record, config, base_dir, checks, paths):
    if not config["require"]["digest"]:
        checks.append({"id": "digest", "verdict": "pass",
                       "detail": "digest not required by config"})
        return
    image_digest = record.get("image_digest")
    ev = record.get("digest_evidence")
    if not is_sha256_digest(image_digest):
        checks.append({"id": "digest", "verdict": "fail",
                       "detail": f"image_digest malformed or missing: {image_digest!r}"})
        return
    if ev is None:
        checks.append({"id": "digest", "verdict": "fail",
                       "detail": "digest_evidence missing (required when require.digest is true)"})
        return
    if not isinstance(ev, dict):
        checks.append({"id": "digest", "verdict": "fail",
                       "detail": "digest_evidence must be an object"})
        return
    registry_crosscheck = "not_available_offline"
    detail = f"digest well-formed: {image_digest}"
    kind = ev.get("kind")
    if kind == "attestation":
        try:
            p = resolve_file_in_base(base_dir, ev.get("ref"), "digest_evidence")
        except ParseError as exc:
            checks.append({"id": "digest", "verdict": "fail", "detail": str(exc)})
            return
        try:
            att = load_json(
                p, "digest_evidence",
                strict_keys=[([], {"image_digest", "source", "observed_at"})],
            )
        except (ParseError, OSError) as exc:
            checks.append({"id": "digest", "verdict": "fail",
                           "detail": f"digest attestation unreadable: {exc}"})
            return
        if not isinstance(att.get("image_digest"), str) or att.get("image_digest") != image_digest:
            checks.append({"id": "digest", "verdict": "fail",
                           "detail": "digest attestation image_digest != record.image_digest"})
            return
        detail += f"; attestation ref={ev.get('ref')}"
        registry_crosscheck = att.get("source", "unknown")
    elif kind == "manifest_json":
        try:
            p = resolve_file_in_base(base_dir, ev.get("ref"), "digest_evidence")
        except ParseError as exc:
            checks.append({"id": "digest", "verdict": "fail", "detail": str(exc)})
            return
        declared = normalize_digest(ev.get("declared_sha256"))
        if ev.get("declared_sha256") is not None and declared is None:
            checks.append({"id": "digest", "verdict": "fail",
                           "detail": "digest_evidence.declared_sha256 malformed"})
            return
        try:
            actual = sha256_file(p)
        except (ParseError, OSError) as exc:
            checks.append({"id": "digest", "verdict": "fail",
                           "detail": f"manifest unreadable/oversized: {exc}"})
            return
        if declared is not None and declared != actual:
            checks.append({"id": "digest", "verdict": "fail",
                           "detail": f"digest_evidence.declared_sha256 {declared!r} != manifest bytes {actual!r}"})
            return
        if actual != image_digest:
            checks.append({"id": "digest", "verdict": "fail",
                           "detail": f"manifest sha256 {actual!r} != image_digest {image_digest!r} (cannot bind offline)"})
            return
        try:
            man = load_json(p, "digest manifest")
        except (ParseError, OSError) as exc:
            checks.append({"id": "digest", "verdict": "fail",
                           "detail": f"manifest unreadable: {exc}"})
            return
        if not isinstance(man.get("config"), dict) or not isinstance(man.get("layers"), list):
            checks.append({"id": "digest", "verdict": "fail",
                           "detail": "manifest_json missing config/layers"})
            return
        detail += f"; manifest sha256 == image_digest (ref={ev.get('ref')})"
        registry_crosscheck = "manifest_sha256_bound"
    else:
        checks.append({"id": "digest", "verdict": "fail",
                       "detail": f"unsupported digest_evidence kind {kind!r}"})
        return
    checks.append({"id": "digest", "verdict": "pass",
                   "detail": detail, "registry_crosscheck": registry_crosscheck})
    paths["digest_evidence"] = ev.get("ref")


def _check_signature(record, config, base_dir, checks, paths):
    sigs = record.get("signatures")
    require = config["require"]["signature"]
    if not require:
        present = len([s for s in sigs if isinstance(s, dict)]) if isinstance(sigs, list) else 0
        checks.append({"id": "signature", "verdict": "pass",
                       "detail": f"signature not required (present entries: {present}, unverified)"})
        return
    if not isinstance(sigs, list) or not sigs:
        checks.append({"id": "signature", "verdict": "fail",
                       "detail": "no signature entries"})
        return
    cosign = shutil.which("cosign")
    image_digest = record.get("image_digest")
    entries = []  # list of (verdict, detail) for every signature entry
    first_ref = None
    for i, sig in enumerate(sigs):
        where = f"signatures[{i}]"
        if not isinstance(sig, dict):
            entries.append(("fail", f"{where} is not an object"))
            continue
        kind = sig.get("kind")
        if kind != "cosign_detached":
            entries.append(("fail", f"{where} unsupported signature kind {kind!r}"))
            continue
        ref = sig.get("ref")
        try:
            sig_p = resolve_file_in_base(base_dir, ref, f"{where}.ref")
        except ParseError as exc:
            entries.append(("fail", str(exc)))
            continue
        if first_ref is None:
            first_ref = ref
        if sig_p.stat().st_size == 0:
            entries.append(("fail", f"{where}.ref is an empty (0-byte) file"))
            continue
        if "key_ref" not in sig or sig["key_ref"] is None:
            entries.append(("pending",
                            f"{where} present but no public key (key_ref) => cannot verify offline"))
            continue
        key_ref = sig["key_ref"]
        if not isinstance(key_ref, str) or not key_ref.strip():
            entries.append(("fail",
                            f"{where}.key_ref must be a non-empty string"))
            continue
        try:
            key_p = resolve_file_in_base(base_dir, key_ref, f"{where}.key_ref")
        except ParseError as exc:
            entries.append(("fail", str(exc)))
            continue
        if key_p.stat().st_size == 0:
            entries.append(("fail", f"{where}.key_ref is an empty (0-byte) file"))
            continue
        if "blob_ref" not in sig or sig["blob_ref"] is None:
            entries.append(("pending",
                            f"{where} public key present but no blob_ref to verify against"))
            continue
        blob_ref = sig["blob_ref"]
        if not isinstance(blob_ref, str) or not blob_ref.strip():
            entries.append(("fail",
                            f"{where}.blob_ref must be a non-empty string"))
            continue
        try:
            blob_p = resolve_file_in_base(base_dir, blob_ref, f"{where}.blob_ref")
        except ParseError as exc:
            entries.append(("fail", str(exc)))
            continue
        if blob_p.stat().st_size == 0:
            entries.append(("fail", f"{where}.blob_ref is an empty (0-byte) file"))
            continue
        # Signature must be bound to the image content it attests (B4): the
        # blob being verified must hash to image_digest. Otherwise a valid
        # signature over an unrelated file could be replayed to bless a
        # malicious image_digest.
        try:
            blob_sha = sha256_file(blob_p)
        except (ParseError, OSError) as exc:
            entries.append(("fail", f"{where}.blob_ref unreadable/oversized: {exc}"))
            continue
        if blob_sha != image_digest:
            entries.append(("fail",
                            f"{where}.blob_ref content sha256 != image_digest (signature not bound to this image)"))
            continue
        if not cosign:
            entries.append(("pending",
                            f"{where} cosign binary not installed; cannot verify detached signature offline"))
            continue
        cmd = [cosign, "verify-blob", "--offline", "--insecure-ignore-tlog",
               "--key", str(key_p), "--signature", str(sig_p), str(blob_p)]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=COSIGN_TIMEOUT_S)
            rc = proc.returncode
            err = (proc.stderr or "").strip()[:300]
        except subprocess.TimeoutExpired:
            entries.append(("fail", f"{where} cosign verify-blob timed out after {COSIGN_TIMEOUT_S}s"))
            continue
        except OSError as exc:
            entries.append(("fail", f"{where} cosign verify-blob could not run: {exc}"))
            continue
        if rc == 0:
            entries.append(("pass", f"{where} cosign verify-blob ok"))
        else:
            entries.append(("fail", f"{where} cosign verify-blob failed rc={rc}: {err}"))
    # Aggregate across ALL entries -- never short-circuit (B4).
    if any(v == "fail" for v, _ in entries):
        verdict = "fail"
    elif any(v == "pending" for v, _ in entries):
        verdict = "pending"
    else:
        verdict = "pass"
    detail = "; ".join(f"{v}: {d}" for v, d in entries) or "no signature entries"
    checks.append({"id": "signature", "verdict": verdict, "detail": detail, "entries": entries})
    if first_ref is not None:
        paths["signature"] = first_ref


def _check_sbom(record, config, base_dir, checks, paths):
    sbom = record.get("sbom")
    require = config["require"]["sbom"]
    if not isinstance(sbom, dict):
        verdict = "fail" if require else "pass"
        checks.append({"id": "sbom", "verdict": verdict,
                       "detail": "sbom not provided" if require else "sbom not required"})
        return
    try:
        p = resolve_file_in_base(base_dir, sbom.get("ref"), "sbom")
    except ParseError as exc:
        checks.append({"id": "sbom", "verdict": "fail", "detail": str(exc)})
        return
    fmt = sbom.get("format")
    if fmt not in config.get("sbom_formats", ["spdx", "cyclonedx"]):
        checks.append({"id": "sbom", "verdict": "fail",
                       "detail": f"sbom.format {fmt!r} not allowed by config"})
        return
    try:
        doc = load_json(p, "sbom")
    except ParseError as exc:
        checks.append({"id": "sbom", "verdict": "fail", "detail": f"sbom unreadable: {exc}"})
        return
    if fmt == "spdx":
        spdx_version = doc.get("spdxVersion")
        spdx_id = doc.get("SPDXID")
        name = doc.get("name")
        ok = (isinstance(spdx_version, str) and spdx_version.startswith("SPDX-2.")
              and isinstance(name, str) and bool(name)
              and isinstance(spdx_id, str) and bool(spdx_id))
        detail = "SPDX schema ok" if ok else "SPDX missing/invalid spdxVersion/SPDXID/name"
    else:  # cyclonedx
        bom_format = doc.get("bomFormat")
        spec_version = doc.get("specVersion")
        components = doc.get("components")
        ok = (bom_format == "CycloneDX"
              and isinstance(spec_version, str) and spec_version.startswith("1.")
              and isinstance(components, list))
        detail = "CycloneDX schema ok" if ok else "CycloneDX missing/invalid bomFormat/specVersion/components"
    if not ok:
        checks.append({"id": "sbom", "verdict": "fail", "detail": detail})
        return
    # B1: artifact_ref is mandatory and must equal image_digest.
    art_ref = sbom.get("artifact_ref")
    img_digest = record.get("image_digest")
    if not isinstance(art_ref, str) or not art_ref or not is_sha256_digest(img_digest) or art_ref != img_digest:
        checks.append({"id": "sbom", "verdict": "fail",
                       "detail": f"sbom.artifact_ref {art_ref!r} must be a non-empty string equal to image_digest {img_digest!r}"})
        return
    checks.append({"id": "sbom", "verdict": "pass",
                   "detail": detail + "; artifact_ref == image_digest (SBOM content digest binding NOT implemented, see docs/24 §4.6)"})
    paths["sbom"] = sbom.get("ref")


def _check_vuln(record, config, base_dir, checks, paths):
    vuln = record.get("vulnerabilities")
    require = config["require"]["vulnerabilities"]
    if not isinstance(vuln, dict):
        verdict = "fail" if require else "pass"
        checks.append({"id": "vuln", "verdict": verdict,
                       "detail": "vulnerabilities not provided" if require else "vuln not required"})
        return
    try:
        p = resolve_file_in_base(base_dir, vuln.get("ref"), "vulnerabilities")
    except ParseError as exc:
        checks.append({"id": "vuln", "verdict": "fail", "detail": str(exc)})
        return
    scanner = vuln.get("scanner")
    allowed = config["vulnerability"].get("scanners") or ["grype", "trivy"]
    if scanner not in allowed:
        checks.append({"id": "vuln", "verdict": "fail",
                       "detail": f"scanner {scanner!r} not allowed (allowed={allowed})"})
        return
    try:
        doc = load_json(p, "vuln report")
    except ParseError as exc:
        checks.append({"id": "vuln", "verdict": "fail", "detail": f"vuln report unreadable: {exc}"})
        return
    counts = {k: 0 for k in ("negligible", "low", "medium", "high", "critical", "unknown")}
    errors = []
    if scanner == "grype":
        matches = doc.get("matches")
        if not isinstance(matches, list):
            checks.append({"id": "vuln", "verdict": "fail", "detail": "grype report missing matches[]"})
            return
        for i, m in enumerate(matches):
            if not isinstance(m, dict):
                errors.append(f"matches[{i}] is not an object")
                continue
            vuln_obj = m.get("vulnerability")
            if not isinstance(vuln_obj, dict):
                errors.append(f"matches[{i}].vulnerability missing/not an object")
                counts["unknown"] += 1
                continue
            _record_severity(vuln_obj.get("severity"),
                             f"matches[{i}].vulnerability.severity", counts, errors)
    else:  # trivy
        results = doc.get("Results")
        if not isinstance(results, list):
            checks.append({"id": "vuln", "verdict": "fail", "detail": "trivy report missing Results[]"})
            return
        for ri, res in enumerate(results):
            if not isinstance(res, dict):
                errors.append(f"Results[{ri}] is not an object")
                continue
            vuln_list = res.get("Vulnerabilities")
            if not isinstance(vuln_list, list):
                errors.append(f"Results[{ri}].Vulnerabilities missing/not a list")
                continue
            for vi, v in enumerate(vuln_list):
                if not isinstance(v, dict):
                    errors.append(f"Results[{ri}].Vulnerabilities[{vi}] is not an object")
                    continue
                _record_severity(v.get("Severity"),
                                 f"Results[{ri}].Vulnerabilities[{vi}].Severity", counts, errors)
    if errors:
        checks.append({"id": "vuln", "verdict": "fail",
                       "detail": "vulnerability severity errors: " + "; ".join(errors[:10]),
                       "errors": errors})
        return
    thresholds = config["vulnerability"].get("thresholds", {})
    if not isinstance(thresholds, dict):
        thresholds = {}
    violations = []
    if counts.get("unknown", 0) > 0:
        violations.append(f"unknown={counts['unknown']} (hard limit 0, fail-closed)")
    for key in THRESHOLD_KEYS:
        limit = thresholds[key] if key in thresholds else DEFAULT_THRESHOLDS[key]
        if limit is None:
            continue
        if counts.get(key, 0) > limit:
            violations.append(f"{key}={counts.get(key, 0)} (limit {limit})")
    detail = f"scanner={scanner} counts={ {k: counts[k] for k in ('critical', 'high', 'medium', 'low')} }"
    if violations:
        checks.append({"id": "vuln", "verdict": "fail",
                       "detail": f"{detail} OVER THRESHOLD: {', '.join(violations)}",
                       "counts": counts})
    else:
        checks.append({"id": "vuln", "verdict": "pass", "detail": detail, "counts": counts})
    paths["vuln"] = vuln.get("ref")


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


def _expect_parse_error(fn, source):
    try:
        fn()
        return None  # no error raised
    except ParseError as exc:
        return str(exc)
    except Exception as exc:  # noqa: BLE001 - any unexpected error is a test failure signal
        return f"UNEXPECTED {type(exc).__name__}: {exc}"


def _self_test():
    tmp = tempfile.mkdtemp(prefix="m2-supply-chain-self-test-")
    base = Path(tmp)
    results = []
    try:
        def check(name, cond, detail=""):
            results.append((name, bool(cond), detail))

        def config(require=None, thresholds=None, scanners=("grype", "trivy")):
            require = require or {"digest": True, "signature": True, "sbom": True, "vulnerabilities": True}
            return {
                "schema_version": 1,
                "gate_id": "m2-supply-chain-v1-self-test",
                "require": require,
                "sbom_formats": ["spdx", "cyclonedx"],
                "vulnerability": {
                    "scanners": list(scanners),
                    "thresholds": thresholds if thresholds is not None
                    else {"critical": 0, "high": 0, "medium": None, "low": None},
                },
            }

        digest = "sha256:" + "ab" * 32
        good_sbom = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT",
                     "name": "evoremote-rust", "packages": []}
        good_vuln = {"matches": [{"vulnerability": {"severity": "Low"}}]}
        _write_json(good_sbom, base / "sbom.spdx.json")
        _write_json(good_vuln, base / "vulns.grype.json")
        _write_json({"image_digest": digest, "source": "registry", "observed_at": "2026-12-31T00:00:00Z"},
                    base / "digest.attest.json")
        (base / "sig.cosign.sig").write_bytes(b"not-a-real-signature")
        (base / "empty.sig").write_bytes(b"")
        # a file whose bytes hash to a chosen digest, for blob binding tests
        blob_bytes = b"the-signed-image-manifest-content\n"
        blob_digest = "sha256:" + hashlib.sha256(blob_bytes).hexdigest()
        (base / "blob.manifest.json").write_bytes(blob_bytes)
        # a manifest evidence file whose bytes hash to manifest_digest
        manifest = {"schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
                    "config": {"mediaType": "application/vnd.docker.container.image.v1+json", "size": 0, "digest": "sha256:" + "cd" * 32},
                    "layers": []}
        manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
        manifest_digest = "sha256:" + hashlib.sha256(manifest_bytes).hexdigest()
        (base / "manifest.json").write_bytes(manifest_bytes)
        # a different manifest with mismatching bytes
        manifest_bad = {"schemaVersion": 2, "config": {}, "layers": []}
        manifest_bad_bytes = json.dumps(manifest_bad, sort_keys=True, separators=(",", ":")).encode("utf-8")
        (base / "manifest.bad.json").write_bytes(manifest_bad_bytes)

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

        cfg = config()

        # 1. signature absent key => pending overall (digest/sbom/vuln all pass)
        v, rep = run_gate(record(), cfg, base)
        check("no-signature-key => pending", v == "pending", str(rep["checks"]))

        # 2. bad digest
        v, _ = run_gate(record({"image_digest": "sha256:deadbeef" * 4}), cfg, base)
        check("malformed digest => fail", v == "fail")

        # 3. signature required but empty list
        v, _ = run_gate(record({"signatures": []}), cfg, base)
        check("missing signature => fail", v == "fail")

        # 4. signature null => fail (no crash)
        v, _ = run_gate(record({"signatures": None}), cfg, base)
        check("signatures null => fail", v == "fail")

        # 5. over-threshold vuln
        _write_json({"matches": [{"vulnerability": {"severity": "Critical"}}]}, base / "vulns.bad.grype.json")
        v, _ = run_gate(record({"vulnerabilities": {"ref": "vulns.bad.grype.json", "scanner": "grype"}}), cfg, base)
        check("critical vuln over threshold => fail", v == "fail")

        # 6. malformed SBOM (unknown format)
        v, _ = run_gate(record({"sbom": {"ref": "sbom.spdx.json", "format": "cyclonedx"}}), cfg, base)
        check("wrong sbom format => fail", v == "fail")

        # 7. sbom artifact_ref mismatch (B1)
        v, _ = run_gate(record({"sbom": {"ref": "sbom.spdx.json", "format": "spdx", "artifact_ref": "sha256:" + "cd" * 32}}),
                        cfg, base)
        check("sbom artifact_ref mismatch => fail", v == "fail")

        # 8. sbom artifact_ref missing/null (B1)
        for art in (None, ""):
            v, _ = run_gate(record({"sbom": {"ref": "sbom.spdx.json", "format": "spdx", "artifact_ref": art}}), cfg, base)
            check(f"sbom artifact_ref missing/null ({art!r}) => fail", v == "fail")

        # 9. sbom path traversal (M1)
        v, _ = run_gate(record({"sbom": {"ref": "../outside.json", "format": "spdx", "artifact_ref": digest}}), cfg, base)
        check("sbom ref path traversal => fail", v == "fail")

        # 10. sbom absolute path (M1)
        v, _ = run_gate(record({"sbom": {"ref": str(base / "sbom.spdx.json"), "format": "spdx", "artifact_ref": digest}}), cfg, base)
        check("sbom ref absolute path => fail", v == "fail")

        # 11. SPDX empty spdxVersion / SPDXID / name (M5)
        for field, val in (("spdxVersion", ""), ("SPDXID", ""), ("name", "")):
            bad = dict(good_sbom); bad[field] = val
            _write_json(bad, base / "sbom.bad.json")
            v, _ = run_gate(record({"sbom": {"ref": "sbom.bad.json", "format": "spdx", "artifact_ref": digest}}), cfg, base)
            check(f"SPDX empty {field} => fail", v == "fail")

        # 12. CycloneDX bad specVersion (M5)
        cdx = {"bomFormat": "CycloneDX", "specVersion": "2.0", "components": []}
        _write_json(cdx, base / "sbom.cdx.bad.json")
        v, _ = run_gate(record({"sbom": {"ref": "sbom.cdx.bad.json", "format": "cyclonedx", "artifact_ref": digest}}), cfg, base)
        check("CycloneDX specVersion 2.0 => fail", v == "fail")

        # 13. vuln unknown / missing / unrecognized severity (B2)
        sev_cases = [
            ([{"vulnerability": {"severity": "Unknown"}}], "Unknown"),
            ([{"vulnerability": {"severity": "Catastrophic"}}], "Catastrophic"),
            ([{}], "missing-vuln"),
            ([{"vulnerability": {"severity": " "}}], "blank-severity"),
        ]
        for matches, label in sev_cases:
            _write_json({"matches": matches}, base / "vulns.sev.json")
            v, _ = run_gate(record({"vulnerabilities": {"ref": "vulns.sev.json", "scanner": "grype"}}), cfg, base)
            check(f"vuln severity {label} => fail", v == "fail")

        # 14. vuln matches null / non-list (M4)
        for matches in (None, "not-a-list"):
            _write_json({"matches": matches}, base / "vulns.null.json")
            v, _ = run_gate(record({"vulnerabilities": {"ref": "vulns.null.json", "scanner": "grype"}}), cfg, base)
            check(f"vuln matches {matches!r} => fail", v == "fail")

        # 15. vuln matches element not a dict (M4)
        _write_json({"matches": ["not-a-dict"]}, base / "vulns.elem.json")
        v, _ = run_gate(record({"vulnerabilities": {"ref": "vulns.elem.json", "scanner": "grype"}}), cfg, base)
        check("vuln matches element non-dict => fail", v == "fail")

        # 16. digest_evidence non-dict (M2)
        v, _ = run_gate(record({"digest_evidence": "not-an-object"}), cfg, base)
        check("digest_evidence non-dict => fail", v == "fail")

        # 17. manifest_json wrong sha => fail (M2)
        v, _ = run_gate(record({"image_digest": manifest_digest,
                                "digest_evidence": {"kind": "manifest_json", "ref": "manifest.bad.json"}}), cfg, base)
        check("manifest_json sha mismatch => fail", v == "fail")

        # 18. manifest_json correct sha => pass (M2 positive)
        v, _ = run_gate(record({"image_digest": manifest_digest,
                                "digest_evidence": {"kind": "manifest_json", "ref": "manifest.json"},
                                "sbom": {"ref": "sbom.spdx.json", "format": "spdx", "artifact_ref": manifest_digest},
                                "signatures": [],
                                "vulnerabilities": None}),
                        config(require={"digest": True, "signature": False, "sbom": False, "vulnerabilities": False}),
                        base)
        check("manifest_json sha match => pass", v == "pass", str(v))

        # 19. signature ref empty / 0-byte (B4)
        _write_json({"matches": [{"vulnerability": {"severity": "Low"}}]}, base / "vulns.grype.json")
        for ref, label in (("", "empty-ref"), ("empty.sig", "zero-byte")):
            v, _ = run_gate(record({"signatures": [{"kind": "cosign_detached", "ref": ref}]}), cfg, base)
            check(f"signature {label} => fail", v == "fail")

        # 20. signature key present + blob not bound (B4)
        v, _ = run_gate(record({"signatures": [{"kind": "cosign_detached", "ref": "sig.cosign.sig",
                                                "key_ref": "sig.cosign.sig",
                                                "blob_ref": "digest.attest.json"}]}), cfg, base)
        check("signature blob not bound to image_digest => fail", v == "fail")

        # 21. signature blob bound + key present + no cosign => pending (not fail)
        _write_json({"image_digest": blob_digest, "source": "registry", "observed_at": "2026-12-31T00:00:00Z"},
                    base / "digest.blob.attest.json")
        v, _ = run_gate(record({"image_digest": blob_digest,
                                "digest_evidence": {"kind": "attestation", "ref": "digest.blob.attest.json", "source": "registry"},
                                "signatures": [{"kind": "cosign_detached", "ref": "sig.cosign.sig",
                                                "key_ref": "sig.cosign.sig",
                                                "blob_ref": "blob.manifest.json"}],
                                "sbom": {"ref": "sbom.spdx.json", "format": "spdx", "artifact_ref": blob_digest}}),
                        cfg, base)
        check("signature blob bound + key + no cosign => pending", v == "pending", str(v))

        # 22. multiple signatures: one invalid kind + one no-key => fail (B4 aggregate)
        v, _ = run_gate(record({"signatures": [
            {"kind": "cosign_detached", "ref": "sig.cosign.sig"},
            {"kind": "invalid_kind", "ref": "sig.cosign.sig"},
        ]}), cfg, base)
        check("signature aggregate (one fail) => fail", v == "fail")

        # 23. duplicate-key JSON rejected
        dup = base / "dup.json"
        dup.write_text('{"a": 1, "a": 2}', encoding="utf-8")
        check("duplicate-key JSON rejected",
              _expect_parse_error(lambda: load_json(dup, "dup"), "dup") is not None)

        # 24. top-level non-dict rejected (M4)
        arr = base / "arr.json"
        arr.write_text('[]', encoding="utf-8")
        check("top-level list JSON rejected",
              _expect_parse_error(lambda: load_json(arr, "arr"), "arr") is not None)

        # 25. config unknown require key rejected via strict_keys
        badcfg = dict(cfg)
        badcfg["require"] = dict(cfg["require"]); badcfg["require"]["unknown"] = True
        _write_json(badcfg, base / "badcfg.json")
        check("config unknown key rejected",
              _expect_parse_error(lambda: load_json(
                  base / "badcfg.json", "bad-config",
                  strict_keys=[([], CONFIG_TOP), (["require"], REQUIRE_KEYS),
                               (["vulnerability"], VULN_KEYS),
                               (["vulnerability", "thresholds"], THRESHOLD_KEYS)]), "ct") is not None)

        # 26. config scanners empty / unknown / null (B3)
        for scanners in ([], ["evil-scanner"], None):
            c = config(); c["vulnerability"]["scanners"] = scanners
            check(f"config scanners {scanners!r} rejected",
                  _expect_parse_error(lambda: validate_config(c), f"sc={scanners!r}") is not None)

        # 27. config threshold bool / negative / non-int / typo key (B3)
        for bad_thresh in ({"critical": True}, {"critical": -1}, {"critical": "0"}, {"critcal_typo": 0}):
            c = config(); c["vulnerability"]["thresholds"] = dict(c["vulnerability"]["thresholds"]); c["vulnerability"]["thresholds"].update(bad_thresh)
            check(f"config threshold {bad_thresh} rejected",
                  _expect_parse_error(lambda: validate_config(c), f"th={bad_thresh}") is not None)

        # 28. valid config passes validate_config
        check("valid config passes validate_config",
              _expect_parse_error(lambda: validate_config(cfg), "cfg") is None)

        # 29. r2 B1: omitted / null digest_evidence when require.digest=true => fail
        rec_no_de = record()
        del rec_no_de["digest_evidence"]
        v, _ = run_gate(rec_no_de, config(require={"digest": True, "signature": False, "sbom": True, "vulnerabilities": True}), base)
        check("r2 B1 omitted digest_evidence => fail", v == "fail", str(v))
        v, _ = run_gate(record({"digest_evidence": None}),
                        config(require={"digest": True, "signature": False, "sbom": True, "vulnerabilities": True}), base)
        check("r2 B1 null digest_evidence => fail", v == "fail", str(v))

        # 30. r2 M3: omitted thresholds keys default critical=0, high=0 (fail-closed)
        _write_json({"matches": [{"vulnerability": {"severity": "Critical"}}]}, base / "vulns.crit.json")
        v, _ = run_gate(
            record({"vulnerabilities": {"ref": "vulns.crit.json", "scanner": "grype"}}),
            config(require={"digest": True, "signature": False, "sbom": True, "vulnerabilities": True}, thresholds={}),
            base,
        )
        check("r2 M3 thresholds={} + Critical => fail", v == "fail", str(v))

        # 31. r2 Minor 1: empty / non-string key_ref or blob_ref => fail (not pending)
        for sig_over, label in (
            ({"kind": "cosign_detached", "ref": "sig.cosign.sig", "key_ref": ""}, "empty key_ref"),
            ({"kind": "cosign_detached", "ref": "sig.cosign.sig", "key_ref": 123}, "non-str key_ref"),
            ({"kind": "cosign_detached", "ref": "sig.cosign.sig", "key_ref": "sig.cosign.sig", "blob_ref": ""}, "empty blob_ref"),
        ):
            v, _ = run_gate(record({"signatures": [sig_over]}), cfg, base)
            check(f"r2 Minor1 {label} => fail", v == "fail", str(v))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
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
        return print_self_test(results)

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
            strict_keys=[([], CONFIG_TOP), (["require"], REQUIRE_KEYS),
                         (["vulnerability"], VULN_KEYS),
                         (["vulnerability", "thresholds"], THRESHOLD_KEYS)],
        )
        validate_config(config)
        record = load_json(
            record_path, "record",
            strict_keys=[([], RECORD_TOP), (["image"], IMAGE_KEYS),
                         (["digest_evidence"], DIGEST_EVIDENCE_KEYS),
                         (["sbom"], SBOM_KEYS),
                         (["vulnerabilities"], VULN_RECORD_KEYS)],
        )
        validate_record(record)
    except ParseError as exc:
        print(f"CONFIG ERROR: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except OSError as exc:
        print(f"CONFIG ERROR: cannot read input: {exc}", file=sys.stderr)
        return EXIT_USAGE

    try:
        verdict, report = run_gate(record, config, base_dir)
    except (ParseError, OSError, ValueError, TypeError) as exc:
        # Defensive: any unexpected input/structure error must not leak a
        # traceback; it is fail-closed.
        print(f"GATE ERROR: {exc}", file=sys.stderr)
        return EXIT_USAGE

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
