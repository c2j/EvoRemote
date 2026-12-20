#!/usr/bin/env bash
# EvoRemote#9 F1 reverse-anomaly probes — Mars mainline runner (round 9).
# Runs on Mars (Ubuntu 22.04.5, mainline 6.8.0-149, ext4). Zero product
# changes: the probe is a scratch copy under tests/, removed afterwards.
#
# Usage: OUT=<archive-dir> REPO=<repo-dir> bash mars-r9-f1-reverse.sh
set -u

REPO="${REPO:?set REPO}"
OUT="${OUT:?set OUT}"
mkdir -p "$OUT"

log() { echo "[f1r9] $*" >&2; }

# ---- 1. environment ---------------------------------------------------------
{
  date -u
  uname -a
  lsb_release -d 2>/dev/null || true
  rustc --version
  cargo --version
  git -C "$REPO" rev-parse HEAD
  git -C "$REPO" log --oneline -1
  df -T "$REPO" | tail -1
  findmnt -no FSTYPE,SOURCE -T "$REPO" || true
  nproc
  sha256sum "$REPO/crates/evoremote-controller/src/lib.rs"
} > "$OUT/environment.txt" 2>&1
LIB_SHA_BEFORE=$(sha256sum "$REPO/crates/evoremote-controller/src/lib.rs" | cut -d' ' -f1)

# ---- 2. probe copy ----------------------------------------------------------
PROBE_SRC="$(dirname "$0")/f1_reverse_probes.rs"
TEST_COPY="$REPO/crates/evoremote-controller/tests/f1_reverse_probes.rs"
mkdir -p "$(dirname "$TEST_COPY")"
cp "$PROBE_SRC" "$TEST_COPY"
{
  sha256sum "$PROBE_SRC" "$TEST_COPY"
  wc -l "$TEST_COPY"
} > "$OUT/probe-provenance.txt"

export TMPDIR="$REPO/.p0-r9/tmp"
export CARGO_TARGET_DIR="$REPO/.p0-r9/target"
mkdir -p "$TMPDIR"

# ---- 3. real implementation run --------------------------------------------
log "real run starting"
( cd "$REPO" && cargo test -p evoremote-controller --test f1_reverse_probes \
    -- --test-threads=1 --nocapture ) \
  > "$OUT/f1-reverse-real-run.txt" 2>&1
REAL_RC=$?
log "real run rc=$REAL_RC"

# ---- 4. mutation positive control (implanted reverse defect) ----------------
# try_flock_exclusive is mutated to always report Acquired: an acquire can
# then "succeed" while the monitor provably holds the flock. The storm probe
# MUST go red with anomalies > 0, otherwise the probe is blind.
MUT="$REPO/.p0-r9/mutant"
rm -rf "$MUT"
rsync -a --exclude '.p0-r9' --exclude 'target' "$REPO/" "$MUT/"
python3 - "$MUT/crates/evoremote-controller/src/lib.rs" <<'EOF' > "$OUT/mutation-positive-control.txt" 2>&1
import sys
path = sys.argv[1]
src = open(path).read()
needle = "if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {"
assert src.count(needle) == 1, f"needle count = {src.count(needle)}"
open(path, "w").write(src.replace(needle, "if true || unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {"))
print("mutation applied: try_flock_exclusive always reports Acquired")
EOF
MUT_LIB_SHA=$(sha256sum "$MUT/crates/evoremote-controller/src/lib.rs" | cut -d' ' -f1)
echo "mutated lib.rs sha256: $MUT_LIB_SHA" >> "$OUT/mutation-positive-control.txt"
cp "$PROBE_SRC" "$MUT/crates/evoremote-controller/tests/f1_reverse_probes.rs"
MUT_TARGET="$REPO/.p0-r9/target-mutant"
log "mutation run starting"
( cd "$MUT" && CARGO_TARGET_DIR="$MUT_TARGET" cargo test -p evoremote-controller \
    --test f1_reverse_probes f1_storm -- --test-threads=1 --nocapture ) \
  > "$OUT/f1-reverse-mutation-run.txt" 2>&1
MUT_RC=$?
echo "mutation run exit code: $MUT_RC (expected non-zero)" >> "$OUT/mutation-positive-control.txt"
grep -aE "f1_storm:|anomaly detail" "$OUT/f1-reverse-mutation-run.txt" >> "$OUT/mutation-positive-control.txt" || true
log "mutation run rc=$MUT_RC"

# ---- 5. restore & zero-change check -----------------------------------------
rm -rf "$MUT" "$MUT_TARGET" "$TEST_COPY"
LIB_SHA_AFTER=$(sha256sum "$REPO/crates/evoremote-controller/src/lib.rs" | cut -d' ' -f1)
{
  echo "lib.rs before: $LIB_SHA_BEFORE"
  echo "lib.rs after:  $LIB_SHA_AFTER"
  echo "mutation was scratch-only: $MUT_LIB_SHA (directory removed)"
  echo "test copy removed: $([ -e "$TEST_COPY" ] && echo NO || echo yes)"
  echo "git status --porcelain:"
  git -C "$REPO" status --porcelain
} > "$OUT/zero-change-check.txt"

# ---- 6. summary -------------------------------------------------------------
REAL_ANOM=$(grep -aoE 'anomalies=[0-9]+' "$OUT/f1-reverse-real-run.txt" | head -1 | cut -d= -f2)
REAL_HOLDER_LOST=$(grep -aoE 'holder_lost=[0-9]+' "$OUT/f1-reverse-real-run.txt" | head -1 | cut -d= -f2)
MUT_ANOM=$(grep -aoE 'anomalies=[0-9]+' "$OUT/f1-reverse-mutation-run.txt" | head -1 | cut -d= -f2)
{
  echo "real run exit: $REAL_RC (required 0)"
  echo "real storm anomalies: ${REAL_ANOM:-MISSING} (required 0)"
  echo "real holder_lost: ${REAL_HOLDER_LOST:-MISSING} (required 0)"
  echo "real run full-suite result line:"
  grep -a "test result" "$OUT/f1-reverse-real-run.txt" | tail -1
  echo "mutation exit: $MUT_RC (required non-zero)"
  echo "mutation storm anomalies: ${MUT_ANOM:-MISSING} (required > 0)"
  VERDICT=FAILED
  if [ "$REAL_RC" = 0 ] && [ "${REAL_ANOM:-1}" = "0" ] && [ "${REAL_HOLDER_LOST:-1}" = "0" ] \
     && [ "$MUT_RC" != 0 ] && [ -n "${MUT_ANOM:-}" ] && [ "$MUT_ANOM" -gt 0 ] \
     && [ "$LIB_SHA_BEFORE" = "$LIB_SHA_AFTER" ]; then
    VERDICT=PASSED
  fi
  echo "f1-reverse round-9 verdict: $VERDICT"
} > "$OUT/summary.txt"
cat "$OUT/summary.txt"
log "done"
