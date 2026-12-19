#!/usr/bin/env bash
# EvoRemote P0 round 6 — native Linux (Mars, mainline 6.8 kernel, ext4) rerun of:
#   * PR#6 (container-r5) bind-mode's 3 deterministic concurrency/lock failures
#   * full workspace suite + PR#5 issue2-r1 adversarial probes (i2probes.rs, 5 probes)
#   * PR#5 owner.lock/same_file external-deletion regression trio
#   * PR#6 r2 fs-semantics probe incl. flock contention storm (docs/09 §7.1 pending item)
# No product code is modified: i2probes.rs is copied in as a test file only, and
# lib.rs sha256 is recorded before/after. Scratch and outputs stay inside the clone.
set -uo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
REPO="$HOME/workspace/CODE/EvoRemote"
R6="$REPO/.p0-r6"
OUT="$R6/out-locks"
mkdir -p "$OUT" "$R6/tmp" "$R6/ext4probe"
cd "$REPO" || exit 1

echo "== environment ==" | tee "$OUT/environment.txt"
{
  date -u
  uname -a
  cat /etc/os-release | head -2
  echo "kernel=$(uname -r)"
  echo "git_head=$(git rev-parse HEAD)"
  git log --oneline -1
  cargo --version
  rustc --version
  echo "nproc=$(nproc)"
  findmnt -T "$R6/tmp" | tail -1
  findmnt -T "$R6/ext4probe" | tail -1
  echo "librs_sha256_before=$(sha256sum crates/evoremote-controller/src/lib.rs | awk '{print $1}')"
} > "$OUT/environment.txt" 2>&1
cat "$OUT/environment.txt"

# --- stage i2probes.rs as an integration test (same as container rounds) -------
mkdir -p crates/evoremote-controller/tests
cp experiments/p0/container/i2probes.rs crates/evoremote-controller/tests/i2probes.rs
{
  echo "i2probes_sha256=$(sha256sum crates/evoremote-controller/tests/i2probes.rs | awk '{print $1}')"
  echo "expected=d93ccd620366a41d1e3d3781de81cdc05af55e8e15c32598f618725aeb169bed"
} > "$OUT/staging.txt" 2>&1
cat "$OUT/staging.txt"

export TMPDIR="$R6/tmp"
export CARGO_TARGET_DIR="$R6/target"
export CARGO_TERM_COLOR=never
chmod 1777 "$R6/tmp"

# --- 1. full workspace suite ----------------------------------------------------
{
  START=$(date +%s)
  echo "--- cargo test --workspace (TMPDIR on ext4) ---"
  cargo test --workspace 2>&1
  echo "cargo_test_workspace_exit=$?"
  echo "cargo_test_workspace_elapsed_s=$(( $(date +%s) - START ))"
} > "$OUT/cargo-test-workspace.txt" 2>&1
tail -20 "$OUT/cargo-test-workspace.txt"

# --- 2. the 3 tests that failed deterministically on Docker Desktop bind mount --
{
  echo "--- 3 bind-mode failures, explicit rerun on native ext4 ---"
  cargo test -p evoremote-controller --lib -- \
    concurrent_second_instance_gets_conflict_and_confirmed_writes_survive \
    lock_is_released_when_the_holder_is_killed \
    probe13_concurrent_acquire_never_yields_two_live_owners 2>&1
  echo "three_bind_failures_exit=$?"
} > "$OUT/three-bind-failures.txt" 2>&1
tail -20 "$OUT/three-bind-failures.txt"

# --- 3. PR#5 owner.lock/same_file regression trio -------------------------------
{
  echo "--- external lock deletion trio (docs/08 §5) ---"
  cargo test -p evoremote-controller --lib -- external_lock 2>&1
  echo "external_lock_trio_exit=$?"
} > "$OUT/external-lock-trio.txt" 2>&1
tail -15 "$OUT/external-lock-trio.txt"

# --- 4. i2probes standalone, single-threaded ------------------------------------
{
  echo "--- i2probes --test-threads=1 (5 adversarial probes) ---"
  cargo test -p evoremote-controller --test i2probes -- --test-threads=1 2>&1
  echo "i2probes_exit=$?"
} > "$OUT/i2probes.txt" 2>&1
tail -15 "$OUT/i2probes.txt"

# --- 5. parallel stability rounds (r2 finding: spawn-window reopen-after-drop) ---
: > "$OUT/parallel-rounds.txt"
for i in $(seq 1 10); do
  ROUND_TMP="$R6/tmp-round-$i"
  mkdir -p "$ROUND_TMP"; chmod 1777 "$ROUND_TMP"
  {
    echo "--- round $i: cargo test -p evoremote-controller --lib -- --test-threads=16 (fresh TMPDIR) ---"
    TMPDIR="$ROUND_TMP" cargo test -p evoremote-controller --lib -- --test-threads=16 2>&1
    echo "round_${i}_exit=$?"
  } >> "$OUT/parallel-rounds.txt" 2>&1
  rm -rf "$ROUND_TMP"
  tail -3 "$OUT/parallel-rounds.txt" | grep -E "round_.*_exit|test result" || true
done
grep -E "round_[0-9]+_exit" "$OUT/parallel-rounds.txt" > "$OUT/parallel-rounds-summary.txt" || true

# --- 6. fs-semantics + flock contention storm probe on native ext4 ---------------
python3 "$R6/fsprobe.py" "$R6/ext4probe" > "$OUT/fs-semantics-ext4.txt" 2>&1
echo "fsprobe_exit=$?" >> "$OUT/fs-semantics-ext4.txt"
grep -E "fstype|flock_xproc|case_insensitive|flock_storm_ok|flock_storm_spurious|flock_storm_legit|inode_reused|rename_overwrite|dir_fsync|flock_works|flock_is_per_inode" "$OUT/fs-semantics-ext4.txt" || true

# --- 7. no product code change check --------------------------------------------
{
  echo "librs_sha256_after=$(sha256sum crates/evoremote-controller/src/lib.rs | awk '{print $1}')"
  echo "protocol_librs_sha256_after=$(sha256sum crates/evoremote-protocol/src/lib.rs | awk '{print $1}')"
  git status --porcelain
} > "$OUT/no-product-change.txt" 2>&1
cat "$OUT/no-product-change.txt"

echo "PHASE_B_DONE"
