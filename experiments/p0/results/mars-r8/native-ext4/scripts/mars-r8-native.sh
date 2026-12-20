#!/usr/bin/env bash
# EvoRemote P0 round 8 (line A) — Mars native Linux (mainline 6.8 kernel, ext4) rerun at
# origin/main 3f9fd3c (PR#1-#8 all merged):
#   * full workspace suite + PR#5 issue2-r1 adversarial probes (i2probes.rs, 5 probes)
#   * PR#6 bind-mode 3 deterministic failures + PR#5 external_lock trio on native ext4
#   * 10x parallel stability rounds (linuxkit spawn-window failure shape, docs/09 §4 发现 3)
#   * fs-semantics probe incl. flock contention storm (byte-identical to PR#6 r2 heredoc /
#     mars-r6 archived fsprobe.py, sha256 45208f4c…)
#   * storm-probe positive control: verdict-branch mutation must turn selfcheck FAILED
#     (docs/09 §4.2 pending item: mainline 阴性/阳性对照)
# Zero product code changes: i2probes.rs is copied in as a test file only; lib.rs sha256
# is recorded before/after; scratch and outputs stay inside the clone (.p0-r8/) until
# archived under experiments/p0/results/mars-r8/.
set -uo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
REPO="/home/oc/robot_workspace/Evo_umbraller/EvoRemote"
R8="$REPO/.p0-r8"
OUT="$REPO/experiments/p0/results/mars-r8/native-ext4"
mkdir -p "$OUT" "$R8/tmp" "$R8/ext4probe" "$R8/logs"
cd "$REPO" || exit 1

{
  echo "== environment (Mars native ext4, round 8 line A) =="
  date -u
  date
  uname -a
  cat /etc/os-release | head -2
  echo "kernel=$(uname -r)"
  echo "git_head=$(git rev-parse HEAD)"
  git log --oneline -1
  echo "cargo=$(cargo --version)"
  echo "rustc=$(rustc --version)"
  echo "git=$(git --version)"
  echo "python3=$(python3 --version)"
  echo "nproc=$(nproc)"
  echo "mem=$(free -h | awk '/Mem:/{print $2}')"
  echo "librs_sha256_before=$(sha256sum crates/evoremote-controller/src/lib.rs | awk '{print $1}')"
  echo "--- filesystem of scratch/probe dirs ---"
  findmnt -T "$R8/tmp" | tail -1
  findmnt -T "$R8/ext4probe" | tail -1
  stat -f -c 'stat_fstype_tmp=%T' "$R8/tmp"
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

export TMPDIR="$R8/tmp"
export CARGO_TARGET_DIR="$R8/target"
export CARGO_TERM_COLOR=never
chmod 1777 "$R8/tmp"

# --- 1. full workspace suite (includes the 5 i2probes as integration tests) ----
{
  START=$(date +%s)
  echo "--- cargo test --workspace (TMPDIR on ext4) ---"
  cargo test --workspace 2>&1
  echo "cargo_test_workspace_exit=$?"
  echo "cargo_test_workspace_elapsed_s=$(( $(date +%s) - START ))"
} > "$OUT/cargo-test-workspace.txt" 2>&1
tail -25 "$OUT/cargo-test-workspace.txt"

# --- 2. the 3 tests that failed deterministically on Docker Desktop bind mount --
{
  echo "--- 3 bind-mode failures, explicit rerun on native ext4 ---"
  cargo test -p evoremote-controller --lib -- \
    concurrent_second_instance_gets_conflict_and_confirmed_writes_survive \
    lock_is_released_when_the_holder_is_killed \
    probe13_concurrent_acquire_never_yields_two_live_owners 2>&1
  echo "three_bind_failures_exit=$?"
} > "$OUT/three-bind-failures.txt" 2>&1
tail -8 "$OUT/three-bind-failures.txt"

# --- 3. PR#5 owner.lock/same_file regression trio (docs/08 §5) ------------------
{
  echo "--- external_lock filter (2 tests) ---"
  cargo test -p evoremote-controller --lib -- external_lock 2>&1
  echo "external_lock_filter_exit=$?"
  echo "--- third test by explicit name (docs/10 §3.2 note) ---"
  cargo test -p evoremote-controller --lib -- a_lost_lock_stays_lost_even_when_the_original_inode_returns 2>&1
  echo "third_test_exit=$?"
} > "$OUT/external-lock-trio.txt" 2>&1
tail -10 "$OUT/external-lock-trio.txt"

# --- 4. i2probes alone, single-threaded (same isolation as container rounds) ----
{
  START=$(date +%s)
  echo "--- cargo test -p evoremote-controller --test i2probes -- --test-threads=1 ---"
  cargo test -p evoremote-controller --test i2probes -- --test-threads=1 2>&1
  echo "i2probes_exit=$?"
  echo "i2probes_elapsed_s=$(( $(date +%s) - START ))"
} > "$OUT/i2probes.txt" 2>&1
tail -12 "$OUT/i2probes.txt"

# --- 5. parallel stability: 10 rounds x --test-threads=16, fresh TMPDIR --------
rm -rf "$R8/tmp"/* 2>/dev/null
for i in 1 2 3 4 5 6 7 8 9 10; do
  rm -rf "$R8/tmp/par-$i"; mkdir -p "$R8/tmp/par-$i"; chmod 1777 "$R8/tmp/par-$i"
  {
    echo "--- parallel round $i: cargo test -p evoremote-controller --lib -- --test-threads=16 ---"
    TMPDIR="$R8/tmp/par-$i" cargo test -p evoremote-controller --lib -- --test-threads=16 2>&1
    echo "round_${i}_exit=$?"
  } > "$OUT/parallel-rounds-$(printf '%02d' "$i").txt" 2>&1
  tail -3 "$OUT/parallel-rounds-$(printf '%02d' "$i").txt"
done
{
  echo "round exit codes:"
  for i in 1 2 3 4 5 6 7 8 9 10; do
    grep -E '^round_[0-9]+_exit=' "$OUT/parallel-rounds-$(printf '%02d' "$i").txt"
  done
  echo "test result lines:"
  grep -h '^test result:' "$OUT"/parallel-rounds-*.txt
} > "$OUT/parallel-rounds-summary.txt" 2>&1

# --- 6. fs-semantics probe (with contention storm) on native ext4 ---------------
cp experiments/p0/results/mars-r6/native-locks/scripts/fsprobe.py "$R8/fsprobe.py"
{
  echo "fsprobe_sha256=$(sha256sum "$R8/fsprobe.py" | awk '{print $1}')"
  echo "expected=45208f4cc6f726df96f68b3c62ff365a21b94be1e12ced6af6317cac4ce35127 (byte-identical to PR#6 heredoc / mars-r6 archive)"
} > "$OUT/fsprobe-staging.txt" 2>&1
cat "$OUT/fsprobe-staging.txt"
rm -rf "$R8/ext4probe"; mkdir -p "$R8/ext4probe"
python3 "$R8/fsprobe.py" "$R8/ext4probe" > "$OUT/fs-semantics-ext4.txt" 2>&1
cat "$OUT/fs-semantics-ext4.txt"

# --- 7. storm-probe positive control (verdict-branch mutation, scratch copy) ----
python3 - "$R8/fsprobe.py" "$R8/fsprobe-mutated.py" <<'PY'
import sys
src = open(sys.argv[1], encoding="utf-8").read()
# Simulate the naive probe that ignores legitimate winners (docs/09 §6.4-4):
# neutralize the two legit-winner returns inside storm_verdict only.
a = '    if acq_now != snap:\n        return "legit_immediate"'
b = '    if False:\n        return "legit_immediate"'
c = '    if acq_after != snap:\n        return "legit_join"'
d = '    if False:\n        return "legit_join"'
assert src.count(a) == 1 and src.count(c) == 1, (src.count(a), src.count(c))
open(sys.argv[2], "w", encoding="utf-8").write(src.replace(a, b).replace(c, d))
PY
{
  echo "--- positive control: storm_verdict legit-winner branches disabled (scratch copy only) ---"
  echo "mutated_fsprobe_sha256=$(sha256sum "$R8/fsprobe-mutated.py" | awk '{print $1}')"
  echo "expected outcome: flock_storm_selfcheck=FAILED and flock_storm_ok=no (probe turns red)"
  rm -rf "$R8/ext4probe-mut"; mkdir -p "$R8/ext4probe-mut"
  python3 "$R8/fsprobe-mutated.py" "$R8/ext4probe-mut" 2>&1
  echo "mutated_probe_exit=$?"
} > "$OUT/storm-probe-positive-control.txt" 2>&1
grep -E '^(flock_storm_selfcheck=|flock_storm_ok=|flock_storm_spurious=|mutated_fsprobe_sha256=|expected|mutated_probe_exit=)' "$OUT/storm-probe-positive-control.txt"

# --- 8. zero product change check ----------------------------------------------
{
  echo "librs_sha256_after=$(sha256sum crates/evoremote-controller/src/lib.rs | awk '{print $1}')"
  echo "librs_sha256_before=$(grep librs_sha256_before "$OUT/environment.txt" | awk -F= '{print $2}')"
  echo "--- git status --porcelain (expected: only untracked .p0-r8/ and tests/i2probes.rs) ---"
  git status --porcelain
} > "$OUT/zero-change-check.txt" 2>&1
cat "$OUT/zero-change-check.txt"
echo "NATIVE RUN DONE; outputs in $OUT"
