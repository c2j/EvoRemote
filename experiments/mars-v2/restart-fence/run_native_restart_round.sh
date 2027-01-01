#!/usr/bin/env bash
# Mars-V2 persistent-fence restart probe: one native (host-process) round.
#
# Runs one `m1_restart_probe` integration test in this checkout with
# EV_M1_PROBE_EVIDENCE_DIR set, so every replay phase also dumps raw
# rejection evidence (replay reports with response codes, the full audit
# trail, task view, task events, authority hash) next to the cargo test log.
#
# Usage: run_native_restart_round.sh <results-dir> <test-name> <round-label>
# Exit code: the cargo test exit code (recorded, never masked).
set -uo pipefail

RESULTS_DIR="${1:?results dir}"
TEST_NAME="${2:?test name}"
LABEL="${3:?round label}"

REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/opencode/mars-v2/target}"

mkdir -p "$RESULTS_DIR"

{
  printf 'label=%s\n' "$LABEL"
  printf 'test=%s\n' "$TEST_NAME"
  printf 'repo_head=%s\n' "$(git -C "$REPO" rev-parse HEAD)"
  printf 'started_at=%s\n' "$(date -Ins)"
  printf 'uname=%s\n' "$(uname -srm)"
  printf 'rustc=%s\n' "$(rustc --version)"
  printf 'command=cargo test --locked -p evoremote-runner --test m1_restart_probe -- %s --exact --nocapture\n' "$TEST_NAME"
} > "$RESULTS_DIR/round-summary.txt"

EV_M1_PROBE_EVIDENCE_DIR="$RESULTS_DIR" \
  cargo test --locked -p evoremote-runner --test m1_restart_probe -- \
  "$TEST_NAME" --exact --nocapture \
  > "$RESULTS_DIR/cargo-test.log" 2>&1
RC=$?

printf 'exit_code=%s\n' "$RC" >> "$RESULTS_DIR/round-summary.txt"
printf 'finished_at=%s\n' "$(date -Ins)" >> "$RESULTS_DIR/round-summary.txt"
{
  grep -E '^test [a-z0-9_]+ \.\.\.' "$RESULTS_DIR/cargo-test.log" || true
  grep -E '^test result:' "$RESULTS_DIR/cargo-test.log" || true
  grep -E '^M1_RESTART_PROBE_EVIDENCE' "$RESULTS_DIR/cargo-test.log" || true
} >> "$RESULTS_DIR/round-summary.txt"

exit "$RC"
