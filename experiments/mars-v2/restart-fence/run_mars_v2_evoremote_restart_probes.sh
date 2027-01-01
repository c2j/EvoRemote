#!/usr/bin/env bash
# Mars-V2 persistent-fence restart probe driver (EvoRemote).
#
# Round matrix (task: each restart form >= 3 rounds, including one mixed
# order; every replay must be rejected and audited):
#
#   round-1-native         form 1 (controller SIGKILL + restart) -> form 2
#                          (runner process restart)              [standard]
#   round-2-native         form 1 -> form 2                       [standard]
#   round-3-mixed-native   form 2 first (runner restart while the original
#                          controller stays alive), then form 1    [mixed]
#   container-round-{1,2,3} form 3 (docker kill -s KILL of the whole server
#                          node container + rebuild on the same persisted
#                          volume), each round internally mixed: container
#                          rebuild -> replay -> runner process restart ->
#                          replay again
#
# Evidence per round lands under results/<round>/ (command, timestamps,
# exit code, replay reports with response codes, full audit trail, task
# view, authority hash). Exit codes are recorded, never masked; the driver
# fails if any round fails.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
RESULTS="$HERE/results"
REPO="$(cd "$HERE/../../.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/opencode/mars-v2/target}"

mkdir -p "$RESULTS"

{
  echo "== mars-v2 evoremote restart-fence environment =="
  date -Ins
  uname -a
  grep -E '^(NAME|VERSION)=' /etc/os-release 2>/dev/null || true
  df -h / | tail -1
  "docker" --version
  docker image inspect evoremote-rust:bookworm --format 'image={{.Id}} arch={{.Architecture}} created={{.Created}}'
  rustc --version
  cargo --version
  git -C "$REPO" rev-parse HEAD
  git -C "$REPO" log --oneline -1
  echo "kernel_ext4: $(findmnt -n -o FSTYPE /)"
} > "$RESULTS/environment.txt" 2>&1

STATUS=0

run_round() {
  local dir="$1" test_name="$2" label="$3"
  if bash "$HERE/run_native_restart_round.sh" "$RESULTS/$dir" "$test_name" "$label" \
    > "$RESULTS/$dir-driver.log" 2>&1; then
    echo "PASS $dir" | tee -a "$RESULTS/summary.txt"
  else
    echo "FAIL $dir (exit $?)" | tee -a "$RESULTS/summary.txt"
    STATUS=1
  fi
}

run_round "round-1-native" m1_restart_probe_controller_kill9_and_runner_process_restart "form1_then_form2_standard"
run_round "round-2-native" m1_restart_probe_controller_kill9_and_runner_process_restart "form1_then_form2_standard"
run_round "round-3-mixed-native" m1_restart_probe_mixed_order_form2_then_form1 "form2_then_form1_mixed"

for i in 1 2 3; do
  if bash "$HERE/run_container_restart_probe_v2.sh" "$RESULTS/container-round-$i" \
    > "$RESULTS/container-round-$i-driver.log" 2>&1; then
    echo "PASS container-round-$i" | tee -a "$RESULTS/summary.txt"
  else
    echo "FAIL container-round-$i (exit $?)" | tee -a "$RESULTS/summary.txt"
    STATUS=1
  fi
done

{
  echo "== mars-v2 evoremote restart-fence summary =="
  date -Ins
  cat "$RESULTS/summary.txt"
} > "$RESULTS/final-summary.txt"

exit "$STATUS"
