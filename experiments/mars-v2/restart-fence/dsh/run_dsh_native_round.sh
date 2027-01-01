#!/usr/bin/env bash
# Mars-V2 dsh (deepseek-harness) native restart-fence probe: one round on
# the Mars host filesystem (native ext4, Linux 6.8, real flock).
#
# dsh has no separate controller daemon: the persistent authority is the
# session fence sidecar on disk plus POSIX flock on the session directory.
# The round exercises the process-level restart shapes for dsh sessions:
#   F1' session-holder process killed with SIGKILL and "restarted" (a fresh
#       process): write-open rejected by the persistent fence (the kernel
#       released the flock at process death, so the rejection comes from
#       disk, not from the lock), read allowed, log bytes unchanged.
#   F2' old session writer still alive with its write handle (the old
#       lease) when an external process writes the handed-off fence: the old
#       handle's append/flush are rejected (write ownership lost), and a
#       fresh process is equally rejected while the authority never went
#       down.
#   F3' container-level whole rebuild: see run_dsh_container_round.sh.
#
# Usage: run_dsh_native_round.sh <round-dir> [reversed]
# With the optional literal argument "reversed" the two independent session
# scenarios run in the opposite order (mixed-order round).
# Exit code: nonzero if any probe step fails or any rejection is missing.
set -uo pipefail

ROUND_DIR="${1:?round dir}"
ORDER="${2:-standard}"
mkdir -p "$ROUND_DIR"
ROUND_DIR="$(cd "$ROUND_DIR" && pwd)"

DSH_REPO="${DSH_REPO:-/home/oc/robot_workspace/Evo_umbraller/deepseek-harness}"
NODE_BIN="${NODE_BIN:-/home/c2j/.nvm/versions/node/v22.21.1/bin/node}"
PROBE="$DSH_REPO/experiments/session-transfer-phase1/container-restart-probe.mjs"
HERE="$(cd "$(dirname "$0")" && pwd)"
VERIFY="$HERE/dsh_verify_session.mjs"
VOLUME="$ROUND_DIR/volume"
export DSH_REPO
export DSH_PROBE_VOLUME="$VOLUME"

mkdir -p "$VOLUME"
printf 'order=%s\nrepo_head=%s\nnode=%s\nstarted_at=%s\nuname=%s\nfstype=%s\n' \
  "$ORDER" "$(git -C "$DSH_REPO" rev-parse HEAD)" "$("$NODE_BIN" --version)" \
  "$(date -Ins)" "$(uname -srm)" "$(findmnt -n -o FSTYPE /)" \
  > "$ROUND_DIR/round-summary.txt"

STATUS=0

run_probe_mode() {
  local name="$1"; shift
  local rc=0
  "$NODE_BIN" "$PROBE" "$name" "$@" > "$ROUND_DIR/$name.json" 2> "$ROUND_DIR/$name.stderr" || rc=$?
  printf '%s exit_code=%s at=%s\n' "$name" "$rc" "$(date -Ins)" >> "$ROUND_DIR/round-summary.txt"
  if [ "$rc" -ne 0 ]; then
    STATUS=1
    cat "$ROUND_DIR/$name.stderr" >&2
  fi
}

verify_session() {
  local name="$1" session="$2"
  local rc=0
  "$NODE_BIN" "$VERIFY" "$session" > "$ROUND_DIR/$name.json" 2> "$ROUND_DIR/$name.stderr" || rc=$?
  printf '%s exit_code=%s at=%s\n' "$name" "$rc" "$(date -Ins)" >> "$ROUND_DIR/round-summary.txt"
  if [ "$rc" -ne 0 ]; then
    STATUS=1
    cat "$ROUND_DIR/$name.stderr" >&2
  fi
}

holder_scenario() {
  # F1': a live session-holder process keeps the write handle + flock on
  # the `container-restart` session; an external process writes the
  # handed-off fence; the holder is then SIGKILLed and a fresh process must
  # still be rejected by the fence read from disk.
  run_probe_mode setup
  local holder_log="$ROUND_DIR/restart-holder.json"
  "$NODE_BIN" "$PROBE" restart-holder \
    > "$holder_log" 2> "$ROUND_DIR/restart-holder.stderr" &
  local pid=$!
  printf '%s' "$pid" > "$ROUND_DIR/holder.pid"
  local deadline=$((SECONDS + 30))
  until grep -q 'holder-ready' "$holder_log" 2>/dev/null; do
    if [ "$SECONDS" -ge "$deadline" ]; then
      echo "restart-holder did not become ready" >&2
      STATUS=1
      kill -9 "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
      return
    fi
    sleep 0.2
  done
  printf 'restart-holder spawn exit_code=0 at=%s holder_pid=%s\n' "$(date -Ins)" "$pid" \
    >> "$ROUND_DIR/round-summary.txt"
  run_probe_mode handoff
  printf 'holder_pid=%s kill_at=%s\n' "$pid" "$(date -Ins)" >> "$ROUND_DIR/round-summary.txt"
  kill -9 "$pid" 2> "$ROUND_DIR/kill.stderr"
  local kill_rc=$?
  local wait_rc=0
  wait "$pid" 2>/dev/null || wait_rc=$?
  printf 'kill -9 rc=%s wait exit_status=%s at=%s\n' "$kill_rc" "$wait_rc" "$(date -Ins)" \
    > "$ROUND_DIR/kill.txt"
  if [ "$kill_rc" -ne 0 ]; then
    STATUS=1
  fi
  run_probe_mode verify
}

old_handle_scenario() {
  # F2': the old session writer (old write lease) stays alive while an
  # external process writes the handed-off fence; the old handle's writes
  # are rejected. A fresh process is rejected equally without any restart.
  run_probe_mode old-handle
  verify_session old-handle-post-exit old-handle-live
}

run_probe_mode primitives

if [ "$ORDER" = "reversed" ]; then
  holder_scenario
  old_handle_scenario
else
  old_handle_scenario
  holder_scenario
fi

printf 'finished_at=%s\n' "$(date -Ins)" >> "$ROUND_DIR/round-summary.txt"
exit "$STATUS"
