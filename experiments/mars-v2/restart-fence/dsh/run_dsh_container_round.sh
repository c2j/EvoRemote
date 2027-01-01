#!/usr/bin/env bash
# Mars-V2 dsh (deepseek-harness) container restart-fence probe: one round.
#
# Runs the shipped probe `experiments/session-transfer-phase1/container-restart-probe.mjs`
# on Mars (x86_64, kernel 6.8) inside node:22-bookworm-slim containers with a
# per-round named ext4 volume, mirroring the acceptance container sequence:
# setup -> primitives -> old-handle -> restart-holder (detached named
# container) -> handoff -> kill/restart -> rebuilt container verify.
#
#   F2' old-handle: old live write handle fenced externally (append/flush
#       rejected) inside a container.
#   F1' whole-container kill: `docker kill -s KILL` on the session-holder
#       container (all in-container memory gone, exit 137), then ...
#   F3' container rebuild: a NEW container on the same named volume must see
#       the persisted fence and reject write-opens while reads stay allowed.
#
# Usage: run_dsh_container_round.sh <round-dir> <round-number> [kill|restart]
# The optional third argument selects the kill shape: "kill" (docker kill -s
# KILL then rm then rebuild) or "restart" (docker restart -t 0 = force kill +
# same-container restart emitting the restart-phase evidence, then rm then
# rebuild — the mixed-order variant).
set -uo pipefail

ROUND_DIR="${1:?round dir}"
ROUND_NO="${2:?round number}"
KILL_SHAPE="${3:-kill}"
mkdir -p "$ROUND_DIR"
ROUND_DIR="$(cd "$ROUND_DIR" && pwd)"

DSH_REPO="${DSH_REPO:-/home/oc/robot_workspace/Evo_umbraller/deepseek-harness}"
IMAGE="node:22-bookworm-slim"
CONTAINER="dsh-mars-v2-restart"
CONTAINER2="dsh-mars-v2-recreated"
VOL="dsh-mars-v2-probe-vol-$ROUND_NO"
PROBE_PATH="/repo/experiments/session-transfer-phase1/container-restart-probe.mjs"
HERE="$(cd "$(dirname "$0")" && pwd)"
VERIFY_HOST="$HERE/dsh_verify_session.mjs"

STATUS=0

docker rm -f "$CONTAINER" "$CONTAINER2" >/dev/null 2>&1 || true
docker volume rm -f "$VOL" >/dev/null 2>&1 || true
docker volume create "$VOL" >/dev/null

printf 'round=%s kill_shape=%s\nrepo_head=%s\nimage=%s\nvolume=%s\nstarted_at=%s\nuname=%s\n' \
  "$ROUND_NO" "$KILL_SHAPE" "$(git -C "$DSH_REPO" rev-parse HEAD)" \
  "$IMAGE" "$VOL" "$(date -Ins)" "$(uname -srm)" > "$ROUND_DIR/round-summary.txt"

probe() {
  local name="$1"; shift
  local rc=0
  docker run --rm \
    -v "$DSH_REPO:/repo:ro" \
    -v "$VOL:/probe/volume" \
    -e DSH_PROBE_VOLUME=/probe/volume \
    "$IMAGE" node "$PROBE_PATH" "$name" "$@" \
    > "$ROUND_DIR/$name.json" 2> "$ROUND_DIR/$name.stderr" || rc=$?
  printf '%s exit_code=%s at=%s\n' "$name" "$rc" "$(date -Ins)" >> "$ROUND_DIR/round-summary.txt"
  if [ "$rc" -ne 0 ]; then STATUS=1; cat "$ROUND_DIR/$name.stderr" >&2; fi
}

probe setup
probe primitives
probe old-handle

# Session-holder container: keeps the write handle + flock on the
# `container-restart` session inside a named container.
docker inspect -f '{{.Id}}' "$CONTAINER" >/dev/null 2>&1 && docker rm -f "$CONTAINER" >/dev/null
docker run -d --name "$CONTAINER" \
  --hostname dsh-mars-v2-holder \
  -v "$DSH_REPO:/repo:ro" \
  -v "$VOL:/probe/volume" \
  -e DSH_PROBE_VOLUME=/probe/volume \
  "$IMAGE" node "$PROBE_PATH" restart-holder >/dev/null
HOLDER_ID="$(docker inspect -f '{{.Id}}' "$CONTAINER")"
HOLDER_PID="$(docker inspect -f '{{.State.Pid}}' "$CONTAINER")"
printf 'holder_container=%s holder_short_id=%s holder_pid=%s at=%s\n' \
  "$HOLDER_ID" "${HOLDER_ID:0:12}" "$HOLDER_PID" "$(date -Ins)" >> "$ROUND_DIR/round-summary.txt"

deadline=$((SECONDS + 60))
until docker logs "$CONTAINER" 2>/dev/null | grep -q 'holder-ready'; do
  running="$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null || echo false)"
  if [ "$running" != "true" ]; then
    echo "restart-holder container exited before ready" >&2
    docker logs "$CONTAINER" > "$ROUND_DIR/restart-holder.json" 2>&1 || true
    STATUS=1
    break
  fi
  if [ "$SECONDS" -ge "$deadline" ]; then
    echo "timed out waiting for holder-ready" >&2
    STATUS=1
    break
  fi
  sleep 0.3
done
docker logs "$CONTAINER" > "$ROUND_DIR/restart-holder.json" 2>&1 || true
printf 'holder_ready_at=%s\n' "$(date -Ins)" >> "$ROUND_DIR/round-summary.txt"

probe handoff

if [ "$KILL_SHAPE" = "restart" ]; then
  # Mixed shape: force-kill (grace 0) and restart the SAME container; the
  # restarted process re-runs restart-holder, sees the persisted fence and
  # emits the restart-phase rejection evidence, then exits.
  docker restart -t 0 "$CONTAINER" >/dev/null
  restart_rc=0
  docker wait "$CONTAINER" >/dev/null 2>&1 || restart_rc=$?
  docker logs "$CONTAINER" > "$ROUND_DIR/restart-phase-logs.txt" 2>&1 || true
  docker inspect -f '{{.Id}} restarted={{.State.Restarting}} exit_code={{.State.ExitCode}} finished_at={{.State.FinishedAt}}' \
    "$CONTAINER" > "$ROUND_DIR/restart-phase-inspect.txt" 2>&1 || true
  printf 'docker_restart_t0 wait_rc=%s at=%s\n' "$restart_rc" "$(date -Ins)" >> "$ROUND_DIR/round-summary.txt"
  tail -n 1 "$ROUND_DIR/restart-phase-logs.txt" > "$ROUND_DIR/restart-phase.json" 2>/dev/null || true
fi

# Whole-container kill (task form 3: docker kill -9 equivalent).
docker kill -s KILL "$CONTAINER" >/dev/null 2>&1 || true
kill_rc=0
docker wait "$CONTAINER" >/dev/null 2>&1 || kill_rc=$?
docker inspect -f 'container_id={{.Id}} exit_code={{.State.ExitCode}} oom={{.State.OOMKilled}} error={{.State.Error}} finished_at={{.State.FinishedAt}}' \
  "$CONTAINER" > "$ROUND_DIR/killed-inspect.txt" 2>&1 || true
printf 'docker_kill_sigkill wait_rc=%s at=%s\n' "$kill_rc" "$(date -Ins)" >> "$ROUND_DIR/round-summary.txt"
docker rm -f "$CONTAINER" >/dev/null 2>&1 || true

# Rebuilt container (new container id/hostname) on the same named volume.
docker run \
  --name "$CONTAINER2" \
  --hostname dsh-mars-v2-recreated \
  -v "$DSH_REPO:/repo:ro" \
  -v "$VOL:/probe/volume" \
  -e DSH_PROBE_VOLUME=/probe/volume \
  "$IMAGE" node "$PROBE_PATH" verify \
  > "$ROUND_DIR/verify.json" 2> "$ROUND_DIR/verify.stderr"
verify_rc=$?
printf 'verify exit_code=%s at=%s\n' "$verify_rc" "$(date -Ins)" >> "$ROUND_DIR/round-summary.txt"
if [ "$verify_rc" -ne 0 ]; then STATUS=1; cat "$ROUND_DIR/verify.stderr" >&2; fi
docker inspect -f 'container_id={{.Id}} exit_code={{.State.ExitCode}} finished_at={{.State.FinishedAt}}' "$CONTAINER2" \
  > "$ROUND_DIR/recreated-inspect.txt" 2>&1 || true
docker rm -f "$CONTAINER2" >/dev/null 2>&1 || true

# Fresh-process rejection of the second (old-handle-live) session inside the
# rebuilt environment: same volume, brand-new container.
docker run \
  --name "$CONTAINER2" \
  --hostname dsh-mars-v2-recreated-2 \
  -v "$DSH_REPO:/repo:ro" \
  -v "$VOL:/probe/volume" \
  -v "$HERE:/probe-scripts:ro" \
  -e DSH_REPO=/repo \
  -e DSH_PROBE_VOLUME=/probe/volume \
  "$IMAGE" node /probe-scripts/dsh_verify_session.mjs old-handle-live \
  > "$ROUND_DIR/old-handle-recreated.json" 2> "$ROUND_DIR/old-handle-recreated.stderr"
old_handle_rc=$?
printf 'old-handle-recreated exit_code=%s at=%s\n' "$old_handle_rc" "$(date -Ins)" >> "$ROUND_DIR/round-summary.txt"
if [ "$old_handle_rc" -ne 0 ]; then STATUS=1; cat "$ROUND_DIR/old-handle-recreated.stderr" >&2; fi
docker inspect -f 'container_id={{.Id}} exit_code={{.State.ExitCode}} finished_at={{.State.FinishedAt}}' "$CONTAINER2" \
  > "$ROUND_DIR/recreated-2-inspect.txt" 2>&1 || true
docker rm -f "$CONTAINER2" >/dev/null 2>&1 || true

# Raw volume evidence (fence sidecars + session logs): the volume files are
# root-owned 0600 inside the docker volume, so the extraction container runs
# as root and chowns the copied files back to the host uid.
docker run --rm --user 0 \
  -v "$VOL:/probe/volume" -v "$ROUND_DIR:/out" \
  "$IMAGE" bash -c 'cd /probe/volume && find . -type f | sort > /out/volume-files.txt; find . \( -name session.fence.json -o -name session.jsonl \) | while read -r f; do cp --parents "$f" /out/ 2>/dev/null || true; done; chown -R '"$(id -u):$(id -g)"' /out 2>/dev/null || true' \
  >/dev/null 2>&1 || true

docker rm -f "$CONTAINER2" >/dev/null 2>&1 || true
docker volume rm -f "$VOL" >/dev/null 2>&1 || true

printf 'finished_at=%s\n' "$(date -Ins)" >> "$ROUND_DIR/round-summary.txt"
exit "$STATUS"
