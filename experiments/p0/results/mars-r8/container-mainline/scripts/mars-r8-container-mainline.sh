#!/usr/bin/env bash
# EvoRemote P0 round 8 (line A) — Docker full-mode rerun (overlay / tmpfs / bind /
# mutation) on a MAINLINE Linux host: Mars, Ubuntu 22.04, kernel 6.8.0-149-generic.
# Closes docs/09 §7.1 pending item 1 ("真实 Linux 主机（mainline 内核）复跑 p0-container-verify.sh 全模式").
#
# The container-side inner script experiments/p0/container/p0-container-inner.sh is
# reused BYTE-IDENTICAL (no edits). Deltas of this wrapper vs the original
# experiments/p0/p0-container-verify.sh (all forced by host change, documented in the
# round-8 report):
#   * --platform linux/amd64 (original hardcoded linux/arm64 for Docker Desktop macOS)
#   * no host-cargo baseline section: the native ext4 full workspace run is archived
#     separately under results/mars-r8/native-ext4/ (host baseline == native run)
#   * OUT=results/mars-r8/container-mainline, W=/tmp/evoremote-p0-container-r8
#   * summary section unchanged (same grep fields)
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
REPO="$(pwd)"
OUT="$REPO/experiments/p0/results/mars-r8/container-mainline"
W="${P0_CONTAINER_WORK:-/tmp/evoremote-p0-container-r8}"
IMAGE="${P0_CONTAINER_IMAGE:-evoremote-rust:bookworm}"

rm -rf "$OUT" "$W"
mkdir -p "$OUT" "$W/out" "$W/hostbind"
chmod 777 "$W/hostbind"

{
  echo "date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "host_uname=$(uname -a)"
  echo "host_arch=$(uname -m)"
  echo "host_rustc=$(rustc --version)"
  echo "host_cargo=$(cargo --version)"
  echo "docker_client=$(docker --version)"
  echo "docker_server=$(docker info --format '{{.ServerVersion}}')"
  echo "docker_storage_driver=$(docker info --format '{{.Driver}}')"
  echo "repo_head=$(git -C "$REPO" rev-parse HEAD)"
  echo "repo_branch=$(git -C "$REPO" rev-parse --abbrev-ref HEAD)"
  echo "inner_script_sha256=$(sha256sum "$REPO/experiments/p0/container/p0-container-inner.sh" | awk '{print $1}')"
  echo "note=mainline Linux host (Ubuntu 22.04, 6.8 kernel); NOT linuxkit"
} > "$OUT/environment.txt" 2>&1

log_line() { echo "[$(date -u +%H:%M:%S)] $*"; }

log_line "building image $IMAGE"
if ! docker build --platform linux/amd64 -t "$IMAGE" "$REPO/experiments/p0/container" \
    > "$OUT/docker-build.txt" 2>&1; then
  log_line "docker build failed; see $OUT/docker-build.txt"
  exit 2
fi
{
  echo "image=$IMAGE"
  docker image inspect "$IMAGE" --format 'id={{.Id}} arch={{.Architecture}} os={{.Os}} created={{.Created}}'
  docker run --rm --platform linux/amd64 "$IMAGE" bash -c 'rustc --version; cargo --version; uname -a; cat /etc/os-release | grep -E "^(PRETTY_NAME|VERSION_ID)="'
} > "$OUT/image.txt" 2>&1

run_mode() {
  local mode="$1"; shift
  log_line "running mode=$mode"
  docker run --rm --platform linux/amd64 \
    -v "$REPO:/repo:ro" \
    -v "$OUT:/out" \
    -v "$W/hostbind:/hostbind:rw" \
    "$@" \
    "$IMAGE" bash /repo/experiments/p0/container/p0-container-inner.sh "$mode" \
    > "$OUT/$mode.docker-run.txt" 2>&1
  local rc=$?
  echo "docker_run_exit=$rc" >> "$OUT/$mode.docker-run.txt"
  log_line "mode=$mode exit=$rc"
}

MODES=("$@")
if [ ${#MODES[@]} -eq 0 ]; then
  MODES=(overlay tmpfs bind mutation)
fi
for mode in "${MODES[@]}"; do
  case "$mode" in
    tmpfs) run_mode tmpfs --tmpfs /mnt/tmpfs:rw,exec,size=2g ;;
    overlay|bind|mutation) run_mode "$mode" ;;
    *) echo "unknown mode: $mode" >&2; exit 2 ;;
  esac
done

log_line "collecting top-level summary"
{
  echo "=== container-mainline (Mars, mainline 6.8 kernel) run summary ==="
  echo "host = Mars Ubuntu 22.04 x86_64, kernel 6.8.0-149-generic (mainline), Docker storage $(docker info --format '{{.Driver}}')"
  for mode in "${MODES[@]}"; do
    [ "$mode" = mutation ] && continue
    echo "--- $mode ---"
    [ -f "$OUT/$mode/env.txt" ] && grep -E '^(mode=|rustc=|cargo=)' "$OUT/$mode/env.txt"
    [ -f "$OUT/$mode/env.txt" ] && grep -E 'fstype|overlay|tmpfs|ext4' "$OUT/$mode/env.txt" | head -4
    [ -f "$OUT/$mode/tmpdir.txt" ] && cat "$OUT/$mode/tmpdir.txt"
    [ -f "$OUT/$mode/fs-semantics.txt" ] && \
      grep -E '^(fstype=|case_insensitive=|flock_works=|flock_is_per_inode_new_path_locks=|flock_xproc_holder_created=|flock_xproc_precreated=|flock_storm_selfcheck=|flock_storm_workers=|flock_storm_iters=|flock_storm_holder_ok=|flock_storm_holder_fail=|flock_storm_legit_winner=|flock_storm_spurious=|flock_storm_probe_held=|flock_storm_join_timeout=|flock_storm_worker_fails=|flock_storm_worker_acq=|flock_storm_worker_err=|flock_storm_reacquire_fail=|flock_storm_other=|flock_storm_ok=)' "$OUT/$mode/fs-semantics.txt"
    [ -f "$OUT/$mode/cargo-test-workspace.txt" ] && \
      grep -E '^(test result:|cargo_test_workspace_exit=|cargo_test_workspace_elapsed_s=)' "$OUT/$mode/cargo-test-workspace.txt"
    [ -f "$OUT/$mode/i2probes.txt" ] && \
      grep -E '^(test result:|i2probes_exit=|i2probes_elapsed_s=)' "$OUT/$mode/i2probes.txt"
  done
  if [ -f "$OUT/mutation/summary.txt" ]; then
    echo "--- mutation ---"
    cat "$OUT/mutation/summary.txt"
    for f in baseline mutation-A-recheck-removed mutation-A-restored mutation-B-latch-removed mutation-B-restored; do
      echo "[$f]"
      grep -E '^(test result:|.*_exit=)' "$OUT/mutation/$f.txt" 2>/dev/null
    done
  fi
} > "$OUT/summary.txt" 2>&1

log_line "done; results in $OUT"
