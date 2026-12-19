#!/usr/bin/env bash
# P0 round 5: cross-host / cross-FS verification of the controller hardening
# (PR#5 same_file recheck + needs-review latch) on Linux.
#
# Modes:
#   overlay  - container rootfs overlayfs (default Docker layer)
#   tmpfs    - source, target dir and test data on tmpfs
#   bind     - source, target dir and test data on a host bind mount (macOS APFS via Docker Desktop)
#   mutation - in-container mutation verification (recheck removed / latch removed)
#
# The host workspace is mounted read-only at /repo; every container copies it
# to scratch before adding tests/i2probes.rs.
set -uo pipefail
cd "$(dirname "$0")/../.."
REPO="$(pwd)"
OUT="${P0_CONTAINER_OUT:-$REPO/experiments/p0/results/container-r5}"
W="${P0_CONTAINER_WORK:-/tmp/evoremote-p0-container-r5}"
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
  echo "repo_head=$(git -C "$REPO" rev-parse HEAD)"
  echo "repo_branch=$(git -C "$REPO" rev-parse --abbrev-ref HEAD)"
  echo "docker_desktop_fs=$(docker info --format '{{.Driver}}')"
} >"$OUT/environment.txt" 2>&1

log_line() { echo "[$(date -u +%H:%M:%S)] $*"; }

if command -v cargo >/dev/null 2>&1; then
  log_line "running host cargo test --workspace baseline"
  {
    echo "--- host cargo test --workspace ---"
    cargo test --workspace 2>&1
    echo "host_cargo_test_workspace_exit=$?"
  } >"$OUT/host-cargo-test-workspace.txt" 2>&1
fi

log_line "building image $IMAGE"
if ! docker build --platform linux/arm64 -t "$IMAGE" "$REPO/experiments/p0/container" \
    >"$OUT/docker-build.txt" 2>&1; then
  log_line "docker build failed; see $OUT/docker-build.txt"
  exit 2
fi
{
  echo "image=$IMAGE"
  docker image inspect "$IMAGE" --format 'id={{.Id}} arch={{.Architecture}} os={{.Os}} created={{.Created}}'
  docker run --rm --platform linux/arm64 "$IMAGE" bash -c 'rustc --version; cargo --version; cat /etc/os-release | grep -E "^(PRETTY_NAME|VERSION_ID)="'
} >"$OUT/image.txt" 2>&1

run_mode() {
  local mode="$1"; shift
  log_line "running mode=$mode"
  docker run --rm --platform linux/arm64 \
    -v "$REPO:/repo:ro" \
    -v "$OUT:/out" \
    -v "$W/hostbind:/hostbind:rw" \
    "$@" \
    "$IMAGE" bash /repo/experiments/p0/container/p0-container-inner.sh "$mode" \
    >"$OUT/$mode.docker-run.txt" 2>&1
  local rc=$?
  echo "docker_run_exit=$rc" >>"$OUT/$mode.docker-run.txt"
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
  echo "=== container-r5 run summary ==="
  if [ -f "$OUT/host-cargo-test-workspace.txt" ]; then
    echo "--- host (macOS APFS) ---"
    grep -E '^(test result:|host_cargo_test_workspace_exit=)' "$OUT/host-cargo-test-workspace.txt"
  fi
  for mode in "${MODES[@]}"; do
    [ "$mode" = mutation ] && continue
    echo "--- $mode ---"
    [ -f "$OUT/$mode/env.txt" ] && grep -E '^(mode=|rustc=|cargo=)' "$OUT/$mode/env.txt"
    [ -f "$OUT/$mode/tmpdir.txt" ] && cat "$OUT/$mode/tmpdir.txt"
    [ -f "$OUT/$mode/fs-semantics.txt" ] && \
      grep -E '^(fstype=|flock_works=|flock_is_per_inode_new_path_locks=|flock_xproc_holder_created=|flock_xproc_precreated=|flock_storm_selfcheck=|flock_storm_workers=|flock_storm_iters=|flock_storm_holder_ok=|flock_storm_holder_fail=|flock_storm_legit_winner=|flock_storm_spurious=|flock_storm_probe_held=|flock_storm_join_timeout=|flock_storm_worker_fails=|flock_storm_worker_acq=|flock_storm_worker_err=|flock_storm_reacquire_fail=|flock_storm_other=|flock_storm_ok=)' "$OUT/$mode/fs-semantics.txt"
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
} >"$OUT/summary.txt" 2>&1

log_line "done; results in $OUT"
