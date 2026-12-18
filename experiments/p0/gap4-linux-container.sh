#!/usr/bin/env bash
# Gap 4 — target import and continued work in a pinned Linux image.
#
# Host side: builds a non-empty source session (no model call), pins the base image by
# digest and the Linux agent binary by npm integrity hash, then runs the import inside
# the container twice: once with --network none, once with the default bridge.
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh

OUT="$RESULTS_DIR/gap4"
W="$P0_ROOT/gap4"
rm -rf "$OUT" "$W"
mkdir -p "$OUT" "$W"

IMAGE_REPO="${P0_IMAGE_REPO:-debian:bookworm-slim}"
IMAGE_DIGEST="${P0_IMAGE_DIGEST:-}"
NPM_PKG="${P0_NPM_PKG:-@opencode/cli-linux-arm64}"
NPM_VERSION="${P0_NPM_VERSION:-2.5.1}"
EXPECTED_INTEGRITY="${P0_NPM_INTEGRITY:-sha512-2CZ0V0Fd5be4B1K+eh9B8UISg+LxifXlwsiOMGCCgZswYeqVrPLu7XbXA0+WYk/sAAC6sydUer8YJxoEJJwMpA==}"

# ---------------------------------------------------------------- docker preflight
{
  echo "docker client: $(docker --version 2>&1)"
  if docker info --format '{{.ServerVersion}}' >/dev/null 2>&1; then
    echo "daemon: reachable (server $(docker info --format '{{.ServerVersion}}'))"
  else
    echo "daemon: NOT reachable"
    docker info 2>&1 | tail -3
  fi
} >"$OUT/docker-preflight.txt" 2>&1

if ! docker info --format '{{.ServerVersion}}' >/dev/null 2>&1; then
  cat >"$OUT/BLOCKED.md" <<EOF
# gap 4 blocked: no container daemon

Docker CLI is present but the daemon was not reachable when this script ran.

To reproduce on a host with a daemon:

    docker pull $IMAGE_REPO
    docker image inspect $IMAGE_REPO --format '{{json .RepoDigests}}'
    # pin the digest printed above, then:
    P0_IMAGE_DIGEST=sha256:<digest> bash experiments/p0/gap4-linux-container.sh

Required mounts: /artifacts (read-only: npm tarball + exported session),
/state (agent HOME), /workspace (target workspace), /out (results).
The container needs no network for phase 1; phase 2 needs the default bridge so the
agent can fetch its native PTY helper.
EOF
  log "gap4: BLOCKED, no docker daemon"
  exit 2
fi

# ---------------------------------------------------------------- source session
SRC_WS="$W/src-a"
TGT_WS="$W/container-workspace"
mkdir -p "$SRC_WS" "$TGT_WS"
printf 'alpha-content\n' >"$SRC_WS/a.txt"
cp "$SRC_WS/a.txt" "$TGT_WS/a.txt"

read -r NAME PORT < <(oc_serve gap4src "$SRC_WS" 45751) || exit 1
SID="$(oc_new_session gap4src "$PORT" 'gap4-source')"
log "gap4: source session $SID in $SRC_WS"
oc_shell gap4src "$PORT" "$SID" 'pwd' 30 >/dev/null
oc_shell gap4src "$PORT" "$SID" "cat $SRC_WS/a.txt" 30 >/dev/null
oc_export gap4src "$PORT" "$SID" "$W/export-source.json" false
cp "$W/export-source.json" "$OUT/export-source.json"
api gap4src "$PORT" GET /api/shell >"$OUT/source-shell-registry.json"
oc_stop gap4src

# ---------------------------------------------------------------- pinned artifacts
ART="$W/artifacts"
mkdir -p "$ART"
cp "$W/export-source.json" "$ART/export-source.json"
# the HTTP export body is wrapped in {"data": ...}; the import endpoint expects the bare
# payload, so both shapes are mounted and both are tried inside the container
jq '.data' "$W/export-source.json" >"$ART/export-source-unwrapped.json"
cp "$ART/export-source-unwrapped.json" "$OUT/export-source-unwrapped.json"
cp ./gap4-container-inner.sh "$ART/gap4-container-inner.sh"

if [ -n "$IMAGE_DIGEST" ]; then
  PINNED_IMAGE="$IMAGE_REPO@$IMAGE_DIGEST"
else
  docker pull "$IMAGE_REPO" >"$OUT/docker-pull.txt" 2>&1
  RESOLVED="$(docker image inspect "$IMAGE_REPO" --format '{{index .RepoDigests 0}}')"
  PINNED_IMAGE="$RESOLVED"
fi
log "gap4: pinned image $PINNED_IMAGE"
{
  echo "requested repo : $IMAGE_REPO"
  echo "pinned image   : $PINNED_IMAGE"
  docker image inspect "${PINNED_IMAGE%%@*}" --format 'arch={{.Architecture}} os={{.Os}} id={{.Id}}' 2>&1
} >"$OUT/image-pin.txt"

# the tarball is cached outside $W so re-running the script does not re-download 131 MB
P0_CACHE="${P0_CACHE:-/tmp/evoremote-p0-cache}"
mkdir -p "$P0_CACHE"
TARBALL_CACHE="$P0_CACHE/cli-linux-arm64-$NPM_VERSION.tgz"
TARBALL="$ART/cli-linux-arm64-$NPM_VERSION.tgz"
if [ ! -s "$TARBALL_CACHE" ]; then
  curl -sS -o "$TARBALL_CACHE" -w 'http=%{http_code} size=%{size_download}\n' --max-time 900 \
    "https://registry.npmjs.org/$NPM_PKG/-/cli-linux-arm64-$NPM_VERSION.tgz" \
    >"$OUT/tarball-download.txt" 2>&1
fi
cp "$TARBALL_CACHE" "$TARBALL"
python3 -I - "$TARBALL" "$EXPECTED_INTEGRITY" >"$OUT/tarball-integrity.txt" <<'PY'
import base64, hashlib, sys
path, expected = sys.argv[1], sys.argv[2]
data = open(path, "rb").read()
actual = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()
print(f"file      : {path}")
print(f"bytes     : {len(data)}")
print(f"expected  : {expected}")
print(f"actual    : {actual}")
print(f"match     : {expected == actual}")
sys.exit(0 if expected == actual else 1)
PY
INTEGRITY_RC=$?
if [ "$INTEGRITY_RC" -ne 0 ]; then
  log "gap4: tarball integrity mismatch, refusing to run the container"
  exit 3
fi

# ---------------------------------------------------------------- container runs
STATE1="$W/state-phase1"
STATE2="$W/state-phase2"
OUT1="$OUT/phase1"
OUT2="$OUT/phase2"
mkdir -p "$STATE1" "$STATE2" "$OUT1" "$OUT2"
chmod 777 "$STATE1" "$STATE2" "$OUT1" "$OUT2" "$TGT_WS"

run_phase() {
  local phase="$1" state="$2" outdir="$3" network_flag="$4"
  log "gap4: container phase $phase (network: $network_flag)"
  docker run --rm --platform linux/arm64 \
    $network_flag \
    -v "$ART:/artifacts:ro" \
    -v "$state:/state" \
    -v "$TGT_WS:/workspace" \
    -v "$outdir:/out" \
    -e P0_SOURCE_SESSION_ID="$SID" \
    -e P0_SOURCE_DIR="$SRC_WS" \
    "$PINNED_IMAGE" bash /artifacts/gap4-container-inner.sh "$phase" \
    >"$outdir/docker-run.txt" 2>&1
  echo "docker-run-exit=$?" >>"$outdir/docker-run.txt"
}

# prove what the two network modes actually allow, so the pty-helper observation in
# phase 1 can be read correctly
{
  echo "--- --network none ---"
  docker run --rm --platform linux/arm64 --network none "$PINNED_IMAGE" bash -c \
    'getent hosts registry.npmjs.org; echo "dns-exit=$?"; (exec 3<>/dev/tcp/1.1.1.1/443) 2>/dev/null; echo "tcp-exit=$?"'
  echo "--- default bridge ---"
  docker run --rm --platform linux/arm64 "$PINNED_IMAGE" bash -c \
    'getent hosts registry.npmjs.org; echo "dns-exit=$?"; (exec 3<>/dev/tcp/1.1.1.1/443) 2>/dev/null; echo "tcp-exit=$?"'
} >"$OUT/network-modes.txt" 2>&1

run_phase 1 "$STATE1" "$OUT1" "--network none"
run_phase 2 "$STATE2" "$OUT2" ""

# phase 2 reuses the phase-1 state directory contents? No: each phase gets a clean HOME,
# so phase 2 shows what a network-enabled target can do that phase 1 could not.

python3 -I ./analyze_gap4.py "$OUT" "$SRC_WS" "$SID" | tee "$OUT/analysis.txt"
log "gap4: done, artifacts in $OUT"
