#!/usr/bin/env bash
# Mars-V2 persistent-fence restart probe: container-level whole-machine
# restart form (form 3).
#
# Parameterized copy of the shipped M1 orchestration
# `experiments/m1/restart-probe/run_container_restart_probe.sh` (docs/19
# §4.1): same fixed image evoremote-rust:bookworm, same container-rebuild
# semantics (docker kill -s KILL on the server-node container, then a new
# container on the same persisted volume replays old credentials/epochs),
# with Mars-V2-specific fixed container name, fixed probe paths, and a
# per-round evidence directory so the committed M1 evidence under
# experiments/m1/results/restart/ stays untouched.
#
# Usage: run_container_restart_probe_v2.sh <evidence-dir>
# Exit code: nonzero if any step of the probe fails.
set -euo pipefail

EVIDENCE="${1:?evidence dir}"
mkdir -p "$EVIDENCE"
EVIDENCE="$(cd "$EVIDENCE" && pwd)"

REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
IMAGE="evoremote-rust:bookworm"
CONTAINER="evoremote-mars-v2-server-node"
TARGET_HOST="/tmp/evoremote-mars-v2-probe-target"
DATA_HOST="/tmp/evoremote-mars-v2-probe-data"
CARGO_HOME_HOST="/tmp/evoremote-mars-v2-cargo-home"

# Explicit fixed paths only (no dynamic rm -rf). Mars runs docker as a
# non-root host user, so every container (build/setup/replay) runs with the
# host uid/gid; otherwise the probe's 0600/0700 state files land root-owned
# and unreadable/uncleanable from the host.
PROBE_USER="$(id -u):$(id -g)"
docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
# Clear root-owned leftovers from earlier runs (explicit fixed paths only).
docker run --rm --user 0 \
  -v /tmp:/hosttmp "$IMAGE" bash -lc \
  "rm -rf /hosttmp/evoremote-mars-v2-probe-data /hosttmp/evoremote-mars-v2-probe-target" \
  >/dev/null 2>&1 || true
rm -rf "$DATA_HOST"
mkdir -p "$TARGET_HOST" "$DATA_HOST" "$CARGO_HOME_HOST"

echo "[1/5] building restart probe binary in container"
docker run --rm \
  --user "$PROBE_USER" \
  -v "$REPO:/src:ro" \
  -v "$TARGET_HOST:/tmp/evoremote-mars-v2-probe-target" \
  -v "$CARGO_HOME_HOST:/tmp/cargo-home" \
  -v "$EVIDENCE:/out" \
  -w /src \
  -e CARGO_HOME=/tmp/cargo-home \
  -e CARGO_TARGET_DIR=/tmp/evoremote-mars-v2-probe-target \
  "$IMAGE" bash -lc '
    export PATH=/usr/local/cargo/bin:$PATH
    cargo build --locked -p evoremote-runner --bin evoremote-fake-acp-agent
    cargo test --locked --no-run -p evoremote-runner --test m1_restart_probe --message-format=json > /out/build.json
  ' 2> "$EVIDENCE/build.stderr.txt"

TEST_BIN="$(python3 - "$EVIDENCE/build.json" <<'PY'
import json
import sys
for line in open(sys.argv[1], encoding="utf-8"):
    try:
        message = json.loads(line)
    except Exception:
        continue
    target = message.get("target") or {}
    if (
        message.get("reason") == "compiler-artifact"
        and message.get("executable")
        and target.get("name") == "m1_restart_probe"
    ):
        print(message["executable"])
        break
PY
)"
if [ -z "$TEST_BIN" ]; then
  echo "cannot find m1_restart_probe executable in build.json" >&2
  exit 1
fi
echo "TEST_BIN=$TEST_BIN"
if [ ! -x "$TARGET_HOST/debug/evoremote-fake-acp-agent" ]; then
  echo "fake acp agent missing under $TARGET_HOST/debug" >&2
  exit 1
fi

echo "[2/5] starting server node container and driving reverse commit"
docker run -d --name "$CONTAINER" \
  --user "$PROBE_USER" \
  --hostname evoremote-mars-v2-restart-node \
  -v "$TARGET_HOST:/tmp/evoremote-mars-v2-probe-target" \
  -v "$DATA_HOST:/probe" \
  -e EV_M1_PROBE_MODE=container_setup \
  -e EV_M1_PROBE_ROOT=/probe \
  -e EV_M1_PROBE_CLOCK=1700000000000 \
  "$IMAGE" "$TEST_BIN" --exact m1_restart_probe_container_setup --nocapture >/dev/null

deadline=$((SECONDS + 120))
while [ ! -f "$DATA_HOST/ready" ]; do
  if [ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null || echo false)" != "true" ]; then
    docker logs "$CONTAINER" > "$EVIDENCE/container-setup.log" 2>&1 || true
    echo "setup container exited before ready" >&2
    cat "$EVIDENCE/container-setup.log" >&2
    exit 1
  fi
  if [ "$SECONDS" -ge "$deadline" ]; then
    docker logs "$CONTAINER" > "$EVIDENCE/container-setup.log" 2>&1 || true
    echo "timed out waiting for setup ready marker" >&2
    exit 1
  fi
  sleep 0.5
done

docker logs "$CONTAINER" > "$EVIDENCE/container-setup.log" 2>&1 || true
cp "$DATA_HOST/ready" "$EVIDENCE/ready.json"
cp "$DATA_HOST/authority-after-reverse.json" "$EVIDENCE/authority-after-reverse.json"
python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$DATA_HOST/authority-after-reverse.json" > "$EVIDENCE/authority-after-reverse.sha256"
SETUP_PID="$(docker inspect -f '{{.State.Pid}}' "$CONTAINER")"
printf 'docker_engine_version=%s\nimage=%s\ncontainer=%s\nsetup_host_pid=%s\nstarted_at=%s\n' \
  "$(docker --version)" "$IMAGE" "$CONTAINER" "$SETUP_PID" "$(date -Ins)" > "$EVIDENCE/round-summary.txt"

echo "[3/5] killing server node container with SIGKILL (whole-machine restart approximation)"
docker kill -s KILL "$CONTAINER" >/dev/null
set +e
docker wait "$CONTAINER" >/dev/null
wait_rc=$?
set -e
docker inspect -f '{"container":"{{.Name}}","pid":{{.State.Pid}},"exit_code":{{.State.ExitCode}},"killed":{{.State.OOMKilled}},"error":"{{.State.Error}}"}' "$CONTAINER" > "$EVIDENCE/killed-inspect.json"
printf 'setup_pid=%s\ndocker_wait_rc=%s\nkilled_at=%s\n' "$SETUP_PID" "$wait_rc" "$(date -Ins)" > "$EVIDENCE/kill.txt"
docker rm "$CONTAINER" >/dev/null

echo "[4/5] starting replay container on the same persisted volume"
set +e
docker run --name "$CONTAINER" \
  --user "$PROBE_USER" \
  --hostname evoremote-mars-v2-restart-node-recovered \
  -v "$TARGET_HOST:/tmp/evoremote-mars-v2-probe-target" \
  -v "$DATA_HOST:/probe" \
  -e EV_M1_PROBE_MODE=container_replay \
  -e EV_M1_PROBE_ROOT=/probe \
  -e EV_M1_PROBE_CLOCK=1700000000000 \
  "$IMAGE" "$TEST_BIN" --exact m1_restart_probe_container_replay --nocapture \
  > "$EVIDENCE/container-replay.log" 2>&1
REPLAY_RC=$?
set -e
printf '%s\n' "$REPLAY_RC" > "$EVIDENCE/container-replay.exitcode"
if [ ! -f "$DATA_HOST/replay-result.json" ]; then
  echo "replay did not write replay-result.json (rc=$REPLAY_RC)" >&2
  cat "$EVIDENCE/container-replay.log" >&2
  exit 1
fi
cp "$DATA_HOST/replay-result.json" "$EVIDENCE/replay-result.json"
cp "$DATA_HOST/runner-result-container.json" "$EVIDENCE/runner-result-container.json"

echo "[5/5] collecting evidence and cleaning fixed temp paths"
docker inspect -f '{"container":"{{.Name}}","exit_code":{{.State.ExitCode}},"error":"{{.State.Error}}"}' "$CONTAINER" > "$EVIDENCE/replay-inspect.json" || true
printf 'replay_exit_code=%s\nfinished_at=%s\n' "$REPLAY_RC" "$(date -Ins)" >> "$EVIDENCE/round-summary.txt"
{
  grep -E '^test result:' "$EVIDENCE/container-replay.log" || true
  grep -E 'M1_CONTAINER_(SETUP_READY|REPLAY_OK)' "$EVIDENCE/container-setup.log" "$EVIDENCE/container-replay.log" || true
} >> "$EVIDENCE/round-summary.txt"
docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
rm -rf "$DATA_HOST" "$TARGET_HOST"

if [ "$REPLAY_RC" -ne 0 ]; then
  echo "replay container failed rc=$REPLAY_RC" >&2
  cat "$EVIDENCE/container-replay.log" >&2
  exit "$REPLAY_RC"
fi
echo "mars-v2 container restart probe complete: $EVIDENCE"
