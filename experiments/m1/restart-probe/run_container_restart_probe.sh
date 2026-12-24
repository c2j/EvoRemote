#!/usr/bin/env bash
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
IMAGE="evoremote-rust:bookworm"
CONTAINER="evoremote-m1-server-node"
TARGET_HOST="/tmp/evoremote-m1-probe-target"
DATA_HOST="/tmp/evoremote-m1-probe-data"
EVIDENCE="$REPO/experiments/m1/results/restart/container"

mkdir -p "$EVIDENCE"
# Explicit fixed paths only (no dynamic rm -rf).
docker rm -f evoremote-m1-server-node >/dev/null 2>&1 || true
rm -rf /tmp/evoremote-m1-probe-data
mkdir -p /tmp/evoremote-m1-probe-target /tmp/evoremote-m1-probe-data

echo "[1/5] building restart probe binary in container"
docker run --rm \
  -v "$REPO:/src:ro" \
  -v "$TARGET_HOST:/tmp/evoremote-m1-probe-target" \
  -v "$EVIDENCE:/out" \
  -w /src \
  -e CARGO_HOME=/tmp/cargo-home \
  -e CARGO_TARGET_DIR=/tmp/evoremote-m1-probe-target \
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
  --hostname evoremote-m1-restart-node \
  -v "$TARGET_HOST:/tmp/evoremote-m1-probe-target" \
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

echo "[3/5] killing server node container with SIGKILL (whole-machine restart approximation)"
docker kill -s KILL "$CONTAINER" >/dev/null
set +e
docker wait "$CONTAINER" >/dev/null
wait_rc=$?
set -e
docker inspect -f '{"container":"{{.Name}}","pid":{{.State.Pid}},"exit_code":{{.State.ExitCode}},"killed":{{.State.OOMKilled}},"error":"{{.State.Error}}"}' "$CONTAINER" > "$EVIDENCE/killed-inspect.json"
printf 'setup_pid=%s\ndocker_wait_rc=%s\n' "$SETUP_PID" "$wait_rc" > "$EVIDENCE/kill.txt"
docker rm "$CONTAINER" >/dev/null

echo "[4/5] starting replay container on the same persisted volume"
set +e
docker run --name "$CONTAINER" \
  --hostname evoremote-m1-restart-node-recovered \
  -v "$TARGET_HOST:/tmp/evoremote-m1-probe-target" \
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
docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
rm -rf /tmp/evoremote-m1-probe-data /tmp/evoremote-m1-probe-target

if [ "$REPLAY_RC" -ne 0 ]; then
  echo "replay container failed rc=$REPLAY_RC" >&2
  cat "$EVIDENCE/container-replay.log" >&2
  exit "$REPLAY_RC"
fi
echo "restart probe complete: $EVIDENCE"
