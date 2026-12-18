#!/usr/bin/env bash
# Gap 3 follow-up — does a session-scoped environment secret survive an agent restart,
# and does it reach a fresh export?
#
# Runs against the isolated HOME created by gap3-dependency-inventory.sh and does NOT
# wipe it: the point is to restart the agent on the same state and look again.
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh

OUT="$RESULTS_DIR/gap3b"
W="$P0_ROOT/gap3"
HOME_DIR="$W/home"
SRC_EXPORT="$RESULTS_DIR/gap3/export-raw.json"
NAME=gap3b
PORT=45722

rm -rf "$OUT"
mkdir -p "$OUT" "$P0_ROOT/$NAME"

if [ ! -s "$SRC_EXPORT" ] || [ ! -d "$HOME_DIR" ]; then
  log "gap3b: run gap3-dependency-inventory.sh first (needs $SRC_EXPORT and $HOME_DIR)"
  exit 1
fi

SID="$(jq -r '.data.info.id' "$SRC_EXPORT")"
DIR="$(jq -r '.data.info.location.directory' "$SRC_EXPORT")"
log "gap3b: session $SID, directory $DIR"

PW="p0-$(printf '%s' "$NAME" | shasum | cut -c1-12)"
printf '%s' "$PW" >"$P0_ROOT/$NAME/password"
(
  oc_env "$HOME_DIR" || exit 1
  export OPENCODE_PASSWORD="$PW"
  cd "$DIR" || exit 1
  exec "$OPENCODE_BIN" serve --hostname 127.0.0.1 --port "$PORT" \
    >"$P0_ROOT/$NAME/server.log" 2>&1
) &
echo $! >"$P0_ROOT/$NAME/server.pid"

for i in $(seq 1 60); do
  if curl -sS --max-time 2 -u "opencode:$PW" "http://127.0.0.1:$PORT/api/info" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

api "$NAME" "$PORT" GET /api/session >"$OUT/session-list-after-restart.json"
api "$NAME" "$PORT" GET "/api/session/$SID/message" >"$OUT/messages-before.json"
oc_shell "$NAME" "$PORT" "$SID" 'echo "after_restart=${P0_FAKE_SESSION_SECRET:-<unset>}"' 30 \
  >"$OUT/shell-after-restart.json"
api "$NAME" "$PORT" GET /api/credential >"$OUT/credential-list-after-restart.json"
oc_export "$NAME" "$PORT" "$SID" "$OUT/export-after-restart.json" false
oc_stop "$NAME"

{
  echo "session present after restart : $(jq -r --arg s "$SID" '[.data[]|select(.id==$s)]|length' "$OUT/session-list-after-restart.json")"
  echo "shell output after restart    : $(jq -r '.output.output // "(none)"' "$OUT/shell-after-restart.json")"
  echo "credentials listed            : $(jq -r '.data|length' "$OUT/credential-list-after-restart.json")"
  echo "credential value still plaintext: $(jq -r '[.data[].value.key // empty]|join(",")' "$OUT/credential-list-after-restart.json")"
  echo "export contains session secret : $(grep -c 'p0-fake-session-secret-value' "$OUT/export-after-restart.json" || true)"
  echo "export contains fake api key   : $(grep -c 'sk-p0-FAKE' "$OUT/export-after-restart.json" || true)"
} | tee "$OUT/analysis.txt"
log "gap3b: done, artifacts in $OUT"
