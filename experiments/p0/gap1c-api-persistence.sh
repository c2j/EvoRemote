#!/usr/bin/env bash
# Gap 1c follow-up — persistence of the imported rich session through the HTTP API, with
# NO model call.
#
# Reuses the state left by gap1c-rich-session.sh (does NOT wipe $P0_ROOT/gap1c): starts a
# server on the same isolated target HOME the import wrote to and checks that the imported
# session, its messages and its export are readable from a fresh process, then cross-checks
# the rows in that HOME's SQLite database.
#
# It exists because the gap1c run's own API check was answered by a server left behind by an
# earlier aborted run (same port, storage since wiped), which returned
# "Storage couldn't be read or written" — a harness defect, not a persistence result.
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh

OUT="$RESULTS_DIR/gap1c-api"
W="$P0_ROOT/gap1c"
NAME=gap1capi2
PORT=45772
HD="$W/home-dst"
B="$W/src-b"
SID="$(cat "$RESULTS_DIR/gap1c/source-session-id.txt" 2>/dev/null || true)"

rm -rf "$OUT"
mkdir -p "$OUT"

if [ -z "${SID:-}" ] || [ ! -d "$HD" ]; then
  log "gap1c-api: run gap1c-rich-session.sh first (needs its session id and $HD)"
  exit 1
fi

if lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  log "gap1c-api: port $PORT already in use — refusing to start (stale server?)"
  exit 2
fi

log "gap1c-api: session $SID, target HOME $HD"

PW="p0-$(printf '%s' "$NAME" | shasum | cut -c1-12)"
printf '%s' "$PW" >"$W/$NAME-password"
(
  oc_env "$HD" || exit 1
  unset OPENCODE_DISABLE_MODELS_FETCH
  export OPENCODE_PASSWORD="$PW"
  cd "$B" || exit 1
  exec "$OPENCODE_BIN" serve --hostname 127.0.0.1 --port "$PORT" >"$W/$NAME-server.log" 2>&1
) &
pid=$!
trap 'kill "$pid" 2>/dev/null; sleep 0.5; kill -9 "$pid" 2>/dev/null' EXIT

up=0
for i in $(seq 1 60); do
  if curl -sS --max-time 2 -u "opencode:$PW" "http://127.0.0.1:$PORT/api/info" >/dev/null 2>&1; then
    up=1; break
  fi
  sleep 0.5
done
[ "$up" = 1 ] || { log "gap1c-api: server failed to start (see $W/$NAME-server.log)"; exit 2; }

api_w() { curl -sS --max-time 60 -u "opencode:$PW" "http://127.0.0.1:$PORT$1"; }

api_w /api/info >"$OUT/api-info.json"
api_w /api/session >"$OUT/api-session-list.json"
api_w "/api/session/$SID" >"$OUT/api-session-info.json"
api_w "/api/session/$SID/message" >"$OUT/api-messages.json"
api_w "/api/experimental/session/$SID/export?sanitize=false" >"$OUT/api-export.json"

kill "$pid" 2>/dev/null
for i in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.25; done
kill -9 "$pid" 2>/dev/null
trap - EXIT

DB="$HD/.local/share/opencode/opencode.db"
if [ -f "$DB" ] && command -v sqlite3 >/dev/null 2>&1; then
  {
    sqlite3 "file:$DB?mode=ro" "select 'session_rows=' || count(*) from session_v2 where id='$SID';"
    sqlite3 "file:$DB?mode=ro" "select 'session_message_rows=' || count(*) from session_message where session_id='$SID';"
    sqlite3 "file:$DB?mode=ro" "select 'session_part_rows=' || count(*) from session_part where session_id='$SID';"
  } >"$OUT/db-rows.txt" 2>"$OUT/db.err" || true
fi

{
  echo "session in API list      : $(jq -r --arg s "$SID" '[.data[]?|select(.id==$s)]|length' "$OUT/api-session-list.json" 2>/dev/null)"
  echo "API session info id      : $(jq -r '.data.id // .id // "n/a"' "$OUT/api-session-info.json" 2>/dev/null)"
  echo "API location.directory   : $(jq -r '.data.location.directory // .location.directory // "n/a"' "$OUT/api-session-info.json" 2>/dev/null)"
  echo "API message count        : $(jq -r '(.data // .)|length' "$OUT/api-messages.json" 2>/dev/null)"
  echo "API export messages      : $(jq -r '(.data.messages // .messages // [])|length' "$OUT/api-export.json" 2>/dev/null)"
  echo "API export session id    : $(jq -r '.data.info.id // .info.id // "n/a"' "$OUT/api-export.json" 2>/dev/null)"
  echo "source dir refs in export: $(jq -r '..|strings' "$OUT/api-export.json" 2>/dev/null | grep -cF -- "$W/src-a" || true)"
  echo "db cross-check           : $(tr '\n' ' ' <"$OUT/db-rows.txt" 2>/dev/null)"
} >"$OUT/analysis.txt"

cat "$OUT/analysis.txt"
log "gap1c-api: done (no model calls)"
