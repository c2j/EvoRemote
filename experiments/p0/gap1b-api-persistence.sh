#!/usr/bin/env bash
# Gap 1 follow-up — persistence of an imported non-empty session, with NO model call.
#
# Reuses the state left by gap1-nonempty-session.sh (it does NOT wipe $P0_ROOT/gap1):
# starts a server on the same isolated target HOME the import wrote to and checks that the
# imported session, its messages and its export are all readable from a fresh process.
# It also cross-checks the session rows directly in that HOME's SQLite database.
#
# This exists because the first gap1 run pointed its HTTP check at a *different* isolated
# HOME (lib.sh's oc_serve always creates its own), which produced a bogus "session not found".
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh

OUT="$RESULTS_DIR/gap1b"
W="$P0_ROOT/gap1"
NAME=gap1b
PORT=45762
HD="$W/home-dst"
B="$W/src-b"
SID="$(cat "$RESULTS_DIR/gap1/source-session-id.txt" 2>/dev/null || true)"

rm -rf "$OUT"
mkdir -p "$OUT"

if [ -z "${SID:-}" ] || [ ! -d "$HD" ]; then
  log "gap1b: run gap1-nonempty-session.sh first (needs $RESULTS_DIR/gap1/source-session-id.txt and $HD)"
  exit 1
fi

log "gap1b: session $SID, target HOME $HD"

PW="p0-$(printf '%s' "$NAME" | shasum | cut -c1-12)"
printf '%s' "$PW" >"$W/$NAME-password"
(
  oc_env "$HD" || exit 1
  unset OPENCODE_DISABLE_MODELS_FETCH
  export OPENCODE_PASSWORD="$PW"
  cd "$B" || exit 1
  exec "$OPENCODE_BIN" serve --hostname 127.0.0.1 --port "$PORT" \
    >"$W/$NAME-server.log" 2>&1
) &
echo $! >"$W/$NAME-server.pid"

up=0
for i in $(seq 1 60); do
  if curl -sS --max-time 2 -u "opencode:$PW" "http://127.0.0.1:$PORT/api/info" >/dev/null 2>&1; then
    up=1; break
  fi
  sleep 0.5
done
[ "$up" = 1 ] || { log "gap1b: server failed to start (see $W/$NAME-server.log)"; exit 2; }

api_w() {
  curl -sS --max-time 60 -u "opencode:$PW" -X GET "http://127.0.0.1:$PORT$1"
}

api_w /api/session >"$OUT/api-session-list.json"
api_w "/api/session/$SID" >"$OUT/api-session-info.json"
api_w "/api/session/$SID/message" >"$OUT/api-messages.json"
api_w "/api/experimental/session/$SID/export?sanitize=false" >"$OUT/api-export.json"

pid="$(cat "$W/$NAME-server.pid")"
kill "$pid" 2>/dev/null
for i in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.25; done
kill -9 "$pid" 2>/dev/null
rm -f "$W/$NAME-server.pid"

# direct database cross-check inside the isolated target HOME (read-only)
DB="$HD/.local/share/opencode/opencode.db"
if [ -f "$DB" ] && command -v sqlite3 >/dev/null 2>&1; then
  sqlite3 "file:$DB?mode=ro" \
    "select 'session_rows=' || count(*) from session_v2 where id='$SID';" \
    >"$OUT/db-session-rows.txt" 2>"$OUT/db.err" || true
  sqlite3 "file:$DB?mode=ro" \
    "select 'session_message_rows=' || count(*) from session_message where session_id='$SID';" \
    >>"$OUT/db-session-rows.txt" 2>>"$OUT/db.err" || true
  sqlite3 "file:$DB?mode=ro" \
    "select 'session_part_rows=' || count(*) from session_part where session_id='$SID';" \
    >>"$OUT/db-session-rows.txt" 2>>"$OUT/db.err" || true
fi

{
  echo "session in API list      : $(jq -r --arg s "$SID" '[.data[]?|select(.id==$s)]|length' "$OUT/api-session-list.json" 2>/dev/null)"
  echo "API session info id      : $(jq -r '.data.id // .id // "n/a"' "$OUT/api-session-info.json" 2>/dev/null)"
  echo "API location.directory   : $(jq -r '.data.location.directory // .location.directory // "n/a"' "$OUT/api-session-info.json" 2>/dev/null)"
  echo "API message count        : $(jq -r '(.data // .)|length' "$OUT/api-messages.json" 2>/dev/null)"
  echo "API export messages      : $(jq -r '(.data.messages // .messages // [])|length' "$OUT/api-export.json" 2>/dev/null)"
  echo "API export session id    : $(jq -r '.data.info.id // .info.id // "n/a"' "$OUT/api-export.json" 2>/dev/null)"
  echo "source dir refs in export: $(jq -r '..|strings' "$OUT/api-export.json" 2>/dev/null | grep -cF -- "$W/src-a" || true)"
  echo "db cross-check           : $(tr '\n' ' ' <"$OUT/db-session-rows.txt" 2>/dev/null)"
} >"$OUT/analysis.txt"

cat "$OUT/analysis.txt"
log "gap1b: done (no model calls)"
