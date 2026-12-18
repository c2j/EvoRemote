#!/usr/bin/env bash
# Gap 1d follow-up — persistence of the imported rich session through the HTTP API and a
# second, independent SQLite cross-check. NO model call.
#
# Reuses the state left by gap1d-rich-session.sh (does NOT wipe $P0_ROOT/gap1d): starts a
# server on the same isolated target HOME the import wrote to and checks that the imported
# session, its messages and its export are readable from a fresh process. It then runs the
# schema-level verifier against BOTH exports (the CLI one and the API one), so the claim
# "the database holds exactly these messages" is checked from two independent readers.
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh

OUT="$RESULTS_DIR/gap1d-api"
W="$P0_ROOT/gap1d"
NAME=gap1dapi2
PORT=45782
HD="$W/home-dst"
B="$W/src-b"
SID="$(cat "$RESULTS_DIR/gap1d/source-session-id.txt" 2>/dev/null || true)"

rm -rf "$OUT"
mkdir -p "$OUT"

if [ -z "${SID:-}" ] || [ ! -d "$HD" ]; then
  log "gap1d-api: run gap1d-rich-session.sh first (needs its session id and $HD)"
  exit 1
fi

if lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  log "gap1d-api: port $PORT already in use — refusing to start (stale server?)"
  exit 2
fi

log "gap1d-api: session $SID, target HOME $HD"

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
[ "$up" = 1 ] || { log "gap1d-api: server failed to start (see $W/$NAME-server.log)"; exit 2; }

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

ROUTE4_CLI="not-run"
ROUTE4_API="not-run"
IDS="$RESULTS_DIR/gap1d/imported-message-ids.txt"
if [ -f "$DB" ] && command -v python3 >/dev/null 2>&1; then
  if python3 ./verify_gap1d_sqlite.py "$DB" "$RESULTS_DIR/gap1d/export-target.json" "$SID" \
      --imported-ids "$IDS" >"$OUT/sqlite-vs-cli-export.txt" 2>&1; then
    ROUTE4_CLI="PASS"
  else
    ROUTE4_CLI="FAIL"
  fi
  if python3 ./verify_gap1d_sqlite.py "$DB" "$OUT/api-export.json" "$SID" \
      --imported-ids "$IDS" >"$OUT/sqlite-vs-api-export.txt" 2>&1; then
    ROUTE4_API="PASS"
  else
    ROUTE4_API="FAIL"
  fi
fi

EXPORT_CMP="not-run"
CLI_EXPORT="$RESULTS_DIR/gap1d/export-target.json"
if command -v jq >/dev/null 2>&1 && [ -f "$CLI_EXPORT" ]; then
  api_msg_sha=$(jq -S -c '(.data.messages // .messages)' "$OUT/api-export.json" | shasum | cut -d' ' -f1)
  cli_msg_sha=$(jq -S -c '(.messages // .data.messages)' "$CLI_EXPORT" | shasum | cut -d' ' -f1)
  api_info_sha=$(jq -S -c '(.data.info // .info)' "$OUT/api-export.json" | shasum | cut -d' ' -f1)
  cli_info_sha=$(jq -S -c '(.info // .data.info)' "$CLI_EXPORT" | shasum | cut -d' ' -f1)
  {
    echo "api messages sha : $api_msg_sha"
    echo "cli messages sha : $cli_msg_sha"
    echo "api info sha     : $api_info_sha"
    echo "cli info sha     : $cli_info_sha"
  } >"$OUT/api-vs-cli-export.txt"
  if [ "$api_msg_sha" = "$cli_msg_sha" ] && [ "$api_info_sha" = "$cli_info_sha" ]; then
    EXPORT_CMP="IDENTICAL"
  else
    EXPORT_CMP="DIFFERENT"
  fi
fi

{
  echo "session in API list      : $(jq -r --arg s "$SID" '[.data[]?|select(.id==$s)]|length' "$OUT/api-session-list.json" 2>/dev/null)"
  echo "API session info id      : $(jq -r '.data.id // .id // "n/a"' "$OUT/api-session-info.json" 2>/dev/null)"
  echo "API location.directory   : $(jq -r '.data.location.directory // .location.directory // "n/a"' "$OUT/api-session-info.json" 2>/dev/null)"
  echo "API message count        : $(jq -r '(.data // .)|length' "$OUT/api-messages.json" 2>/dev/null)"
  echo "API export messages      : $(jq -r '(.data.messages // .messages // [])|length' "$OUT/api-export.json" 2>/dev/null)"
  echo "API export session id    : $(jq -r '.data.info.id // .info.id // "n/a"' "$OUT/api-export.json" 2>/dev/null)"
  echo "CLI export messages      : $(jq -r '(.messages // .data.messages // [])|length' "$RESULTS_DIR/gap1d/export-target.json" 2>/dev/null)"
  echo "route 4 db vs CLI export : $ROUTE4_CLI"
  echo "route 4 db vs API export : $ROUTE4_API"
  echo "API export vs CLI export : $EXPORT_CMP"
  echo "db cross-check           : $(tr '\n' ' ' <"$OUT/db-rows.txt" 2>/dev/null)"
} >"$OUT/analysis.txt"

cat "$OUT/analysis.txt"
log "gap1d-api: done (no model calls)"
