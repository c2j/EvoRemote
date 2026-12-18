#!/usr/bin/env bash
# Gap 1 — non-empty REAL session: model calls + tool state, export → import → continuity.
#
# This is the first experiment in the series that issues real model requests. It therefore
#   * requires an external credential file (P0_LLM_CREDENTIALS, default /tmp/llm-credentials.env),
#   * keeps a hard call counter against LLM_CALL_BUDGET (default 50) and aborts when exhausted,
#   * never writes the API key anywhere: the provider config only references {env:ZAI_API_KEY},
#   * runs every OpenCode invocation with --standalone against an isolated HOME under $P0_ROOT,
#     so neither the user's sessions nor the machine-global managed service are touched.
#
# Phases:
#   1. source session in $W/src-a: two model rounds that create and re-read a file (real tool state)
#   2. CLI export of that session
#   3. CLI import into a different directory ($W/src-b) served by a different isolated HOME
#   4. continuity prompt in the imported session (context-only question, tools forbidden)
#   5. tool/path probe in the imported session (where does execution happen, is the file there)
#   6. persistence: fresh processes must still list the imported session
#   7. path-reference and secret scans over both exports
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh

OUT="$RESULTS_DIR/gap1"
W="$P0_ROOT/gap1"
NAME=gap1
PORT=45761
CRED="${P0_LLM_CREDENTIALS:-/tmp/llm-credentials.env}"
PROVIDER_ID=zai-coding
MODEL_NAME=glm-5.3-flash
MODEL_REF="$PROVIDER_ID/$MODEL_NAME"

rm -rf "$OUT" "$W"
mkdir -p "$OUT" "$W"

A="$W/src-a"
B="$W/src-b"
HS="$W/home-src"
HD="$W/home-dst"
mkdir -p "$A" "$B" "$HS/.config/opencode" "$HD/.config/opencode"

[ -r "$CRED" ] || { log "gap1: credential file $CRED not readable"; exit 2; }
[ -n "${P0_SKIP_GAP1:-}" ] && { log "gap1: skipped by P0_SKIP_GAP1"; exit 0; }

# --- provider config: env references only, no secret material on disk ---------------
write_provider_config() {
  local home="$1"
  cat >"$home/.config/opencode/opencode.json" <<JSON
{
  "\$schema": "https://opencode.ai/config.json",
  "provider": {
    "$PROVIDER_ID": {
      "npm": "@ai-sdk/openai-compatible",
      "name": "Z.AI Coding Plan",
      "options": {
        "baseURL": "{env:ZAI_BASE_URL}",
        "apiKey": "{env:ZAI_API_KEY}"
      },
      "models": {
        "$MODEL_NAME": { "name": "GLM-5.3-Flash" }
      }
    }
  },
  "model": "$MODEL_REF"
}
JSON
}
write_provider_config "$HS"
write_provider_config "$HD"

# --- budget accounting ---------------------------------------------------------------
CALLS_FILE="$W/llm-calls.count"
# P0_CALLS_ALREADY_MADE lets a rerun account for calls spent during manual probing.
printf '%s' "${P0_CALLS_ALREADY_MADE:-0}" >"$CALLS_FILE"

budget() { ( set -a; . "$CRED"; set +a; printf '%s' "${LLM_CALL_BUDGET:-50}" ); }

llm_count() { cat "$CALLS_FILE" 2>/dev/null || printf '0'; }

# llm_guard : refuse to start another model run when the budget is already spent
llm_guard() {
  local used limit
  used="$(llm_count)"; limit="$(budget)"
  if [ "$used" -ge "$limit" ]; then
    log "gap1: BUDGET EXHAUSTED ($used/$limit) — refusing further model calls"
    return 1
  fi
  return 0
}

# oc_llm_run <home> <dir> <label> <session-id|-> <prompt...>
# Runs one `opencode run` in an isolated HOME, counts step_finish events (= model requests)
# plus one extra call for the automatic session-title request, and stores stdout/stderr.
oc_llm_run() {
  local home="$1" dir="$2" label="$3" sid="$4"; shift 4
  local prompt="$*"
  local out="$OUT/$label.json" err="$OUT/$label.err"
  llm_guard || return 9
  (
    set -a; . "$CRED"; set +a
    oc_env "$home" || exit 1
    unset OPENCODE_DISABLE_MODELS_FETCH   # custom provider must stay visible
    cd "$dir" || exit 1
    if [ "$sid" != "-" ]; then
      exec "$OPENCODE_BIN" run --standalone --auto --model "$MODEL_REF" --format json \
        --session "$sid" "$prompt"
    fi
    exec "$OPENCODE_BIN" run --standalone --auto --model "$MODEL_REF" --format json "$prompt"
  ) >"$out" 2>"$err"
  local rc=$?
  local steps
  steps="$(jq -s 'map(select(.type=="step_finish"))|length' "$out" 2>/dev/null || printf '0')"
  [ -z "$steps" ] && steps=0
  local used
  # one step_finish event per model request, plus one for the automatic session-title request.
  # A run that emitted no step at all is treated as having issued no request.
  if [ "$steps" -gt 0 ]; then
    used=$(( $(llm_count) + steps + 1 ))
  else
    used="$(llm_count)"
  fi
  printf '%s' "$used" >"$CALLS_FILE"
  log "gap1: $label rc=$rc steps=$steps cumulative_calls=$used/$(budget)"
  printf '%s %s %s\n' "$label" "$rc" "$steps" >>"$OUT/llm-runs.txt"
  return $rc
}

# oc_cli <home> <dir> <label> <args...> : non-model CLI call in an isolated HOME
oc_cli() {
  local home="$1" dir="$2" label="$3"; shift 3
  (
    oc_env "$home" || exit 1
    unset OPENCODE_DISABLE_MODELS_FETCH
    cd "$dir" || exit 1
    exec "$OPENCODE_BIN" "$@"
  ) >"$OUT/$label.out" 2>"$OUT/$label.err"
  local rc=$?
  printf '%s %s\n' "$label" "$rc" >>"$OUT/cli-runs.txt"
  return $rc
}

# oc_serve_home <home> <dir> <port> <name> : serve an EXISTING isolated HOME (lib.sh's
# oc_serve always creates a fresh HOME of its own, which would look at the wrong database).
oc_serve_home() {
  local home="$1" dir="$2" port="$3" name="$4"
  local logf="$W/$name-server.log" pidf="$W/$name-server.pid" pwf="$W/$name-password" pw i
  # A server left behind by an aborted run would answer the health check below and serve
  # storage that may since have been wiped, so refuse to reuse a busy port.
  if lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then
    log "gap1: port $port already in use — refusing to start $name (stale server?)"
    return 1
  fi
  pw="p0-$(printf '%s' "$name" | shasum | cut -c1-12)"
  printf '%s' "$pw" >"$pwf"
  (
    oc_env "$home" || exit 1
    unset OPENCODE_DISABLE_MODELS_FETCH
    export OPENCODE_PASSWORD="$pw"
    cd "$dir" || exit 1
    exec "$OPENCODE_BIN" serve --hostname 127.0.0.1 --port "$port" >"$logf" 2>&1
  ) &
  echo $! >"$pidf"
  SERVER_NAME="$name"
  for i in $(seq 1 60); do
    if curl -sS --max-time 2 -u "opencode:$pw" "http://127.0.0.1:$port/api/info" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  log "gap1: server $name failed to start on port $port (see $logf)"
  return 1
}

oc_stop_home() {
  local name="$1" pid i
  local pidf="$W/$name-server.pid"
  [ -f "$pidf" ] || return 0
  pid="$(cat "$pidf")"
  kill "$pid" 2>/dev/null
  for i in $(seq 1 20); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.25
  done
  kill -9 "$pid" 2>/dev/null
  rm -f "$pidf"
}

api_w() {
  local name="$1" port="$2" method="$3" path="$4"
  curl -sS --max-time 60 -u "opencode:$(cat "$W/$name-password")" -X "$method" \
    "http://127.0.0.1:$port$path"
}

SERVER_NAME=""
trap '[ -n "$SERVER_NAME" ] && oc_stop_home "$SERVER_NAME"' EXIT

log "gap1: opencode $(oc_version), model $MODEL_REF, budget $(budget), start_count $(llm_count)"

# ============================ phase 1: source session ===============================
P1='Create a file named continuity-probe.txt in the current working directory. Its content must be exactly one line: EVOREMOTE-P0-GAP1. Use your file write tool. Then reply with the file name you created and the absolute path you wrote to.'
P2='Now read that file back with your read tool and reply with its exact content. Also run `pwd` with your bash tool and reply with the absolute working directory.'

oc_llm_run "$HS" "$A" source-round1 - "$P1"
SID="$(jq -r 'select(.sessionID) | .sessionID' "$OUT/source-round1.json" 2>/dev/null | head -1)"
if [ -z "${SID:-}" ]; then
  log "gap1: source round 1 produced no session id (see $OUT/source-round1.err)"
  exit 3
fi
printf '%s\n' "$SID" >"$OUT/source-session-id.txt"
log "gap1: source session $SID"

oc_llm_run "$HS" "$A" source-round2 "$SID" "$P2"

ls -1 "$A" >"$OUT/src-a-listing.txt" 2>&1
[ -f "$A/continuity-probe.txt" ] && cat "$A/continuity-probe.txt" >"$OUT/src-a-file-content.txt"

oc_cli "$HS" "$A" source-session-list session list --standalone --format json
oc_cli "$HS" "$A" source-export session export --standalone "$SID"
cp "$OUT/source-export.out" "$OUT/export-source.json" 2>/dev/null

if [ ! -s "$OUT/export-source.json" ]; then
  log "gap1: CLI export produced no payload"
  exit 4
fi

# ============================ phase 2: import into target ===========================
oc_cli "$HD" "$B" target-import session import --standalone --directory "$B" "$OUT/export-source.json"
IMPORT_RC=$?
log "gap1: import exit=$IMPORT_RC"

# persistence check #1: the import process has exited; a brand-new process must see the session
oc_cli "$HD" "$B" target-session-list-after-import session list --standalone --format json
IMPORTED_PRESENT="$(jq -r --arg s "$SID" '[.[]? | select(.id==$s)] | length' "$OUT/target-session-list-after-import.out" 2>/dev/null || printf '0')"
[ -z "$IMPORTED_PRESENT" ] && IMPORTED_PRESENT=0
log "gap1: imported session present in fresh process list: $IMPORTED_PRESENT"

# ============================ phase 3: continuity ==================================
P3='不要读取、创建或修改任何文件，也不要运行任何命令。只根据我们之前的对话历史回答：我刚才让你创建的文件叫什么名字？它的内容是什么？'
oc_llm_run "$HD" "$B" target-continuity "$SID" "$P3"

P4='现在请用 bash 工具运行这条命令并原样告诉我输出：pwd; ls -1; if [ -f continuity-probe.txt ]; then echo EXISTS; else echo MISSING; fi'
oc_llm_run "$HD" "$B" target-toolpath "$SID" "$P4"

# ============================ phase 4: persistence after work =======================
oc_cli "$HD" "$B" target-session-list-final session list --standalone --format json
oc_cli "$HD" "$B" target-export session export --standalone "$SID"
cp "$OUT/target-export.out" "$OUT/export-target.json" 2>/dev/null

# independent persistence proof through the HTTP API of a freshly started server that
# reads the SAME isolated HOME the import wrote to
if oc_serve_home "$HD" "$B" "$PORT" gap1api; then
  api_w gap1api "$PORT" GET /api/session >"$OUT/api-session-list.json"
  api_w gap1api "$PORT" GET "/api/session/$SID/message" >"$OUT/api-target-messages.json"
  api_w gap1api "$PORT" GET "/api/experimental/session/$SID/export?sanitize=false" >"$OUT/api-export-target.json"
  oc_stop_home gap1api
  API_PRESENT="$(jq -r --arg s "$SID" '[.data[]? | select(.id==$s)] | length' "$OUT/api-session-list.json" 2>/dev/null || printf '0')"
  [ -z "$API_PRESENT" ] && API_PRESENT=0
  log "gap1: imported session present via HTTP API on the target HOME: $API_PRESENT"
else
  API_PRESENT="server-failed"
fi

# ============================ phase 5: path references ==============================
path_report() {
  local file="$1" needle="$2" label="$3"
  {
    echo "== $label =="
    echo "file: $file"
    echo "occurrences of '$needle': $(jq -r '.. | strings' "$file" 2>/dev/null | grep -cF -- "$needle" || true)"
    echo "json paths holding it:"
    jq -r --arg n "$needle" 'paths(scalars) as $p | (getpath($p)) as $v
      | select($v|type=="string") | select($v|contains($n)) | ($p|map(tostring)|join("."))' \
      "$file" 2>/dev/null | sort | uniq -c | sort -rn | head -40
  } >>"$OUT/path-report.txt"
}
: >"$OUT/path-report.txt"
path_report "$OUT/export-source.json" "$A" "source export / source dir"
path_report "$OUT/export-source.json" "$B" "source export / target dir"
path_report "$OUT/export-target.json" "$A" "target export / source dir"
path_report "$OUT/export-target.json" "$B" "target export / target dir"

{
  echo "== location fields =="
  echo "source info.location: $(jq -c '.info.location // .data.info.location' "$OUT/export-source.json" 2>/dev/null)"
  echo "target info.location: $(jq -c '.info.location // .data.info.location' "$OUT/export-target.json" 2>/dev/null)"
  echo "source message count: $(jq -r '(.messages // .data.messages // [])|length' "$OUT/export-source.json" 2>/dev/null)"
  echo "target message count: $(jq -r '(.messages // .data.messages // [])|length' "$OUT/export-target.json" 2>/dev/null)"
  echo "source session id: $(jq -r '.info.id // .data.info.id' "$OUT/export-source.json" 2>/dev/null)"
  echo "target session id: $(jq -r '.info.id // .data.info.id' "$OUT/export-target.json" 2>/dev/null)"
} >>"$OUT/path-report.txt"

# ============================ phase 6: secret scan ==================================
# The key is passed to grep through stdin so it never appears in argv or in this log.
secret_scan() {
  local dir="$1" label="$2"
  local hits
  hits="$( set -a; . "$CRED"; set +a; printf '%s\n' "$ZAI_API_KEY" | grep -rlF -f /dev/stdin "$dir" 2>/dev/null | wc -l | tr -d ' ' )"
  printf '%s: files containing the API key value = %s\n' "$label" "${hits:-0}" >>"$OUT/secret-scan.txt"
}
: >"$OUT/secret-scan.txt"
secret_scan "$OUT" "results dir"
secret_scan "$HS" "isolated source HOME"
secret_scan "$HD" "isolated target HOME"

# ============================ phase 7: summary ======================================
{
  echo "opencode version        : $(oc_version)"
  echo "model                   : $MODEL_REF"
  echo "base url                : $( set -a; . "$CRED"; set +a; printf '%s' "$ZAI_BASE_URL" )"
  echo "budget                  : $(budget)"
  echo "model calls used        : $(llm_count)"
  echo "per-run (label rc steps):"
  sed 's/^/  /' "$OUT/llm-runs.txt" 2>/dev/null
  echo "cli runs (label rc)     :"
  sed 's/^/  /' "$OUT/cli-runs.txt" 2>/dev/null
  echo "import exit             : $IMPORT_RC"
  echo "imported in fresh list  : $IMPORTED_PRESENT"
  echo "imported via HTTP API   : $API_PRESENT"
  echo "src file created        : $( [ -f "$A/continuity-probe.txt" ] && echo yes || echo no )"
  echo "target file present     : $( [ -f "$B/continuity-probe.txt" ] && echo yes || echo no )"
} >"$OUT/summary.txt"

log "gap1: done, model calls used $(llm_count)/$(budget)"
cat "$OUT/summary.txt"
