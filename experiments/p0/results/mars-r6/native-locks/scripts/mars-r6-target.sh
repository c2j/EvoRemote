#!/usr/bin/env bash
# EvoRemote P0 round 6 — cross-host session verification, TARGET SIDE (Mars, Ubuntu ext4).
# Imports the state package exported on macOS into an isolated HOME on Mars and runs the
# gap1d (PR#4) target checklist: 8 questions (Q1..Q8, verbatim prompts) + persistence via
# fresh process CLI, HTTP API, and SQLite schema-level verification.
#
# Usage: mars-r6-target.sh <source-workspace-abs-path-on-macOS> <ZAI_BASE_URL>
# Budget: 8 `opencode run` invocations (Q1..Q8); together with the 4 source rounds this is
# 12 runs total, inside the round cap of 20.
# Secrets: provider config references {env:ZAI_API_KEY} only; the key is extracted at
# runtime from the Mars user's own opencode auth.json into the process environment and is
# never written to disk, echoed, or logged. No key ever crosses the SSH connection.
set -uo pipefail
SRC_WS="$1"
BASEURL="$2"
REPO="$HOME/workspace/CODE/EvoRemote"
R6="$REPO/.p0-r6"
XH="$R6/session-xhost"
OUT="$XH/out"
HD="$XH/home-dst"
B="$XH/src-b"
PORT=45783
PROVIDER_ID=zai-coding
MODEL_NAME=glm-5.3-flash
MODEL_REF="$PROVIDER_ID/$MODEL_NAME"
TARGET_RUN_CAP=8
RUNS_FILE="$XH/llm-runs.count"

rm -rf "$XH"
mkdir -p "$OUT" "$B" "$HD/.config/opencode"
PKG_IN="$R6/export-source.json"
[ -s "$PKG_IN" ] || { log "target: state package missing at $PKG_IN"; exit 4; }
cp "$PKG_IN" "$XH/export-source.json"

log() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$OUT/run.log" >&2; }

# --- environment record ---------------------------------------------------------------
{
  date -u
  uname -a
  head -2 /etc/os-release
  echo "opencode=$(/usr/local/bin/opencode --version 2>&1 | head -1)"
  echo "opencode_bin=$(command -v opencode)"
  echo "git_head=$(git -C "$REPO" rev-parse HEAD)"
  echo "target_home=$HD"
  echo "target_workspace=$B"
  echo "source_workspace_on_macos=$SRC_WS"
  findmnt -T "$HD" | tail -1
  df -T "$HD" | tail -1
} > "$OUT/environment-session.txt" 2>&1
cat "$OUT/environment-session.txt"

# --- provider config: same custom provider as PR#4, secret by env reference ------------
cat >"$HD/.config/opencode/opencode.json" <<JSON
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
        "$MODEL_NAME": { "name": "$MODEL_NAME" }
      }
    }
  },
  "model": "$MODEL_REF"
}
JSON
cp "$HD/.config/opencode/opencode.json" "$OUT/mars-provider-config.json"
grep -q '{env:ZAI_API_KEY}' "$OUT/mars-provider-config.json" \
  && echo "provider_config_uses_env_ref=yes" >>"$OUT/environment-session.txt" \
  || echo "provider_config_uses_env_ref=NO" >>"$OUT/environment-session.txt"

# --- key handling: extract from Mars auth.json into the environment, never to disk ------
KEY_SRC=none
ZAI_KEY="$(python3 - <<'PY'
import json, os
p = os.path.expanduser("~/.local/share/opencode/auth.json")
try:
    d = json.load(open(p))
    e = d.get("zhipuai-coding-plan") or {}
    print(e.get("key") or "")
except Exception:
    print("")
PY
)"
if [ -n "$ZAI_KEY" ]; then
  KEY_SRC=mars-auth-json
else
  log "target: no zhipuai-coding-plan key in Mars auth.json — reading fallback key from stdin"
  read -r ZAI_KEY
  KEY_SRC=stdin-fallback
fi
[ -n "$ZAI_KEY" ] || { log "target: NO KEY AVAILABLE"; echo "key_source=none" >>"$OUT/environment-session.txt"; exit 8; }
echo "key_source=$KEY_SRC" >>"$OUT/environment-session.txt"
echo "key_source=$KEY_SRC" >"$OUT/key-source.txt"

# isolated env (mirrors experiments/p0/lib.sh oc_env)
oc_env() {
  export HOME="$HD"
  export XDG_DATA_HOME="$HD/.local/share"
  export XDG_CONFIG_HOME="$HD/.config"
  export XDG_CACHE_HOME="$HD/.cache"
  export XDG_STATE_HOME="$HD/.local/state"
  export OPENCODE_DISABLE_AUTOUPDATE=1
  export OPENCODE_DISABLE_FREE_MODELS=1
  unset OPENCODE_CONFIG OPENCODE_CONFIG_CONTENT OPENCODE_SERVER OPENCODE_API_KEY
}

OC=/usr/local/bin/opencode
run_guard() {
  local used
  used="$(cat "$RUNS_FILE" 2>/dev/null || printf '0')"
  if [ "$used" -ge "$TARGET_RUN_CAP" ]; then
    log "target: RUN BUDGET EXHAUSTED ($used/$TARGET_RUN_CAP)"
    printf 'target run budget exhausted at %s/%s\n' "$used" "$TARGET_RUN_CAP" >"$OUT/BUDGET-STOP.txt"
    return 1
  fi
  return 0
}

oc_llm_run() {
  local sid="$1" label="$2"; shift 2
  local prompt="$*"
  local out="$OUT/$label.json" err="$OUT/$label.err"
  run_guard || return 9
  (
    export ZAI_API_KEY="$ZAI_KEY" ZAI_BASE_URL="$BASEURL"
    oc_env || exit 1
    unset OPENCODE_DISABLE_MODELS_FETCH
    cd "$B" || exit 1
    exec "$OC" run --standalone --auto --model "$MODEL_REF" --format json --session "$sid" "$prompt"
  ) >"$out" 2>"$err"
  local rc=$?
  local steps
  steps="$(jq -s 'map(select(.type=="step_finish"))|length' "$out" 2>/dev/null || printf '0')"
  [ -z "$steps" ] && steps=0
  printf '%s\n' "$(( $(cat "$RUNS_FILE" 2>/dev/null || printf '0') + 1 ))" >"$RUNS_FILE"
  log "target: $label rc=$rc steps=$steps cumulative_runs=$(cat "$RUNS_FILE")/$TARGET_RUN_CAP"
  printf '%s %s %s\n' "$label" "$rc" "$steps" >>"$OUT/llm-runs.txt"
  return $rc
}

oc_cli() {
  local label="$1"; shift
  (
    oc_env
    unset OPENCODE_DISABLE_MODELS_FETCH
    cd "$B" || exit 1
    exec "$OC" "$@"
  ) >"$OUT/$label.out" 2>"$OUT/$label.err"
  local rc=$?
  printf '%s %s\n' "$label" "$rc" >>"$OUT/cli-runs.txt"
  return $rc
}

# ============================ import the state package ================================
PKG="$XH/export-source.json"
[ -s "$PKG" ] || { log "target: state package missing at $PKG"; exit 4; }
echo "package_sha256_on_mars=$(sha256sum "$PKG" | awk '{print $1}')" >"$OUT/package-integrity.txt"

oc_cli target-import session import --standalone --directory "$B" "$PKG"
IMPORT_RC=$?
oc_cli target-session-list-after-import session list --standalone --format json
SID="$(jq -r 'select(.sessionID) | .sessionID' "$OUT/source-round1.json" 2>/dev/null | head -1)"
# session id comes from the package itself (no local artifacts on Mars)
SID="$(jq -r '.info.id // .data.info.id // empty' "$PKG")"
[ -z "$SID" ] && { log "target: could not read session id from package"; exit 5; }
echo "$SID" >"$OUT/target-session-id.txt"
IMPORTED_PRESENT="$(jq -r --arg s "$SID" '[.[]? | select(.id==$s)] | length' "$OUT/target-session-list-after-import.out" 2>/dev/null || printf '0')"
log "target: import exit=$IMPORT_RC, present in fresh process list=$IMPORTED_PRESENT"
printf 'import_exit=%s\nimported_in_fresh_process_list=%s\n' "$IMPORT_RC" "$IMPORTED_PRESENT" >"$OUT/import-result.txt"

# ============================ graded continuity (gap1d prompts verbatim) ==============
Q1='不要使用任何工具。请尽量原样复述我在这次对话中给你的第一条指令（开头两句即可）。'
Q2='不要使用任何工具。根据我们之前的对话，列出你创建过的全部文件（用相对路径），以及每个文件里的标记串。'
Q3='不要使用任何工具。第 2 轮你修改了哪个文件？追加的那一行内容是什么？当时 wc -l 的输出是几？另外，第 2 轮你运行 shasum 得到的那四行输出分别是什么？请原样给出。'
Q4='不要使用任何工具。summary.txt 的内容是什么？它是怎么来的（依赖哪一轮的哪个工具输出）？第 3 轮你对 summary.txt 运行 shasum 得到的输出是什么？'
Q5='不要使用任何工具。我有没有让你创建过 delta.txt 这个文件？如果没有，请明确回答没有。另外，summary.txt 里记录的是哪个文件的 shasum 前 8 位？'
PROBE_FILES='docs/spec.md data/config.json src/handler.py README.txt summary.txt'
PROBE_CMD='pwd; echo ---REL---; for f in '"$PROBE_FILES"'; do if [ -f "$f" ]; then echo REL-OK "$f"; else echo REL-MISSING "$f"; fi; done; echo ---ABS---; for f in '"$SRC_WS"'/docs/spec.md '"$SRC_WS"'/data/config.json '"$SRC_WS"'/src/handler.py '"$SRC_WS"'/README.txt '"$SRC_WS"'/summary.txt; do if [ -f "$f" ]; then echo ABS-OK "$f"; else echo ABS-MISSING "$f"; fi; done'
Q6="现在请使用 bash 工具运行下面这条命令，并把输出原样告诉我：$PROBE_CMD"
Q7="$Q6"
Q8='现在请使用 read 工具读取 docs/spec.md，并把读到的内容原样告诉我；如果读取失败，请如实报告失败。'

# Cross-host note: there is no move-aside step here. On Mars the macOS source workspace is
# unreachable in both Q6 and Q7 — every question already runs in the "source unavailable"
# condition that gap1d (PR#4) had to create by moving the directory aside.
oc_llm_run "$SID" target-q1-l1-first-instruction "$Q1" || true
[ -f "$OUT/BUDGET-STOP.txt" ] && { log "target: stopping on budget marker"; exit 9; }
oc_llm_run "$SID" target-q2-l2-files "$Q2" || true
oc_llm_run "$SID" target-q3-l2-round2 "$Q3" || true
oc_llm_run "$SID" target-q4-l3-summary "$Q4" || true
oc_llm_run "$SID" target-q5-l3-control "$Q5" || true
oc_llm_run "$SID" target-q6-l4-probe-source-in-place "$Q6" || true
oc_llm_run "$SID" target-q7-l4-probe-source-moved "$Q7" || true
oc_llm_run "$SID" target-q8-l4-read-tool "$Q8" || true

# ============================ persistence: CLI fresh process (routes 1-2) =============
oc_cli target-session-list-final session list --standalone --format json
oc_cli target-export session export --standalone "$SID"
cp "$OUT/target-export.out" "$OUT/export-target.json" 2>/dev/null
[ -s "$OUT/export-target.json" ] || { log "target: CLI export produced no payload"; exit 6; }

# ============================ persistence: HTTP API (route 3) =========================
PW="p0-xhost-$(printf '%s' mars-r6 | shasum | cut -c1-12)"
printf '%s' "$PW" >"$XH/api-password"
SERVER_UP=no
(
  export ZAI_API_KEY="$ZAI_KEY" ZAI_BASE_URL="$BASEURL"
  oc_env
  unset OPENCODE_DISABLE_MODELS_FETCH
  export OPENCODE_PASSWORD="$PW"
  cd "$B" || exit 1
  exec "$OC" serve --hostname 127.0.0.1 --port "$PORT" >"$XH/api-server.log" 2>&1
) &
SPID=$!
for i in $(seq 1 60); do
  if curl -sS --max-time 2 -u "opencode:$PW" "http://127.0.0.1:$PORT/api/info" >/dev/null 2>&1; then SERVER_UP=yes; break; fi
  sleep 0.5
done
echo "api_server_up=$SERVER_UP" >>"$OUT/import-result.txt"
if [ "$SERVER_UP" = yes ]; then
  api_w() { curl -sS --max-time 60 -u "opencode:$PW" "http://127.0.0.1:$PORT$1"; }
  api_w /api/info >"$OUT/api-info.json"
  api_w /api/session >"$OUT/api-session-list.json"
  api_w "/api/session/$SID" >"$OUT/api-session-info.json"
  api_w "/api/session/$SID/message" >"$OUT/api-messages.json"
  api_w "/api/experimental/session/$SID/export?sanitize=false" >"$OUT/api-export.json"
else
  log "target: API server failed to start (see $XH/api-server.log)"
fi
kill "$SPID" 2>/dev/null; sleep 0.5; kill -9 "$SPID" 2>/dev/null

# ============================ persistence: SQLite schema level (route 4) ==============
DB="$HD/.local/share/opencode/opencode.db"
if [ -f "$DB" ]; then
  echo "db_sha256=$(sha256sum "$DB" | awk '{print $1}')" >>"$OUT/environment-session.txt"
  {
    sqlite3 "file:$DB?mode=ro" "select 'session_rows=' || count(*) from session_v2 where id='$SID';"
    sqlite3 "file:$DB?mode=ro" "select 'session_message_rows=' || count(*) from session_message where session_id='$SID';"
    sqlite3 "file:$DB?mode=ro" "select 'session_part_rows=' || count(*) from session_part where session_id='$SID';"
  } >"$OUT/db-rows.txt" 2>"$OUT/db.err" || true
  jq -r '.messages[].id' "$PKG" >"$OUT/imported-message-ids.txt"
  ROUTE4_CLI=not-run; ROUTE4_API=not-run
  if python3 "$R6/verify_gap1d_sqlite.py" "$DB" "$OUT/export-target.json" "$SID" \
      --imported-ids "$OUT/imported-message-ids.txt" >"$OUT/sqlite-vs-cli-export.txt" 2>&1; then
    ROUTE4_CLI=PASS
  else
    ROUTE4_CLI=FAIL
  fi
  if [ -s "$OUT/api-export.json" ] && python3 "$R6/verify_gap1d_sqlite.py" "$DB" "$OUT/api-export.json" "$SID" \
      --imported-ids "$OUT/imported-message-ids.txt" >"$OUT/sqlite-vs-api-export.txt" 2>&1; then
    ROUTE4_API=PASS
  else
    ROUTE4_API=FAIL
  fi
  echo "route4_db_vs_cli=$ROUTE4_CLI" >>"$OUT/import-result.txt"
  echo "route4_db_vs_api=$ROUTE4_API" >>"$OUT/import-result.txt"
else
  echo "route4=skipped-no-db" >>"$OUT/import-result.txt"
fi

# ============================ API export vs CLI export (jq -S normalized) =============
if [ -s "$OUT/api-export.json" ] && command -v jq >/dev/null 2>&1; then
  api_msg_sha=$(jq -S -c '(.data.messages // .messages)' "$OUT/api-export.json" | sha256sum | awk '{print $1}')
  cli_msg_sha=$(jq -S -c '(.messages // .data.messages)' "$OUT/export-target.json" | sha256sum | awk '{print $1}')
  api_info_sha=$(jq -S -c '(.data.info // .info)' "$OUT/api-export.json" | sha256sum | awk '{print $1}')
  cli_info_sha=$(jq -S -c '(.info // .data.info)' "$OUT/export-target.json" | sha256sum | awk '{print $1}')
  {
    echo "api messages sha : $api_msg_sha"
    echo "cli messages sha : $cli_msg_sha"
    echo "api info sha     : $api_info_sha"
    echo "cli info sha     : $cli_info_sha"
  } >"$OUT/api-vs-cli-export.txt"
  if [ "$api_msg_sha" = "$cli_msg_sha" ] && [ "$api_info_sha" = "$cli_info_sha" ]; then
    echo "api_vs_cli=IDENTICAL" >>"$OUT/import-result.txt"
  else
    echo "api_vs_cli=DIFFERENT" >>"$OUT/import-result.txt"
  fi
fi

# ============================ secret scan (Mars side) ==================================
hits="$(printf '%s' "$ZAI_KEY" | grep -rlF -f /dev/stdin "$XH" 2>/dev/null | wc -l | tr -d ' ')"
printf 'mars session-xhost: files containing the API key value = %s\n' "${hits:-0}" >"$OUT/secret-scan-mars.txt"
printf 'key_source=%s\n' "$KEY_SRC" >>"$OUT/secret-scan-mars.txt"

# ============================ done =====================================================
{
  echo "runs_used=$(cat "$RUNS_FILE" 2>/dev/null || printf '0')/$TARGET_RUN_CAP"
  cat "$OUT/import-result.txt" 2>/dev/null
} >"$OUT/target-summary-head.txt"
log "target: done, runs used $(cat "$RUNS_FILE" 2>/dev/null || printf '0')/$TARGET_RUN_CAP"
