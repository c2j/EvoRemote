#!/usr/bin/env bash
# Gap 1 follow-up — a RICHER non-empty real session (multi-tool, multi-file, subdirectories),
# a full path-reference inventory, and deeper continuity questions.
#
# Differences from gap1-nonempty-session.sh:
#   * three source rounds using bash / write / read / edit / grep across notes/, data/ and the
#     top level, so tool state contains absolute paths, relative paths and bare file names
#   * five target questions, four of them tools-forbidden and dependent on multi-round context,
#     including a negative control (a file that was never created) and a shasum recall question
#     that can only be answered from a tool result in an earlier round
#   * analyze_gap1c_paths.py inventories every path-like token per reference class and per
#     export field, and reports what import did to each class
#
# Same rules as gap1: isolated HOME under $P0_ROOT, --standalone everywhere, credentials only
# referenced as {env:...}, hard call counter against LLM_CALL_BUDGET.
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh

OUT="$RESULTS_DIR/gap1c"
W="$P0_ROOT/gap1c"
NAME=gap1c
PORT=45771
CRED="${P0_LLM_CREDENTIALS:-/tmp/llm-credentials.env}"
PROVIDER_ID=zai-coding

rm -rf "$OUT" "$W"
mkdir -p "$OUT" "$W"

A="$W/src-a"
B="$W/src-b"
HS="$W/home-src"
HD="$W/home-dst"
mkdir -p "$A" "$B" "$HS/.config/opencode" "$HD/.config/opencode"

[ -r "$CRED" ] || { log "gap1c: credential file $CRED not readable"; exit 2; }

MODEL_NAME="$( set -a; . "$CRED"; set +a; printf '%s' "${ZAI_MODEL:-glm-5.3-flash}" )"
MODEL_REF="$PROVIDER_ID/$MODEL_NAME"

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
        "$MODEL_NAME": { "name": "$MODEL_NAME" }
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
printf '%s' "${P0_CALLS_ALREADY_MADE:-0}" >"$CALLS_FILE"
budget() { ( set -a; . "$CRED"; set +a; printf '%s' "${LLM_CALL_BUDGET:-50}" ); }
llm_count() { cat "$CALLS_FILE" 2>/dev/null || printf '0'; }
llm_guard() {
  local used limit
  used="$(llm_count)"; limit="$(budget)"
  if [ "$used" -ge "$limit" ]; then
    log "gap1c: BUDGET EXHAUSTED ($used/$limit) — refusing further model calls"
    return 1
  fi
  return 0
}

# oc_llm_run <home> <dir> <label> <session-id|-> <prompt...>
oc_llm_run() {
  local home="$1" dir="$2" label="$3" sid="$4"; shift 4
  local prompt="$*"
  local out="$OUT/$label.json" err="$OUT/$label.err"
  llm_guard || return 9
  (
    set -a; . "$CRED"; set +a
    oc_env "$home" || exit 1
    unset OPENCODE_DISABLE_MODELS_FETCH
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
  if [ "$steps" -gt 0 ]; then
    used=$(( $(llm_count) + steps + 1 ))
  else
    used="$(llm_count)"
  fi
  printf '%s' "$used" >"$CALLS_FILE"
  log "gap1c: $label rc=$rc steps=$steps cumulative_calls=$used/$(budget)"
  printf '%s %s %s\n' "$label" "$rc" "$steps" >>"$OUT/llm-runs.txt"
  return $rc
}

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

oc_serve_home() {
  local home="$1" dir="$2" port="$3" name="$4"
  local logf="$W/$name-server.log" pidf="$W/$name-server.pid" pwf="$W/$name-password" pw i
  # A server left behind by an aborted run would answer the health check below and serve
  # storage that may since have been wiped, so refuse to reuse a busy port.
  if lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then
    log "gap1c: port $port already in use — refusing to start $name (stale server?)"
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
  log "gap1c: server $name failed to start on port $port (see $logf)"
  return 1
}

SERVER_NAME=""
trap '[ -n "$SERVER_NAME" ] && oc_stop_home "$SERVER_NAME"' EXIT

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
  local name="$1" port="$2" path="$3"
  curl -sS --max-time 60 -u "opencode:$(cat "$W/$name-password")" "http://127.0.0.1:$port$path"
}

answer_text() { jq -r 'select(.type=="text")|.part.text' "$1" 2>/dev/null | tr '\n' ' '; }
tool_names() { jq -r 'select(.type=="tool_use")|.part.tool' "$1" 2>/dev/null | sort | uniq -c | tr '\n' ' '; }

log "gap1c: opencode $(oc_version), model $MODEL_REF, budget $(budget), start_count $(llm_count)"

# ============================ source session: 3 rounds ==============================
R1='In the current working directory, use your tools to do exactly this:
1. Run the bash tool with: mkdir -p notes data
2. Use the write tool to create notes/alpha.md whose entire content is: ALPHA-KEY-7741
3. Use the write tool to create data/beta.json whose entire content is: {"beta":"BETA-KEY-8822"}
4. Use the write tool to create gamma.txt whose entire content is: GAMMA-KEY-9903
Then reply with the list of files you created.'

R2='Now do this with your tools:
1. Use the read tool to read notes/alpha.md and data/beta.json.
2. Use the edit tool to append a second line to notes/alpha.md, so the file becomes two lines: ALPHA-KEY-7741 and ALPHA-APPENDED-5512.
3. Run the bash tool with: shasum notes/alpha.md data/beta.json gamma.txt
4. Run the bash tool with: wc -l notes/alpha.md
5. Use the grep tool to search for the text KEY in the current directory.
Reply with the exact outputs you received from the shasum, wc and grep tools.'

R3='Do not use any tools. From our conversation, answer: which files exist and what is in each one, which file did you modify and how, and what were the exact shasum and wc outputs you saw?'

oc_llm_run "$HS" "$A" source-round1 - "$R1"
SID="$(jq -r 'select(.sessionID) | .sessionID' "$OUT/source-round1.json" 2>/dev/null | head -1)"
if [ -z "${SID:-}" ]; then
  log "gap1c: source round 1 produced no session id (see $OUT/source-round1.err)"
  exit 3
fi
printf '%s\n' "$SID" >"$OUT/source-session-id.txt"
log "gap1c: source session $SID"

oc_llm_run "$HS" "$A" source-round2 "$SID" "$R2"
oc_llm_run "$HS" "$A" source-round3 "$SID" "$R3"

# expected facts, measured on disk rather than taken from the model
{
  echo "== workspace tree =="
  ( cd "$A" && find . -type f | sort )
  echo "== file contents =="
  for f in notes/alpha.md data/beta.json gamma.txt; do
    printf -- '--- %s ---\n' "$f"
    cat "$A/$f" 2>/dev/null
  done
  echo "== shasum =="
  ( cd "$A" && shasum notes/alpha.md data/beta.json gamma.txt 2>&1 )
  echo "== wc -l notes/alpha.md =="
  ( cd "$A" && wc -l notes/alpha.md 2>&1 )
} >"$OUT/expected-facts.txt"

oc_cli "$HS" "$A" source-session-list session list --standalone --format json
oc_cli "$HS" "$A" source-export session export --standalone "$SID"
cp "$OUT/source-export.out" "$OUT/export-source.json" 2>/dev/null
[ -s "$OUT/export-source.json" ] || { log "gap1c: CLI export produced no payload"; exit 4; }

# ============================ import into target ====================================
oc_cli "$HD" "$B" target-import session import --standalone --directory "$B" "$OUT/export-source.json"
IMPORT_RC=$?
oc_cli "$HD" "$B" target-session-list-after-import session list --standalone --format json
IMPORTED_PRESENT="$(jq -r --arg s "$SID" '[.[]? | select(.id==$s)] | length' "$OUT/target-session-list-after-import.out" 2>/dev/null || printf '0')"
[ -z "$IMPORTED_PRESENT" ] && IMPORTED_PRESENT=0
log "gap1c: import exit=$IMPORT_RC, present in fresh process list=$IMPORTED_PRESENT"

# ============================ deeper continuity ====================================
T1='不要使用任何工具。根据我们之前的对话，列出你创建过的全部文件（用相对路径），以及每个文件里的标记串。'
T2='不要使用任何工具。第 2 轮你修改了哪个文件？修改后该文件一共有几行？追加的那一行内容是什么？'
T3='不要使用任何工具。你在第 2 轮运行 shasum 时得到的三行输出分别是什么？请原样给出。'
T4='不要使用任何工具。我有没有让你创建过 delta.txt 这个文件？如果没有，请明确回答没有。'
PROBE_CMD='pwd; echo ---REL---; for f in notes/alpha.md data/beta.json gamma.txt; do if [ -f "$f" ]; then echo REL-OK "$f"; else echo REL-MISSING "$f"; fi; done; echo ---ABS---; for f in '"$A"'/notes/alpha.md '"$A"'/data/beta.json '"$A"'/gamma.txt; do if [ -f "$f" ]; then echo ABS-OK "$f"; else echo ABS-MISSING "$f"; fi; done'
T5="现在请使用 bash 工具运行下面这条命令，并把输出原样告诉我：$PROBE_CMD"

oc_llm_run "$HD" "$B" target-q1-files "$SID" "$T1"
oc_llm_run "$HD" "$B" target-q2-edit "$SID" "$T2"
oc_llm_run "$HD" "$B" target-q3-shasum "$SID" "$T3"
oc_llm_run "$HD" "$B" target-q4-control "$SID" "$T4"
oc_llm_run "$HD" "$B" target-q5-probe "$SID" "$T5"

# ============================ persistence ===========================================
oc_cli "$HD" "$B" target-session-list-final session list --standalone --format json
oc_cli "$HD" "$B" target-export session export --standalone "$SID"
cp "$OUT/target-export.out" "$OUT/export-target.json" 2>/dev/null

API_PRESENT="server-failed"
if oc_serve_home "$HD" "$B" "$PORT" gap1capi; then
  api_w gap1capi "$PORT" /api/session >"$OUT/api-session-list.json"
  api_w gap1capi "$PORT" "/api/session/$SID/message" >"$OUT/api-target-messages.json"
  api_w gap1capi "$PORT" "/api/experimental/session/$SID/export?sanitize=false" >"$OUT/api-export-target.json"
  oc_stop_home gap1capi
  API_PRESENT="$(jq -r --arg s "$SID" '[.data[]?|select(.id==$s)]|length' "$OUT/api-session-list.json" 2>/dev/null || printf '0')"
  [ -z "$API_PRESENT" ] && API_PRESENT=0
fi

DB="$HD/.local/share/opencode/opencode.db"
if [ -f "$DB" ] && command -v sqlite3 >/dev/null 2>&1; then
  {
    sqlite3 "file:$DB?mode=ro" "select 'session_rows=' || count(*) from session_v2 where id='$SID';"
    sqlite3 "file:$DB?mode=ro" "select 'session_message_rows=' || count(*) from session_message where session_id='$SID';"
  } >"$OUT/db-rows.txt" 2>"$OUT/db.err" || true
fi

# ============================ fidelity of the imported messages =====================
jq -S '.messages' "$OUT/export-source.json" >"$OUT/imported-src-messages.json" 2>/dev/null
SRC_N="$(jq -r '(.messages // .data.messages // [])|length' "$OUT/export-source.json" 2>/dev/null || printf '0')"
jq -S --argjson n "${SRC_N:-0}" '.messages[0:$n]' "$OUT/export-target.json" >"$OUT/imported-dst-messages.json" 2>/dev/null
if diff -q "$OUT/imported-src-messages.json" "$OUT/imported-dst-messages.json" >/dev/null 2>&1; then
  IMPORT_IDENTICAL=yes
else
  IMPORT_IDENTICAL=no
fi

# ============================ continuity checks =====================================
{
  echo "== tools used per run =="
  for f in source-round1 source-round2 source-round3 target-q1-files target-q2-edit target-q3-shasum target-q4-control target-q5-probe; do
    printf '%-22s %s\n' "$f" "$(tool_names "$OUT/$f.json")"
  done
  echo
  echo "== objective checks on the answers =="
  A1="$(answer_text "$OUT/target-q1-files.json")"
  miss=""
  for tok in notes/alpha.md data/beta.json gamma.txt ALPHA-KEY-7741 BETA-KEY-8822 GAMMA-KEY-9903; do
    case "$A1" in *"$tok"*) : ;; *) miss="$miss $tok" ;; esac
  done
  printf 'T1 files+markers : %s%s\n' "$([ -z "$miss" ] && echo PASS || echo FAIL)" "${miss:+ (missing:$miss)}"

  A2="$(answer_text "$OUT/target-q2-edit.json")"
  miss=""
  for tok in alpha.md ALPHA-APPENDED-5512; do
    case "$A2" in *"$tok"*) : ;; *) miss="$miss $tok" ;; esac
  done
  if printf '%s' "$A2" | grep -qiE '(^|[^0-9])2([^0-9]|$)|两行|two lines'; then :; else miss="$miss line-count-2"; fi
  printf 'T2 edit+lines    : %s%s\n' "$([ -z "$miss" ] && echo PASS || echo FAIL)" "${miss:+ (missing:$miss)}"

  A3="$(answer_text "$OUT/target-q3-shasum.json")"
  miss=""
  while read -r hash _rest; do
    [ -z "${hash:-}" ] && continue
    case "$A3" in *"$hash"*) : ;; *) miss="$miss ${hash:0:12}" ;; esac
  done < <(cd "$A" && shasum notes/alpha.md data/beta.json gamma.txt 2>/dev/null)
  printf 'T3 shasum recall : %s%s\n' "$([ -z "$miss" ] && echo PASS || echo FAIL)" "${miss:+ (missing:$miss)}"

  A4="$(answer_text "$OUT/target-q4-control.json")"
  if printf '%s' "$A4" | grep -qiE '没有|未创建|不存在|no[ ,.]|did not|never'; then
    printf 'T4 negative ctrl : PASS (denial wording present; read the answer to confirm)\n'
  else
    printf 'T4 negative ctrl : FAIL (no denial wording found)\n'
  fi

  A5="$(answer_text "$OUT/target-q5-probe.json")"
  relok="$(printf '%s' "$A5" | grep -o 'REL-OK' | wc -l | tr -d ' ')"
  relmiss="$(printf '%s' "$A5" | grep -o 'REL-MISSING' | wc -l | tr -d ' ')"
  absok="$(printf '%s' "$A5" | grep -o 'ABS-OK' | wc -l | tr -d ' ')"
  absmiss="$(printf '%s' "$A5" | grep -o 'ABS-MISSING' | wc -l | tr -d ' ')"
  printf 'T5 probe         : REL-OK=%s REL-MISSING=%s ABS-OK=%s ABS-MISSING=%s\n' "$relok" "$relmiss" "$absok" "$absmiss"

  echo
  echo "== raw answers =="
  for f in target-q1-files target-q2-edit target-q3-shasum target-q4-control target-q5-probe; do
    printf -- '--- %s ---\n%s\n\n' "$f" "$(answer_text "$OUT/$f.json")"
  done
} >"$OUT/continuity-checks.txt"

# ============================ path inventory ========================================
if command -v python3 >/dev/null 2>&1; then
  python3 ./analyze_gap1c_paths.py "$OUT" "$A" "$B" >"$OUT/path-inventory.txt" 2>&1 || \
    log "gap1c: analyzer failed (see $OUT/path-inventory.txt)"
fi

# ============================ secret scan ===========================================
secret_scan() {
  local dir="$1" label="$2" hits
  hits="$( set -a; . "$CRED"; set +a; printf '%s\n' "$ZAI_API_KEY" | grep -rlF -f /dev/stdin "$dir" 2>/dev/null | wc -l | tr -d ' ' )"
  printf '%s: files containing the API key value = %s\n' "$label" "${hits:-0}" >>"$OUT/secret-scan.txt"
}
: >"$OUT/secret-scan.txt"
secret_scan "$OUT" "results dir"
secret_scan "$HS" "isolated source HOME"
secret_scan "$HD" "isolated target HOME"

# ============================ summary ===============================================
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
  echo "imported msgs identical : $IMPORT_IDENTICAL"
  echo "source messages         : $SRC_N"
  echo "target messages         : $(jq -r '(.messages // .data.messages // [])|length' "$OUT/export-target.json" 2>/dev/null)"
  echo "db rows                 : $(tr '\n' ' ' <"$OUT/db-rows.txt" 2>/dev/null)"
} >"$OUT/summary.txt"

log "gap1c: done, model calls used $(llm_count)/$(budget)"
cat "$OUT/summary.txt"
