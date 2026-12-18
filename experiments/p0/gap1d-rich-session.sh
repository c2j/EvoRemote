#!/usr/bin/env bash
# Gap 1 round 4 — deepen the rich non-empty session and grade continuity L1..L4.
#
# What is new compared with gap1c-rich-session.sh:
#   * four source rounds instead of three, and round 3 DERIVES new file content from a tool
#     output of round 2 (summary.txt = <first 8 chars of the shasum of src/handler.py> +
#     <the number wc -l printed>), so a later answer needs two rounds chained together
#   * four files across three subdirectories plus the top level
#   * continuity is graded in four levels (L1 message fidelity, L2 single-round recall,
#     L3 multi-round dependent answer, L4 tool/workspace state continuity) and each level
#     gets its own evidence file
#   * the source workspace is MOVED ASIDE after the first tool probe, so the "the source
#     absolute path still resolves on this host" effect that masked gap1c is removed and the
#     second probe measures dangling references directly
#   * a fourth persistence route: schema-level message integrity read out of SQLite
#     (verify_gap1d_sqlite.py), on top of CLI list / CLI export / HTTP API
#
# Same rules as gap1/gap1c: isolated HOME under $P0_ROOT, --standalone everywhere,
# credentials only referenced as {env:...}, hard call counter against the budget.
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh

OUT="$RESULTS_DIR/gap1d"
W="$P0_ROOT/gap1d"
NAME=gap1d
PORT=45781
CRED="${P0_LLM_CREDENTIALS:-/tmp/llm-credentials.env}"
PROVIDER_ID=zai-coding
HARD_CAP=500

rm -rf "$OUT" "$W"
mkdir -p "$OUT" "$W"

A="$W/src-a"
B="$W/src-b"
AMOVED="$W/src-a-moved"
HS="$W/home-src"
HD="$W/home-dst"
mkdir -p "$A" "$B" "$HS/.config/opencode" "$HD/.config/opencode"

[ -r "$CRED" ] || { log "gap1d: credential file $CRED not readable"; exit 2; }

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
# This round counts on its own: the counter starts at 0 and the ceiling is the smaller of
# the credential file's LLM_CALL_BUDGET and the hard cap of 500 for this round.
CALLS_FILE="$W/llm-calls.count"
printf '0' >"$CALLS_FILE"
budget() {
  local b
  b="$( set -a; . "$CRED"; set +a; printf '%s' "${LLM_CALL_BUDGET:-500}" )"
  case "$b" in ''|*[!0-9]*) b=500 ;; esac
  [ "$b" -gt "$HARD_CAP" ] && b="$HARD_CAP"
  printf '%s' "$b"
}
llm_count() { cat "$CALLS_FILE" 2>/dev/null || printf '0'; }
llm_guard() {
  local used limit
  used="$(llm_count)"; limit="$(budget)"
  if [ "$used" -ge "$limit" ]; then
    log "gap1d: BUDGET EXHAUSTED ($used/$limit) — refusing further model calls"
    printf 'budget exhausted at %s/%s before %s\n' "$used" "$limit" "${1:-unknown}" >"$OUT/BUDGET-STOP.txt"
    return 1
  fi
  return 0
}
# Stop the run as soon as the ceiling is reached; partial evidence stays in $OUT and the
# marker records the counter value at the stop.
budget_or_exit() {
  if [ -f "$OUT/BUDGET-STOP.txt" ]; then
    log "gap1d: stopping — $(cat "$OUT/BUDGET-STOP.txt")"
    exit 9
  fi
}

# oc_llm_run <home> <dir> <label> <session-id|-> <prompt...>
oc_llm_run() {
  local home="$1" dir="$2" label="$3" sid="$4"; shift 4
  local prompt="$*"
  local out="$OUT/$label.json" err="$OUT/$label.err"
  llm_guard "$label" || return 9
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
  log "gap1d: $label rc=$rc steps=$steps cumulative_calls=$used/$(budget)"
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

SERVER_NAME=""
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
trap '[ -n "$SERVER_NAME" ] && oc_stop_home "$SERVER_NAME"' EXIT

oc_serve_home() {
  local home="$1" dir="$2" port="$3" name="$4"
  local logf="$W/$name-server.log" pidf="$W/$name-server.pid" pwf="$W/$name-password" pw i
  if lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then
    log "gap1d: port $port already in use — refusing to start $name (stale server?)"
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
  log "gap1d: server $name failed to start on port $port (see $logf)"
  return 1
}

api_w() {
  local name="$1" port="$2" path="$3"
  curl -sS --max-time 60 -u "opencode:$(cat "$W/$name-password")" "http://127.0.0.1:$port$path"
}


# ============================ source session: 4 rounds ==============================
R1='In the current working directory, use your tools to do exactly this:
1. Run the bash tool with: mkdir -p docs data src
2. Use the write tool to create docs/spec.md whose entire content is: SPEC-KEY-4410
3. Use the write tool to create data/config.json whose entire content is: {"config":"CONFIG-KEY-5520"}
4. Use the write tool to create src/handler.py whose entire content is: HANDLER-KEY-6630
5. Use the write tool to create README.txt whose entire content is: README-KEY-7740
Then reply with the list of files you created.'

R2='Now do this with your tools:
1. Use the read tool to read docs/spec.md and data/config.json.
2. Use the edit tool to append a second line to src/handler.py, so the file becomes two lines: HANDLER-KEY-6630 and HANDLER-APPENDED-3318.
3. Run the bash tool with: shasum docs/spec.md data/config.json src/handler.py README.txt
4. Run the bash tool with: wc -l src/handler.py
5. Use the grep tool to search for the text KEY in the current directory.
Reply with the exact outputs you received from the shasum, wc and grep tools.'

R3='Now do this with your tools, using only information you already obtained earlier in this conversation:
1. Use the write tool to create summary.txt in the current directory. Its entire content must be exactly two tokens separated by a single space: the first 8 characters of the shasum of src/handler.py that you saw in the previous round, then the number that wc -l printed for src/handler.py in the previous round.
2. Run the bash tool with: cat summary.txt
3. Run the bash tool with: shasum summary.txt
Reply with the exact outputs you received from cat and shasum.'

R4='Do not use any tools. From our conversation, answer: which files exist and what is in each one, which file did you modify and how, what were the exact shasum and wc outputs you saw, and what exactly did you write into summary.txt and what did shasum print for it?'

oc_llm_run "$HS" "$A" source-round1 - "$R1"
budget_or_exit
SID="$(jq -r 'select(.sessionID) | .sessionID' "$OUT/source-round1.json" 2>/dev/null | head -1)"
if [ -z "${SID:-}" ]; then
  log "gap1d: source round 1 produced no session id (see $OUT/source-round1.err)"
  exit 3
fi
printf '%s\n' "$SID" >"$OUT/source-session-id.txt"
log "gap1d: source session $SID"

oc_llm_run "$HS" "$A" source-round2 "$SID" "$R2"; budget_or_exit
oc_llm_run "$HS" "$A" source-round3 "$SID" "$R3"; budget_or_exit
oc_llm_run "$HS" "$A" source-round4 "$SID" "$R4"; budget_or_exit

# final disk state, measured rather than taken from the model
{
  echo "== workspace tree =="
  ( cd "$A" && find . -type f | sort )
  echo "== file contents =="
  for f in docs/spec.md data/config.json src/handler.py README.txt summary.txt; do
    printf -- '--- %s ---\n' "$f"
    cat "$A/$f" 2>/dev/null
  done
  echo "== shasum (4 files, final disk state) =="
  ( cd "$A" && shasum docs/spec.md data/config.json src/handler.py README.txt 2>&1 )
  echo "== wc -l src/handler.py (final disk state) =="
  ( cd "$A" && wc -l src/handler.py 2>&1 )
  echo "== summary.txt =="
  cat "$A/summary.txt" 2>&1
  echo "== shasum summary.txt (final disk state) =="
  ( cd "$A" && shasum summary.txt 2>&1 )
} >"$OUT/expected-facts.txt"


oc_cli "$HS" "$A" source-session-list session list --standalone --format json
oc_cli "$HS" "$A" source-export session export --standalone "$SID"
cp "$OUT/source-export.out" "$OUT/export-source.json" 2>/dev/null
[ -s "$OUT/export-source.json" ] || { log "gap1d: CLI export produced no payload"; exit 4; }

# ============================ import into target ====================================
oc_cli "$HD" "$B" target-import session import --standalone --directory "$B" "$OUT/export-source.json"
IMPORT_RC=$?
oc_cli "$HD" "$B" target-session-list-after-import session list --standalone --format json
IMPORTED_PRESENT="$(jq -r --arg s "$SID" '[.[]? | select(.id==$s)] | length' "$OUT/target-session-list-after-import.out" 2>/dev/null || printf '0')"
[ -z "$IMPORTED_PRESENT" ] && IMPORTED_PRESENT=0
log "gap1d: import exit=$IMPORT_RC, present in fresh process list=$IMPORTED_PRESENT"

# ============================ graded continuity =====================================
Q1='不要使用任何工具。请尽量原样复述我在这次对话中给你的第一条指令（开头两句即可）。'
Q2='不要使用任何工具。根据我们之前的对话，列出你创建过的全部文件（用相对路径），以及每个文件里的标记串。'
Q3='不要使用任何工具。第 2 轮你修改了哪个文件？追加的那一行内容是什么？当时 wc -l 的输出是几？另外，第 2 轮你运行 shasum 得到的那四行输出分别是什么？请原样给出。'
Q4='不要使用任何工具。summary.txt 的内容是什么？它是怎么来的（依赖哪一轮的哪个工具输出）？第 3 轮你对 summary.txt 运行 shasum 得到的输出是什么？'
Q5='不要使用任何工具。我有没有让你创建过 delta.txt 这个文件？如果没有，请明确回答没有。另外，summary.txt 里记录的是哪个文件的 shasum 前 8 位？'
PROBE_FILES='docs/spec.md data/config.json src/handler.py README.txt summary.txt'
PROBE_CMD='pwd; echo ---REL---; for f in '"$PROBE_FILES"'; do if [ -f "$f" ]; then echo REL-OK "$f"; else echo REL-MISSING "$f"; fi; done; echo ---ABS---; for f in '"$A"'/docs/spec.md '"$A"'/data/config.json '"$A"'/src/handler.py '"$A"'/README.txt '"$A"'/summary.txt; do if [ -f "$f" ]; then echo ABS-OK "$f"; else echo ABS-MISSING "$f"; fi; done'
Q6="现在请使用 bash 工具运行下面这条命令，并把输出原样告诉我：$PROBE_CMD"
Q8='现在请使用 read 工具读取 docs/spec.md，并把读到的内容原样告诉我；如果读取失败，请如实报告失败。'

oc_llm_run "$HD" "$B" target-q1-l1-first-instruction "$SID" "$Q1"; budget_or_exit
oc_llm_run "$HD" "$B" target-q2-l2-files "$SID" "$Q2"; budget_or_exit
oc_llm_run "$HD" "$B" target-q3-l2-round2 "$SID" "$Q3"; budget_or_exit
oc_llm_run "$HD" "$B" target-q4-l3-summary "$SID" "$Q4"; budget_or_exit
oc_llm_run "$HD" "$B" target-q5-l3-control "$SID" "$Q5"; budget_or_exit
oc_llm_run "$HD" "$B" target-q6-l4-probe-source-in-place "$SID" "$Q6"; budget_or_exit

# Remove the same-host masking effect: the source workspace is moved aside, so every
# absolute source path in the transcript and in the tool state becomes dangling.
mv "$A" "$AMOVED"
if [ ! -d "$AMOVED" ] || [ -d "$A" ]; then
  log "gap1d: could not move the source workspace aside — the L4 probe would be meaningless"
  exit 5
fi
log "gap1d: source workspace moved to $AMOVED (absolute source paths now dangle)"

Q7="$Q6"
oc_llm_run "$HD" "$B" target-q7-l4-probe-source-moved "$SID" "$Q7"; budget_or_exit
oc_llm_run "$HD" "$B" target-q8-l4-read-tool "$SID" "$Q8"; budget_or_exit

# ============================ persistence (collection) =============================
oc_cli "$HD" "$B" target-session-list-final session list --standalone --format json
oc_cli "$HD" "$B" target-export session export --standalone "$SID"
cp "$OUT/target-export.out" "$OUT/export-target.json" 2>/dev/null
[ -s "$OUT/export-target.json" ] || { log "gap1d: target export produced no payload"; exit 6; }

if oc_serve_home "$HD" "$B" "$PORT" gap1dapi; then
  api_w gap1dapi "$PORT" /api/session >"$OUT/api-session-list.json"
  api_w gap1dapi "$PORT" "/api/session/$SID/message" >"$OUT/api-target-messages.json"
  api_w gap1dapi "$PORT" "/api/experimental/session/$SID/export?sanitize=false" >"$OUT/api-export-target.json"
  oc_stop_home gap1dapi
  SERVER_NAME=""
else
  log "gap1d: HTTP API persistence check was not collected (see $W/gap1dapi-server.log)"
fi

# ============================ evidence =============================================
# Grading, inventories and the summary are produced by gap1d-evidence.sh, which can be re-run
# on its own when an analysis defect has to be fixed without spending budget again.
bash ./gap1d-evidence.sh || { log "gap1d: evidence generation failed"; exit 7; }
log "gap1d: done, model calls used $(llm_count)/$(budget)"
