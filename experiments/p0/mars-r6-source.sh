#!/usr/bin/env bash
# EvoRemote P0 round 6 — cross-host session verification, LOCAL SOURCE SIDE (macOS).
# Builds a non-empty real model session in an isolated HOME with the exact gap1d (PR#4)
# source protocol (rounds R1..R4, same prompts byte-for-byte), then exports the state
# package for transfer to Mars. Stops after export: the target side runs on Mars.
#
# Budget: this script issues at most 4 `opencode run` invocations (R1..R4). The task's
# construction budget is <=12; the round's total cap is 20 runs across both hosts
# (4 here + 8 target questions on Mars). The PR#4-style observable step counter is
# recorded separately in llm-runs.txt / summary.txt and is NOT the budget unit here.
#
# Secrets: provider config only references {env:ZAI_API_KEY}; the key comes from
# /tmp/llm-credentials.env (mode 0600, outside the repo) via environment per run and is
# never written to any file in the repo, the package, or the isolated HOMEs.
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh

P0_ROOT="${P0_ROOT:-/private/var/folders/xh/8xyzggmj4jg02gnjyxwwbnb00000gn/T/opencode/mars-r6/p0root}"
OUT="${OUT:-/Users/c2j/orca/workspaces/EvoRemote/moray/experiments/p0/results/mars-r6}"
W="$P0_ROOT/mars-r6"
CRED="${P0_LLM_CREDENTIALS:-/tmp/llm-credentials.env}"
PROVIDER_ID=zai-coding
CONSTRUCT_RUN_CAP=12
RUNS_FILE="$W/llm-runs.count"

rm -rf "$OUT" "$W"
mkdir -p "$OUT" "$W"

A="$W/src-a"
HS="$W/home-src"
mkdir -p "$A" "$HS/.config/opencode"

[ -r "$CRED" ] || { log "mars-r6-source: credential file $CRED not readable"; exit 2; }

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

# --- run budget (counts `opencode run` invocations) ----------------------------------
runs_count() { cat "$RUNS_FILE" 2>/dev/null || printf '0'; }
run_guard() {
  local used
  used="$(runs_count)"
  if [ "$used" -ge "$CONSTRUCT_RUN_CAP" ]; then
    log "mars-r6-source: RUN BUDGET EXHAUSTED ($used/$CONSTRUCT_RUN_CAP)"
    printf 'construction run budget exhausted at %s/%s\n' "$used" "$CONSTRUCT_RUN_CAP" >"$OUT/BUDGET-STOP.txt"
    return 1
  fi
  return 0
}

# oc_llm_run <home> <dir> <label> <session-id|-> <prompt...>
oc_llm_run() {
  local home="$1" dir="$2" label="$3" sid="$4"; shift 4
  local prompt="$*"
  local out="$OUT/$label.json" err="$OUT/$label.err"
  run_guard || return 9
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
  used=$(( $(runs_count) + 1 ))
  printf '%s' "$used" >"$RUNS_FILE"
  log "mars-r6-source: $label rc=$rc steps=$steps cumulative_runs=$used/$CONSTRUCT_RUN_CAP"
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

# ============================ source session: 4 rounds (gap1d prompts verbatim) ======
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
rc1=$?
[ -f "$OUT/BUDGET-STOP.txt" ] && { log "mars-r6-source: stopping on budget marker"; exit 9; }
if [ "$rc1" -ne 0 ]; then log "mars-r6-source: round1 failed rc=$rc1 (see $OUT/source-round1.err)"; exit 3; fi
SID="$(jq -r 'select(.sessionID) | .sessionID' "$OUT/source-round1.json" 2>/dev/null | head -1)"
if [ -z "${SID:-}" ]; then
  log "mars-r6-source: source round 1 produced no session id (see $OUT/source-round1.err)"
  exit 3
fi
printf '%s\n' "$SID" >"$OUT/source-session-id.txt"
log "mars-r6-source: source session $SID"

oc_llm_run "$HS" "$A" source-round2 "$SID" "$R2" || { log "mars-r6-source: round2 failed"; exit 3; }
oc_llm_run "$HS" "$A" source-round3 "$SID" "$R3" || { log "mars-r6-source: round3 failed"; exit 3; }
oc_llm_run "$HS" "$A" source-round4 "$SID" "$R4" || { log "mars-r6-source: round4 failed"; exit 3; }

# final disk state, measured rather than taken from the model (same as gap1d)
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
[ -s "$OUT/export-source.json" ] || { log "mars-r6-source: CLI export produced no payload"; exit 4; }

# ============================ state package ==========================================
# The package is the CLI export JSON only: no opencode.db*, no shell output, no logs,
# no credentials (strategy carried over from PR#4).
{
  echo "package_file=export-source.json"
  echo "package_sha256=$(shasum -a 256 "$OUT/export-source.json" | awk '{print $1}')"
  echo "package_bytes=$(wc -c <"$OUT/export-source.json" | tr -d ' ')"
  echo "session_id=$SID"
  echo "message_count=$(jq -r '(.messages // .data.messages // [])|length' "$OUT/export-source.json")"
  echo "source_home=$HS"
  echo "source_workspace=$A"
  echo "source_workspace_tree:"
  ( cd "$A" && find . -type f | sort | sed 's/^/  /' )
  echo "opencode=$(oc_version)"
  echo "model=$MODEL_REF"
  echo "base_url_configured=env-ref-only"
  echo "created_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} >"$OUT/state-package-manifest.txt"

# secret scan of the package and the source isolated HOME (key passed via stdin)
{
  hits_pkg="$( set -a; . "$CRED"; set +a; printf '%s\n' "$ZAI_API_KEY" | grep -rlF -f /dev/stdin "$OUT/export-source.json" 2>/dev/null | wc -l | tr -d ' ' )"
  hits_home="$( set -a; . "$CRED"; set +a; printf '%s\n' "$ZAI_API_KEY" | grep -rlF -f /dev/stdin "$HS" 2>/dev/null | wc -l | tr -d ' ' )"
  printf 'state package: files containing the API key value = %s\n' "${hits_pkg:-0}"
  printf 'source isolated HOME: files containing the API key value = %s\n' "${hits_home:-0}"
} >"$OUT/secret-scan-source.txt"

log "mars-r6-source: done, runs used $(runs_count)/$CONSTRUCT_RUN_CAP"
