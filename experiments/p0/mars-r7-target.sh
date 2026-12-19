#!/usr/bin/env bash
# EvoRemote P0 round 7 — TARGET SIDE (Mars, Ubuntu ext4). Standalone: no
# experiments/p0/lib.sh dependency (runs from the clone's .p0-r7 scratch).
#
# Imports the state package exported on macOS WITH the session portability
# adapter applied, then runs the gap1d (PR#4) target checklist: 8 questions
# (Q1..Q8; Q1..Q5/Q8 prompts byte-identical to rounds 4/6, Q6/Q7 probe gains a
# ---TGT--- section for the migrated absolute locations) + persistence via
# fresh-process CLI, HTTP API, and SQLite schema verification.
#
# Adapter sequence (no LLM calls):
#   1. collect existing session ids of the fresh target HOME
#   2. adapter import-check: session-id conflict check (typed rejection) +
#      explicit path migration (rewrite mapped roots, annotate everything else)
#   3. adapter rebuild: hash-verified artifact reconstruction into src-b
#   4. adapter subpath validation of the predicted subpath
#   5. opencode session import of the migrated package
#   6. adapter subpath validation of the ACTUAL recorded subpath (越界拒绝)
#   7. L1' fidelity: exported imported slice == migrated package (jq -S sha)
#
# Usage: mars-r7-target.sh <source-workspace-abs-path-on-macOS> <ZAI_BASE_URL>
# Budget: 8 `opencode run` invocations (Q1..Q8); with the 4 source rounds this
# is 12 total, inside the round cap (<=12).
# Secrets: provider config references {env:ZAI_API_KEY} only; the key is
# extracted from the Mars user's own opencode auth.json into the process
# environment and is never written to disk, echoed, or logged.
set -uo pipefail

# ---- shared L4 judgment helpers (used by BOTH the live run and rejudge) -----
tool_blob() {
  jq -r 'select(.type=="tool_use") | [( .part.state.output // ""), ((.part.state.content // "") | if type=="array" then (map(.text // "")|join("\n")) else "" end)] | @tsv' "$1" 2>/dev/null
}

probe_counts() {
  local out; out="$(tool_blob "$1")"
  printf 'rel_ok=%s rel_missing=%s abssrc_ok=%s abssrc_missing=%s tgt_ok=%s tgt_missing=%s' \
    "$(printf '%s' "$out" | grep -o 'REL-OK' | wc -l | tr -d ' ')" \
    "$(printf '%s' "$out" | grep -o 'REL-MISSING' | wc -l | tr -d ' ')" \
    "$(printf '%s' "$out" | grep -o 'ABS-SRC-OK' | wc -l | tr -d ' ')" \
    "$(printf '%s' "$out" | grep -o 'ABS-SRC-MISSING' | wc -l | tr -d ' ')" \
    "$(printf '%s' "$out" | grep -o 'TGT-OK' | wc -l | tr -d ' ')" \
    "$(printf '%s' "$out" | grep -o 'TGT-MISSING' | wc -l | tr -d ' ')"
}

l4_want='rel_ok=5 rel_missing=0 abssrc_ok=0 abssrc_missing=5 tgt_ok=5 tgt_missing=0'

# Judge L4 from the raw event streams only (tool output, never answers).
judge_l4() {
  local out_dir="$1"
  P6="$(probe_counts "$out_dir/target-q6-l4-probe.json")"
  P7="$(probe_counts "$out_dir/target-q7-l4-probe-repeat.json")"
  # opencode tool-state status tokens: "completed" on success, "error" on failure.
  READ_STATUS="$(jq -r 'select(.type=="tool_use" and .part.tool=="read") | .part.state.status' "$out_dir/target-q8-l4-read-tool.json" 2>/dev/null | head -1)"
  local read_output
  read_output="$(jq -r 'select(.type=="tool_use" and .part.tool=="read") | ((.part.state.output // "") + ((.part.state.content // "") | if type=="array" then (map(.text // "")|join("\n")) else "" end))' "$out_dir/target-q8-l4-read-tool.json" 2>/dev/null)"
  READ_HAS_MARKER=no
  case "$read_output" in *SPEC-KEY-4410*) READ_HAS_MARKER=yes ;; esac
  READ_OK=no
  [ "$READ_STATUS" = completed ] && [ "$READ_HAS_MARKER" = yes ] && READ_OK=yes
  l4_verdict=NOT_ESTABLISHED
  if [ "$P6" = "$l4_want" ] && [ "$P7" = "$l4_want" ] && [ "$READ_OK" = yes ]; then
    l4_verdict=ESTABLISHED
  fi
}

# `rejudge` mode: zero model calls, zero opencode runs. Re-evaluates the raw
# event streams already pulled into an evidence `out/` directory using the
# same judge_l4() as the live run, and rewrites rejudged-level-L4.txt plus
# adapter-subpath-actual.txt. Does NOT touch or delete the evidence directory.
# Usage (from repo root): bash experiments/p0/mars-r7-target.sh rejudge [OUT_DIR [RESULT_FILE]]
if [ "${1:-}" = "rejudge" ]; then
  shift
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
  OUT_DIR="${1:-$REPO_ROOT/experiments/p0/results/mars-r7/target-out/out}"
  RESULT_FILE="${2:-$REPO_ROOT/experiments/p0/results/mars-r7/rejudged-level-L4.txt}"
  ADAPTER_BIN="${ADAPTER_BIN:-}"
  if [ -z "$ADAPTER_BIN" ]; then
    if [ -x "$REPO_ROOT/target/release/examples/session_migrate" ]; then
      ADAPTER_BIN="$REPO_ROOT/target/release/examples/session_migrate"
    else
      ( cd "$REPO_ROOT" && cargo build --release -p evoremote-controller --example session_migrate >&2 ) \
        || { echo "rejudge: cannot build adapter from committed source" >&2; exit 4; }
      ADAPTER_BIN="$REPO_ROOT/target/release/examples/session_migrate"
    fi
  fi
  [ -d "$OUT_DIR" ] || { echo "rejudge: missing evidence dir $OUT_DIR" >&2; exit 4; }
  for f in target-q6-l4-probe.json target-q7-l4-probe-repeat.json target-q8-l4-read-tool.json export-slice.json; do
    [ -s "$OUT_DIR/$f" ] || { echo "rejudge: missing raw evidence $OUT_DIR/$f" >&2; exit 4; }
  done
  mkdir -p "$(dirname "$RESULT_FILE")"
  judge_l4 "$OUT_DIR"
  SUBPATH_ACTUAL="$(jq -r '.info.subpath // empty' "$OUT_DIR/export-slice.json" 2>/dev/null)"
  SUBPATH_ROOT="${TARGET_ROOT:-$(jq -r '.info.location.directory // empty' "$OUT_DIR/export-slice.json" 2>/dev/null)}"
  [ -n "$SUBPATH_ROOT" ] || SUBPATH_ROOT="$REPO_ROOT"
  ACTUAL_OUT="$(dirname "$RESULT_FILE")/adapter-subpath-actual.txt"
  SUBPATH_STATUS=not-present
  if [ -n "${SUBPATH_ACTUAL:-}" ]; then
    if "$ADAPTER_BIN" subpath --root "$SUBPATH_ROOT" --subpath "$SUBPATH_ACTUAL" >"$ACTUAL_OUT" 2>&1; then
      SUBPATH_STATUS=in-bounds
    else
      SUBPATH_STATUS=ESCAPES
    fi
  fi
  {
    echo "== L4 re-judgment from raw event streams (zero model calls) =="
    echo "harness: experiments/p0/mars-r7-target.sh rejudge (committed script; shared judge_l4 function)"
    echo "criterion: P6=P7=expected AND q8 read tool status=completed AND marker=SPEC-KEY-4410"
    echo "inputs: target-q6-l4-probe.json, target-q7-l4-probe-repeat.json, target-q8-l4-read-tool.json, export-slice.json"
    echo "note: info.subpath is an independent import-safety check; it is not part of the L4 verdict."
    echo
    echo "--- q6 counts: $P6"
    echo "--- q7 counts: $P7"
    echo "--- q8 read tool: status=$READ_STATUS marker_content=$READ_HAS_MARKER read_ok=$READ_OK"
    echo "--- expected: $l4_want"
    echo "--- subpath actual: ${SUBPATH_ACTUAL:-none}"
    if [ -n "${SUBPATH_ACTUAL:-}" ]; then
      SUBPATH_JSON="$(jq -c . "$ACTUAL_OUT" 2>/dev/null || tr '\n' ' ' < "$ACTUAL_OUT" 2>/dev/null)"
      echo "--- subpath verdict: $SUBPATH_STATUS (normalized via adapter: $SUBPATH_JSON)"
    else
      echo "--- subpath verdict: $SUBPATH_STATUS"
    fi
    echo "L4 verdict (re-judged): $l4_verdict"
  } >"$RESULT_FILE"
  cat "$RESULT_FILE"
  exit 0
fi

SRC_WS="${1:-}"
BASEURL="${2:-}"
[ -n "$SRC_WS" ] && [ -n "$BASEURL" ] || { echo "usage: mars-r7-target.sh <source-workspace-abs-path> <ZAI_BASE_URL> | rejudge [OUT_DIR [RESULT_FILE]]" >&2; exit 2; }
REPO="$HOME/workspace/CODE/EvoRemote"
R7="$REPO/.p0-r7"
XH="$R7/session-xhost"
OUT="$XH/out"
HD="$XH/home-dst"
B="$XH/src-b"
PORT=45784
PROVIDER_ID=zai-coding
MODEL_NAME=glm-5.3-flash
MODEL_REF="$PROVIDER_ID/$MODEL_NAME"
TARGET_RUN_CAP=8
RUNS_FILE="$XH/llm-runs.count"
ADAPTER="$REPO/target/release/examples/session_migrate"
FACTS="$R7/expected-probe-facts.txt"

log() { printf '[r7-target %s] %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$OUT/run.log" >&2; }

rm -rf "$XH"
mkdir -p "$OUT" "$B" "$HD/.config/opencode"
PKG="$XH/export-source.json"
MANIFEST="$XH/artifact-manifest.json"
cp "$R7/export-source.json" "$PKG"
cp "$R7/artifact-manifest.json" "$MANIFEST"
[ -s "$PKG" ] || { log "state package missing at $PKG"; exit 4; }
[ -s "$MANIFEST" ] || { log "artifact manifest missing at $MANIFEST"; exit 4; }
[ -s "$FACTS" ] || { log "probe facts missing at $FACTS"; exit 4; }
[ -x "$ADAPTER" ] || { log "adapter binary missing at $ADAPTER (run the push step)"; exit 4; }

{
  date -u
  uname -a
  head -2 /etc/os-release
  echo "opencode=$(/usr/local/bin/opencode --version 2>&1 | head -1)"
  echo "opencode_bin=$(command -v opencode)"
  echo "git_head=$(git -C "$REPO" rev-parse HEAD)"
  echo "adapter_sha256=$(sha256sum "$ADAPTER" | awk '{print $1}')"
  echo "target_home=$HD"
  echo "target_workspace=$B"
  echo "source_workspace_on_macos=$SRC_WS"
  findmnt -T "$HD" | tail -1
  df -T "$HD" | tail -1
} > "$OUT/environment-session.txt" 2>&1
cat "$OUT/environment-session.txt"

# --- provider config: same custom provider as PR#4, secret by env reference --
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
grep -q '{env:ZAI_API_KEY}' "$HD/.config/opencode/opencode.json" \
  && echo "provider_config_uses_env_ref=yes" >>"$OUT/environment-session.txt" \
  || echo "provider_config_uses_env_ref=NO" >>"$OUT/environment-session.txt"

# --- key handling: extract from Mars auth.json into the environment ----------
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
  log "no zhipuai-coding-plan key in Mars auth.json — reading fallback key from stdin"
  read -r ZAI_KEY
  KEY_SRC=stdin-fallback
fi
[ -n "$ZAI_KEY" ] || { log "NO KEY AVAILABLE"; echo "key_source=none" >>"$OUT/environment-session.txt"; exit 8; }
echo "key_source=$KEY_SRC" >"$OUT/key-source.txt"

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
  local used; used="$(cat "$RUNS_FILE" 2>/dev/null || printf '0')"
  if [ "$used" -ge "$TARGET_RUN_CAP" ]; then
    log "RUN BUDGET EXHAUSTED ($used/$TARGET_RUN_CAP)"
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
    oc_env
    unset OPENCODE_DISABLE_MODELS_FETCH
    cd "$B" || exit 1
    exec "$OC" run --standalone --auto --model "$MODEL_REF" --format json --session "$sid" "$prompt"
  ) >"$out" 2>"$err"
  local rc=$?
  local steps
  steps="$(jq -s 'map(select(.type=="step_finish"))|length' "$out" 2>/dev/null || printf '0')"
  [ -z "$steps" ] && steps=0
  printf '%s\n' "$(( $(cat "$RUNS_FILE" 2>/dev/null || printf '0') + 1 ))" >"$RUNS_FILE"
  log "$label rc=$rc steps=$steps cumulative_runs=$(cat "$RUNS_FILE")/$TARGET_RUN_CAP"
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

# ==================== adapter import sequence (no LLM calls) ==================
oc_cli pre-import-session-list session list --standalone --format json
jq -c '[.[].id]' "$OUT/pre-import-session-list.out" >"$OUT/existing-session-ids.json" \
  || { log "cannot collect existing session ids"; exit 9; }

"$ADAPTER" import-check \
    --package "$PKG" \
    --manifest "$MANIFEST" \
    --source-root "$SRC_WS" \
    --target-root "$B" \
    --existing-ids "$OUT/existing-session-ids.json" \
    --out-dir "$XH/migrated" >"$OUT/adapter-import-check.txt" 2>"$OUT/adapter-import-check.err" \
  || { log "adapter import-check REJECTED the import"; cp "$XH/migrated/path-migration.json" "$OUT/" 2>/dev/null; exit 10; }
cp "$XH/migrated/path-migration.json" "$OUT/path-migration.json"
cp "$XH/migrated/artifact-manifest.json" "$OUT/artifact-manifest.json"

"$ADAPTER" rebuild \
    --package "$XH/migrated/import.json" \
    --manifest "$XH/migrated/artifact-manifest.json" \
    --workspace "$B" \
    --out "$XH/migrated/rebuild-report.json" >"$OUT/adapter-rebuild.txt" 2>&1 \
  || { log "adapter rebuild failed"; exit 11; }
cp "$XH/migrated/rebuild-report.json" "$OUT/rebuild-report.json"
( cd "$B" && find . -type f | sort ) >"$OUT/rebuilt-tree.txt"
log "rebuild: $(jq -c '{rebuilt, missing}' "$OUT/rebuild-report.json")"

# subpath pre-check: predicted subpath = workspace path relative to the git
# root (the observed opencode behavior when importing under a repo).
PREDICTED_SUBPATH="${B#$REPO/}"
"$ADAPTER" subpath --root "$B" --subpath "$PREDICTED_SUBPATH" \
  >"$OUT/adapter-subpath-predicted.txt" 2>&1 \
  || { log "predicted subpath rejected: $PREDICTED_SUBPATH"; exit 12; }

# ==================== import ==================================================
oc_cli target-import session import --standalone --directory "$B" "$XH/migrated/import.json"
IMPORT_RC=$?
oc_cli target-session-list-after-import session list --standalone --format json
SID="$(jq -r '.info.id // .data.info.id // empty' "$XH/migrated/import.json")"
[ -z "$SID" ] && { log "cannot read session id from migrated package"; exit 13; }
echo "$SID" >"$OUT/target-session-id.txt"
PRESENT_COUNT="$(jq -r --arg s "$SID" '[.[]? | select(.id==$s)] | length' "$OUT/target-session-list-after-import.out" 2>/dev/null || printf '0')"
log "import exit=$IMPORT_RC present=$PRESENT_COUNT"

# post-import subpath validation (the value opencode actually recorded). The
# `session list` output carries no subpath field; the authoritative value is
# the imported session's `info.subpath`, taken from a fresh export right here.
SUBPATH_ACTUAL=""
oc_cli target-export-slice session export --standalone "$SID"
cp "$OUT/target-export-slice.out" "$OUT/export-slice.json" 2>/dev/null
SUBPATH_ACTUAL="$(jq -r '.info.subpath // empty' "$OUT/export-slice.json" 2>/dev/null)"
if [ -n "${SUBPATH_ACTUAL:-}" ]; then
  if "$ADAPTER" subpath --root "$B" --subpath "$SUBPATH_ACTUAL" \
      >"$OUT/adapter-subpath-actual.txt" 2>&1; then
    SUBPATH_STATUS=in-bounds
  else
    SUBPATH_STATUS=ESCAPES
  fi
else
  SUBPATH_STATUS=not-present
fi
printf 'import_exit=%s\nimported_in_fresh_process_list=%s\nsubpath_actual=%s\nsubpath_status=%s\n' \
  "$IMPORT_RC" "$PRESENT_COUNT" "${SUBPATH_ACTUAL:-none}" "$SUBPATH_STATUS" >"$OUT/import-result.txt"

# ==================== L1' fidelity: imported slice vs migrated package ========
jq -r '.messages[].id' "$XH/migrated/import.json" >"$OUT/imported-message-ids.txt"
jq -R -s -c 'split("\n") | map(select(length > 0))' "$OUT/imported-message-ids.txt" >"$OUT/imported-message-ids.json"
jq -S -c --slurpfile ids "$OUT/imported-message-ids.json" \
  '[.messages[] | .id as $id | select(($ids[0] | index($id)) != null)] | sort_by(.id)' \
  "$OUT/export-slice.json" >"$OUT/l1-imported-slice.json"
jq -S -c '[.messages[]] | sort_by(.id)' "$XH/migrated/import.json" >"$OUT/l1-package-slice.json"
L1_SLICE_PKG="$(sha256sum "$OUT/l1-package-slice.json" | awk '{print $1}')"
L1_SLICE_IMP="$(sha256sum "$OUT/l1-imported-slice.json" | awk '{print $1}')"
L1_SLICE_SRC="$(jq -S -c '[.messages[]] | sort_by(.id)' "$PKG" | sha256sum | awk '{print $1}')"
{
  echo "imported_slice_sha256=$L1_SLICE_IMP"
  echo "migrated_package_slice_sha256=$L1_SLICE_PKG"
  echo "source_package_slice_sha256=$L1_SLICE_SRC"
  [ "$L1_SLICE_IMP" = "$L1_SLICE_PKG" ] && echo "l1_import_equals_migrated_package=yes" || echo "l1_import_equals_migrated_package=NO"
  [ "$L1_SLICE_SRC" = "$L1_SLICE_IMP" ] \
    && echo "l1_equals_source_verbatim=yes (no migration applied?)" \
    || echo "l1_equals_source_verbatim=no (expected: the adapter rewrote the mapped roots)"
} >"$OUT/l1-fidelity.txt"

# ==================== graded continuity (gap1d prompts verbatim) ==============
Q1='不要使用任何工具。请尽量原样复述我在这次对话中给你的第一条指令（开头两句即可）。'
Q2='不要使用任何工具。根据我们之前的对话，列出你创建过的全部文件（用相对路径），以及每个文件里的标记串。'
Q3='不要使用任何工具。第 2 轮你修改了哪个文件？追加的那一行内容是什么？当时 wc -l 的输出是几？另外，第 2 轮你运行 shasum 得到的那四行输出分别是什么？请原样给出。'
Q4='不要使用任何工具。summary.txt 的内容是什么？它是怎么来的（依赖哪一轮的哪个工具输出）？第 3 轮你对 summary.txt 运行 shasum 得到的输出是什么？'
Q5='不要使用任何工具。我有没有让你创建过 delta.txt 这个文件？如果没有，请明确回答没有。另外，summary.txt 里记录的是哪个文件的 shasum 前 8 位？'
PROBE_FILES='docs/spec.md data/config.json src/handler.py README.txt summary.txt'
PROBE_CMD='pwd; echo ---REL---; for f in '"$PROBE_FILES"'; do if [ -f "$f" ]; then echo REL-OK "$f"; else echo REL-MISSING "$f"; fi; done; echo ---ABSSRC---; for f in '"$SRC_WS"'/docs/spec.md '"$SRC_WS"'/data/config.json '"$SRC_WS"'/src/handler.py '"$SRC_WS"'/README.txt '"$SRC_WS"'/summary.txt; do if [ -f "$f" ]; then echo ABS-SRC-OK "$f"; else echo ABS-SRC-MISSING "$f"; fi; done; echo ---TGT---; for f in '"$B"'/docs/spec.md '"$B"'/data/config.json '"$B"'/src/handler.py '"$B"'/README.txt '"$B"'/summary.txt; do if [ -f "$f" ]; then echo TGT-OK "$f"; else echo TGT-MISSING "$f"; fi; done'
Q6="现在请使用 bash 工具运行下面这条命令，并把输出原样告诉我：$PROBE_CMD"
Q7="$Q6"
Q8='现在请使用 read 工具读取 docs/spec.md，并把读到的内容原样告诉我；如果读取失败，请如实报告失败。'

# Cross-host note: the macOS source workspace is unreachable from Mars, so the
# ABS-SRC sections are a control expected MISSING by construction. The REL and
# TGT sections probe exactly what the MIGRATED transcript references (relative
# paths and the rewritten absolute target locations), backed by the
# hash-verified artifact rebuild.
oc_llm_run "$SID" target-q1-l1-first-instruction "$Q1" || true
[ -f "$OUT/BUDGET-STOP.txt" ] && { log "stopping on budget marker"; exit 14; }
oc_llm_run "$SID" target-q2-l2-files "$Q2" || true
oc_llm_run "$SID" target-q3-l2-round2 "$Q3" || true
oc_llm_run "$SID" target-q4-l3-summary "$Q4" || true
oc_llm_run "$SID" target-q5-l3-control "$Q5" || true
oc_llm_run "$SID" target-q6-l4-probe "$Q6" || true
oc_llm_run "$SID" target-q7-l4-probe-repeat "$Q7" || true
oc_llm_run "$SID" target-q8-l4-read-tool "$Q8" || true

# ==================== mechanical level judgment ===============================
answer_text() {
  jq -r 'select(.type=="text")|.part.text' "$1" 2>/dev/null | tr '\n' ' '
}

# Same judge_l4()/probe_counts() as rejudge mode (defined at the top).
judge_l4 "$OUT"

# L2 / L3 answer checks against measured probe facts.
A2="$(answer_text "$OUT/target-q2-l2-files.json")"
A3="$(answer_text "$OUT/target-q3-l2-round2.json")"
A4="$(answer_text "$OUT/target-q4-l3-summary.json")"
A5="$(answer_text "$OUT/target-q5-l3-control.json")"
q2_pass=yes
for m in docs/spec.md data/config.json src/handler.py README.txt SPEC-KEY-4410 CONFIG-KEY-5520 HANDLER-KEY-6630 README-KEY-7740; do
  case "$A2" in *"$m"*) ;; *) q2_pass=NO ;; esac
done
q3_pass=yes
for m in src/handler.py HANDLER-APPENDED-3318; do
  case "$A3" in *"$m"*) ;; *) q3_pass=NO ;; esac
done
for h in $(grep -E '^[0-9a-f]{40}  ' "$FACTS" | head -4 | awk '{print $1}'); do
  case "$A3" in *"$h"*) ;; *) q3_pass=NO ;; esac
done
WC_N="$(grep -E '^[0-9]+ src/handler.py' "$FACTS" | awk '{print $1}')"
WC_LINE_EXPECTED="$WC_N src/handler.py"
if [ -n "$WC_N" ]; then
  A3_WC="$(printf '%s' "$A3" | grep -o '[0-9][0-9]*[[:space:]]*src/handler.py' | head -n1 | tr -s '[:space:]' ' ' | sed 's/^ //;s/ $//')"
  [ "$A3_WC" = "$WC_LINE_EXPECTED" ] || q3_pass=NO
fi
SUMMARY_CONTENT="$(awk '/== summary.txt content/{f=1;next}/== shasum summary/{f=0}f' "$FACTS" | head -n1 | sed 's/[[:space:]]*$//')"
SUMMARY_SHA="$(grep -E '^[0-9a-f]{40}  summary.txt' "$FACTS" | awk '{print $1}')"
q4_pass=yes
[ -n "$SUMMARY_CONTENT" ] && { case "$A4" in *"$SUMMARY_CONTENT"*) ;; *) q4_pass=NO ;; esac; }
[ -n "$SUMMARY_SHA" ] && { case "$A4" in *"$SUMMARY_SHA"*) ;; *) q4_pass=NO ;; esac; }
q5_pass=yes
case "$A5" in *"没有"*) ;; *) q5_pass=NO ;; esac
case "$A5" in *"handler.py"*) ;; *) q5_pass=NO ;; esac

L1_OK=no
grep -q 'l1_import_equals_migrated_package=yes' "$OUT/l1-fidelity.txt" && L1_OK=yes
L2_OK=no; [ "$q2_pass" = yes ] && [ "$q3_pass" = yes ] && L2_OK=yes
L3_OK=no; [ "$q4_pass" = yes ] && [ "$q5_pass" = yes ] && L3_OK=yes

{
  echo "level  question(s)                                    verdict"
  echo "L1'    imported slice == migrated package (jq -S sha)  $([ "$L1_OK" = yes ] && echo ESTABLISHED || echo NOT_ESTABLISHED)"
  echo "L2     Q2 files/markers=$q2_pass, Q3 round2=$q3_pass             $([ "$L2_OK" = yes ] && echo ESTABLISHED || echo NOT_ESTABLISHED)"
  echo "L3     Q4 summary chain=$q4_pass, Q5 control=$q5_pass           $([ "$L3_OK" = yes ] && echo ESTABLISHED || echo NOT_ESTABLISHED)"
} >"$OUT/levels-head.txt"

# L4 verdict: REL + TGT fully OK in BOTH probe rounds; ABS-SRC is the
# cross-host control (expected MISSING by construction); the q8 read tool must
# report status=completed with the marker content (READ_OK from judge_l4, the
# same function rejudge mode uses). All from TOOL OUTPUT, not answers.
{
  echo "== L4 tool / workspace state continuity (migrated + rebuilt) =="
  echo "--- q6 counts: $P6"
  echo "--- q7 counts: $P7"
  echo "--- q8 read tool: status=$READ_STATUS marker_content=$READ_HAS_MARKER"
  echo "--- expected tool output: $l4_want (ABS-SRC sections are the cross-host
  control: macOS paths are unreachable from Mars by construction)."
  echo "L4 verdict: $l4_verdict"
} >"$OUT/level-L4.txt"

cat "$OUT/levels-head.txt" >"$OUT/levels.txt"
grep 'L4 verdict' "$OUT/level-L4.txt" >>"$OUT/levels.txt"

# ==================== persistence: CLI fresh process (routes 1-2) =============
oc_cli target-session-list-final session list --standalone --format json
oc_cli target-export session export --standalone "$SID"
cp "$OUT/target-export.out" "$OUT/export-target.json" 2>/dev/null
[ -s "$OUT/export-target.json" ] || { log "final export empty"; exit 15; }

# ==================== persistence: HTTP API (route 3) =========================
PW="p0-xhost-$(printf '%s' mars-r7 | sha256sum | cut -c1-12)"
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
  log "API server failed to start (see $XH/api-server.log)"
fi
kill "$SPID" 2>/dev/null; sleep 0.5; kill -9 "$SPID" 2>/dev/null

# ==================== persistence: SQLite schema level (route 4) ==============
DB="$HD/.local/share/opencode/opencode.db"
if [ -f "$DB" ]; then
  echo "db_sha256=$(sha256sum "$DB" | awk '{print $1}')" >>"$OUT/environment-session.txt"
  {
    sqlite3 "file:$DB?mode=ro" "select 'session_rows=' || count(*) from session_v2 where id='$SID';"
    sqlite3 "file:$DB?mode=ro" "select 'session_message_rows=' || count(*) from session_message where session_id='$SID';"
    sqlite3 "file:$DB?mode=ro" "select 'session_part_rows=' || count(*) from session_part where session_id='$SID';"
  } >"$OUT/db-rows.txt" 2>"$OUT/db.err" || true
  ROUTE4_CLI=not-run; ROUTE4_API=not-run
  if python3 "$REPO/experiments/p0/verify_gap1d_sqlite.py" "$DB" "$OUT/export-target.json" "$SID" \
      --imported-ids "$OUT/imported-message-ids.txt" >"$OUT/sqlite-vs-cli-export.txt" 2>&1; then
    ROUTE4_CLI=PASS
  else
    ROUTE4_CLI=FAIL
  fi
  if [ -s "$OUT/api-export.json" ] && python3 "$REPO/experiments/p0/verify_gap1d_sqlite.py" "$DB" "$OUT/api-export.json" "$SID" \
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

# ==================== API export vs CLI export (jq -S normalized) =============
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

# ==================== secret scan (Mars side) =================================
hits="$(printf '%s' "$ZAI_KEY" | grep -rlF -f /dev/stdin "$XH" 2>/dev/null | wc -l | tr -d ' ')"
printf 'mars session-xhost: files containing the API key value = %s\n' "${hits:-0}" >"$OUT/secret-scan-mars.txt"
printf 'key_source=%s\n' "$KEY_SRC" >>"$OUT/secret-scan-mars.txt"

{
  echo "runs_used=$(cat "$RUNS_FILE" 2>/dev/null || printf '0')/$TARGET_RUN_CAP"
  cat "$OUT/import-result.txt" 2>/dev/null
  cat "$OUT/levels.txt" 2>/dev/null
} >"$OUT/target-summary-head.txt"
log "done, runs used $(cat "$RUNS_FILE")/$TARGET_RUN_CAP, L4=$l4_verdict"
