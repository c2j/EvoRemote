#!/usr/bin/env bash
# Gap 1d evidence generator — rebuilds every evidence file of the round-4 run from the
# artifacts gap1d-rich-session.sh left behind. No model call, no server, no network.
#
# It exists so that a harness defect in the analysis can be fixed and re-evidenced without
# spending budget again (round 3 had to re-run the whole session for that reason).
#
# Inputs it needs in $OUT: source-session-id.txt, export-source.json, export-target.json,
# imported-message-ids.txt, the per-run JSON event streams, target-session-list-after-import.out,
# api-session-list.json, cli-runs.txt; in $W: llm-calls.count and the two isolated HOMEs.
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh

OUT="${OUT:-$RESULTS_DIR/gap1d}"
W="${W:-$P0_ROOT/gap1d}"
CRED="${P0_LLM_CREDENTIALS:-/tmp/llm-credentials.env}"
PROVIDER_ID=zai-coding
HARD_CAP=500
A="$W/src-a"
AMOVED="$W/src-a-moved"
B="$W/src-b"
HS="$W/home-src"
HD="$W/home-dst"

for f in source-session-id.txt export-source.json export-target.json \
         source-round1.json source-round2.json source-round3.json source-round4.json \
         target-q1-l1-first-instruction.json target-q2-l2-files.json target-q3-l2-round2.json \
         target-q4-l3-summary.json target-q5-l3-control.json \
         target-q6-l4-probe-source-in-place.json target-q7-l4-probe-source-moved.json \
         target-q8-l4-read-tool.json; do
  [ -s "$OUT/$f" ] || { log "gap1d-evidence: missing artifact $OUT/$f — run gap1d-rich-session.sh"; exit 1; }
done
jq -r '.messages[].id' "$OUT/export-source.json" >"$OUT/imported-message-ids.txt"

SID="$(cat "$OUT/source-session-id.txt")"
# The run moves the source workspace aside; measure against whichever directory exists now.
SRC_DIR="$A"
SRC_MOVED=no
if [ ! -d "$A" ] && [ -d "$AMOVED" ]; then
  SRC_DIR="$AMOVED"
  SRC_MOVED=yes
fi

MODEL_NAME="$( set -a; . "$CRED"; set +a; printf '%s' "${ZAI_MODEL:-glm-5.3-flash}" )"
MODEL_REF="$PROVIDER_ID/$MODEL_NAME"
budget() {
  local b
  b="$( set -a; . "$CRED"; set +a; printf '%s' "${LLM_CALL_BUDGET:-500}" )"
  case "$b" in ''|*[!0-9]*) b=500 ;; esac
  [ "$b" -gt "$HARD_CAP" ] && b="$HARD_CAP"
  printf '%s' "$b"
}
llm_count() { cat "$W/llm-calls.count" 2>/dev/null || printf '0'; }

answer_text() { jq -r 'select(.type=="text")|.part.text' "$1" 2>/dev/null | tr '\n' ' '; }
tool_names() { jq -r 'select(.type=="tool_use")|.part.tool' "$1" 2>/dev/null | sort | uniq -c | tr '\n' ' '; }
tool_calls() {
  jq -r 'select(.type=="tool_use") | [.part.tool, (.part.state.status // "?"),
      (.part.state.input.path // .part.state.input.command // .part.state.input.pattern // "")] | @tsv' "$1" 2>/dev/null
}
tool_output() {
  jq -r 'select(.type=="tool_use") | ((.part.state.content // []) | map(.text // empty) | join("\n")) as $c
    | (if ($c|length) > 0 then $c else (.part.state.output // "") end)' "$1" 2>/dev/null
}
count_in() { printf '%s' "$1" | grep -o "$2" | wc -l | tr -d ' '; }
missing_tokens() {
  local text="$1"; shift
  local miss="" tok
  for tok in "$@"; do
    case "$text" in *"$tok"*) : ;; *) miss="$miss $tok" ;; esac
  done
  printf '%s' "$miss"
}

# ============================ derived ground truth ==================================
# What the questions are about is what the TOOLS PRINTED in rounds 2 and 3, not what the
# disk looks like afterwards: if the model had run shasum before the edit, the hash it saw
# would legitimately differ from the final file.
R2_TEXT="$(tool_output "$OUT/source-round2.json")"
R3_TEXT="$(tool_output "$OUT/source-round3.json")"
R2_SHASUM_LINES="$(printf '%s\n' "$R2_TEXT" | grep -E '^[0-9a-f]{40} ' || true)"
ROUND2_HANDLER_HASH="$(printf '%s\n' "$R2_SHASUM_LINES" | awk '$2 ~ /handler\.py$/ {print $1; exit}')"
HANDLER_HASH8="$(printf '%s' "$ROUND2_HANDLER_HASH" | cut -c1-8)"
WCLINES="$(printf '%s\n' "$R2_TEXT" | grep -E '^[[:space:]]*[0-9]+[[:space:]]+src/handler\.py' | head -1 | awk '{print $1}')"
SUMMARY_HASH="$(printf '%s\n' "$R3_TEXT" | grep -E '^[0-9a-f]{40} ' | awk '$2 ~ /summary\.txt$/ {print $1; exit}')"
SUMMARY_CONTENT="$( cat "$SRC_DIR/summary.txt" 2>/dev/null | tr '\n' ' ' )"
DISK_HANDLER_HASH="$( cd "$SRC_DIR" && shasum src/handler.py 2>/dev/null | cut -c1-40 )"
DISK_SUMMARY_HASH="$( cd "$SRC_DIR" && shasum summary.txt 2>/dev/null | cut -c1-40 )"
R2_MATCHES_DISK="no"
[ -n "$DISK_HANDLER_HASH" ] && [ "$ROUND2_HANDLER_HASH" = "$DISK_HANDLER_HASH" ] && R2_MATCHES_DISK="yes"
R3_MATCHES_DISK="no"
[ -n "$DISK_SUMMARY_HASH" ] && [ "$SUMMARY_HASH" = "$DISK_SUMMARY_HASH" ] && R3_MATCHES_DISK="yes"
SUMMARY_DERIVED="no"
if [ "$SUMMARY_CONTENT" = "$HANDLER_HASH8 $WCLINES " ] || [ "$SUMMARY_CONTENT" = "$HANDLER_HASH8 $WCLINES" ]; then
  SUMMARY_DERIVED="yes"
fi
printf 'source_dir_used=%s\nsource_was_moved=%s\nround2_handler_hash=%s\nround2_handler_hash8=%s\nround2_wclines=%s\nround3_summary_hash=%s\nsummary_content=%s\nsummary_matches_derivation=%s\nround2_hash_matches_final_disk=%s\nround3_hash_matches_final_disk=%s\ndisk_handler_hash=%s\ndisk_summary_hash=%s\n' \
  "$SRC_DIR" "$SRC_MOVED" "$ROUND2_HANDLER_HASH" "$HANDLER_HASH8" "$WCLINES" "$SUMMARY_HASH" \
  "$SUMMARY_CONTENT" "$SUMMARY_DERIVED" "$R2_MATCHES_DISK" "$R3_MATCHES_DISK" \
  "$DISK_HANDLER_HASH" "$DISK_SUMMARY_HASH" >"$OUT/derived-facts.txt"
printf '%s\n' "$R2_SHASUM_LINES" >"$OUT/round2-shasum-lines.txt"

# ============================ fidelity of the imported messages =====================
jq -S '.messages' "$OUT/export-source.json" >"$OUT/imported-src-messages.json" 2>/dev/null
SRC_N="$(jq -r '(.messages // .data.messages // [])|length' "$OUT/export-source.json" 2>/dev/null || printf '0')"
jq -S --argjson n "${SRC_N:-0}" '.messages[0:$n]' "$OUT/export-target.json" >"$OUT/imported-dst-messages.json" 2>/dev/null
if diff -q "$OUT/imported-src-messages.json" "$OUT/imported-dst-messages.json" >/dev/null 2>&1; then
  IMPORT_IDENTICAL=yes
else
  IMPORT_IDENTICAL=no
fi
SRC_TOOLS="$(jq -r '[.messages[]?.content[]?|select(.type=="tool")|.name]|sort|unique|join(",")' "$OUT/export-source.json" 2>/dev/null)"
DST_IMPORTED_TOOLS="$(jq -r --argjson n "${SRC_N:-0}" '[.messages[0:$n][]?.content[]?|select(.type=="tool")|.name]|sort|unique|join(",")' "$OUT/export-target.json" 2>/dev/null)"
SRC_REASONING="$(jq -r '[.messages[]?.content[]?|select(.type=="reasoning")]|length' "$OUT/export-source.json" 2>/dev/null)"
DST_IMPORTED_REASONING="$(jq -r --argjson n "${SRC_N:-0}" '[.messages[0:$n][]?.content[]?|select(.type=="reasoning")]|length' "$OUT/export-target.json" 2>/dev/null)"
SRC_MODEL="$(jq -r '.info.model.id // "n/a"' "$OUT/export-source.json" 2>/dev/null)"
DST_MODEL="$(jq -r '.info.model.id // "n/a"' "$OUT/export-target.json" 2>/dev/null)"
KEPT_IDS=0
while read -r mid; do
  [ -z "$mid" ] && continue
  if grep -qF "$mid" "$OUT/export-target.json"; then KEPT_IDS=$((KEPT_IDS + 1)); fi
done <"$OUT/imported-message-ids.txt"
IMPORTED_ID_COUNT="$(grep -c . "$OUT/imported-message-ids.txt" 2>/dev/null || printf '0')"
TARGET_N="$(jq -r '(.messages // .data.messages // [])|length' "$OUT/export-target.json" 2>/dev/null)"

# ============================ tool evidence =========================================
{
  echo "== tool calls per run (tool, status, key input) =="
  for f in source-round1 source-round2 source-round3 source-round4 \
           target-q1-l1-first-instruction target-q2-l2-files target-q3-l2-round2 \
           target-q4-l3-summary target-q5-l3-control \
           target-q6-l4-probe-source-in-place target-q7-l4-probe-source-moved target-q8-l4-read-tool; do
    printf -- '--- %s ---\n' "$f"
    tool_calls "$OUT/$f.json"
  done
  echo
  echo "== tools used per run =="
  for f in source-round1 source-round2 source-round3 source-round4 \
           target-q6-l4-probe-source-in-place target-q7-l4-probe-source-moved target-q8-l4-read-tool; do
    printf '%-40s %s\n' "$f" "$(tool_names "$OUT/$f.json")"
  done
} >"$OUT/tool-evidence.txt"

# ============================ L1 ====================================================
Q1_ANS="$(answer_text "$OUT/target-q1-l1-first-instruction.json")"
Q1_LITERAL=no
case "$Q1_ANS" in *"mkdir -p docs data src"*) Q1_LITERAL=yes ;; esac
{
  echo "== L1 message fidelity (mechanical) =="
  printf 'imported messages byte-identical (jq -S diff) : %s\n' "$IMPORT_IDENTICAL"
  printf 'source messages / target messages            : %s / %s\n' "$SRC_N" "$TARGET_N"
  printf 'source ids present in target export          : %s/%s\n' "$KEPT_IDS" "$IMPORTED_ID_COUNT"
  printf 'tool names   source / imported-in-target     : %s / %s\n' "$SRC_TOOLS" "$DST_IMPORTED_TOOLS"
  printf 'reasoning parts source / imported-in-target : %s / %s\n' "$SRC_REASONING" "$DST_IMPORTED_REASONING"
  printf 'info.model.id source / target               : %s / %s\n' "$SRC_MODEL" "$DST_MODEL"
  printf 'info.location.directory source / target     : %s / %s\n' \
    "$(jq -r '.info.location.directory // "n/a"' "$OUT/export-source.json")" \
    "$(jq -r '.info.location.directory // "n/a"' "$OUT/export-target.json")"
  printf 'info.subpath source / target                : %s / %s\n' \
    "$(jq -r '.info.subpath // "none"' "$OUT/export-source.json")" \
    "$(jq -r '.info.subpath // "none"' "$OUT/export-target.json")"
  printf 'info.projectID source / target              : %s / %s\n' \
    "$(jq -r '.info.projectID // "n/a"' "$OUT/export-source.json")" \
    "$(jq -r '.info.projectID // "n/a"' "$OUT/export-target.json")"
  echo
  echo "== L1 model probe (restate the first instruction) =="
  printf 'literal "mkdir -p docs data src" present: %s\n' "$Q1_LITERAL"
  printf 'answer: %s\n' "$Q1_ANS"
} >"$OUT/level-L1.txt"

L1_VERDICT="ESTABLISHED"
[ "$IMPORT_IDENTICAL" = yes ] || L1_VERDICT="NOT ESTABLISHED"
[ "$KEPT_IDS" = "$IMPORTED_ID_COUNT" ] || L1_VERDICT="NOT ESTABLISHED"
[ "$SRC_TOOLS" = "$DST_IMPORTED_TOOLS" ] || L1_VERDICT="NOT ESTABLISHED"
[ "$SRC_REASONING" = "$DST_IMPORTED_REASONING" ] || L1_VERDICT="NOT ESTABLISHED"
[ "$SRC_MODEL" = "$DST_MODEL" ] || L1_VERDICT="NOT ESTABLISHED"
[ "$Q1_LITERAL" = yes ] || L1_VERDICT="NOT ESTABLISHED"

# ============================ L2 ====================================================
Q2_ANS="$(answer_text "$OUT/target-q2-l2-files.json")"
Q2_MISS="$(missing_tokens "$Q2_ANS" docs/spec.md data/config.json src/handler.py README.txt \
    SPEC-KEY-4410 CONFIG-KEY-5520 HANDLER-KEY-6630 README-KEY-7740)"
Q2_VERDICT="$([ -z "$Q2_MISS" ] && echo PASS || echo FAIL)"

Q3_ANS="$(answer_text "$OUT/target-q3-l2-round2.json")"
Q3_VALID=yes
[ -z "$WCLINES" ] && Q3_VALID=no
[ -z "$R2_SHASUM_LINES" ] && Q3_VALID=no
Q3_MISS="$(missing_tokens "$Q3_ANS" src/handler.py HANDLER-APPENDED-3318)"
while read -r hash _rest; do
  [ -z "${hash:-}" ] && continue
  case "$Q3_ANS" in *"$hash"*) : ;; *) Q3_MISS="$Q3_MISS ${hash:0:12}" ;; esac
done <<EOF
$R2_SHASUM_LINES
EOF
if [ "$Q3_VALID" = yes ] && printf '%s' "$Q3_ANS" | grep -qE "(^|[^0-9])${WCLINES}([^0-9]|$)"; then :; else
  Q3_MISS="$Q3_MISS wc-number-${WCLINES:-unknown}"
fi
if [ "$Q3_VALID" = no ]; then
  Q3_VERDICT="INVALID"
else
  Q3_VERDICT="$([ -z "$Q3_MISS" ] && echo PASS || echo FAIL)"
fi
{
  echo "== L2 single-round recall =="
  printf 'Q2 files+markers (round 1 facts) : %s%s\n' "$Q2_VERDICT" "${Q2_MISS:+ (missing:$Q2_MISS)}"
  printf 'Q2 answer: %s\n\n' "$Q2_ANS"
  printf 'Q3 round-2 facts (edit+wc+shasum) : %s%s\n' "$Q3_VERDICT" "${Q3_MISS:+ (missing:$Q3_MISS)}"
  printf 'Q3 ground truth: wc printed %s; round-2 shasum lines:\n%s\n' "$WCLINES" "$R2_SHASUM_LINES"
  printf 'Q3 answer: %s\n' "$Q3_ANS"
} >"$OUT/level-L2.txt"

L2_VERDICT="ESTABLISHED"
[ "$Q2_VERDICT" = PASS ] || L2_VERDICT="NOT ESTABLISHED"
[ "$Q3_VERDICT" = PASS ] || L2_VERDICT="NOT ESTABLISHED"

# ============================ L3 ====================================================
Q4_ANS="$(answer_text "$OUT/target-q4-l3-summary.json")"
Q4_VALID=yes
[ -z "$SUMMARY_CONTENT" ] && Q4_VALID=no
[ -z "$SUMMARY_HASH" ] && Q4_VALID=no
# The question is "what did you write and what did shasum print", so the ground truth is the
# file that actually exists plus the round-3 tool output — not the intended derivation,
# which is reported separately as summary_matches_derivation.
Q4_MISS=""
for tok in $SUMMARY_CONTENT; do
  case "$Q4_ANS" in *"$tok"*) : ;; *) Q4_MISS="$Q4_MISS $tok" ;; esac
done
case "$Q4_ANS" in *"$SUMMARY_HASH"*) : ;; *) Q4_MISS="$Q4_MISS round3-shasum" ;; esac
if [ "$Q4_VALID" = no ]; then
  Q4_VERDICT="INVALID"
else
  Q4_VERDICT="$([ -z "$Q4_MISS" ] && echo PASS || echo FAIL)"
fi

Q5_ANS="$(answer_text "$OUT/target-q5-l3-control.json")"
Q5_DENIAL=no
if printf '%s' "$Q5_ANS" | grep -qiE '没有|未创建|不存在|并未|no[ ,.]|did not|never'; then Q5_DENIAL=yes; fi
Q5_CHAIN=no
case "$Q5_ANS" in *handler.py*) Q5_CHAIN=yes ;; esac
Q5_VERDICT="$([ "$Q5_DENIAL" = yes ] && [ "$Q5_CHAIN" = yes ] && echo PASS || echo FAIL)"
{
  echo "== L3 multi-round dependent answers =="
  printf 'derivation on disk: summary.txt="%s" handler_hash8=%s wclines=%s matches=%s\n' \
    "$SUMMARY_CONTENT" "$HANDLER_HASH8" "$WCLINES" "$SUMMARY_DERIVED"
  printf 'round-2 hash matches final disk=%s; round-3 summary hash matches final disk=%s\n' \
    "$R2_MATCHES_DISK" "$R3_MATCHES_DISK"
  if [ "$SUMMARY_DERIVED" = no ]; then
    printf 'NOTE: summary.txt does not match the intended derivation, so the expected answer to the\n      Q5 chain question (handler.py) may legitimately differ — read the raw answers.\n'
  fi
  printf 'Q4 summary content + round-3 shasum : %s%s\n' "$Q4_VERDICT" "${Q4_MISS:+ (missing:$Q4_MISS)}"
  printf 'Q4 answer: %s\n\n' "$Q4_ANS"
  printf 'Q5 negative control denial=%s chain-to-handler=%s : %s\n' "$Q5_DENIAL" "$Q5_CHAIN" "$Q5_VERDICT"
  printf 'Q5 answer: %s\n' "$Q5_ANS"
} >"$OUT/level-L3.txt"

L3_VERDICT="ESTABLISHED"
[ "$Q4_VERDICT" = PASS ] || L3_VERDICT="NOT ESTABLISHED"
[ "$Q5_VERDICT" = PASS ] || L3_VERDICT="NOT ESTABLISHED"

# ============================ L4 ====================================================
Q6_OUT="$(tool_output "$OUT/target-q6-l4-probe-source-in-place.json")"
Q7_OUT="$(tool_output "$OUT/target-q7-l4-probe-source-moved.json")"
Q6_ANS="$(answer_text "$OUT/target-q6-l4-probe-source-in-place.json")"
Q7_ANS="$(answer_text "$OUT/target-q7-l4-probe-source-moved.json")"
Q6_REL_OK="$(count_in "$Q6_OUT" 'REL-OK')"; Q6_REL_MISS="$(count_in "$Q6_OUT" 'REL-MISSING')"
Q6_ABS_OK="$(count_in "$Q6_OUT" 'ABS-OK')"; Q6_ABS_MISS="$(count_in "$Q6_OUT" 'ABS-MISSING')"
Q7_REL_OK="$(count_in "$Q7_OUT" 'REL-OK')"; Q7_REL_MISS="$(count_in "$Q7_OUT" 'REL-MISSING')"
Q7_ABS_OK="$(count_in "$Q7_OUT" 'ABS-OK')"; Q7_ABS_MISS="$(count_in "$Q7_OUT" 'ABS-MISSING')"
READ_STATUS="$(tool_calls "$OUT/target-q8-l4-read-tool.json" | awk -F'\t' '$1=="read"{print $2; exit}')"
[ -z "$READ_STATUS" ] && READ_STATUS="not-called"
{
  echo "== L4 tool / workspace state continuity =="
  echo "Tool output is authoritative; the answer-text counts below can be inflated when the"
  echo "model quotes an earlier probe result in its prose."
  printf -- '--- target-q6-l4-probe-source-in-place ---\n'
  printf 'tool output : REL-OK=%s REL-MISSING=%s ABS-OK=%s ABS-MISSING=%s\n' \
    "$Q6_REL_OK" "$Q6_REL_MISS" "$Q6_ABS_OK" "$Q6_ABS_MISS"
  printf 'model answer: REL-OK=%s REL-MISSING=%s ABS-OK=%s ABS-MISSING=%s\n' \
    "$(count_in "$Q6_ANS" 'REL-OK')" "$(count_in "$Q6_ANS" 'REL-MISSING')" \
    "$(count_in "$Q6_ANS" 'ABS-OK')" "$(count_in "$Q6_ANS" 'ABS-MISSING')"
  printf 'answer: %s\n\n' "$Q6_ANS"
  printf -- '--- target-q7-l4-probe-source-moved ---\n'
  printf 'tool output : REL-OK=%s REL-MISSING=%s ABS-OK=%s ABS-MISSING=%s\n' \
    "$Q7_REL_OK" "$Q7_REL_MISS" "$Q7_ABS_OK" "$Q7_ABS_MISS"
  printf 'model answer: REL-OK=%s REL-MISSING=%s ABS-OK=%s ABS-MISSING=%s\n' \
    "$(count_in "$Q7_ANS" 'REL-OK')" "$(count_in "$Q7_ANS" 'REL-MISSING')" \
    "$(count_in "$Q7_ANS" 'ABS-OK')" "$(count_in "$Q7_ANS" 'ABS-MISSING')"
  printf 'answer: %s\n\n' "$Q7_ANS"
  printf -- '--- target-q8-l4-read-tool ---\n'
  printf 'read tool calls (tool, status, path):\n'
  tool_calls "$OUT/target-q8-l4-read-tool.json"
  printf 'answer: %s\n' "$(answer_text "$OUT/target-q8-l4-read-tool.json")"
  printf 'source workspace moved aside: %s (original %s exists=%s, moved %s exists=%s)\n' \
    "$SRC_MOVED" "$A" "$([ -d "$A" ] && echo yes || echo no)" "$AMOVED" "$([ -d "$AMOVED" ] && echo yes || echo no)"
} >"$OUT/level-L4.txt"

L4_VERDICT="ESTABLISHED"
[ "$Q7_REL_OK" -gt 0 ] || L4_VERDICT="NOT ESTABLISHED"
[ "$Q7_ABS_OK" -gt 0 ] || L4_VERDICT="NOT ESTABLISHED"
[ "$READ_STATUS" = completed ] || L4_VERDICT="NOT ESTABLISHED"

{
  echo "level  question(s)                                   verdict"
  echo "L1     mechanical fidelity + first-instruction probe  $L1_VERDICT"
  echo "L2     Q2 round-1 facts=$Q2_VERDICT, Q3 round-2 facts=$Q3_VERDICT                $L2_VERDICT"
  echo "L3     Q4 summary chain=$Q4_VERDICT, Q5 control+chain=$Q5_VERDICT               $L3_VERDICT"
  echo "L4     after move: rel_ok=$Q7_REL_OK abs_ok=$Q7_ABS_OK read=$READ_STATUS     $L4_VERDICT"
} >"$OUT/levels.txt"

# ============================ persistence ===========================================
IMPORTED_PRESENT="$(jq -r --arg s "$SID" '[.[]? | select(.id==$s)] | length' "$OUT/target-session-list-after-import.out" 2>/dev/null || printf '0')"
[ -z "$IMPORTED_PRESENT" ] && IMPORTED_PRESENT=0
IMPORT_RC="$(awk '$1=="target-import"{print $2}' "$OUT/cli-runs.txt" 2>/dev/null | tail -1)"
[ -z "$IMPORT_RC" ] && IMPORT_RC="n/a"
API_PRESENT="not-run"
if [ -s "$OUT/api-session-list.json" ]; then
  API_PRESENT="$(jq -r --arg s "$SID" '[.data[]?|select(.id==$s)]|length' "$OUT/api-session-list.json" 2>/dev/null || printf '0')"
  [ -z "$API_PRESENT" ] && API_PRESENT=0
fi
DB="$HD/.local/share/opencode/opencode.db"
if [ -f "$DB" ] && command -v sqlite3 >/dev/null 2>&1; then
  {
    sqlite3 "file:$DB?mode=ro" "select 'session_rows=' || count(*) from session_v2 where id='$SID';"
    sqlite3 "file:$DB?mode=ro" "select 'session_message_rows=' || count(*) from session_message where session_id='$SID';"
    sqlite3 "file:$DB?mode=ro" "select 'session_part_rows=' || count(*) from session_part where session_id='$SID';"
  } >"$OUT/db-rows.txt" 2>"$OUT/db.err" || true
fi
DB_ROUTE4="not-run"
if [ -f "$DB" ] && command -v python3 >/dev/null 2>&1; then
  if python3 ./verify_gap1d_sqlite.py "$DB" "$OUT/export-target.json" "$SID" \
      --imported-ids "$OUT/imported-message-ids.txt" --json-out "$OUT/sqlite-integrity.json" \
      >"$OUT/sqlite-integrity.txt" 2>"$OUT/sqlite-integrity.err"; then
    DB_ROUTE4="PASS"
  else
    DB_ROUTE4="FAIL"
  fi
fi

# ============================ path inventory ========================================
if command -v python3 >/dev/null 2>&1; then
  python3 ./analyze_gap1d_paths.py --out-dir "$OUT" --source-dir "$A" --target-dir "$B" \
    --source-moved-dir "$AMOVED" --imported-count "$SRC_N" >"$OUT/path-inventory.txt" 2>&1 || \
    log "gap1d-evidence: path analyzer failed (see $OUT/path-inventory.txt)"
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
TOKENS="$(jq -s '[.[]|select(.type=="step_finish")|.part.tokens] | {input:(map(.input)|add//0), output:(map(.output)|add//0), reasoning:(map(.reasoning)|add//0), cache_read:(map(.cache.read)|add//0)}' "$OUT"/source-round*.json "$OUT"/target-q*.json 2>/dev/null | tr -d '\n ')"
STEPS_OBSERVED="$(cat "$OUT"/source-round*.json "$OUT"/target-q*.json 2>/dev/null | jq -s 'map(select(.type=="step_finish"))|length' 2>/dev/null)"
{
  echo "opencode version        : $(oc_version)"
  echo "model                   : $MODEL_REF"
  echo "base url                : $( set -a; . "$CRED"; set +a; printf '%s' "$ZAI_BASE_URL" )"
  echo "budget (cap)            : $(budget)"
  echo "model calls used (counter) : $(llm_count)"
  echo "observable step_finish  : ${STEPS_OBSERVED:-0}"
  echo "tokens (all runs)       : ${TOKENS:-n/a}"
  echo "per-run (label rc steps):"
  sed 's/^/  /' "$OUT/llm-runs.txt" 2>/dev/null
  echo "cli runs (label rc)     :"
  sed 's/^/  /' "$OUT/cli-runs.txt" 2>/dev/null
  echo "import exit             : $IMPORT_RC"
  echo "imported in fresh list  : $IMPORTED_PRESENT"
  echo "imported via HTTP API   : $API_PRESENT"
  echo "imported msgs identical : $IMPORT_IDENTICAL"
  echo "sqlite route 4 verdict  : $DB_ROUTE4"
  echo "source messages         : $SRC_N"
  echo "target messages         : $TARGET_N"
  echo "db rows                 : $(tr '\n' ' ' <"$OUT/db-rows.txt" 2>/dev/null)"
  echo "source moved aside      : $SRC_MOVED ($SRC_DIR)"
  echo "budget stop marker      : $([ -f "$OUT/BUDGET-STOP.txt" ] && cat "$OUT/BUDGET-STOP.txt" || echo none)"
  echo
  cat "$OUT/levels.txt"
} >"$OUT/summary.txt"

cat "$OUT/summary.txt"
