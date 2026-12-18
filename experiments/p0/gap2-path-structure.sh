#!/usr/bin/env bash
# Gap 2 — cross-directory path handling: structured remap or text replacement?
#
# Builds a non-empty session WITHOUT any model call (session.create + session.shell +
# session.synthetic only), exports it, imports it into a different directory served by a
# different isolated HOME, and compares source/target exports field by field.
#
# A prefix-collision directory (src-a-2) is included: a naive global text replacement of
# "src-a" would corrupt it, so it discriminates structured remap from string substitution.
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh

OUT="$RESULTS_DIR/gap2"
W="$P0_ROOT/gap2"
rm -rf "$OUT" "$W"
mkdir -p "$OUT" "$W"

A="$W/src-a"
B="$W/src-b"
A2="$W/src-a-2"   # prefix collision with A
mkdir -p "$A" "$B" "$A2"
printf 'alpha-content\n' >"$A/a.txt"
printf 'beta-content\n' >"$B/b.txt"
printf 'sibling-content\n' >"$A2/sibling.txt"

log "gap2: starting source server in $A and target server in $B"
read -r SRC SRC_PORT < <(oc_serve gap2src "$A" 45711) || exit 1
read -r DST DST_PORT < <(oc_serve gap2dst "$B" 45712) || exit 1

SID="$(oc_new_session gap2src "$SRC_PORT" 'gap2-source')"
log "gap2: source session $SID"
printf '%s\n' "$SID" >"$OUT/source-session-id.txt"

# --- build non-empty tool state, no model call -------------------------------------
{
  oc_shell gap2src "$SRC_PORT" "$SID" 'pwd' 30
  echo
  oc_shell gap2src "$SRC_PORT" "$SID" "cat $A/a.txt" 30
  echo
  oc_shell gap2src "$SRC_PORT" "$SID" "cat $A2/sibling.txt" 30
  echo
  oc_shell gap2src "$SRC_PORT" "$SID" "echo mention:$A and mention:$A2" 30
  echo
} >"$OUT/source-shell-messages.jsonl"

# pending inbox item (not delivered, no model call)
oc_synthetic gap2src "$SRC_PORT" "$SID" "pending inbox note referencing $A/a.txt" >"$OUT/source-synthetic.json"
api gap2src "$SRC_PORT" GET "/api/session/$SID/inbox" >"$OUT/source-inbox.json"

# live shell registry (cwd/pid) as the source sees it
api gap2src "$SRC_PORT" GET /api/shell >"$OUT/source-shell-registry.json"

oc_export gap2src "$SRC_PORT" "$SID" "$OUT/export-source.json" false
oc_export gap2src "$SRC_PORT" "$SID" "$OUT/export-source-sanitized.json" true
api gap2src "$SRC_PORT" GET /api/session >"$OUT/source-session-list.json"

# --- import into target directory, different isolated HOME --------------------------
log "gap2: importing into $B via API"
oc_import_api gap2dst "$DST_PORT" "$OUT/export-source.json" "$B" >"$OUT/import-api-response.json"
head -c 400 "$OUT/import-api-response.json" | tee -a "$OUT/import-api-response.head.txt"
echo

api gap2dst "$DST_PORT" GET /api/session >"$OUT/target-session-list.json"
TSID="$(jq -r '.data[0].id // empty' "$OUT/target-session-list.json")"
log "gap2: target session after import: ${TSID:-<none>}"
printf '%s\n' "${TSID:-}" >"$OUT/target-session-id.txt"

if [ -n "$TSID" ]; then
  oc_export gap2dst "$DST_PORT" "$TSID" "$OUT/export-target.json" false
  api gap2dst "$DST_PORT" GET "/api/session/$TSID/message" >"$OUT/target-messages.json"
  # prove which directory the imported session now executes in
  oc_shell gap2dst "$DST_PORT" "$TSID" 'pwd' 30 >"$OUT/target-new-shell-pwd.json"
  # does the stale source path still resolve on this host?
  oc_shell gap2dst "$DST_PORT" "$TSID" "cat $A/a.txt" 30 >"$OUT/target-new-shell-stale-path.json"
fi

# --- crafted offline session: structured path fields vs free text -------------------
log "gap2: importing crafted session with structured path fields"
jq -n \
  --arg a "$A" --arg a2 "$A2" --arg b "$B" --arg sid "ses_gap2crafted0000000000000" \
  --arg pid "gap2craftedproject000000000000000000" \
  '{
     info: {id: $sid, projectID: $pid, title: "gap2-crafted",
            cost: 0,
            tokens: {input: 0, output: 0, reasoning: 0, cache: {read: 0, write: 0}},
            time: {created: 1700000000000, updated: 1700000000000},
            location: {directory: $a}},
     location: {directory: $b},
     messages: [
       {id: "msg_gap2user0000000000000000", type: "user", time: {created: 1700000000001},
        text: ("free text mentions " + $a + " and also " + $a2)},
       {id: "msg_gap2asst0000000000000000", type: "assistant",
        time: {created: 1700000000002, completed: 1700000000003},
        agent: "build", model: {id: "p0-fake-model", providerID: "p0-fake-provider"},
        finish: "tool-calls",
        snapshot: {files: [("a.txt")]},
        content: [
          {type: "text", text: ("assistant text mentions " + $a)},
          {type: "tool", id: "prt_gap2tool000000000000000", name: "read",
           time: {created: 1700000000002, completed: 1700000000003},
           state: {status: "completed",
                   input: {filePath: ($a + "/a.txt"), offset: 1},
                   metadata: {path: ($a + "/a.txt"), preview: ("preview of " + $a + "/a.txt")},
                   content: [{type: "text", text: ("content text mentions " + $a + "/a.txt")}]}}
        ]},
       {id: "msg_gap2shel0000000000000000", type: "shell", time: {created: 1700000000004, completed: 1700000000005},
        shellID: "sh_gap2crafted0000000000000", command: ("cat " + $a + "/a.txt"),
        status: "exited", exit: 0,
        output: {output: ("alpha-content\n"), cursor: 14, size: 14, truncated: false}}
     ]
   }' >"$OUT/crafted-import.json"

curl -sS --max-time 60 -u "opencode:$(cat "$P0_ROOT/gap2dst/password")" \
  -X POST -H 'content-type: application/json' --data-binary @"$OUT/crafted-import.json" \
  "http://127.0.0.1:$DST_PORT/api/experimental/session/import" >"$OUT/crafted-import-response.json"

CSID="$(jq -r '.data.id // .data.sessionID // empty' "$OUT/crafted-import-response.json" 2>/dev/null)"
log "gap2: crafted import session: ${CSID:-<none>}"
if [ -n "$CSID" ]; then
  oc_export gap2dst "$DST_PORT" "$CSID" "$OUT/export-crafted-target.json" false
fi

# --- CLI import path (round-1 reproduction) in a third isolated HOME ----------------
# Opt-in: the CLI path calls service.ensure, which starts a MACHINE-GLOBAL managed
# background server on a channel-fixed port (49374 for channel "latest"; launchd on
# macOS). An isolated HOME does not isolate it, so it can collide with the user's own
# OpenCode service or install a launchd agent. Set P0_RUN_CLI_IMPORT=1 to run it.
if [ "${P0_RUN_CLI_IMPORT:-0}" = "1" ]; then
log "gap2: CLI import into a third isolated HOME"
CLI_HOME="$W/cli-home"
mkdir -p "$CLI_HOME"
(
  oc_env "$CLI_HOME" || exit 1
  cd "$B" || exit 1
  "$OPENCODE_BIN" session import --directory "$B" "$OUT/export-source.json" >"$OUT/cli-import-stdout.txt" 2>&1
  echo "cli-import-exit=$?" >>"$OUT/cli-import-stdout.txt"
  "$OPENCODE_BIN" session list --standalone >"$OUT/cli-session-list-immediate.txt" 2>&1
  echo "cli-list-exit=$?" >>"$OUT/cli-session-list-immediate.txt"
)
read -r CLI CLI_PORT < <(oc_serve gap2cli "$B" 45713) || true
if [ -n "${CLI_PORT:-}" ]; then
  api gap2cli "$CLI_PORT" GET /api/session >"$OUT/cli-session-list-after-server.json"
  oc_stop gap2cli
fi
else
  log "gap2: skipping CLI import path (set P0_RUN_CLI_IMPORT=1 to run it)"
  printf 'skipped: CLI import path requires a machine-global managed service on port 49374\n' \
    >"$OUT/cli-import-skipped.txt"
fi

# --- source-side structured move (session.move) -------------------------------------
log "gap2: session.move on the live source session"
api gap2src "$SRC_PORT" POST "/api/session/$SID/move" "$(jq -nc --arg d "$B" '{directory:$d}')" \
  >"$OUT/source-move-response.json"
oc_export gap2src "$SRC_PORT" "$SID" "$OUT/export-after-move.json" false

oc_stop gap2src
oc_stop gap2dst

python3 -I ./analyze_gap2.py "$OUT" "$A" "$B" "$A2" | tee "$OUT/analysis.txt"
log "gap2: done, artifacts in $OUT"
