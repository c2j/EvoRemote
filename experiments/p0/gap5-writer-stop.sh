#!/usr/bin/env bash
# Gap 5 — stopping source writers, tool/subprocess exit, unknown external effects.
#
# NOTE: POST /api/session/{id}/shell keeps the HTTP request open until the command
# finishes, so long-running writers are started with a background curl and then observed
# through GET /api/shell (which reports pid/cwd/status).
#
# Phase A: graceful stop through the provider's own API (DELETE /api/shell/{id}).
# Phase B: SIGKILL of the agent process while a tool subprocess is still writing.
# Phase C: an external effect (local HTTP POST) that completes before the agent dies,
#          to see whether the surviving state records it.
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh

OUT="$RESULTS_DIR/gap5"
W="$P0_ROOT/gap5"
rm -rf "$OUT" "$W"
mkdir -p "$OUT" "$W"

WS="$W/workspace"
mkdir -p "$WS"
EFFECT_LOG="$W/effects.log"
: >"$EFFECT_LOG"
EFFECT_PORT=45798

# start_shell <port> <sid> <command> : fire the (blocking) shell POST in the background
start_shell() {
  local port="$1" sid="$2" cmd="$3"
  curl -sS --max-time 900 -u "opencode:$(cat "$P0_ROOT/gap5/password")" \
    -X POST -H 'content-type: application/json' \
    --data-binary "$(jq -nc --arg c "$cmd" '{command:$c}')" \
    "http://127.0.0.1:$port/api/session/$sid/shell" >/dev/null 2>&1 &
  printf '%s' "$!"
}

log "gap5: starting effect listener and agent server"
python3 -I ./effect_listener.py "$EFFECT_LOG" "$EFFECT_PORT" >"$W/listener.log" 2>&1 &
LISTENER_PID=$!
printf '%s\n' "$LISTENER_PID" >"$W/listener.pid"
sleep 1

read -r NAME PORT < <(oc_serve gap5 "$WS" 45731) || exit 1
SID="$(oc_new_session gap5 "$PORT" 'gap5-writer-stop')"
log "gap5: session $SID"

# capture the API surface, to record whether any quiesce/suspend primitive exists
api gap5 "$PORT" GET /openapi.json >"$OUT/openapi.json"

# ---------------------------------------------------------------- phase A
log "gap5 phase A: graceful stop via DELETE /api/shell/{id}"
start_shell "$PORT" "$SID" \
  'for i in $(seq 1 1200); do echo $i >> graceful.txt; sleep 0.25; done' >"$W/phaseA-post.pid"
sleep 4
api gap5 "$PORT" GET /api/shell >"$OUT/phaseA-shell-registry-before.json"
A_SHELL_ID="$(jq -r '.data[] | select(.status=="running") | .id' "$OUT/phaseA-shell-registry-before.json" | head -1)"
A_PID="$(jq -r '.data[] | select(.status=="running") | .pid' "$OUT/phaseA-shell-registry-before.json" | head -1)"
log "gap5 phase A: running shell id=${A_SHELL_ID:-<none>} pid=${A_PID:-<none>}"
printf '%s %s\n' "${A_SHELL_ID:-}" "${A_PID:-}" >"$OUT/phaseA-shell.txt"
{
  echo "lines_before_remove=$(wc -l <"$WS/graceful.txt" 2>/dev/null | tr -d ' ')"
  echo "writer_command=$(ps -o command= -p "${A_PID:-1}" 2>/dev/null | cut -c1-160)"
} >"$OUT/phaseA-before.txt"

if [ -n "$A_SHELL_ID" ]; then
  api gap5 "$PORT" DELETE "/api/shell/$A_SHELL_ID" >"$OUT/phaseA-remove-response.json" 2>&1
fi
sleep 2
api gap5 "$PORT" GET /api/shell >"$OUT/phaseA-shell-registry-after.json"
api gap5 "$PORT" GET "/api/session/$SID/message" >"$OUT/phaseA-messages-after.json"
{
  echo "pid_alive_after_remove=$(kill -0 "${A_PID:-1}" 2>/dev/null && echo yes || echo no)"
  echo "lines_t2=$(wc -l <"$WS/graceful.txt" 2>/dev/null | tr -d ' ')"
} >"$OUT/phaseA-process-state.txt"
sleep 4
{
  echo "lines_t6=$(wc -l <"$WS/graceful.txt" 2>/dev/null | tr -d ' ')"
  echo "pid_alive_t6=$(kill -0 "${A_PID:-1}" 2>/dev/null && echo yes || echo no)"
} >>"$OUT/phaseA-process-state.txt"

# ---------------------------------------------------------------- phase B
log "gap5 phase B: SIGKILL the agent while a tool subprocess writes"
start_shell "$PORT" "$SID" \
  'for i in $(seq 1 1200); do echo $i >> orphan.txt; sleep 0.25; done' >"$W/phaseB-post.pid"
sleep 4
api gap5 "$PORT" GET /api/shell >"$OUT/phaseB-shell-registry-before.json"
B_PID="$(jq -r '.data[] | select(.status=="running") | .pid' "$OUT/phaseB-shell-registry-before.json" | tail -1)"
log "gap5 phase B: writer pid ${B_PID:-<none>}"
printf '%s\n' "${B_PID:-}" >"$OUT/phaseB-writer-pid.txt"

# export while the writer is mid-flight (consistency of an in-flight export)
oc_export gap5 "$PORT" "$SID" "$OUT/export-during-write.json" false
printf 'lines_before_kill=%s\n' "$(wc -l <"$WS/orphan.txt" 2>/dev/null | tr -d ' ')" \
  >"$OUT/phaseB-lines-before-kill.txt"

AGENT_PID="$(cat "$P0_ROOT/gap5/server.pid")"
log "gap5 phase B: SIGKILL agent pid $AGENT_PID"
oc_kill9 gap5 >/dev/null
sleep 1
{
  echo "agent_alive=$(kill -0 "$AGENT_PID" 2>/dev/null && echo yes || echo no)"
  echo "writer_alive_right_after_kill=$(kill -0 "${B_PID:-1}" 2>/dev/null && echo yes || echo no)"
  echo "writer_ppid=$(ps -o ppid= -p "${B_PID:-1}" 2>/dev/null | tr -d ' ')"
  echo "writer_command=$(ps -o command= -p "${B_PID:-1}" 2>/dev/null | cut -c1-160)"
  echo "lines_t0=$(wc -l <"$WS/orphan.txt" 2>/dev/null | tr -d ' ')"
} >"$OUT/phaseB-process-state.txt"
sleep 4
printf 'lines_t4=%s\n' "$(wc -l <"$WS/orphan.txt" 2>/dev/null | tr -d ' ')" >>"$OUT/phaseB-process-state.txt"
sleep 4
{
  printf 'lines_t8=%s\n' "$(wc -l <"$WS/orphan.txt" 2>/dev/null | tr -d ' ')"
  printf 'writer_alive_t8=%s\n' "$(kill -0 "${B_PID:-1}" 2>/dev/null && echo yes || echo no)"
} >>"$OUT/phaseB-process-state.txt"

# restart on the SAME isolated HOME and see what the provider believes
log "gap5 phase B: restarting agent on the same state to inspect surviving state"
read -r NAME2 PORT2 < <(oc_serve gap5 "$WS" 45732) || true
if [ -n "${PORT2:-}" ]; then
  api gap5 "$PORT2" GET /api/session >"$OUT/phaseB-session-list-after-restart.json"
  api gap5 "$PORT2" GET "/api/session/$SID/message" >"$OUT/phaseB-messages-after-restart.json"
  api gap5 "$PORT2" GET /api/shell >"$OUT/phaseB-shell-registry-after-restart.json"
  oc_export gap5 "$PORT2" "$SID" "$OUT/export-after-kill.json" false
fi

# ---------------------------------------------------------------- phase C
log "gap5 phase C: external effect that completes before the agent dies"
if [ -n "${PORT2:-}" ]; then
  start_shell "$PORT2" "$SID" \
    "curl -sS -X POST --data 'effect=phaseC' http://127.0.0.1:$EFFECT_PORT/effect; sleep 600" \
    >"$W/phaseC-post.pid"
  sleep 6
  api gap5 "$PORT2" GET /api/shell >"$OUT/phaseC-shell-registry.json"
  C_PID="$(jq -r '.data[] | select(.status=="running") | .pid' "$OUT/phaseC-shell-registry.json" | tail -1)"
  printf '%s\n' "${C_PID:-}" >"$OUT/phaseC-pid.txt"
  cp "$EFFECT_LOG" "$OUT/phaseC-effects-before-kill.log"
  AGENT2_PID="$(cat "$P0_ROOT/gap5/server.pid")"
  log "gap5 phase C: SIGKILL agent pid $AGENT2_PID after the effect was delivered"
  oc_kill9 gap5 >/dev/null
  sleep 1
  cp "$EFFECT_LOG" "$OUT/phaseC-effects-after-kill.log"
  {
    echo "effect_lines=$(wc -l <"$EFFECT_LOG" | tr -d ' ')"
    echo "curl_child_alive=$(kill -0 "${C_PID:-1}" 2>/dev/null && echo yes || echo no)"
    echo "curl_child_command=$(ps -o command= -p "${C_PID:-1}" 2>/dev/null | cut -c1-160)"
  } >"$OUT/phaseC-state.txt"

  read -r NAME3 PORT3 < <(oc_serve gap5 "$WS" 45733) || true
  if [ -n "${PORT3:-}" ]; then
    api gap5 "$PORT3" GET "/api/session/$SID/message" >"$OUT/phaseC-messages-after-restart.json"
    api gap5 "$PORT3" GET /api/shell >"$OUT/phaseC-shell-registry-after-restart.json"
    oc_export gap5 "$PORT3" "$SID" "$OUT/export-after-effect-kill.json" false
    oc_stop gap5
  fi
fi

kill "$LISTENER_PID" 2>/dev/null

# workspace file state at the end
{
  echo "# workspace files"
  ls -la "$WS"
  echo "# graceful.txt lines: $(wc -l <"$WS/graceful.txt" 2>/dev/null | tr -d ' ')"
  echo "# orphan.txt lines: $(wc -l <"$WS/orphan.txt" 2>/dev/null | tr -d ' ')"
  echo "# orphan.txt tail:"
  tail -3 "$WS/orphan.txt" 2>/dev/null
} >"$OUT/workspace-final.txt"

python3 -I ./analyze_gap5.py "$OUT" | tee "$OUT/analysis.txt"
log "gap5: done, artifacts in $OUT"
