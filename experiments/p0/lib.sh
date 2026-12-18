#!/usr/bin/env bash
# Shared helpers for the EvoRemote P0 portability experiments (round 2).
#
# Rules enforced here:
#   * every OpenCode invocation runs against an isolated HOME under $P0_ROOT
#   * no model call is ever issued (only session create / synthetic / shell / export / import)
#   * the user's real ~/.local/share/opencode and ~/.config/opencode are never read or written
set -uo pipefail

P0_ROOT="${P0_ROOT:-/tmp/evoremote-p0}"
RESULTS_DIR="${RESULTS_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/results}"
OPENCODE_BIN="${OPENCODE_BIN:-$(command -v opencode || echo /Users/c2j/.opencode/bin/opencode)}"
OC_VERSION_EXPECTED="${OC_VERSION_EXPECTED:-2.5.1}"
PORT_BASE="${PORT_BASE:-45700}"

mkdir -p "$P0_ROOT" "$RESULTS_DIR"

log() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$RESULTS_DIR/run.log" >&2; }

# oc_isolated <name> -> prints an isolated HOME path, creates it
oc_isolated() {
  local name="$1" home="$P0_ROOT/$1/home"
  mkdir -p "$home"
  printf '%s' "$home"
}

# oc_env <home> : export the isolated environment into the current shell
oc_env() {
  local home="$1"
  export HOME="$home"
  export XDG_DATA_HOME="$home/.local/share"
  export XDG_CONFIG_HOME="$home/.config"
  export XDG_CACHE_HOME="$home/.cache"
  export XDG_STATE_HOME="$home/.local/state"
  export OPENCODE_DISABLE_AUTOUPDATE=1
  export OPENCODE_DISABLE_MODELS_FETCH=1
  export OPENCODE_DISABLE_FREE_MODELS=1
  unset OPENCODE_CONFIG OPENCODE_CONFIG_CONTENT OPENCODE_SERVER OPENCODE_API_KEY
  oc_assert_isolated
}

# Refuse to run if the effective state directories could reach the user's real OpenCode
# data. An earlier probe in this experiment series leaked into the real XDG dirs because
# a single-line `export HOME=... XDG_DATA_HOME=$HOME/...` expands $HOME before assignment.
oc_assert_isolated() {
  local v
  for v in HOME XDG_DATA_HOME XDG_CONFIG_HOME XDG_CACHE_HOME XDG_STATE_HOME; do
    case "${!v}" in
      "$P0_ROOT"/*) : ;;
      *) log "REFUSING to run: $v=${!v} is outside $P0_ROOT"; return 1 ;;
    esac
  done
  return 0
}

oc_version() { "$OPENCODE_BIN" --version 2>&1 | head -1; }

# oc_serve <name> <dir> <port> : start a server for <dir> in an isolated HOME, echo "name port"
# NOTE: `opencode serve` rejects --standalone; isolation comes from the isolated HOME.
oc_serve() {
  local name="$1" dir="$2" port="$3"
  local home logf pidf pwf pw
  home="$(oc_isolated "$name")"
  logf="$P0_ROOT/$name/server.log"
  pidf="$P0_ROOT/$name/server.pid"
  pwf="$P0_ROOT/$name/password"
  mkdir -p "$dir"
  pw="p0-$(printf '%s' "$name" | shasum | cut -c1-12)"
  printf '%s' "$pw" >"$pwf"
  (
    oc_env "$home"
    export OPENCODE_PASSWORD="$pw"
    cd "$dir" || exit 1
    exec "$OPENCODE_BIN" serve --hostname 127.0.0.1 --port "$port" >"$logf" 2>&1
  ) &
  echo $! >"$pidf"
  local i
  for i in $(seq 1 60); do
    if curl -sS --max-time 2 -u "opencode:$pw" "http://127.0.0.1:$port/api/info" >/dev/null 2>&1; then
      printf '%s %s\n' "$name" "$port"
      return 0
    fi
    sleep 0.5
  done
  log "server $name failed to start on port $port (see $logf)"
  return 1
}

oc_stop() {
  local name="$1"
  local pidf="$P0_ROOT/$name/server.pid"
  [ -f "$pidf" ] || return 0
  local pid
  pid="$(cat "$pidf")"
  kill "$pid" 2>/dev/null
  local i
  for i in $(seq 1 20); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.25
  done
  kill -9 "$pid" 2>/dev/null
  rm -f "$pidf"
}

oc_kill9() {
  local name="$1"
  local pidf="$P0_ROOT/$name/server.pid"
  [ -f "$pidf" ] || return 1
  local pid
  pid="$(cat "$pidf")"
  kill -9 "$pid" 2>/dev/null
  rm -f "$pidf"
  printf '%s' "$pid"
}

# api <name> <port> <method> <path> [json-body] : authenticated call against a served instance.
# Auth is HTTP basic ("opencode" + the experiment-local password written by oc_serve).
api() {
  local name="$1" port="$2" method="$3" path="$4" body="${5:-}"
  local pw
  pw="$(cat "$P0_ROOT/$name/password" 2>/dev/null || echo "")"
  if [ -n "$body" ]; then
    curl -sS --max-time 120 -u "opencode:$pw" -X "$method" -H 'content-type: application/json' \
      --data-binary "$body" "http://127.0.0.1:$port$path"
  else
    curl -sS --max-time 120 -u "opencode:$pw" -X "$method" "http://127.0.0.1:$port$path"
  fi
}

pretty() { jq . "$1"; }

# oc_new_session <name> <port> <title> -> session id
oc_new_session() {
  local name="$1" port="$2" title="$3"
  api "$name" "$port" POST /api/session "$(jq -nc --arg t "$title" '{title:$t}')" | jq -r '.data.id'
}

# oc_shell <name> <port> <sid> <command> [timeout-seconds] -> prints the finished shell message JSON
# session.shell answers 204 and runs in the background, so we poll the message list.
oc_shell() {
  local name="$1" port="$2" sid="$3" cmd="$4" timeout="${5:-60}"
  local before after mid i
  before="$(api "$name" "$port" GET "/api/session/$sid/message" | jq -c '[.data[].id]')"
  api "$name" "$port" POST "/api/session/$sid/shell" "$(jq -nc --arg c "$cmd" '{command:$c}')" >/dev/null
  for i in $(seq 1 $((timeout * 4))); do
    after="$(api "$name" "$port" GET "/api/session/$sid/message")"
    mid="$(printf '%s' "$after" | jq -r --argjson b "$before" '
      [.data[] | select(.id as $i | ($b | index($i)) == null)]
      | sort_by(.time.created) | last | .id // empty')"
    if [ -n "$mid" ]; then
      local msg
      msg="$(printf '%s' "$after" | jq -c --arg m "$mid" '.data[] | select(.id == $m)')"
      local status
      status="$(printf '%s' "$msg" | jq -r '.status // "unknown"')"
      if [ "$status" != "running" ]; then
        printf '%s' "$msg"
        return 0
      fi
    fi
    sleep 0.25
  done
  log "oc_shell timed out: $cmd"
  return 1
}

# oc_synthetic <name> <port> <sid> <text> : queue a synthetic inbox item, no model call
oc_synthetic() {
  local name="$1" port="$2" sid="$3" text="$4"
  api "$name" "$port" POST "/api/session/$sid/synthetic" \
    "$(jq -nc --arg t "$text" '{text:$t,resume:false}')" | jq -c '.data'
}

# oc_export <name> <port> <sid> <outfile> [sanitize]
oc_export() {
  local name="$1" port="$2" sid="$3" out="$4" sanitize="${5:-false}"
  api "$name" "$port" GET "/api/experimental/session/$sid/export?sanitize=$sanitize" >"$out"
}

# oc_import_api <name> <port> <export-file> <directory> -> prints import response
oc_import_api() {
  local name="$1" port="$2" file="$3" dir="$4"
  jq -c --arg d "$dir" '{info: .data.info, messages: .data.messages, location: {directory: $d}}' "$file" \
    | curl -sS --max-time 120 -u "opencode:$(cat "$P0_ROOT/$name/password")" \
        -X POST -H 'content-type: application/json' --data-binary @- \
        "http://127.0.0.1:$port/api/experimental/session/import"
}
