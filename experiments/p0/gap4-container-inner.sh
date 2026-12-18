#!/usr/bin/env bash
# Runs INSIDE the pinned Linux container for gap 4.
#
# Usage: gap4-container-inner.sh <phase>
#   phase 1: --network none  (no runtime downloads possible)
#   phase 2: default bridge  (runtime downloads possible)
#
# Inputs come from mounts: /artifacts (ro), /state (rw), /workspace (rw), /out (rw).
# P0_SOURCE_SESSION_ID and P0_SOURCE_DIR are provided by the host script.
set -uo pipefail

PHASE="${1:-1}"
OUT=/out
SID="${P0_SOURCE_SESSION_ID:-}"
SRC_DIR="${P0_SOURCE_DIR:-}"
mkdir -p "$OUT"

export HOME=/state/home
export XDG_DATA_HOME="$HOME/.local/share"
export XDG_CONFIG_HOME="$HOME/.config"
export XDG_CACHE_HOME="$HOME/.cache"
export XDG_STATE_HOME="$HOME/.local/state"
export OPENCODE_DISABLE_AUTOUPDATE=1
export OPENCODE_DISABLE_MODELS_FETCH=1
export OPENCODE_DISABLE_FREE_MODELS=1
export PATH=/state/bin:$PATH
mkdir -p "$HOME"

# The Linux agent binary is not baked into the base image: it is extracted from the
# npm tarball whose sha512 integrity was verified on the host.
TARBALL_PATH="$(ls /artifacts/cli-linux-arm64-*.tgz 2>/dev/null | head -1)"
{
  echo "--- extract linux agent from npm tarball ---"
  echo "tarball: ${TARBALL_PATH:-<missing>}"
  mkdir -p /state/bin /state/extract
  if [ -n "$TARBALL_PATH" ]; then
    tar -xzf "$TARBALL_PATH" -C /state/extract
    echo "extract-exit=$?"
    find /state/extract -type f | head -10
    if cp /state/extract/package/bin/opencode /state/bin/opencode; then
      chmod 0755 /state/bin/opencode
      echo "installed /state/bin/opencode"
      sha256sum /state/bin/opencode
    fi
  fi
  ls -la /state/bin
} >"$OUT/phase${PHASE}-extract.txt" 2>&1

{
  echo "=== gap4 container phase $PHASE ==="
  echo "--- identity / platform ---"
  id
  uname -a
  grep -E "PRETTY_NAME|VERSION=" /etc/os-release
  echo "--- opencode binary ---"
  ls -la /state/bin/opencode
  echo "elf header (first 20 bytes): $(od -An -t x1 -N 20 /state/bin/opencode | tr -s ' ')"
  echo "--- ldd ---"
  ldd /state/bin/opencode 2>&1 | head -25
  echo "--- version ---"
  opencode --version 2>&1
  echo "--- unprivileged execution check (uid 1000) ---"
  setpriv --reuid=1000 --regid=1000 --clear-groups /state/bin/opencode --version 2>&1 | head -3
  echo "--- environment ---"
  env | grep -E "^(HOME|XDG_|OPENCODE_|PATH)=" | sort
  echo "--- workspace ---"
  ls -la /workspace
  echo "--- source directory present in container? ---"
  if [ -d "$SRC_DIR" ]; then echo "source dir EXISTS: $SRC_DIR"; else echo "source dir ABSENT: $SRC_DIR"; fi
  echo "--- export payload shapes ---"
  echo "wrapped   : $(head -c 120 /artifacts/export-source.json | tr -d '\n')"
  echo "unwrapped : $(head -c 120 /artifacts/export-source-unwrapped.json | tr -d '\n')"
} >"$OUT/phase${PHASE}-platform.txt" 2>&1

{
  echo "--- opencode session import --help ---"
  opencode session import --help 2>&1 | head -12
  echo "--- opencode session export --help ---"
  opencode session export --help 2>&1 | head -12
} >"$OUT/phase${PHASE}-cli-help.txt" 2>&1

# --- CLI import through the managed background service ---------------------------
{
  echo "--- attempt 1: CLI import of the raw HTTP export body (wrapped in {\"data\": ...}) ---"
  cd /workspace || exit 1
  opencode session import --directory /workspace /artifacts/export-source.json
  echo "cli-import-wrapped-exit=$?"
  echo "--- attempt 2: CLI import of the unwrapped export body ---"
  opencode session import --directory /workspace /artifacts/export-source-unwrapped.json
  echo "cli-import-unwrapped-exit=$?"
  echo "--- opencode session list (service) ---"
  opencode session list
  echo "cli-list-exit=$?"
} >"$OUT/phase${PHASE}-cli-import.txt" 2>&1

# --- API checks through a private standalone server ------------------------------
{
  echo "--- api session list ---"
  opencode api --standalone GET /api/session
  echo "api-list-exit=$?"
} >"$OUT/phase${PHASE}-api-session-list.json" 2>&1

if [ -n "$SID" ]; then
  {
    echo "--- api export of imported session $SID ---"
    opencode api --standalone GET "/api/experimental/session/$SID/export"
    echo "api-export-exit=$?"
  } >"$OUT/phase${PHASE}-api-export.json" 2>&1

  {
    echo "--- cli export of imported session $SID (shape check) ---"
    opencode session export "$SID"
    echo "cli-export-exit=$?"
  } >"$OUT/phase${PHASE}-cli-export.json" 2>&1

  {
    echo "--- shell: pwd (does execution follow the imported location?) ---"
    opencode api --standalone POST "/api/session/$SID/shell" --data '{"command":"pwd"}'
    echo "shell-pwd-exit=$?"
  } >"$OUT/phase${PHASE}-shell-pwd.json" 2>&1

  {
    echo "--- shell: relative file in the target workspace ---"
    opencode api --standalone POST "/api/session/$SID/shell" --data '{"command":"cat a.txt"}'
    echo "shell-relative-exit=$?"
  } >"$OUT/phase${PHASE}-shell-relative.json" 2>&1

  {
    echo "--- shell: absolute path recorded in the source transcript ---"
    opencode api --standalone POST "/api/session/$SID/shell" \
      --data "{\"command\":\"cat $SRC_DIR/a.txt\"}"
    echo "shell-stale-exit=$?"
  } >"$OUT/phase${PHASE}-shell-stale-path.json" 2>&1

  {
    echo "--- api message list ---"
    opencode api --standalone GET "/api/session/$SID/message"
    echo "api-messages-exit=$?"
  } >"$OUT/phase${PHASE}-api-messages.json" 2>&1
fi

# --- state layout and permissions ------------------------------------------------
{
  echo "--- state tree ---"
  find "$XDG_DATA_HOME" "$XDG_STATE_HOME" "$XDG_CACHE_HOME" "$XDG_CONFIG_HOME" \
    -maxdepth 4 -exec stat -c '%a %U:%G %s %n' {} \; 2>/dev/null | sort -k4
} >"$OUT/phase${PHASE}-state-tree.txt" 2>&1

{
  echo "--- pty helper / native downloads present? ---"
  find "$XDG_CACHE_HOME" -maxdepth 5 -type f 2>/dev/null | head -20
  echo "--- data dir ---"
  ls -la "$XDG_DATA_HOME/opencode" 2>&1
  echo "--- shell output files ---"
  find "$XDG_DATA_HOME/opencode/shell" -type f 2>/dev/null | head -10
} >"$OUT/phase${PHASE}-native.txt" 2>&1

{
  echo "--- agent log (last 60 lines) ---"
  tail -60 "$XDG_DATA_HOME/opencode/log/opencode.log" 2>&1
} >"$OUT/phase${PHASE}-agent-log.txt" 2>&1

echo "phase $PHASE complete" >>"$OUT/phase${PHASE}-done.txt"
