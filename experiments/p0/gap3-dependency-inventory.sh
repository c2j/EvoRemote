#!/usr/bin/env bash
# Gap 3 — implicit dependency inventory and secret governance for OpenCode v2.5.1.
#
# Everything runs in an isolated HOME. The only "secrets" written are obvious fakes
# (sk-p0-FAKE-..., p0-fake-secret-...) so that storage locations and export behaviour can
# be observed without touching any real credential.
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh

OUT="$RESULTS_DIR/gap3"
W="$P0_ROOT/gap3"
rm -rf "$OUT" "$W"
mkdir -p "$OUT" "$W"

WS="$W/workspace"
mkdir -p "$WS"
printf 'hello\n' >"$WS/file.txt"
printf '# project instructions\n' >"$WS/AGENTS.md"

FAKE_KEY='sk-p0-FAKE-NOT-A-REAL-KEY-0000000000'
FAKE_ENV_SECRET='p0-fake-env-secret-value-0000000000'
FAKE_SESSION_SECRET='p0-fake-session-secret-value-0000000000'

log "gap3: version $(oc_version)"
read -r NAME PORT < <(oc_serve gap3 "$WS" 45721) || exit 1
SID="$(oc_new_session gap3 "$PORT" 'gap3-inventory')"
log "gap3: session $SID"

# --- exercise the main surfaces so the state directories get populated --------------
oc_shell gap3 "$PORT" "$SID" 'pwd' 30 >"$OUT/shell-pwd.json"
oc_shell gap3 "$PORT" "$SID" "cat $WS/file.txt" 30 >"$OUT/shell-cat.json"
oc_synthetic gap3 "$PORT" "$SID" 'inventory note' >"$OUT/synthetic.json"

# --- fake credential + fake env secret ---------------------------------------------
api gap3 "$PORT" GET /api/integration >"$OUT/integrations.json"
IID="$(jq -r '.data[0].id // empty' "$OUT/integrations.json")"
log "gap3: first integration id: ${IID:-<none>}"
if [ -n "$IID" ]; then
  api gap3 "$PORT" POST /api/credential \
    "$(jq -nc --arg i "$IID" --arg k "$FAKE_KEY" \
      '{integrationID:$i, label:"p0-fake", activate:false, value:{type:"key", key:$k}}')" \
    >"$OUT/credential-create-response.json"
fi
api gap3 "$PORT" GET /api/credential >"$OUT/credential-list.json"

api gap3 "$PORT" PUT /api/experimental/secret \
  "$(jq -nc --arg v "$FAKE_ENV_SECRET" '{name:"P0_FAKE_ENV_SECRET", value:$v, scope:"global"}')" \
  >"$OUT/env-secret-set-response.json"
api gap3 "$PORT" GET /api/experimental/secret >"$OUT/env-secret-list.json"

# session-scoped environment variables
api gap3 "$PORT" PUT "/api/session/$SID/environment" \
  "$(jq -nc --arg v "$FAKE_SESSION_SECRET" '{variables:{P0_FAKE_SESSION_SECRET:$v}}')" \
  >"$OUT/session-environment-response.json"

# do tool subprocesses see the secrets?
oc_shell gap3 "$PORT" "$SID" 'echo "env_secret_visible=${P0_FAKE_ENV_SECRET:-<unset>}"; echo "session_secret_visible=${P0_FAKE_SESSION_SECRET:-<unset>}"' 30 \
  >"$OUT/shell-secret-visibility.json"

# --- exports: do secrets or paths leave the process? --------------------------------
oc_export gap3 "$PORT" "$SID" "$OUT/export-raw.json" false
oc_export gap3 "$PORT" "$SID" "$OUT/export-sanitized.json" true

# --- inventory ----------------------------------------------------------------------
DB="$W/home/.local/share/opencode/opencode.db"
{
  echo "# isolated HOME tree ($W/home)"
  /usr/bin/find "$W/home" -exec stat -f '%Sp %z %N' {} + | sort -k3
} >"$OUT/home-tree.txt"

{
  echo "# sqlite tables and row counts"
  for t in $(sqlite3 "$DB" "select name from sqlite_master where type='table' order by name;"); do
    printf '%-28s %s\n' "$t" "$(sqlite3 "$DB" "select count(*) from \"$t\";" 2>&1)"
  done
} >"$OUT/db-tables.txt"

{
  for t in credential env_secret account control_account session_v2 session_message session_part blob blob_ref artifact permission machine workspace worktree project project_directory kv; do
    echo "=== $t ==="
    sqlite3 "$DB" ".schema $t" 2>&1
  done
} >"$OUT/db-schemas.txt"

{
  echo "=== credential rows (values redacted to length) ==="
  sqlite3 "$DB" "select id, integration_id, label, length(value), active from credential;" 2>&1
  echo "=== env_secret rows (values redacted to length) ==="
  sqlite3 "$DB" "select id, name, scope, scope_key, project_id, length(value) from env_secret;" 2>&1
  echo "=== account rows ==="
  sqlite3 "$DB" "select id, email, url, length(access_token), length(refresh_token) from account;" 2>&1
  echo "=== control_account rows ==="
  sqlite3 "$DB" "select email, url, length(access_token), length(refresh_token), active from control_account;" 2>&1
} >"$OUT/db-secret-rows.txt"

# where do the fake secrets physically live?
{
  echo "# files containing the fake values (isolated HOME)"
  for needle in "$FAKE_KEY" "$FAKE_ENV_SECRET" "$FAKE_SESSION_SECRET"; do
    echo "--- $needle"
    /usr/bin/grep -rl --binary-files=text "$needle" "$W/home" 2>/dev/null || echo "(not found in plain files)"
  done
} >"$OUT/secret-locations.txt"

# do exports carry the secrets?
{
  for f in export-raw.json export-sanitized.json; do
    echo "--- $f"
    for needle in "$FAKE_KEY" "$FAKE_ENV_SECRET" "$FAKE_SESSION_SECRET"; do
      if /usr/bin/grep -q -- "$needle" "$OUT/$f" 2>/dev/null; then
        echo "  PRESENT: $needle"
      else
        echo "  absent : $needle"
      fi
    done
    printf '  source-dir path occurrences: %s\n' "$(/usr/bin/grep -o -- "$WS" "$OUT/$f" | wc -l | tr -d ' ')"
    printf '  byte size: %s\n' "$(wc -c <"$OUT/$f" | tr -d ' ')"
  done
} >"$OUT/export-secret-scan.txt"

# config / plugin / mcp / skill / agent surface
api gap3 "$PORT" GET /api/config >"$OUT/config.json"
api gap3 "$PORT" GET /api/mcp >"$OUT/mcp-list.json"
api gap3 "$PORT" GET /api/plugin >"$OUT/plugin-list.json"
api gap3 "$PORT" GET /api/skill >"$OUT/skill-list.json"
api gap3 "$PORT" GET /api/agent >"$OUT/agent-list.json"
api gap3 "$PORT" GET /api/shell >"$OUT/shell-registry.json"

# which paths does the server read or watch? (implicit dependency surface)
LOGF="$W/home/.local/share/opencode/log/opencode.log"
{
  echo "# watcher subscribe / started paths observed in the isolated run"
  if [ -f "$LOGF" ]; then
    /usr/bin/grep -o 'watcher subscribe" path=[^ ]*' "$LOGF" | sed 's/.*path=//' | sort -u
  else
    echo "(no log file)"
  fi
} >"$OUT/watched-paths.txt"

{
  echo "# runtime downloads / native dependency fetches observed in the isolated run"
  if [ -f "$LOGF" ]; then
    /usr/bin/grep -iE "download|ripgrep|wasm|tree-sitter" "$LOGF" | cut -c1-240 | head -40
  fi
  echo "# bin directories"
  /usr/bin/find "$W/home" -type d -name bin -exec ls -la {} \; 2>/dev/null
} >"$OUT/native-deps.txt"

{
  echo "# state file sizes"
  ls -la "$W/home/.local/share/opencode/" 2>&1
} >"$OUT/state-files.txt"

oc_stop gap3

python3 -I ./analyze_gap3.py "$OUT" "$FAKE_KEY" "$FAKE_ENV_SECRET" "$FAKE_SESSION_SECRET" "$WS" \
  | tee "$OUT/analysis.txt"
log "gap3: done, artifacts in $OUT"
