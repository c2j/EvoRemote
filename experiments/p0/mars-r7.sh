#!/usr/bin/env bash
# EvoRemote P0 round 7 — cross-host session verification WITH the session
# portability adapter (crates/evoremote-controller/src/session_portability.rs).
#
# Closes the gaps round 6 exposed (docs/10 §5.3/§5.5): L4 was NOT ESTABLISHED
# because the workspace artifacts never traveled (REL/ABS all MISSING) and the
# 124 transcript path references were imported verbatim. This round runs the
# same gap1d (PR#4) protocol with three adapter steps inserted between export
# and import:
#
#   source (macOS, 4 runs): build session → export → artifact manifest
#   target (Mars,   8 runs): session-id conflict check → explicit path
#     migration (rewrite mapped roots, annotate the rest) → hash-verified
#     artifact rebuild into the target workspace → subpath validation →
#     import → Q1..Q8 → persistence (CLI/API/SQLite)
#
# Usage:
#   bash experiments/p0/mars-r7.sh source    # macOS side (4 LLM runs)
#   bash experiments/p0/mars-r7.sh push      # scp package+manifest+facts,
#                                            # branch+adapter build on Mars
#   bash experiments/p0/mars-r7.sh target    # run target side on Mars (8 LLM runs)
#   bash experiments/p0/mars-r7.sh evidence  # pull Mars outputs into results/
#   bash experiments/p0/mars-r7.sh mars-test # full cargo test --workspace on Mars
#
# Budget: 4 + 8 = 12 `opencode run` invocations, exactly the round cap (<=12).
# The R1..R4 and Q1..Q5/Q8 prompts are byte-identical to gap1d/round-6. The
# Q6/Q7 probe commands gain a third ---TGT--- section probing the migrated
# absolute locations the transcript references after the explicit path
# migration (documented protocol delta; ABS-SRC sections remain as the
# cross-host control, expected MISSING by construction).
# Secrets: provider config references {env:ZAI_API_KEY} only; the key comes
# from the host's own credential store per run, never crosses ssh, is never
# written to disk or logged. The state package remains export-JSON + a
# manifest of (path, sha256, bytes) — no opencode.db*, no shell output, no
# logs, no secrets (docs/07 policy, unchanged).
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh
REPO_LOCAL="$PWD/../.."

MODE="${1:-}"
[ -n "$MODE" ] || { echo "usage: mars-r7.sh source|push|target|evidence|mars-test"; exit 2; }

OUT="${OUT:-$REPO_LOCAL/experiments/p0/results/mars-r7}"
W="${W:-${P0_ROOT:-/tmp/evoremote-p0}/mars-r7}"
CRED="${P0_LLM_CREDENTIALS:-/tmp/llm-credentials.env}"
PROVIDER_ID=zai-coding
SOURCE_RUN_CAP=4
TARGET_RUN_CAP=8
MARS_HOST=c2j@Mars
MARS_HOME=/home/c2j
BRANCH=c2j/p0-round6-import-safety
ADAPTER_REL=target/release/examples/session_migrate
MODEL_NAME="$( set -a; . "$CRED" 2>/dev/null; set +a; printf '%s' "${ZAI_MODEL:-glm-5.3-flash}" )"
MODEL_REF="$PROVIDER_ID/$MODEL_NAME"

log() { printf '[mars-r7 %s] %s\n' "$MODE" "$*" >&2; }

ssh_mars() { ssh -o BatchMode=yes "$MARS_HOST" "$@"; }
scp_mars() { scp -q -o BatchMode=yes "$@"; }

case "$MODE" in
# ============================================================================
source)
# ============================================================================
  [ -r "$CRED" ] || { log "credential file $CRED not readable"; exit 2; }
  rm -rf "$OUT" "$W"
  mkdir -p "$OUT" "$W"

  A="$W/src-a"
  HS="$W/home-src"
  RUNS_FILE="$W/llm-runs.count"
  mkdir -p "$A" "$HS/.config/opencode"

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

  runs_count() { cat "$RUNS_FILE" 2>/dev/null || printf '0'; }
  run_guard() {
    local used; used="$(runs_count)"
    if [ "$used" -ge "$SOURCE_RUN_CAP" ]; then
      printf 'source run budget exhausted at %s/%s\n' "$used" "$SOURCE_RUN_CAP" >"$OUT/BUDGET-STOP.txt"
      return 1
    fi
    return 0
  }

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
    printf '%s\n' "$(( $(runs_count) + 1 ))" >"$RUNS_FILE"
    log "$label rc=$rc steps=$steps cumulative_runs=$(runs_count)/$SOURCE_RUN_CAP"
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

  # --- gap1d source protocol, prompts byte-identical to rounds 4 and 6 ------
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

  cargo build --release -p evoremote-controller --example session_migrate \
    || { log "adapter build failed"; exit 3; }

  oc_llm_run "$HS" "$A" source-round1 - "$R1"; rc1=$?
  [ -f "$OUT/BUDGET-STOP.txt" ] && { log "stopping on budget marker"; exit 9; }
  [ "$rc1" -ne 0 ] && { log "round1 failed rc=$rc1"; exit 3; }
  SID="$(jq -r 'select(.sessionID) | .sessionID' "$OUT/source-round1.json" 2>/dev/null | head -1)"
  [ -z "${SID:-}" ] && { log "round1 produced no session id"; exit 3; }
  printf '%s\n' "$SID" >"$OUT/source-session-id.txt"
  log "source session $SID"

  oc_llm_run "$HS" "$A" source-round2 "$SID" "$R2" || { log "round2 failed"; exit 3; }
  oc_llm_run "$HS" "$A" source-round3 "$SID" "$R3" || { log "round3 failed"; exit 3; }
  oc_llm_run "$HS" "$A" source-round4 "$SID" "$R4" || { log "round4 failed"; exit 3; }

  # final disk state, measured (same as gap1d/round-6)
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

  # probe facts the target-side L2/L3 judgments check against (mechanical)
  {
    echo "== shasum four lines (R2 tool output expectation) =="
    ( cd "$A" && shasum docs/spec.md data/config.json src/handler.py README.txt )
    echo "== wc -l src/handler.py (R2 tool output expectation) =="
    ( cd "$A" && wc -l src/handler.py )
    echo "== summary.txt content (R3 tool output expectation) =="
    cat "$A/summary.txt" 2>/dev/null
    echo
    echo "== shasum summary.txt (R3 tool output expectation) =="
    ( cd "$A" && shasum summary.txt )
  } >"$OUT/expected-probe-facts.txt"

  oc_cli "$HS" "$A" source-session-list session list --standalone --format json
  oc_cli "$HS" "$A" source-export session export --standalone "$SID"
  cp "$OUT/source-export.out" "$OUT/export-source.json" 2>/dev/null
  [ -s "$OUT/export-source.json" ] || { log "CLI export produced no payload"; exit 4; }

  # --- adapter step (source side): artifact manifest -------------------------
  EX="$REPO_LOCAL/target/release/examples/session_migrate"
  [ -x "$EX" ] || { log "adapter binary missing at $EX"; exit 5; }
  "$EX" manifest --workspace "$A" --out "$OUT/artifact-manifest.json" \
    >"$OUT/adapter-manifest-summary.txt" || { log "manifest build failed"; exit 5; }

  # --- state package record (export JSON + manifest; no db/logs/secrets) -----
  {
    echo "package_file=export-source.json"
    echo "package_sha256=$(shasum -a 256 "$OUT/export-source.json" | awk '{print $1}')"
    echo "manifest_file=artifact-manifest.json"
    echo "manifest_sha256=$(shasum -a 256 "$OUT/artifact-manifest.json" | awk '{print $1}')"
    echo "facts_sha256=$(shasum -a 256 "$OUT/expected-probe-facts.txt" | awk '{print $1}')"
    echo "package_bytes=$(wc -c <"$OUT/export-source.json" | tr -d ' ')"
    echo "session_id=$SID"
    echo "message_count=$(jq -r '(.messages // .data.messages // [])|length' "$OUT/export-source.json")"
    echo "source_home=$HS"
    echo "source_workspace=$A"
    echo "source_workspace_tree:"
    ( cd "$A" && find . -type f | sort | sed 's/^/  /' )
    echo "adapter_source=crates/evoremote-controller/src/session_portability.rs + examples/session_migrate.rs"
    echo "opencode=$(oc_version)"
    echo "model=$MODEL_REF"
    echo "base_url_configured=env-ref-only"
    echo "created_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  } >"$OUT/state-package-manifest.txt"

  # --- secret scan (package + manifest + facts + source isolated HOME) ------
  {
    hits_pkg="$( set -a; . "$CRED"; set +a; printf '%s\n' "$ZAI_API_KEY" | grep -rlF -f /dev/stdin "$OUT/export-source.json" "$OUT/artifact-manifest.json" "$OUT/expected-probe-facts.txt" 2>/dev/null | wc -l | tr -d ' ' )"
    hits_home="$( set -a; . "$CRED"; set +a; printf '%s\n' "$ZAI_API_KEY" | grep -rlF -f /dev/stdin "$HS" 2>/dev/null | wc -l | tr -d ' ' )"
    printf 'state package + manifest + probe facts: files containing the API key value = %s\n' "${hits_pkg:-0}"
    printf 'source isolated HOME: files containing the API key value = %s\n' "${hits_home:-0}"
  } >"$OUT/secret-scan-source.txt"

  log "source done, runs used $(runs_count)/$SOURCE_RUN_CAP"
  ;;

# ============================================================================
push)
# ============================================================================
  [ -s "$OUT/export-source.json" ] || { log "no package — run 'source' first"; exit 4; }
  [ -s "$OUT/artifact-manifest.json" ] || { log "no manifest — run 'source' first"; exit 4; }
  LOCAL_LIB_SHA=$(shasum -a 256 "$REPO_LOCAL/crates/evoremote-controller/src/lib.rs" | awk '{print $1}')
  LOCAL_MODULE_SHA=$(shasum -a 256 "$REPO_LOCAL/crates/evoremote-controller/src/session_portability.rs" | awk '{print $1}')
  {
    echo "local_lib_rs_sha256=$LOCAL_LIB_SHA"
    echo "local_session_portability_rs_sha256=$LOCAL_MODULE_SHA"
  } >"$OUT/adapter-build-provenance-local.txt"

  ssh_mars "set -e
    cd \$HOME/workspace/CODE/EvoRemote
    git fetch origin $BRANCH
    git checkout -q FETCH_HEAD
    mkdir -p .p0-r7"
  ssh_mars "cd \$HOME/workspace/CODE/EvoRemote && git rev-parse HEAD" >"$OUT/mars-clone-head.txt"
  log "Mars clone at $(cat "$OUT/mars-clone-head.txt")"

  scp_mars "$OUT/export-source.json" "$OUT/artifact-manifest.json" "$OUT/expected-probe-facts.txt" \
    "$REPO_LOCAL/experiments/p0/mars-r7-target.sh" \
    "$MARS_HOST:$MARS_HOME/workspace/CODE/EvoRemote/.p0-r7/" || { log "scp failed"; exit 5; }
  ssh_mars "cd \$HOME/workspace/CODE/EvoRemote && \
    PATH=\$HOME/.cargo/bin:\$PATH CARGO_TARGET_DIR=\$HOME/workspace/CODE/EvoRemote/target \
    cargo build --release -p evoremote-controller --example session_migrate" \
    >"$OUT/mars-adapter-build.log" 2>&1 || { log "Mars adapter build failed"; exit 6; }
  ssh_mars "cd \$HOME/workspace/CODE/EvoRemote && \
    sha256sum crates/evoremote-controller/src/lib.rs crates/evoremote-controller/src/session_portability.rs \
    target/release/examples/session_migrate" >"$OUT/adapter-build-provenance-mars.txt"

  # Package integrity across the wire.
  MARS_PKG_SHA=$(ssh_mars "sha256sum \$HOME/workspace/CODE/EvoRemote/.p0-r7/export-source.json | awk '{print \$1}'")
  LOCAL_PKG_SHA=$(shasum -a 256 "$OUT/export-source.json" | awk '{print $1}')
  MARS_MAN_SHA=$(ssh_mars "sha256sum \$HOME/workspace/CODE/EvoRemote/.p0-r7/artifact-manifest.json | awk '{print \$1}'")
  LOCAL_MAN_SHA=$(shasum -a 256 "$OUT/artifact-manifest.json" | awk '{print $1}')
  {
    echo "local_package_sha256=$LOCAL_PKG_SHA"
    echo "mars_package_sha256=$MARS_PKG_SHA"
    echo "local_manifest_sha256=$LOCAL_MAN_SHA"
    echo "mars_manifest_sha256=$MARS_MAN_SHA"
    [ "$LOCAL_PKG_SHA" = "$MARS_PKG_SHA" ] && [ "$LOCAL_MAN_SHA" = "$MARS_MAN_SHA" ] \
      && echo "package_integrity=IDENTICAL" || echo "package_integrity=MISMATCH"
  } >"$OUT/package-integrity.txt"
  grep -q IDENTICAL "$OUT/package-integrity.txt" || { log "package integrity mismatch"; exit 7; }
  log "push done"
  ;;

# ============================================================================
target)
# ============================================================================
  [ -s "$OUT/export-source.json" ] || { log "no package — run 'source' first"; exit 4; }
  SRC_WS="$W/src-a"
  BASEURL="$( set -a; . "$CRED"; set +a; printf '%s' "${ZAI_BASE_URL:?ZAI_BASE_URL missing in credentials}" )"
  log "target workspace on macOS: $SRC_WS; launching Mars target (8 runs)"
  ssh_mars "bash \$HOME/workspace/CODE/EvoRemote/.p0-r7/mars-r7-target.sh '$SRC_WS' '$BASEURL'"
  RC=$?
  log "Mars target finished rc=$RC"
  exit $RC
  ;;

# ============================================================================
evidence)
# ============================================================================
  mkdir -p "$OUT/target-out"
  ssh_mars "cd \$HOME/workspace/CODE/EvoRemote/.p0-r7/session-xhost && tar czf - out migrated" \
    | tar xzf - -C "$OUT/target-out/" || { log "evidence pull failed"; exit 16; }
  ssh_mars "ls \$HOME/workspace/CODE/EvoRemote/.p0-r7/session-xhost" >"$OUT/target-xhost-listing.txt"
  log "evidence pulled into $OUT/target-out"
  ;;

# ============================================================================
mars-test)
# ============================================================================
  log "running full cargo test --workspace on Mars (fresh TMPDIR under the clone)"
  ssh_mars "cd \$HOME/workspace/CODE/EvoRemote && \
    mkdir -p .p0-r7/tmp && \
    TMPDIR=\$HOME/workspace/CODE/EvoRemote/.p0-r7/tmp \
    CARGO_TARGET_DIR=\$HOME/workspace/CODE/EvoRemote/target \
    PATH=\$HOME/.cargo/bin:\$PATH \
    cargo test --workspace > .p0-r7/tmp/mars-full-test.log 2>&1; \
    rc=\$?; \
    grep -E '^     Running|^   Doc-tests|^test result:' .p0-r7/tmp/mars-full-test.log; \
    echo EXIT=\$rc" >"$OUT/mars-full-test.txt" 2>&1
  tail -12 "$OUT/mars-full-test.txt"
  ;;

*)
  log "unknown mode $MODE"
  exit 2
  ;;
esac
