#!/usr/bin/env bash
# Runs the round-2 P0 portability experiments in order.
#
# Each script wipes its own results directory and its own work directory under
# $P0_ROOT (default /tmp/evoremote-p0); nothing else on the host is touched.
#
#   gap3b must run after gap3: it restarts the agent on gap3's isolated HOME.
#   gap4 needs a reachable Docker daemon; without one it exits 2 and writes BLOCKED.md.
#
# Environment knobs (see the individual scripts):
#   P0_ROOT, RESULTS_DIR, OPENCODE_BIN, P0_IMAGE_DIGEST, P0_CACHE, P0_RUN_CLI_IMPORT
set -uo pipefail
cd "$(dirname "$0")"

rc=0
for s in gap2-path-structure.sh \
         gap3-dependency-inventory.sh \
         gap3b-session-env-restart.sh \
         gap5-writer-stop.sh \
         gap4-linux-container.sh; do
  printf '\n===== %s =====\n' "$s"
  if ! bash "./$s"; then
    printf '%s exited %s\n' "$s" "$?"
    rc=1
  fi
done

# gap1 is the only step that issues real model calls: it needs a credential file and
# spends budget, so it never runs implicitly. gap1b must follow gap1 (it reuses its state),
# gap1c-api-persistence must follow gap1c, and gap1d-api-persistence must follow gap1d,
# each for the same reason.
if [ "${P0_RUN_GAP1:-0}" = 1 ]; then
  for s in gap1-nonempty-session.sh gap1b-api-persistence.sh \
           gap1c-rich-session.sh gap1c-api-persistence.sh \
           gap1d-rich-session.sh gap1d-api-persistence.sh; do
    printf '\n===== %s =====\n' "$s"
    if ! bash "./$s"; then
      printf '%s exited %s\n' "$s" "$?"
      rc=1
    fi
  done
else
  printf '\n===== gap1 skipped (set P0_RUN_GAP1=1; needs P0_LLM_CREDENTIALS) =====\n'
fi
exit "$rc"
