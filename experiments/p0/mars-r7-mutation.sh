#!/usr/bin/env bash
# EvoRemote P0 round 7 — mutation validation (docs/09 §6 precedent).
#
# For each adapter capability, remove the logic in
# crates/evoremote-controller/src/session_portability.rs with a textual
# mutation, run the unit tests, and require that specific tests go red. A
# mutation that does NOT turn tests red means the test suite does not pin the
# behavior, which is itself a failure of this script. The pristine module is
# backed up before any mutation and restored afterwards; the final state is
# verified green and mutation-free.
#
# Output: experiments/p0/results/mars-r7/mutation-validation.txt
set -uo pipefail
cd "$(dirname "$0")"/../..
MODULE=crates/evoremote-controller/src/session_portability.rs
PRISTINE="$MODULE.pristine-backup"
OUT=experiments/p0/results/mars-r7
mkdir -p "$OUT"
REPORT="$OUT/mutation-validation.txt"
: >"$REPORT"

printf 'pristine module sha256: %s\n' "$(shasum -a 256 "$MODULE" | awk '{print $1}')" >>"$REPORT"

cp "$MODULE" "$PRISTINE" || { echo "cannot back up $MODULE" >>"$REPORT"; exit 1; }
if ! cargo test -p evoremote-controller --lib >/dev/null 2>&1; then
  echo "pristine suite is not green; refusing to mutate" >>"$REPORT"
  cp "$PRISTINE" "$MODULE" && rm -f "$PRISTINE"
  exit 1
fi

start_mut() {
  printf '\n==================================================================\n== %s\n==================================================================\n' "$1" >>"$REPORT"
}

expect_red() {
  # expect_red <mutation-id> <test filter...>
  # Returns 0 only when EVERY named test fails under the mutation AND the
  # failure is a real test failure (cargo printed "test result: FAILED"), not
  # a compile error or other non-test failure. Logs are archived alongside the
  # report so the red proof is inspectable, not just a line in the report.
  local id="$1"; shift
  local escaped=0
  mkdir -p "$OUT/mutation-logs"
  for filter in "$@"; do
    local safe; safe="$(printf '%s' "$filter" | tr -c 'A-Za-z0-9_-' '_')"
    local log="/tmp/mutation-$id-$safe.log"
    if cargo test -p evoremote-controller --lib -- "$filter" >"$log" 2>&1; then
      printf '[%s] test %s: STILL PASSED (mutation NOT caught — FAILURE OF VALIDATION)\n' "$id" "$filter" >>"$REPORT"
      escaped=1
    elif grep -q 'test result: FAILED' "$log"; then
      printf '[%s] test %s: RED (mutation caught; test result FAILED)\n' "$id" "$filter" >>"$REPORT"
    else
      printf '[%s] test %s: NON-TEST FAILURE (e.g. compile error) — mutation NOT valid\n' "$id" "$filter" >>"$REPORT"
      escaped=1
    fi
    cp "$log" "$OUT/mutation-logs/$id-$safe.log" 2>/dev/null || true
  done
  return $escaped
}

restore_module() {
  cp "$PRISTINE" "$MODULE"
}

# ---------------------------------------------------------------------------
start_mut "mutation 1: path migration removed (rewrite block disabled)"
sed 's/if !derivation {/if false { \/\/ MUTATION: path migration disabled/' "$MODULE" >"$MODULE.mut" && mv "$MODULE.mut" "$MODULE"
expect_red "m1" migration_rewrites_mapped_roots_and_records_everything migration_handles_tmp_alias_and_edit_payloads_stay_untouched
M1=$?
restore_module

start_mut "mutation 2: artifact rebuild removed (write replay dropped)"
sed 's/derivation.contents.insert(key, content.to_owned());/derivation.errors.insert(key.clone(), "mutation: write replay dropped".into()); \/* MUTATION *\//' "$MODULE" >"$MODULE.mut" && mv "$MODULE.mut" "$MODULE"
expect_red "m2" rebuild_writes_hash_verified_files_and_marks_the_rest_missing rebuild_caps_apply
M2=$?
restore_module

start_mut "mutation 3: session-id conflict check removed"
sed 's/if existing_session_ids.iter().any(|existing| existing == id) {/if false { \/\/ MUTATION: conflict check disabled/' "$MODULE" >"$MODULE.mut" && mv "$MODULE.mut" "$MODULE"
expect_red "m3" duplicate_session_id_is_rejected_not_silently_overwritten
M3=$?
restore_module

start_mut "mutation 4: subpath traversal rejection removed"
sed 's/if normalized.pop().is_none() {/if false { \/\/ MUTATION: escape rejection disabled/' "$MODULE" >"$MODULE.mut" && mv "$MODULE.mut" "$MODULE"
expect_red "m4" subpath_multi_level_traversal_is_rejected
M4=$?
restore_module

# ---------------------------------------------------------------------------
printf '\n==================================================================\n== verdict\n==================================================================\n' >>"$REPORT"
TOTAL=$((M1 + M2 + M3 + M4))
if [ "$TOTAL" -eq 0 ]; then
  echo "MUTATION VALIDATION: PASS — every mutation turned the pinned tests red." >>"$REPORT"
else
  echo "MUTATION VALIDATION: FAIL — $TOTAL mutation(s) were not caught by the tests." >>"$REPORT"
fi

# Final safety: the tree must be back to pristine (sha equality) and green.
if cmp -s "$PRISTINE" "$MODULE"; then
  printf 'restore check: module byte-identical to pristine, sha256 %s\n' "$(shasum -a 256 "$MODULE" | awk '{print $1}')" >>"$REPORT"
else
  cp "$PRISTINE" "$MODULE"
  printf 'restore check: module was NOT identical; re-restored from backup\n' >>"$REPORT"
fi
rm -f "$PRISTINE"
if cargo test -p evoremote-controller --lib >/tmp/mutation-final.log 2>&1; then
  PASSED_LINE="$(grep -Eo '[0-9]+ passed' /tmp/mutation-final.log | head -1)"
  printf 'final check: suite green after restore (%s; expected 54 passed + 1 ignored)\n' "${PASSED_LINE:-count-unknown}" >>"$REPORT"
else
  printf 'final check: SUITE NOT GREEN after restore — FATAL\n' >>"$REPORT"
  exit 99
fi
grep -q MUTATION "$MODULE" && { printf 'final check: mutation text still present — FATAL\n' >>"$REPORT"; exit 98; }

exit "$TOTAL"
