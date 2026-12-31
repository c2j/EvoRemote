#!/usr/bin/env bash
# Offline self-test / assertion harness for the M2 security-gate deploy scripts.
#
# Runs entirely offline (no network, no cosign, no docker). Exercises:
#   1. deploy/supply-chain-gate.py  --self-test
#   2. deploy/supply-chain-gate.py  CLI against fixtures (PASS / FAIL / PENDING / 64)
#   3. deploy/mars-egress-probe.py  --self-test
#   4. deploy/mars-egress-probe.py  --validate-config against the real pinned config
#   5. deploy/tests/test_m2_gates_cli_adversarial.py  CLI adversarial regressions (B1-B5, M1-M5, Minor)
#
# Exit 0 iff every assertion matches its expectation. Writes a machine-readable
# summary to deploy/tests/results/summary.json plus a per-case log.
set -u
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
DEPLOY="$REPO/deploy"
FX="$DEPLOY/tests/fixtures/supply-chain"
OUT="$DEPLOY/tests/results"
mkdir -p "$OUT"
SUMMARY="$OUT/summary.json"

declare -a NAMES=() EXPECT=() GOT=() PASS=()

tap() { # name expected got
  NAMES+=("$1"); EXPECT+=("$2"); GOT+=("$3")
  if [[ "$2" == "$3" ]]; then PASS+=(1); else PASS+=(0); fi
}

record() { # name expected rc
  tap "$1" "$2" "$3"
}

run() { # capture exit code of "$@"
  "$@" >/dev/null 2>&1
  echo $?
}

# --- 1. supply-chain --self-test -------------------------------------------
record "supply-chain --self-test" 0 "$(run python3 "$DEPLOY/supply-chain-gate.py" --self-test)"

# --- 2. supply-chain CLI fixtures ------------------------------------------
record "supply-chain good+strict => pending(2)" 2 "$(run python3 "$DEPLOY/supply-chain-gate.py" \
  --record "$FX/record.good.json" --config "$DEPLOY/supply-chain-gate-config.example.json")"
record "supply-chain good+sig-optional => pass(0)" 0 "$(run python3 "$DEPLOY/supply-chain-gate.py" \
  --record "$FX/record.good.json" --config "$DEPLOY/supply-chain-gate-config.sig-optional.example.json")"
record "supply-chain bad-vuln => fail(1)" 1 "$(run python3 "$DEPLOY/supply-chain-gate.py" \
  --record "$FX/record.bad-vuln.json" --config "$DEPLOY/supply-chain-gate-config.example.json")"
record "supply-chain missing record => usage(64)" 64 "$(run python3 "$DEPLOY/supply-chain-gate.py" \
  --record "$FX/does-not-exist.json" --config "$DEPLOY/supply-chain-gate-config.example.json")"

# --- 3. mars-egress --self-test --------------------------------------------
record "mars-egress --self-test" 0 "$(run python3 "$DEPLOY/mars-egress-probe.py" --self-test)"

# --- 4. mars-egress --validate-config (real pinned config) -----------------
record "mars-egress --validate-config" 0 "$(run python3 "$DEPLOY/mars-egress-probe.py" \
  --validate-config "$DEPLOY/mars-egress-config.json")"

# --- 5. CLI adversarial regression suite (B1-B5 / M1-M5 / Minor) -----------
record "m2-gates CLI adversarial suite" 0 "$(run python3 "$DEPLOY/tests/test_m2_gates_cli_adversarial.py")"

# --- write results ----------------------------------------------------------
fail=0
TSV="$(mktemp)"
: > "$OUT/results.txt"
for i in "${!NAMES[@]}"; do
  mark="ok"
  [[ "${PASS[$i]}" == "0" ]] && mark="FAIL" && fail=1
  line="$(printf '%-52s expect=%s got=%s  %s' "${NAMES[$i]}" "${EXPECT[$i]}" "${GOT[$i]}" "$mark")"
  printf '%s\n' "$line"
  printf '%s\n' "$line" >> "$OUT/results.txt"
  printf '%s\t%s\t%s\n' "${NAMES[$i]}" "${EXPECT[$i]}" "${GOT[$i]}" >> "$TSV"
done

python3 - "$TSV" "$SUMMARY" "$fail" <<'PY'
import json, sys
tsv, summary_path, failed = sys.argv[1], sys.argv[2], int(sys.argv[3])
cases = []
with open(tsv, "r", encoding="utf-8") as fh:
    for line in fh:
        name, expected, got = line.rstrip("\n").split("\t", 2)
        cases.append({"name": name, "expected": expected, "got": got,
                      "pass": expected == got})
doc = {
    "generated_by": "deploy/tests/run-m2-gates-self-tests.sh",
    "total": len(cases),
    "failed": failed,
    "cases": cases,
}
with open(summary_path, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2, ensure_ascii=False)
    fh.write("\n")
PY
rm -f "$TSV"

echo
echo "self-test harness: $fail assertion(s) failed"
exit $fail
