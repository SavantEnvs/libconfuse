#!/usr/bin/env bash
#
# mayhem/test.sh — RUN libconfuse's own test suite (built by mayhem/build.sh in mayhem/build-test/).
# exit 0 = pass. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

B="$SRC/mayhem/build-test"
[ -d "$B/tests" ] && [ -x "$B/examples/cfgtest" ] || { echo "test.sh: $B not built — run mayhem/build.sh" >&2; emit_ctrf libconfuse-check 0 1; exit 1; }

passed=0; failed=0

# 1) upstream's unit tests (tests/Makefile.am TESTS): each asserts values with fail_unless() and
#    aborts on a mismatch.
tests=$(sed -n 's/^TESTS *+*= *\([A-Za-z0-9_]*\).*/\1/p' "$SRC/tests/Makefile.am")
for t in $tests; do
  if [ ! -x "$B/tests/$t" ]; then
    echo "FAIL $t (not built)"; failed=$((failed+1)); continue
  fi
  if (cd "$B/tests" && ./"$t") >"$B/tests/$t.out" 2>&1; then
    echo "PASS $t"; passed=$((passed+1))
  else
    echo "FAIL $t"; tail -5 "$B/tests/$t.out"; failed=$((failed+1))
  fi
done

# 2) golden-output checks: the examples parse a known config and print the values they read
#    (cfgtest also prints the whole tree with cfg_print); the output must match byte for byte.
golden() {  # golden <name> <dir> <cmd...>
  local name="$1" dir="$2"; shift 2
  local got="$B/$name.got"
  (cd "$dir" && env -u HOST -u ANONPASS LC_ALL=C "$@") 2>&1 | grep -v "^Using libConfuse " >"$got"
  if diff -u "$SRC/mayhem/golden/$name.out" "$got"; then
    echo "PASS golden:$name"; passed=$((passed+1))
  else
    echo "FAIL golden:$name"; failed=$((failed+1))
  fi
}
golden cfgtest "$SRC/examples" "$B/examples/cfgtest" test.conf
golden env "$SRC/examples" "$B/examples/env" env.conf

emit_ctrf libconfuse-check "$passed" "$failed" 0
