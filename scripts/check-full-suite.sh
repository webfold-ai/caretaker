#!/usr/bin/env bash
# Fail when the workspace test run is not the whole workspace.
#
# `cargo test --workspace --lib` runs unit tests of library targets and nothing else. It does not
# build or run `src/bin/*.rs` or `src/main.rs` unit tests, it does not run anything under `tests/`,
# and it does not run doctests. Measured on the build box at 5146067 (origin/main):
#
#   cargo test --workspace --lib   30 test binaries,  717 passed, 0 failed, 1 ignored
#   cargo test --workspace        108 test binaries, 1097 passed, 0 failed, 7 ignored
#
# so the `--lib` form ran 717 of 1097 tests: 78 targets (380 tests) were green-by-absence. A job that
# runs the narrow form and reports "tests pass" is reporting a different sentence than it sounds.
#
# This gate runs the full form and then refuses a run in which any class of test target is missing.
# It does not hard-code a test count — a count is a number someone has to remember to raise, and a
# stale one is either a false failure or a rubber stamp. The classes are structural: a workspace that
# has bins, integration tests and doctests must show them.
#
#   scripts/check-full-suite.sh [ROOT]
#
# Environment:
#   CARGO        cargo to use (default: cargo)
#   TEST_LOG     write the full cargo output here as well as to stdout
set -uo pipefail

root="${1:-.}"
root="$(cd "$root" && pwd)" || { echo "no such directory: $1" >&2; exit 1; }
cargo_bin="${CARGO:-cargo}"

log="$(mktemp)"
trap 'rm -f "$log"' EXIT

echo "== cargo test --workspace (lib + bins + tests/ + doctests)"
# Colour off: under CARGO_TERM_COLOR=always (ci.yml) the Running/Doc-tests lines start with escape codes
# and none of the anchored patterns below would match them.
( cd "$root" && CARGO_TERM_COLOR=never "$cargo_bin" test --workspace ) 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}

# Every line cargo prints for a target it is about to run, and every summary it prints afterwards.
# A class with no line at all is a class that was not run.
count() { grep -cE "$1" "$log" 2>/dev/null || true; }
running=$(count '^ *Running ')
lib_unit=$(count '^ *Running unittests src/lib\.rs ')
bin_unit=$(count '^ *Running unittests src/(bin/|main\.rs)')
integ=$(count '^ *Running tests/')
doctest=$(count '^ *Doc-tests ')
# A summary is "test result: ok." or "test result: FAILED."; a test inside a module named `result` prints
# "test result::tests::<name> ... ok", which a bare "test result:" would also count.
results=$(count '^ *test result: (ok|FAILED)\. ')

# `unittests src/<something>.rs` that is neither src/lib.rs nor a bin is a library at a custom path;
# count it with the libraries rather than losing it.
other_unit=$(( running - lib_unit - bin_unit - integ ))

passed=$(awk '/^ *test result: (ok|FAILED)\. / { for (i = 1; i <= NF; i++) if ($i == "passed;") p += $(i - 1) } END { print p + 0 }' "$log")
failed=$(awk '/^ *test result: (ok|FAILED)\. / { for (i = 1; i <= NF; i++) if ($i == "failed;") f += $(i - 1) } END { print f + 0 }' "$log")
ignored=$(awk '/^ *test result: (ok|FAILED)\. / { for (i = 1; i <= NF; i++) if ($i == "ignored;") g += $(i - 1) } END { print g + 0 }' "$log")

echo
echo "== what ran"
printf '  library unit-test targets : %s\n' "$lib_unit"
printf '  bin unit-test targets      : %s\n' "$bin_unit"
printf '  integration-test targets   : %s\n' "$integ"
printf '  doctest targets            : %s\n' "$doctest"
printf '  other unit-test targets    : %s\n' "$other_unit"
printf '  targets started            : %s\n' "$running"
printf '  targets summarised         : %s\n' "$results"
printf '  tests passed               : %s\n' "$passed"
printf '  tests failed               : %s\n' "$failed"
printf '  tests ignored              : %s\n' "$ignored"

if [ -n "${TEST_LOG:-}" ]; then cp "$log" "$TEST_LOG"; fi

bad=0
fail() { echo "FAIL: $1" >&2; bad=1; }

[ "$rc" -eq 0 ] || fail "cargo test --workspace exited $rc"
[ "$failed" -eq 0 ] || fail "$failed test(s) failed"
[ "$results" -gt 0 ] || fail "cargo printed no 'test result:' line: nothing ran"
[ "$results" -eq $(( running + doctest )) ] ||
  fail "$running target(s) started and $doctest doctest target(s) ran, but $results were summarised: output is not self-consistent, so this run cannot be reconciled"
[ "$lib_unit" -gt 0 ] || fail "no library unit-test target ran"
[ "$bin_unit" -gt 0 ] || fail "no bin unit-test target ran (src/bin/*.rs and src/main.rs): the run was narrowed to libraries"
[ "$integ" -gt 0 ] || fail "no integration-test target ran (tests/*.rs): the run was narrowed to libraries"
[ "$doctest" -gt 0 ] || fail "no doctest target ran: the run was narrowed to libraries"

if [ "$bad" -ne 0 ]; then
  echo >&2
  echo "The suite is only green if all of it ran. `cargo test --workspace --lib` is not an equivalent" >&2
  echo "command: it skips every bin target, everything under tests/, and every doctest." >&2
  exit 1
fi

echo
echo "ok: the whole workspace test suite ran ($results targets, $passed passed, $failed failed, $ignored ignored)"
