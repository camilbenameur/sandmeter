#!/usr/bin/env bash
# Runs the tests of one package as root, with the "integration" build tag,
# and fails when the run proved nothing.
#
#   roottest.sh PKG                      run, print, judge
#   roottest.sh --check STREAM [NAMES]   judge a recorded "go test -json" stream
#
# go test alone calls a run a success when no test ran, and when every test
# skipped. Here the run fails
#   - when go test fails;
#   - when its output holds "no tests to run" or names no test file;
#   - when no root test passed;
#   - when a root test was skipped while SANDMETER_REQUIRE says "all": the
#     runner was promised to have everything, so a skip is a broken runner or
#     a test that did not ask through the prerequisites it declares.
#
# A root test is a test declared in a file that is only built with the tag.
# The unit tests of the package run as root too, in the same binary; one of
# them that skips because it is root (it tests what root is exempt from) is
# counted and not held against the run. NAMES is a file with one root test
# per line; without it every test is taken for a root test.
#
# SANDMETER_REQUIRE and the other variables of the tests come from the
# environment. The counts go to the job summary when there is one.
set -euo pipefail

usage() {
  echo "usage: roottest.sh PKG | roottest.sh --check STREAM [NAMES]" >&2
  exit 2
}

# events FILE ACTION: the tests of the stream with that action, one per
# line. Lines that are not JSON objects (a build error, a panic of the
# go command) are not events.
events() {
  jq -Rr --arg action "$2" '(fromjson? | objects) | select(.Action == $action and .Test != null) | .Test' "$1" | sort -u
}

# root_only NAMES: keeps, of the tests on standard input, those whose
# top-level test is listed in NAMES (all of them when NAMES is empty).
root_only() {
  if [ -z "$1" ]; then
    cat
  else
    awk -F/ 'NR == FNR { root[$0] = 1; next } ($1 in root)' "$1" -
  fi
}

# check STREAM NAMES STATUS: judges a run from its stream and the exit
# status of go test.
check() {
  local stream=$1 names=$2 status=$3 verdict=0
  local passed failed skipped root_passed root_skipped
  passed=$(events "$stream" pass)
  failed=$(events "$stream" fail)
  skipped=$(events "$stream" skip)
  root_passed=$(printf '%s\n' "$passed" | sed '/^$/d' | root_only "$names")
  root_skipped=$(printf '%s\n' "$skipped" | sed '/^$/d' | root_only "$names")
  count() { printf '%s\n' "$1" | sed '/^$/d' | wc -l | tr -d ' '; }

  problem() {
    echo "::error::root tests: $1"
    verdict=1
  }
  if [ "$status" -ne 0 ]; then
    problem "go test failed (status $status)"
  fi
  if [ -n "$failed" ]; then
    problem "failed: $(printf '%s' "$failed" | tr '\n' ' ')"
  fi
  # A package-level failure with no failed test: a build error, a TestMain
  # that returned non-zero (the host was left changed), a timeout.
  if jq -Rr '(fromjson? | objects) | select(.Action == "fail" and .Test == null) | .Package // "?"' "$stream" | grep -q . && [ -z "$failed" ]; then
    problem "the test binary failed outside any test (build, TestMain, timeout): see the output above"
  fi
  if grep -q 'no tests to run' "$stream"; then
    problem "go test reports \"no tests to run\": nothing was verified"
  fi
  if grep -q 'no test files' "$stream"; then
    problem "go test reports \"no test files\": nothing was verified"
  fi
  if [ -z "$root_passed" ]; then
    problem "no root test passed ($(count "$passed") tests passed in all): nothing that needs root was verified"
  fi
  case ",${SANDMETER_REQUIRE:-}," in
    *,all,*)
      if [ -n "$root_skipped" ]; then
        problem "skipped although SANDMETER_REQUIRE=all promises a runner with everything: $(printf '%s' "$root_skipped" | tr '\n' ' ')"
      fi
      ;;
  esac

  local line
  line="passed $(count "$passed"), failed $(count "$failed"), skipped $(count "$skipped") (root tests: passed $(count "$root_passed"), skipped $(count "$root_skipped"))"
  echo "root tests: $line"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
      echo "### Root tests of \`${ROOTTEST_PACKAGE:-recorded stream}\`"
      echo
      echo "$line. Verdict: $([ "$verdict" -eq 0 ] && echo pass || echo FAIL)."
    } >> "$GITHUB_STEP_SUMMARY"
  fi
  return "$verdict"
}

# human: prints what a person reads of a "go test -json" stream, as it
# comes: the output of the tests, and whole lines that are not events.
human() {
  jq --unbuffered -Rrj '((fromjson? | objects) // {Action: "output", Output: (. + "\n")}) | select(.Action == "output" or .Action == "build-output") | .Output // empty'
}

# root_tests PKG: the top-level tests declared in the files of the package
# that are only built with the tag.
root_tests() {
  local dir format plain tagged file
  format='{{range .TestGoFiles}}{{.}}{{"\n"}}{{end}}{{range .XTestGoFiles}}{{.}}{{"\n"}}{{end}}'
  dir=$(go list -tags integration -f '{{.Dir}}' "$1")
  plain=$(go list -f "$format" "$1" 2> /dev/null | sort) || plain=
  tagged=$(go list -tags integration -f "$format" "$1" | sort)
  comm -13 <(printf '%s\n' "$plain") <(printf '%s\n' "$tagged") | sed '/^$/d' | while read -r file; do
    sed -n 's/^func \(Test[A-Za-z0-9_]*\)(.*/\1/p' "$dir/$file"
  done | grep -vx TestMain | sort -u
}

[ $# -ge 1 ] || usage
if [ "$1" = "--check" ]; then
  [ $# -eq 2 ] || [ $# -eq 3 ] || usage
  [ -r "$2" ] || { echo "roottest.sh: cannot read $2" >&2; exit 2; }
  check "$2" "${3:-}" 0
  exit $?
fi
[ $# -eq 1 ] || usage

if [ "${CI:-}" != "true" ]; then
  echo "roottest.sh: refusing to run outside CI: these tests run as root and create mounts, cgroups and network devices (set CI=true on a throwaway machine)" >&2
  exit 1
fi

pkg=$1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

root_tests "$pkg" > "$work/names"
if [ ! -s "$work/names" ]; then
  echo "::error::root tests: $pkg declares no test in a file built only with the integration tag"
  exit 1
fi

# The test binary runs through sudo, from its package directory. sudo
# replaces PATH with its own; the tests look for the Go toolchain and for
# runsc where the job put them, so the caller's PATH is handed over, with
# the directories of the system tools after it.
cat > "$work/as-root" << EOF
#!/bin/sh
exec sudo -E env "PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin" "\$@"
EOF
chmod +x "$work/as-root"

# -p 1: what a root test leaves on the host is compared host-wide, so two
# test binaries never run at once.
status=0
go test -exec "$work/as-root" -race -tags integration -p 1 -count=1 -timeout 15m -json "$pkg" 2>&1 \
  | tee "$work/stream" | human || status=${PIPESTATUS[0]}

ROOTTEST_PACKAGE=$pkg check "$work/stream" "$work/names" "$status"
