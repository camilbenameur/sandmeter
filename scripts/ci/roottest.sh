#!/usr/bin/env bash
# Runs the tests of one package as root, with the "integration" build tag,
# and fails when the run proved nothing.
#
#   roottest.sh PKG                      run, print, judge
#   roottest.sh --check STREAM [NAMES [STATUS]]
#                                        judge a recorded "go test -json" stream
#                                        (STATUS: the exit status of go test, default 0)
#
# go test alone calls a run a success when no test ran, and when every test
# skipped. Here the run fails
#   - when go test fails;
#   - when go test says, about the package and not about a test, "no tests to
#     run" or "no test files";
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
# environment. ROOTTEST_TIMEOUT is the time go test gives the whole package
# (default 25m: the job allows more, for the preparation of the runner). The
# counts go to the job summary when there is one.
set -euo pipefail

usage() {
  echo "usage: roottest.sh PKG | roottest.sh --check STREAM [NAMES [STATUS]]" >&2
  exit 2
}

# events FILE ACTION: the tests of the stream with that action, one per
# line. Lines that are not JSON objects (a build error, a panic of the
# go command) are not events.
events() {
  jq -Rr --arg action "$2" '(fromjson? | objects) | select(.Action == $action and .Test != null) | .Test' "$1" | sort -u
}

# package_says FILE PHRASE: whether go test itself says PHRASE, in an output
# line of the package and not of a test. A test, or a helper it runs, may
# print any phrase, a "go test" run on a fixture included.
package_says() {
  # The packages are captured first: "jq | grep -q" under pipefail reads as a
  # failure when grep stops at the first match and jq dies of SIGPIPE, which
  # turns a phrase that is there into one that is not.
  local packages
  packages=$(jq -Rr --arg phrase "$2" '(fromjson? | objects) | select(.Action == "output" and .Test == null and ((.Output // "") | contains($phrase))) | .Package // "?"' "$1")
  [ -n "$packages" ]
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
  local package_failures
  package_failures=$(jq -Rr '(fromjson? | objects) | select(.Action == "fail" and .Test == null) | .Package // "?"' "$stream")
  if [ -n "$package_failures" ] && [ -z "$failed" ]; then
    problem "the test binary failed outside any test (build, TestMain, timeout): see the output above"
  fi
  if package_says "$stream" 'no tests to run'; then
    problem "go test reports \"no tests to run\": nothing was verified"
  fi
  if package_says "$stream" 'no test files'; then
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
  done | { grep -vx TestMain || true; } | sort -u
}

[ $# -ge 1 ] || usage
if [ "$1" = "--check" ]; then
  if [ $# -lt 2 ] || [ $# -gt 4 ]; then usage; fi
  [ -r "$2" ] || { echo "roottest.sh: cannot read $2" >&2; exit 2; }
  case ${4:-0} in *[!0-9]*) usage ;; esac
  check "$2" "${3:-}" "${4:-0}"
  exit $?
fi
[ $# -eq 1 ] || usage

if [ "${CI:-}" != "true" ]; then
  echo "roottest.sh: refusing to run outside CI: these tests run as root and create mounts, cgroups and network devices (set CI=true on a throwaway machine)" >&2
  exit 1
fi

pkg=$1
work=$(mktemp -d)
# TMPDIR for the test binary: some root tests (the differ's trusted
# attributes, its overlay mounts) need a directory on a disk filesystem that
# keeps trusted attributes, and a path an overlay option string can carry
# (no comma, no colon). The default one may be a tmpfs or have either in it.
# What root tests leave there may be owned by root, so root removes it.
TMPDIR=$(mktemp -d /var/tmp/sandmeter-root.XXXXXX)
export TMPDIR
trap 'rm -rf "$work"; sudo rm -rf "$TMPDIR"' EXIT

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
# test binaries never run at once. The status of go test is the first of the
# three stages; a failure of the printer (the third) must not pass for a run
# that went well either.
set +e
go test -exec "$work/as-root" -race -tags integration -p 1 -count=1 -timeout "${ROOTTEST_TIMEOUT:-25m}" -json "$pkg" 2>&1 \
  | tee "$work/stream" | human
stages=("${PIPESTATUS[@]}")
set -e
status=${stages[0]}
if [ "$status" -eq 0 ] && { [ "${stages[1]}" -ne 0 ] || [ "${stages[2]}" -ne 0 ]; }; then
  echo "::error::root tests: the output of go test could not be recorded or printed (tee status ${stages[1]}, jq status ${stages[2]}): the run cannot be judged"
  status=1
fi

ROOTTEST_PACKAGE=$pkg check "$work/stream" "$work/names" "$status"
