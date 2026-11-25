#!/usr/bin/env bash
# The tests of the scripts in this directory. They need no root and no
# network, and change nothing outside a temporary directory.
#
#   test.sh [--update]
#
# Each check prints one line; the script exits with status 1 if any failed.
# --update first rewrites the expected table of the tested-on test from what
# the script prints now: read the difference before committing it.
# shellcheck disable=SC2016 # the fixtures hold shell text that must not expand here
set -uo pipefail

update=
case ${1:-} in
  "") ;;
  --update) update=1 ;;
  *) echo "usage: test.sh [--update]" >&2; exit 2 ;;
esac

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../.." && pwd)
data=$here/testdata
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$repo" || exit 1

failures=0
checks=0

ok() {
  checks=$((checks + 1))
  echo "ok    $1"
}

bad() {
  checks=$((checks + 1))
  failures=$((failures + 1))
  echo "FAIL  $1"
  shift
  printf '      %s\n' "$@"
}

# expect NAME WANT_STATUS WANT_TEXT CMD...: runs CMD; its status must be
# WANT_STATUS and its output (both streams) must hold WANT_TEXT.
expect() {
  local name=$1 want_status=$2 want_text=$3 out status=0
  shift 3
  out=$("$@" 2>&1) || status=$?
  if [ "$status" -ne "$want_status" ]; then
    bad "$name" "status $status, want $want_status" "output: $out"
  elif [ -n "$want_text" ] && ! grep -qF -- "$want_text" <<< "$out"; then
    bad "$name" "the output lacks: $want_text" "output: $out"
  else
    ok "$name"
  fi
}

# refuse NAME UNWANTED_TEXT CMD...: the output of CMD must not hold the text.
refuse() {
  local name=$1 unwanted=$2 out
  shift 2
  out=$("$@" 2>&1) || true
  if grep -qF -- "$unwanted" <<< "$out"; then
    bad "$name" "the output holds: $unwanted" "output: $out"
  else
    ok "$name"
  fi
}

# ---------------------------------------------------------------- gate.sh

cat > "$work/pending.txt" << 'EOF'
# a comment line
later        # until the thing exists
leak:internal/some  # another kind of line
EOF
printf '#!/bin/sh\nexit 0\n' > "$work/pass.sh"
printf '#!/bin/sh\necho ran; exit 3\n' > "$work/fail.sh"
printf '#!/bin/sh\nexit 127\n' > "$work/not-built.sh"
chmod +x "$work/pass.sh" "$work/fail.sh" "$work/not-built.sh"
gate() { PENDING_FILE=$work/pending.txt "$here/gate.sh" "$@"; }

expect "gate: enforced, the command passes" 0 "" gate now -- "$work/pass.sh"
expect "gate: enforced, the command fails with its own status" 3 "ran" gate now -- "$work/fail.sh"
expect "gate: enforced, a missing script is a failure" 1 "does not exist" gate now -- "$work/absent.sh"
expect "gate: enforced, a missing program is a failure" 1 "does not exist" gate now -- no-such-program-anywhere
expect "gate: pending, the command passes" 0 "::warning::pending gate later: passed" gate later -- "$work/pass.sh"
expect "gate: pending, the command fails and the run goes on" 0 "::warning::pending gate later: failed" gate later -- "$work/fail.sh"
expect "gate: pending, the command still runs" 0 "ran" gate later -- "$work/fail.sh"
expect "gate: pending, a missing script reads absent" 0 "::warning::pending gate later: absent" gate later -- "$work/absent.sh"
expect "gate: pending, a script that says its subject is not built reads absent" 0 "::warning::pending gate later: absent" gate later -- "$work/not-built.sh"
expect "gate: a name in a comment is not listed" 3 "" gate until -- "$work/fail.sh"
expect "gate: a prefix of a listed name is not listed" 3 "" gate late -- "$work/fail.sh"
expect "gate: the arguments reach the command" 0 "a b|c" gate now -- printf '%s|%s' "a b" c
expect "gate: no command" 2 "usage" gate now --
expect "gate: no separator" 2 "usage" gate now "$work/pass.sh" x
expect "gate: a name that could not be a line of the list" 2 "not a gate name" gate "two words" -- "$work/pass.sh"
expect "gate: an unreadable list is an error, not an empty list" 2 "cannot read" env PENDING_FILE="$work/no-list" "$here/gate.sh" now -- "$work/pass.sh"

# ------------------------------------------------------------ roottest.sh

names=$data/roottest/root-tests.txt
check_stream() { SANDMETER_REQUIRE=$1 "$here/roottest.sh" --check "$data/roottest/$2.jsonl" "${3-$names}"; }

expect "roottest: every test passed" 0 "passed 5, failed 0, skipped 0 (root tests: passed 4, skipped 0)" check_stream all all-pass
expect "roottest: one test failed" 1 "failed: TestMountsAndUnmounts TestMountsAndUnmounts/tmpfs" check_stream all one-fail
expect "roottest: nothing ran" 1 "no tests to run" check_stream all nothing-ran
expect "roottest: nothing ran, so no root test passed" 1 "no root test passed" check_stream all nothing-ran
expect "roottest: everything skipped, all required" 1 "skipped although SANDMETER_REQUIRE=all" check_stream all all-skipped
expect "roottest: everything skipped names the skipped root tests" 1 "TestKillsTheGroup TestMountsAndUnmounts" check_stream all all-skipped
expect "roottest: everything skipped, nothing required: still nothing verified" 1 "no root test passed" check_stream "" all-skipped
refuse "roottest: a skip is only held against a run that required everything" "skipped although" check_stream "root,cgroup2" all-skipped
expect "roottest: a unit test that skips as root is counted, not held against the run" 0 "skipped 1 (root tests: passed 4, skipped 0)" check_stream all unit-skipped
expect "roottest: without a list of root tests every skip counts" 1 "skipped although SANDMETER_REQUIRE=all" check_stream all unit-skipped ""
expect "roottest: all is found among other names" 1 "skipped although" check_stream "internet,all" all-skipped
expect "roottest: the counts reach the job summary" 0 "" env GITHUB_STEP_SUMMARY="$work/summary" SANDMETER_REQUIRE=all "$here/roottest.sh" --check "$data/roottest/all-pass.jsonl" "$names"
expect "roottest: the job summary holds the verdict" 0 "Verdict: pass" cat "$work/summary"
# A stream cut short by a crash: the lines that are not events are not counted.
{ head -n 6 "$data/roottest/all-pass.jsonl"; echo "panic: runtime error"; echo "FAIL	example.test/rootpkg	0.010s"; } > "$work/crash.jsonl"
expect "roottest: a stream that ends in a crash" 1 "no root test passed" env SANDMETER_REQUIRE=all "$here/roottest.sh" --check "$work/crash.jsonl" "$names"
expect "roottest: refuses to run tests as root outside CI" 1 "refusing to run outside CI" env -u CI "$here/roottest.sh" ./internal/cgroup
expect "roottest: usage" 2 "usage" "$here/roottest.sh"

# ------------------------------------------------------- root-packages.sh

packages=$("$here/root-packages.sh" 2>&1)
status=$?
if [ "$status" -ne 0 ]; then
  bad "root-packages: lists the tree" "status $status" "$packages"
elif ! jq -e 'type == "array" and length > 0 and all(.[]; type == "string" and startswith("./"))' <<< "$packages" > /dev/null; then
  bad "root-packages: prints a JSON array of package paths" "$packages"
else
  ok "root-packages: prints a JSON array of package paths"
fi
expect "root-packages: one line, as a job output must be" 0 "1" sh -c 'printf "%s\n" "$1" | wc -l | tr -d " "' sh "$packages"
expect "root-packages: holds internal/cgroup" 0 "true" jq 'index("./internal/cgroup") != null' <<< "$packages"
expect "root-packages: leaves internal/kernelfacts to its own workflow" 0 "true" jq 'index("./internal/kernelfacts") == null' <<< "$packages"
expect "root-packages: holds no package without a root test" 0 "true" jq 'index("./internal/testhost") == null and index("./policy") == null' <<< "$packages"

# ---------------------------------------------------------- check-repo.sh

sha=3d3c42e5aac5ba805825da76410c181273ba90b1
# tree NAME: a new, empty repository tree with an empty list of pending gates.
tree() {
  rm -rf "${work:?}/$1"
  mkdir -p "$work/$1/.github/workflows"
  : > "$work/$1/pending.txt"
  echo "$work/$1"
}
# workflow TREE NAME USES RUNNER
workflow() {
  cat > "$1/.github/workflows/$2" << EOF
name: fixture
on: push
jobs:
  build:
    # not ubuntu-latest: a comment may name it
    runs-on: $4
    steps:
      - uses: $3
      - uses: ./.github/actions/local
      - run: echo done
EOF
}
check_repo() { PENDING_FILE=$1/pending.txt "$here/check-repo.sh" "$1"; }

t=$(tree good)
workflow "$t" ci.yml "actions/checkout@$sha # v7.0.1" ubuntu-24.04
mkdir -p "$t/scripts" "$t/internal/a" "$t/internal/b" "$t/internal/kernelfacts" "$t/internal/c/testdata"
printf '#!/bin/sh\necho ok\n' > "$t/scripts/a.sh"
printf '#!/usr/bin/env bash\nset -euo pipefail\n[[ -n ${1:-} ]] && echo ok\n' > "$t/scripts/b.sh"
chmod +x "$t/scripts/a.sh" "$t/scripts/b.sh"
printf '//go:build integration && linux\n\npackage a\n\nfunc TestX(t *testing.T) { testhost.AssertClean(t) }\n' > "$t/internal/a/a_integration_test.go"
printf '//go:build integration\n\npackage b\n\nfunc TestY(t *testing.T) {}\n' > "$t/internal/b/b_integration_test.go"
printf 'package b\n\nfunc TestMain(m *testing.M) {\n\tos.Exit(testhost.Main(m))\n}\n' > "$t/internal/b/main_test.go"
printf '//go:build integration\n\npackage kernelfacts\n\nfunc TestZ(t *testing.T) {}\n' > "$t/internal/kernelfacts/z_test.go"
printf '//go:build !integration\n\npackage c\n\nfunc TestW(t *testing.T) {}\n' > "$t/internal/c/c_test.go"
printf '//go:build integration\n\npackage fixture\n' > "$t/internal/c/testdata/f_test.go"
expect "check-repo: a tree that holds every rule" 0 "holds its rules" check_repo "$t"

t=$(tree tag)
workflow "$t" ci.yml "actions/checkout@v7 # v7.0.1" ubuntu-24.04
expect "check-repo: an action named by a tag" 1 "ci.yml,line=8::the action is not pinned by commit" check_repo "$t"

t=$(tree nocomment)
workflow "$t" ci.yml "actions/checkout@$sha" ubuntu-24.04
expect "check-repo: a hash without its version comment" 1 "not pinned by commit with its version as a comment" check_repo "$t"

t=$(tree branchcomment)
workflow "$t" ci.yml "actions/checkout@$sha # main" ubuntu-24.04
expect "check-repo: a comment that is not a version" 1 "not pinned by commit with its version as a comment" check_repo "$t"

t=$(tree shorthash)
workflow "$t" ci.yml "actions/checkout@${sha:0:12} # v7.0.1" ubuntu-24.04
expect "check-repo: an abbreviated hash" 1 "not pinned by commit" check_repo "$t"

t=$(tree latest)
workflow "$t" ci.yml "actions/checkout@$sha # v7.0.1" ubuntu-latest
expect "check-repo: ubuntu-latest" 1 "ci.yml,line=6::the workflow names ubuntu-latest" check_repo "$t"

t=$(tree matrixlatest)
workflow "$t" ci.yml "actions/checkout@$sha # v7.0.1" "\${{ matrix.os }}"
printf '    strategy:\n      matrix:\n        os: [ubuntu-24.04, ubuntu-latest]\n' >> "$t/.github/workflows/ci.yml"
expect "check-repo: ubuntu-latest in a matrix" 1 "the workflow names ubuntu-latest" check_repo "$t"

t=$(tree pendingpin)
workflow "$t" ci.yml "actions/checkout@$sha # v7.0.1" ubuntu-24.04
workflow "$t" other.yml "actions/checkout@v7" ubuntu-latest
echo "pin:other.yml # until its owner pins it" > "$t/pending.txt"
expect "check-repo: a pending workflow does not fail the check" 0 "::warning::pending gate pin:other.yml: failed" check_repo "$t"
echo "pin:ci.yml" >> "$t/pending.txt"
expect "check-repo: a pending workflow that is pinned reads passed" 0 "::warning::pending gate pin:ci.yml: passed" check_repo "$t"
echo "pin:gone.yml" >> "$t/pending.txt"
expect "check-repo: a pending workflow that is gone reads absent" 0 "::warning::pending gate pin:gone.yml: absent" check_repo "$t"
echo "pin:other.yml-not" > "$t/pending.txt"
expect "check-repo: the exception is for the named workflow only" 1 "other.yml,line=8" check_repo "$t"

t=$(tree leak)
mkdir -p "$t/internal/a"
printf '//go:build integration\n\npackage a\n\nfunc TestX(t *testing.T) { testhost.AssertClean(t) }\n' > "$t/internal/a/one_integration_test.go"
printf '//go:build linux && integration\n\npackage a\n\nfunc TestY(t *testing.T) {}\n' > "$t/internal/a/two_integration_test.go"
expect "check-repo: a root test file that does not compare the host" 1 "file=internal/a/two_integration_test.go,line=1::root tests that do not compare the host" check_repo "$t"
refuse "check-repo: the file that compares is not reported" "one_integration_test.go" check_repo "$t"
printf 'package a\n\nfunc TestMain(m *testing.M) {\n\tos.Exit(m.Run())\n}\n' > "$t/internal/a/main_test.go"
expect "check-repo: a TestMain that does not call the helper" 1 "two_integration_test.go" check_repo "$t"
echo "leak:internal/a # until its owner adds the comparison" > "$t/pending.txt"
expect "check-repo: a pending package does not fail the check" 0 "::warning::pending gate leak:internal/a: failed" check_repo "$t"
printf 'package a\n\nfunc TestMain(m *testing.M) {\n\tos.Exit(testhost.Main(m))\n}\n' > "$t/internal/a/main_test.go"
expect "check-repo: a pending package that complies reads passed" 0 "::warning::pending gate leak:internal/a: passed" check_repo "$t"

t=$(tree scripts)
mkdir -p "$t/scripts/ci/testdata" "$t/packaging/ci" "$t/test/e2e/scripts" "$t/internal/escape/ci"
printf '#!/bin/sh\necho ok\n' > "$t/scripts/ci/plain.sh"
printf '#!/bin/sh\nif true; then\n' > "$t/packaging/ci/broken.sh"
printf '#!/usr/bin/env bash\necho $((1 +\n' > "$t/test/e2e/scripts/broken-bash.sh"
printf '#!/usr/bin/python3\nprint(1)\n' > "$t/internal/escape/ci/other.sh"
printf '#!/bin/sh\nif then fi (\n' > "$t/scripts/ci/testdata/fixture.sh"
chmod +x "$t/packaging/ci/broken.sh" "$t/test/e2e/scripts/broken-bash.sh" "$t/internal/escape/ci/other.sh"
expect "check-repo: a script that is not executable" 1 "file=scripts/ci/plain.sh,line=1::the script is not executable" check_repo "$t"
expect "check-repo: a script that sh cannot parse" 1 "file=packaging/ci/broken.sh,line=1::sh -n" check_repo "$t"
expect "check-repo: a script that bash cannot parse" 1 "file=test/e2e/scripts/broken-bash.sh,line=1::bash -n" check_repo "$t"
expect "check-repo: a script of no known shell" 1 "file=internal/escape/ci/other.sh,line=1::the first line names no shell" check_repo "$t"
refuse "check-repo: a fixture under testdata is not a script of the repository" "fixture.sh" check_repo "$t"
echo "leak:scripts/ci/plain.sh" > "$t/pending.txt"
expect "check-repo: no pending line excuses a script" 1 "plain.sh" check_repo "$t"

expect "check-repo: the list of pending gates must be readable" 2 "cannot read" env PENDING_FILE="$work/no-list" "$here/check-repo.sh" "$t"
expect "check-repo: the repository itself" 0 "holds its rules" "$here/check-repo.sh"

# ----------------------------------------------------------- tested-on.sh

render() {
  GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 GITHUB_RUN_ID=4242 \
    PENDING_FILE=$data/tested-on/pending.txt "$here/tested-on.sh" "$1"
}
if [ -n "$update" ]; then
  render "$data/tested-on/in" > "$data/tested-on/want.md"
fi
if render "$data/tested-on/in" > "$work/tested-on.md" 2> "$work/tested-on.err" && diff -u "$data/tested-on/want.md" "$work/tested-on.md" > "$work/tested-on.diff"; then
  ok "tested-on: the table of the fixture run"
else
  bad "tested-on: the table of the fixture run" "$(cat "$work/tested-on.err" "$work/tested-on.diff" 2> /dev/null)" \
    "(to accept a wanted change: scripts/ci/test.sh --update)"
fi
mkdir -p "$work/norecords" "$work/nojobs/host"
cp "$data/tested-on/in/jobs.json" "$work/norecords/"
cp "$data/tested-on/in/host-ubuntu-22.04-internal-cgroup/host.json" "$work/nojobs/host/"
expect "tested-on: no host record is an error, not an empty table" 1 "holds no host record" render "$work/norecords"
expect "tested-on: no job results is an error" 1 "jobs.json is missing" render "$work/nojobs"
# One runner recorded its machine, the jobs of the two others did not get
# that far: the page must not look complete.
mkdir -p "$work/onerunner/host"
cp "$data/tested-on/in/jobs.json" "$work/onerunner/"
cp "$data/tested-on/in/host-ubuntu-22.04-internal-cgroup/host.json" "$work/onerunner/host/"
expect "tested-on: a runner without a record is named" 0 "No host record came from ubuntu-24.04, ubuntu-24.04-arm" render "$work/onerunner"
refuse "tested-on: a runner without a record has no row" "| ubuntu-24.04 |" render "$work/onerunner"
refuse "tested-on: nothing is said when every runner has a record" "No host record" render "$data/tested-on/in"
expect "tested-on: usage" 2 "usage" "$here/tested-on.sh"

# ---------------------------------------------------------------- host.sh

if RUNNER_LABEL=fixture-label "$repo/scripts/probe/host.sh" --json "$work/host.json" --quiet > /dev/null 2>&1 \
  && jq -e '.schema == "sandmeter.host-record/v1" and .runner == "fixture-label" and (.kernel | length > 0) and (.arch | length > 0) and (.date | test("^[0-9]{4}-[0-9]{2}-[0-9]{2}$"))' "$work/host.json" > /dev/null; then
  ok "host.sh: --json writes a host record"
else
  bad "host.sh: --json writes a host record" "$(cat "$work/host.json" 2> /dev/null)"
fi
mkdir -p "$work/onerecord"
cp "$work/host.json" "$work/onerecord/host.json"
echo '[{"name": "root (fixture-label, ./internal/x)", "conclusion": "success"}]' > "$work/onerecord/jobs.json"
expect "host.sh: its record is one the table is built from" 0 "| fixture-label |" render "$work/onerecord"
expect "host.sh: usage" 2 "usage" "$repo/scripts/probe/host.sh" --json
expect "host.sh: --quiet alone asks for nothing" 2 "usage" "$repo/scripts/probe/host.sh" --quiet

# ------------------------------------------------------- the other scripts

expect "fuzz: usage" 2 "usage" "$here/fuzz.sh"
expect "fuzz: the time is a number of seconds" 2 "usage" "$here/fuzz.sh" 30s
expect "setup-host: refuses to change a machine that is not a CI runner" 1 "refusing to run outside CI" env -u CI "$here/setup-host.sh"
expect "kill-tests: refuses to run outside CI" 1 "refusing to run outside CI" env -u CI "$here/kill-tests.sh"
expect "quickstart: refuses to run outside CI" 1 "refusing to run outside CI" env -u CI "$here/quickstart.sh"
# The release the script installs has its checksum committed, for both
# architectures the jobs run on.
release=$(sed -n 's/^GVISOR_RELEASE=//p' "$here/setup-host.sh")
for arch in x86_64 aarch64; do
  expect "setup-host: a committed checksum for gVisor $release on $arch" 0 "" grep -qE "^[0-9a-f]{128}  gvisor-$release-$arch\.tar\.zstd\$" "$here/gvisor.sha512"
done
# The list of the corpus is kept twice: where the tests read it and where
# the jobs install it.
go_list=$(sed -n 's/^var CorpusTools = \[\]string{\(.*\)}$/\1/p' "$repo/internal/testhost/testhost.go" | tr -d '" ' | tr ',' '\n')
if [ -n "$go_list" ] && [ "$go_list" = "$("$here/corpus-tools.sh" --list)" ]; then
  ok "corpus-tools: the same tools as testhost.CorpusTools"
else
  bad "corpus-tools: the same tools as testhost.CorpusTools" "testhost: $(echo "$go_list" | tr '\n' ' ')" "script: $("$here/corpus-tools.sh" --list | tr '\n' ' ')"
fi

# ----------------------------------------------------------- the workflow
#
# Properties of ci.yml that hold only as long as nobody forgets them: a job
# added without being added to ci-ok gates nothing, and a matrix that loses
# a runner goes on being green.

ci=$repo/.github/workflows/ci.yml
# jobs: the ids of the jobs, one per line.
jobs() {
  awk '/^jobs:[[:space:]]*$/ { on = 1; next } on && /^  [A-Za-z0-9_-]+:[[:space:]]*$/ { sub(/^  /, ""); sub(/:.*/, ""); print }' "$ci"
}
# job ID: the lines of one job.
job() {
  awk -v start="  $1:" '$0 == start { on = 1; next } on && /^  [A-Za-z0-9_-]+:[[:space:]]*$/ { on = 0 } on' "$ci"
}
all_jobs=$(jobs | sort)
needed=$(job ci-ok | sed -n 's/^    needs: \[\(.*\)\]$/\1/p' | tr -d ' ' | tr ',' '\n' | sort)
if [ -n "$needed" ] && [ "$needed" = "$(printf '%s\n' "$all_jobs" | grep -vx ci-ok)" ]; then
  ok "workflow: ci-ok needs every other job"
else
  bad "workflow: ci-ok needs every other job" "jobs: $(echo "$all_jobs" | tr '\n' ' ')" "ci-ok needs: $(echo "$needed" | tr '\n' ' ')"
fi
expect "workflow: ci-ok runs when a job it needs failed" 0 "if: always()" job ci-ok
expect "workflow: ci-ok counts everything but a success as a failure" 0 '.value.result != "success"' job ci-ok
for id in lint unit vuln root-plan root package install escape kill-tests quickstart e2e tested-on ci-ok; do
  expect "workflow: the job $id exists" 0 "" grep -qx -- "$id" <<< "$all_jobs"
  expect "workflow: the job $id has a time limit" 0 "timeout-minutes:" job "$id"
done
for id in root install escape kill-tests quickstart e2e; do
  expect "workflow: $id runs on the three runner images" 0 "runner: [ubuntu-22.04, ubuntu-24.04, ubuntu-24.04-arm]" job "$id"
done
expect "workflow: the unit tests run on arm64 too" 0 "runner: [ubuntu-24.04, ubuntu-24.04-arm]" job unit
expect "workflow: the root jobs require every prerequisite" 0 "SANDMETER_REQUIRE: all" job root
expect "workflow: the root jobs run through roottest.sh" 0 "scripts/ci/roottest.sh" job root
expect "workflow: the root packages come from the tree" 0 "fromJSON(needs.root-plan.outputs.packages)" job root
expect "workflow: the unit job requires the corpus" 0 "SANDMETER_REQUIRE: corpus" job unit
expect "workflow: the vulnerability scanner runs at a fixed version" 0 "golang.org/x/vuln/cmd/govulncheck@v" job vuln
expect "workflow: the escape gate goes through gate.sh" 0 "scripts/ci/gate.sh escape -- internal/escape/ci/gate.sh" job escape
expect "workflow: the escape job compares the host" 0 "hoststate diff" job escape
expect "workflow: a daily run" 0 "cron:" sed -n '/^on:/,/^permissions:/p' "$ci"
expect "workflow: the token can only read" 0 "contents: read" sed -n '/^permissions:/,/^concurrency:/p' "$ci"
# The gates of the workflow are the gates of the list: a gate the workflow
# names and no script knows would be enforced or pending by accident.
for name in escape kill-tests quickstart e2e; do
  expect "workflow: the gate $name is called by its job" 0 "scripts/ci/gate.sh $name -- " job "$name"
done
# Every line of the list is a gate name followed by what removes it. The
# list may be empty: that is what a release requires.
unexplained=$(grep -vE '^[[:space:]]*(#|$)' "$here/pending.txt" | grep -vE '^[a-z0-9:._/-]+[[:space:]]+# [^[:space:]]' || true)
if [ -z "$unexplained" ]; then
  ok "pending: every listed gate says what removes it"
else
  bad "pending: every listed gate says what removes it" "$unexplained"
fi

echo
if [ "$failures" -gt 0 ]; then
  echo "scripts/ci/test.sh: $failures of $checks checks failed"
  exit 1
fi
echo "scripts/ci/test.sh: $checks checks passed"
