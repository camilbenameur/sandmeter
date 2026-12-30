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
expect "gate: an enforced gate whose command is missing is an error annotation, not a warning" 1 "::error::gate now: " gate now -- "$work/absent.sh"
refuse "gate: an enforced gate whose command is missing is never a warning" "::warning::" gate now -- "$work/absent.sh"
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
# A gate at the top of a long list is listed: the list is read whole, so that
# grep stopping at the first match cannot end sed with a broken pipe.
{ echo "first  # at the top"; seq 1 50000 | sed 's|.*|gate&  # padding|'; } > "$work/long-pending.txt"
expect "gate: a gate at the top of a long list is listed" 0 "::warning::pending gate first: failed" env PENDING_FILE="$work/long-pending.txt" "$here/gate.sh" first -- "$work/fail.sh"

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

# The words of go test about a package are held against the run; the same
# words in the output of a test are not (a test that runs "go test" on a
# fixture prints them).
check_status() { SANDMETER_REQUIRE=all "$here/roottest.sh" --check "$data/roottest/$1.jsonl" "$names" "$2"; }
expect "roottest: go test reports a package without test files" 1 'go test reports "no test files"' check_status no-test-files 0
refuse "roottest: the same words in the output of a test are not go test's" "nothing was verified" check_status test-prints-phrase 0
expect "roottest: the same words in the output of a test leave the verdict alone" 0 "passed 5" check_status test-prints-phrase 0
expect "roottest: a status of go test that is not 0 fails a stream that looks fine" 1 "go test failed (status 1)" check_status all-pass 1
expect "roottest: a test binary that failed after every test passed" 1 "failed outside any test" check_status package-fail 0
expect "roottest: the same, with the status go test gives it" 1 "go test failed (status 1)" check_status package-fail 1
expect "roottest: a status that is not a number" 2 "usage" check_status all-pass x
# A phrase that go test says many times, and many package failures, are found:
# the stream is read whole, so that grep stopping at the first match cannot
# end jq with a broken pipe and make what is there read as absent.
{
  cat "$data/roottest/all-pass.jsonl"
  seq 1 20000 | sed 's|.*|{"Action":"output","Package":"example.test/rootpkg","Output":"testing: warning: no tests to run\\n"}|'
} > "$work/repeated-phrase.jsonl"
expect "roottest: a phrase repeated many times is found" 1 'go test reports "no tests to run"' env SANDMETER_REQUIRE=all "$here/roottest.sh" --check "$work/repeated-phrase.jsonl" "$names"
{
  cat "$data/roottest/all-pass.jsonl"
  seq 1 20000 | sed 's|.*|{"Action":"fail","Package":"example.test/rootpkg"}|'
} > "$work/repeated-fail.jsonl"
expect "roottest: many package failures are found" 1 "failed outside any test" env SANDMETER_REQUIRE=all "$here/roottest.sh" --check "$work/repeated-fail.jsonl" "$names"

# The real path, on a module of its own, with a stand-in for sudo that keeps
# the test binary unprivileged and a go that records how it was called: the
# flags that make the run mean something must be there, and a test binary
# that exits 1 although every test passed (what testhost.Main does to a run
# that left the host changed) must read as a failure.
fixmod=$work/rootmod
mkdir -p "$fixmod/pkg" "$work/rootbin"
printf 'module example.test/rootfix\n\ngo 1.21\n' > "$fixmod/go.mod"
printf 'package pkg\n' > "$fixmod/pkg/pkg.go"
printf 'package pkg\n\nimport "testing"\n\nfunc TestPlain(t *testing.T) {}\n' > "$fixmod/pkg/pkg_test.go"
cat > "$work/rootbin/sudo" << 'EOF'
#!/bin/sh
# Stands in for sudo: records the call and runs it as the calling user.
echo "$*" >> "$ROOTFIX_SUDO_LOG"
[ "$1" = "-E" ] && shift
exec "$@"
EOF
real_go=$(command -v go)
cat > "$work/rootbin/go" << EOF
#!/bin/sh
echo "\$*" >> "\$ROOTFIX_GO_LOG"
exec "$real_go" "\$@"
EOF
chmod +x "$work/rootbin/sudo" "$work/rootbin/go"
# rootfix BODY: the root tests of the fixture package, from the text of a
# Go file that is only built with the tag.
rootfix() {
  printf '//go:build integration\n\npackage pkg\n\nimport (\n\t"os"\n\t"testing"\n)\n\nvar _ = os.Exit\n\n%s\n' "$1" > "$fixmod/pkg/root_integration_test.go"
}
# rootrun [ENV...]: runs the real path on the fixture package.
rootrun() {
  : > "$work/go.log"
  : > "$work/sudo.log"
  (cd "$fixmod" && env CI=true GOWORK=off GOFLAGS= GOTOOLCHAIN=local \
    PATH="$work/rootbin:$PATH" ROOTFIX_GO_LOG="$work/go.log" ROOTFIX_SUDO_LOG="$work/sudo.log" \
    "$@" "$here/roottest.sh" ./pkg)
}
rootfix 'func TestRoot(t *testing.T) {}'
expect "roottest: the real path, a passing root test" 0 "root tests: passed 2, failed 0, skipped 0 (root tests: passed 1, skipped 0)" rootrun SANDMETER_REQUIRE=all
for flag in "-exec " "-race" "-tags integration" "-p 1 " "-count=1" "-timeout 25m" "-json"; do
  expect "roottest: the real path runs go test with $flag" 0 "" sh -c 'grep "^test " "$1" | grep -qF -- "$2"' sh "$work/go.log" "$flag"
done
expect "roottest: the real path runs the test binary through sudo, keeping the environment" 0 "" grep -q '^-E env PATH=' "$work/sudo.log"
rootrun SANDMETER_REQUIRE=all ROOTTEST_TIMEOUT=7m > /dev/null 2>&1
expect "roottest: the time go test is given is the variable's" 0 "" grep -q -- '-timeout 7m' "$work/go.log"
rootfix 'func TestMain(m *testing.M) {
	m.Run()
	os.Exit(1)
}

func TestRoot(t *testing.T) {}'
expect "roottest: the real path, a binary that exits 1 after every test passed" 1 "failed outside any test" rootrun SANDMETER_REQUIRE=all
rootrun GITHUB_STEP_SUMMARY="$work/rootsummary" > /dev/null 2>&1
expect "roottest: the real path, the summary holds the verdict" 0 "Verdict: FAIL" cat "$work/rootsummary"
rootfix 'func TestRoot(t *testing.T) { t.Fatal("broken") }'
expect "roottest: the real path, a failing root test" 1 "failed: TestRoot" rootrun SANDMETER_REQUIRE=all
rootfix 'func TestRoot(t *testing.T) { t.Skip("needs something") }'
expect "roottest: the real path, a skipped root test where all is required" 1 "skipped although SANDMETER_REQUIRE=all" rootrun SANDMETER_REQUIRE=all
rootfix 'func TestRoot(t *testing.T) {
	t.Log("testing: warning: no tests to run")
}'
expect "roottest: the real path, a test that prints the words of go test" 0 "passed 2" rootrun SANDMETER_REQUIRE=all
# The root tests that need a disk path get one: TMPDIR names a fresh
# directory under /var/tmp with a plain name, and it is gone afterwards,
# with what the tests left in it.
rootfix 'func TestRoot(t *testing.T) {
	if err := os.WriteFile(os.Getenv("ROOTFIX_TMPDIR_FILE"), []byte(os.Getenv("TMPDIR")), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("TMPDIR")+"/left", nil, 0o644); err != nil {
		t.Fatal(err)
	}
}'
expect "roottest: the real path, a test that writes into its TMPDIR" 0 "passed 2" rootrun SANDMETER_REQUIRE=all ROOTFIX_TMPDIR_FILE="$work/seen-tmpdir"
expect "roottest: the root tests get a TMPDIR on a disk with a plain name" 0 "" sh -c 'grep -Eq "^/var/tmp/sandmeter-root\.[A-Za-z0-9]{6}$" "$1"' sh "$work/seen-tmpdir"
expect "roottest: the TMPDIR of the root tests is removed with what they left in it" 0 "" sh -c '[ -n "$(cat "$1")" ] && [ ! -e "$(cat "$1")" ]' sh "$work/seen-tmpdir"
printf 'package pkg\n' > "$fixmod/pkg/root_integration_test.go"
expect "roottest: the real path, a package without a root test" 1 "declares no test in a file built only with the integration tag" rootrun SANDMETER_REQUIRE=all
rm -f "$fixmod/pkg/root_integration_test.go"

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

# On a tree of its own: the packages with a file built only with the tag are
# listed, and the two that have a job of their own are not.
rp=$work/rpmod
mkdir -p "$rp/a" "$rp/test/e2e" "$rp/internal/kernelfacts" "$rp/plain"
printf 'module example.test/rp\n\ngo 1.21\n' > "$rp/go.mod"
for pkg in a test/e2e internal/kernelfacts plain; do
  name=$(basename "$pkg")
  printf 'package %s\n' "$name" > "$rp/$pkg/$name.go"
  printf 'package %s\n\nimport "testing"\n\nfunc TestUnit(t *testing.T) {}\n' "$name" > "$rp/$pkg/${name}_test.go"
  if [ "$pkg" != plain ]; then
    printf '//go:build integration\n\npackage %s\n\nimport "testing"\n\nfunc TestRoot(t *testing.T) {}\n' "$name" > "$rp/$pkg/${name}_integration_test.go"
  fi
done
rpgo() { env GOWORK=off GOFLAGS= GOTOOLCHAIN=local "$here/root-packages.sh" "$1"; }
expect "root-packages: a tree lists its root packages, and only them" 0 '["./a"]' rpgo "$rp"
refuse "root-packages: test/e2e has a job of its own" "e2e" rpgo "$rp"
refuse "root-packages: internal/kernelfacts has a job of its own" "kernelfacts" rpgo "$rp"
rm -f "$rp/a/a_integration_test.go"
expect "root-packages: a tree with no root test is an error, not an empty matrix" 1 "the root jobs would run nothing" rpgo "$rp"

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

# The TestMain of a package and its call of testhost.Main may be in two
# files; each alone is not enough.
t=$(tree splitmain)
mkdir -p "$t/internal/a"
printf '//go:build integration\n\npackage a\n\nfunc TestX(t *testing.T) {}\n' > "$t/internal/a/a_integration_test.go"
printf 'package a\n\nfunc TestMain(m *testing.M) {\n\tos.Exit(run(m))\n}\n' > "$t/internal/a/main_test.go"
expect "check-repo: a TestMain without the helper anywhere in the package" 1 "file=internal/a/a_integration_test.go,line=1::root tests that do not compare the host" check_repo "$t"
printf 'package a\n\nfunc run(m *testing.M) int {\n\treturn testhost.Main(m)\n}\n' > "$t/internal/a/run_test.go"
expect "check-repo: a TestMain in one file and testhost.Main in another" 0 "holds its rules" check_repo "$t"
rm "$t/internal/a/main_test.go"
expect "check-repo: testhost.Main without a TestMain is not enough" 1 "root tests that do not compare the host" check_repo "$t"

# A call near the top of a long file is found: the code of the file is read
# whole, so that grep stopping at the first match cannot end the reader with a
# broken pipe and make a call that is there read as absent.
t=$(tree longfile)
mkdir -p "$t/internal/a"
{
  printf '//go:build integration\n\npackage a\n\nfunc TestX(t *testing.T) { testhost.AssertClean(t) }\n\n'
  for i in $(seq 1 20000); do printf 'var v%d = %d\n' "$i" "$i"; done
} > "$t/internal/a/a_integration_test.go"
expect "check-repo: a call at the top of a long file is a call" 0 "holds its rules" check_repo "$t"

# A call that is only named, in a comment or in a string, is not a call.
t=$(tree named)
mkdir -p "$t/internal/a"
printf '//go:build integration\n\npackage a\n\n// testhost.AssertClean(t) would do it.\n/* testhost.AssertClean(t)\n   again */\nfunc TestX(t *testing.T) {\n\tprintln("testhost.AssertClean(t)")\n\tprintln(`testhost.AssertClean(t)`)\n\t_ = \x27(\x27\n}\n' > "$t/internal/a/a_integration_test.go"
expect "check-repo: a call named in a comment or a string is not a call" 1 "file=internal/a/a_integration_test.go,line=1::root tests that do not compare the host" check_repo "$t"
printf 'package a\n\n// func TestMain(m *testing.M) { os.Exit(testhost.Main(m)) }\n' > "$t/internal/a/main_test.go"
expect "check-repo: a TestMain that is only in a comment" 1 "a_integration_test.go" check_repo "$t"
printf '//go:build integration\n\npackage a\n\nfunc TestX(t *testing.T) {\n\t/* x */ testhost.AssertClean(t) // after a comment\n}\n' > "$t/internal/a/a_integration_test.go"
expect "check-repo: a call after a comment on the same line is a call" 0 "holds its rules" check_repo "$t"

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
# --------------------------------------------------------- install-bin.sh
#
# The refusals need no root: the path is judged before anything is created.
# The installation itself runs only on a CI runner, where sudo is free and
# the machine is thrown away.

ib() { CI=true "$here/install-bin.sh" "$@"; }
mkdir -p "$work/built"
printf '#!/bin/sh\nexit 0\n' > "$work/built/sandmeter"
chmod +x "$work/built/sandmeter"
if [ "${GITHUB_ACTIONS:-}" = true ] && sudo -n true 2> /dev/null; then
  # The hosted runner images leave /opt writable by everybody, which
  # install-bin.sh rightly refuses (setup-host.sh closes it for the root
  # jobs). The runner is thrown away after the job, so /opt gets the mode it
  # has on an ordinary host before the tests that install under it.
  sudo chmod go-w /opt
fi
expect "install-bin: refuses to run outside CI" 1 "refusing to run outside CI" env -u CI "$here/install-bin.sh" "$work/built" /opt/sandmeter-ci/bin
expect "install-bin: usage" 2 "usage" ib a b c
expect "install-bin: a relative destination" 1 "is not an absolute path" ib "$work/built" relative/bin
expect "install-bin: a destination with a dot-dot" 1 "not in its plain form" ib "$work/built" /opt/x/../bin
expect "install-bin: a destination with a trailing slash" 1 "not in its plain form" ib "$work/built" /opt/x/bin/
expect "install-bin: a destination with an empty component" 1 "not in its plain form" ib "$work/built" /opt//bin
expect "install-bin: a destination under a directory open to everyone" 1 "/tmp has mode" ib "$work/built" /tmp/sandmeter-ci-selftest/bin
expect "install-bin: the refusal says what to use" 1 "such as /opt/sandmeter-ci/bin" ib "$work/built" /tmp/sandmeter-ci-selftest/bin
if [ "$(id -u)" -ne 0 ]; then
  expect "install-bin: a destination in a directory of the calling user" 1 "$work is owned by uid $(id -u), not by root" ib "$work/built" "$work/dest/bin"
  expect "install-bin: refuses a caller who is not root" 1 "must run as root" ib "$work/built" /opt/sandmeter-ci-selftest/bin
fi
ln -s /opt "$work/linkdir"
expect "install-bin: a symbolic link on the path" 1 "$work/linkdir is a symbolic link" ib "$work/built" "$work/linkdir/bin"
if [ "${GITHUB_ACTIONS:-}" = true ] && sudo -n true 2> /dev/null; then
  sudo rm -rf /opt/sandmeter-ci-selftest /opt/sandmeter-ci-selftest-open
  sibin() { sudo -E env CI=true "$here/install-bin.sh" "$@"; }
  expect "install-bin: installs what was built" 0 "1 command(s) installed" sibin "$work/built" /opt/sandmeter-ci-selftest/bin
  expect "install-bin: the file belongs to root with mode 0755" 0 "0:0 755 regular file" stat -c '%u:%g %a %F' /opt/sandmeter-ci-selftest/bin/sandmeter
  expect "install-bin: the directory belongs to root and is closed" 0 "0:0 755" stat -c '%u:%g %a' /opt/sandmeter-ci-selftest/bin
  expect "install-bin: a second installation replaces the file" 0 "1 command(s) installed" sibin "$work/built" /opt/sandmeter-ci-selftest/bin
  sudo mkdir -p /opt/sandmeter-ci-selftest-open
  sudo chmod 775 /opt/sandmeter-ci-selftest-open
  expect "install-bin: a directory open to its group is refused" 1 "writable by group or others" sibin "$work/built" /opt/sandmeter-ci-selftest-open/bin
  expect "install-bin: nothing was created in it" 1 "" test -e /opt/sandmeter-ci-selftest-open/bin
  mkdir -p "$work/nothing"
  expect "install-bin: nothing built is an error" 1 "no built command" sibin "$work/nothing" /opt/sandmeter-ci-selftest/bin2
  sudo rm -rf /opt/sandmeter-ci-selftest /opt/sandmeter-ci-selftest-open
fi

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
expect "e2e: refuses to run outside CI" 1 "refusing to run outside CI" env -u CI "$repo/test/e2e/ci.sh"

# fuzz.sh on modules of its own: a target that runs, no target at all, and a
# target whose file a build tag excludes (go test then says only that the
# package has no test files, and succeeds).
fz=$work/fuzzmod
mkdir -p "$fz/good" "$fz/tagged"
printf 'module example.test/fz\n\ngo 1.21\n' > "$fz/go.mod"
printf 'package good\n' > "$fz/good/good.go"
printf 'package good\n\nimport "testing"\n\nfunc FuzzGood(f *testing.F) {\n\tf.Add([]byte("a"))\n\tf.Fuzz(func(t *testing.T, b []byte) {})\n}\n' > "$fz/good/good_test.go"
printf 'package tagged\n' > "$fz/tagged/tagged.go"
fuzzrun() { env GOWORK=off GOFLAGS= GOTOOLCHAIN=local "$here/fuzz.sh" 1 "$1"; }
expect "fuzz: a fuzz target is run" 0 "1 targets, 0 failed" fuzzrun "$fz"
printf '//go:build never\n\npackage tagged\n\nimport "testing"\n\nfunc FuzzTagged(f *testing.F) { f.Fuzz(func(t *testing.T, b []byte) {}) }\n' > "$fz/tagged/tagged_test.go"
expect "fuzz: a target that a build tag excludes did not run, and that is an error" 1 "FuzzTagged was found in the source and did not run" fuzzrun "$fz"
rm -rf "$fz/tagged" "$fz/good/good_test.go"
expect "fuzz: no target at all is an error" 1 "no fuzz target was found" fuzzrun "$fz"

ci_file=$repo/.github/workflows/ci.yml
# Every snapshot a script or the workflow takes names the binaries whose
# helpers it must find: the root side re-executes /proc/self/exe, which the
# kernel calls "exe", and no rule on names sees such a process.
unnamed=$(
  for f in "$here/kill-tests.sh" "$here/quickstart.sh" "$ci_file"; do
    sed -e ':a' -e '/\\$/{N;s/\\\n//;ba' -e '}' "$f" | grep -E 'hoststate"? snapshot' | grep -vE '^[[:space:]]*#' | grep -vF -- '-binary' | sed "s|^|$(basename "$f"): |"
  done
)
if [ -z "$unnamed" ]; then
  ok "hoststate: every snapshot of a script and of the workflow names binaries"
else
  bad "hoststate: every snapshot of a script and of the workflow names binaries" "$unnamed"
fi

# kill-tests.sh against stand-ins for the commands it drives and for sudo:
# what it asks of them, and what it makes of their answers. The host of the
# stand-ins is a list of events, "+ sandbox PID" and "- sandbox PID" and the
# same for a table and for the claim on a network index, where PID is the
# worker of the sandbox. "there KIND" says which exist now: hoststate compares
# the sandboxes, and the claims when the snapshot names their directory, nft
# lists the tables, and gc takes away those whose worker is gone.
kt=$work/kt
mkdir -p "$kt/bin" "$kt/path"
cat > "$kt/path/sudo" << 'EOF'
#!/bin/sh
exec "$@"
EOF
cat > "$kt/path/there" << 'EOF'
#!/bin/sh
awk -v kind="$1" '$2 == kind { on[$3] = ($1 == "+") } END { for (pid in on) if (on[pid]) print pid }' "$FAKE_HOST" | sort
EOF
cat > "$kt/path/nft" << 'EOF'
#!/bin/sh
[ "$*" = "list tables" ] || exit 1
[ -z "${FAKE_NFT_STATUS:-}" ] || exit "$FAKE_NFT_STATUS"
echo "table inet other"
there table | sed 's/^/table inet sandmeter_/'
EOF
cat > "$kt/bin/sandmeter" << 'EOF'
#!/bin/sh
echo "sandmeter $*" >> "$FAKE_LOG"
[ "$1" = run ] && [ "$2" = -policy ] && [ "$4" = -- ] || exit 2
grep -q allowlist "$3" || exit 2
shift 4
if [ "$*" = true ] && [ -n "${FAKE_RUN_STATUS:-}" ]; then
  echo "sandmeter: ${FAKE_RUN_MESSAGE:-the command failed}" >&2
  exit "$FAKE_RUN_STATUS"
fi
if [ "$*" = "sh -c yes" ] && [ -n "${FAKE_NO_WORKLOAD:-}" ]; then
  echo "sandmeter: could not start the sandbox" >&2
  exit 125
fi
[ -z "${FAKE_NO_WORKER:-}" ] || exec "$@"
# An ignored signal stays ignored in the worker.
[ -z "${FAKE_IGNORE_HUP:-}" ] || trap '' HUP
# The kernel ends the worker with the client, and the command with the worker.
# FAKE_ORPHANS has a worker that outlives a killed client.
if [ -n "${FAKE_ORPHANS:-}" ]; then
  "$(dirname "$0")/worker" "$@" > /dev/null 2>&1 &
else
  setpriv --pdeathsig KILL "$(dirname "$0")/worker" "$@" &
fi
worker=$!
if [ -n "${FAKE_EXIT_ON_HUP:-}" ]; then
  trap 'exit 0' HUP
elif [ -z "${FAKE_IGNORE_HUP:-}" ]; then
  trap 'kill -HUP "$worker"' HUP
fi
wait "$worker"
status=$?
# A signal interrupts the wait before the worker has ended.
while kill -0 "$worker" 2> /dev/null; do
  wait "$worker"
  status=$?
done
exit "${FAKE_CLIENT_STATUS:-$status}"
EOF
cat > "$kt/bin/worker" << 'EOF'
#!/bin/sh
# FAKE_LEAVES names the end after which this worker cleans nothing up,
# FAKE_KEEPS_CLAIM the one after which it keeps the claim on its network index,
# and FAKE_LACKS what its sandbox does not have on the host. FAKE_LOSES and
# FAKE_FAILS name the word whose "echo" loses its output, or ends with status 1.
for what in sandbox table claim; do
  case " ${FAKE_LACKS:-} " in
    *" $what "*) ;;
    *) echo "+ $what $$" >> "$FAKE_HOST" ;;
  esac
done
case "$*" in
  *yes) end=pipe ;;
  *echo*) end=normal ;;
  *) end= ;;
esac
case "$*" in
  *"echo ${FAKE_LOSES:-none}") exec > /dev/null ;;
esac
setpriv --pdeathsig KILL "$@" &
command=$!
trap 'end=hup; kill -KILL "$command"' HUP
wait "$command"
status=$?
if [ "$end" = hup ]; then
  wait "$command" 2> /dev/null
  status=137
fi
if [ -z "$end" ] || [ "$end" != "${FAKE_LEAVES:-}" ]; then
  printf -- '- sandbox %s\n- table %s\n' "$$" "$$" >> "$FAKE_HOST"
  if [ -z "$end" ] || [ "$end" != "${FAKE_KEEPS_CLAIM:-}" ]; then
    echo "- claim $$" >> "$FAKE_HOST"
  fi
fi
case "$*" in
  *"echo ${FAKE_FAILS:-none}") status=1 ;;
esac
exit "$status"
EOF
cat > "$kt/bin/sandmeterd" << 'EOF'
#!/bin/sh
echo "sandmeterd $*" >> "$FAKE_LOG"
[ "$1" = gc ] || exit 2
if [ -n "${FAKE_GC_STATUS:-}" ]; then
  echo "${FAKE_GC_MESSAGE:-sandmeterd: gc failed}" >&2
  exit "$FAKE_GC_STATUS"
fi
[ "${FAKE_GC:-}" != nothing ] || exit 0
live=no
collected=no
for worker in $(there sandbox); do
  if [ -d "/proc/$worker" ]; then
    live=yes
    case ${FAKE_GC:-} in
      ends-live)
        # Its command, a shell, ends with it; what that shell runs would not.
        kill -KILL "$worker" "$(pgrep -P "$(pgrep -P "$worker")")"
        ;;
      opens-live) echo "- table $worker" >> "$FAKE_HOST"; continue ;;
      *) continue ;;
    esac
  else
    collected=yes
  fi
  echo "- sandbox $worker" >> "$FAKE_HOST"
  [ "${FAKE_GC:-}" = forgets-table ] || echo "- table $worker" >> "$FAKE_HOST"
  [ "${FAKE_GC:-}" = forgets-claim ] || echo "- claim $worker" >> "$FAKE_HOST"
done
# FAKE_GC_FAILS has a gc that does its work and ends with status 1 all the
# same: "collecting" from the dead alone, or "beside" live sandboxes.
case ${FAKE_GC_FAILS:-}-$collected-$live in
  collecting-yes-no | beside-*-yes) exit 1 ;;
esac
exit 0
EOF
cat > "$kt/bin/hoststate" << 'EOF'
#!/bin/sh
echo "hoststate $*" >> "$FAKE_LOG"
# Like the command it stands for, it lists the claims on the network indexes
# only when the snapshot names their directory: /run/sandmeter is listed one
# level deep.
look() {
  [ "$1" = no ] || echo "# with claims"
  there sandbox
  [ "$1" = no ] || there claim | sed 's/^/claim /'
}
case "$1" in
  snapshot)
    case " $* " in
      *" -state /run/sandmeter/net "*) look yes ;;
      *) look no ;;
    esac
    ;;
  diff)
    [ -z "${FAKE_DIFF_STATUS:-}" ] || exit "$FAKE_DIFF_STATUS"
    claims=no
    ! grep -qx '# with claims' "$2" || claims=yes
    look "$claims" | diff "$2" - || exit 1
    ;;
esac
exit 0
EOF
chmod +x "$kt"/path/* "$kt"/bin/*
# The cases below start commands that must receive SIGHUP. Where this test
# run itself ignores SIGHUP (it was started under nohup), they cannot.
hup_ignored=$(( 0x$(awk '/^SigIgn:/ { print $2 }' /proc/$$/status) & 1 ))
expect "kill-tests: a shell that ignores SIGHUP is refused" 1 "SIGHUP is ignored in this shell" \
  bash -c 'trap "" HUP; exec env CI=true "$@"' bash "$here/kill-tests.sh" "$kt/bin"
killtests() {
  : > "$kt/log"
  env CI=true KILL_TESTS_SECONDS="17.$RANDOM" KILL_TESTS_LIVE="5.$RANDOM" KILL_TESTS_GRACE=4 \
    FAKE_LOG="$kt/log" FAKE_HOST="$(mktemp "$kt/host.XXXXXX")" PATH="$kt/path:$PATH" "$@" "$here/kill-tests.sh" "$kt/bin"
}
if [ "$hup_ignored" -ne 0 ]; then
  echo "skip  kill-tests against stand-in commands: this run ignores SIGHUP (started under nohup?)"
else
expect "kill-tests: against commands that behave" 0 "two commands at once: the host is clean" killtests
snaps=$(grep -c 'hoststate snapshot' "$kt/log")
named=$(grep -c "hoststate snapshot -binary $kt/bin/sandmeter -binary $kt/bin/sandmeterd -binary /usr/bin/sandmeter -binary /usr/bin/sandmeterd" "$kt/log")
if [ "$snaps" -eq 5 ] && [ "$named" -eq 5 ]; then
  ok "kill-tests: every snapshot names the built and the installed binaries"
else
  bad "kill-tests: every snapshot names the built and the installed binaries" "$snaps snapshots, $named of them naming the binaries" "$(cat "$kt/log")"
fi
# -state replaces the directory that hoststate lists by default.
listed=$(grep 'hoststate snapshot' "$kt/log" | grep -c -e '-state /var/lib/sandmeter/state -state /run/sandmeter/net$')
if [ "$listed" -eq 5 ]; then
  ok "kill-tests: every snapshot lists the state directory and the claims on network indexes"
else
  bad "kill-tests: every snapshot lists the state directory and the claims on network indexes" "$listed of $snaps snapshots" "$(cat "$kt/log")"
fi
expect "kill-tests: a binary that has no gc command yet is absent" 127 "do not have this command yet" killtests FAKE_GC_STATUS=2 'FAKE_GC_MESSAGE=sandmeterd: unknown command "gc"'
expect "kill-tests: a binary that says it is not built is absent" 127 "do not have this command yet" killtests FAKE_GC_STATUS=125 'FAKE_GC_MESSAGE=sandmeterd: the root service is not built in this version'
expect "kill-tests: a gc that fails is a failure, not an absent gate" 1 "a defect of the command, not an absent one" killtests FAKE_GC_STATUS=1 'FAKE_GC_MESSAGE=sandmeterd: cannot open the state directory'
expect "kill-tests: a direct mode that fails is a failure, not an absent gate" 1 "a defect of the command, not an absent one" killtests FAKE_RUN_STATUS=125 'FAKE_RUN_MESSAGE=could not set up the sandbox'
expect "kill-tests: a run command that is a usage error is absent" 127 "do not have this command yet" killtests FAKE_RUN_STATUS=2 'FAKE_RUN_MESSAGE=sandmeter: usage'
# A collector that does not do its work, or does too much.
expect "kill-tests: a gc that removes nothing" 1 "the host is not as it was before the command, after SIGKILL of the client and sandmeterd gc" killtests FAKE_GC=nothing
expect "kill-tests: a gc that forgets the tables" 1 "the nftables tables are not as they were before the command, after SIGKILL of the client and sandmeterd gc" killtests FAKE_GC=forgets-table
expect "kill-tests: a gc that forgets the claims on network indexes" 1 "the host is not as it was before the command, after SIGKILL of the client and sandmeterd gc" killtests FAKE_GC=forgets-claim
expect "kill-tests: a gc that ends live sandboxes" 1 "the two commands no longer run after sandmeterd gc" killtests FAKE_GC=ends-live
expect "kill-tests: a gc that takes the rules of live sandboxes" 1 "did not leave their two nftables tables" killtests FAKE_GC=opens-live
expect "kill-tests: a gc that fails after it has collected" 1 "sandmeterd gc failed after SIGKILL of the client" killtests FAKE_GC_FAILS=collecting
expect "kill-tests: a gc that fails beside live sandboxes" 1 "sandmeterd gc failed beside two live sandboxes" killtests FAKE_GC_FAILS=beside
# A client that leaves to the collector what it should have removed itself.
expect "kill-tests: a client that leaves its sandbox at SIGHUP" 1 "after SIGHUP of the client, although nothing kept it from cleaning up" killtests FAKE_LEAVES=hup
expect "kill-tests: a client that leaves its sandbox when its pipe is closed" 1 "after a closed output pipe, although nothing kept it from cleaning up" killtests FAKE_LEAVES=pipe
expect "kill-tests: a client that leaves its sandbox at the end of its command" 1 "after two commands at once and sandmeterd gc beside them" killtests FAKE_LEAVES=normal
expect "kill-tests: a client that keeps its network index at SIGHUP" 1 "after SIGHUP of the client, although nothing kept it from cleaning up" killtests FAKE_KEEPS_CLAIM=hup
expect "kill-tests: a client that keeps its network index when its pipe is closed" 1 "after a closed output pipe, although nothing kept it from cleaning up" killtests FAKE_KEEPS_CLAIM=pipe
expect "kill-tests: a client that keeps its network index at the end of its command" 1 "after two commands at once and sandmeterd gc beside them" killtests FAKE_KEEPS_CLAIM=normal
# Runs that would prove nothing.
expect "kill-tests: a SIGKILL that leaves nothing to collect" 1 "nothing is left on the host after SIGKILL of the client" killtests 'FAKE_LACKS=sandbox claim'
expect "kill-tests: a SIGKILL that leaves no table" 1 "no nftables table is left after SIGKILL of the client" killtests FAKE_LACKS=table
expect "kill-tests: a host that cannot be compared" 1 "(hoststate: status 2)" killtests FAKE_DIFF_STATUS=2
expect "kill-tests: tables that cannot be listed" 1 "cannot list the nftables tables" killtests FAKE_NFT_STATUS=1
expect "kill-tests: a client without a worker" 1 "the client has not one child, its worker" killtests FAKE_NO_WORKER=1
expect "kill-tests: a client that hides that its worker was killed" 1 "the client ended with status 0 after SIGKILL of the worker" killtests FAKE_CLIENT_STATUS=0
expect "kill-tests: a client that ignores SIGHUP" 1 "the client was still there 4 s after SIGHUP" killtests FAKE_IGNORE_HUP=1
expect "kill-tests: a client that ends by itself instead of because of SIGHUP" 1 "it did not end because of the signal" killtests FAKE_EXIT_ON_HUP=1
expect "kill-tests: a worker that outlives its killed client" 1 "the worker still runs 4 s after SIGKILL of the client" killtests FAKE_ORPHANS=1
# The two commands beside the collector have to succeed, each with its output.
expect "kill-tests: the first of two commands fails" 1 "the first of two concurrent commands failed" killtests FAKE_FAILS=one
expect "kill-tests: the second of two commands fails" 1 "the second of two concurrent commands failed" killtests FAKE_FAILS=two
expect "kill-tests: the first of two commands prints nothing" 1 "did not each print their own output" killtests FAKE_LOSES=one
expect "kill-tests: the second of two commands prints nothing" 1 "did not each print their own output" killtests FAKE_LOSES=two
expect "kill-tests: a command that never ran does not make a clean host" 1 "the command did not run: head received" killtests FAKE_NO_WORKLOAD=1
fi
expect "quickstart: refuses to run outside CI" 1 "refusing to run outside CI" env -u CI "$here/quickstart.sh"
# quickstart.sh against stand-ins, on a tree of its own: what it makes of the
# status of the extractor and of a script. The stand-in for go builds the
# extractor.
qs=$work/qs
mkdir -p "$qs/scripts/ci" "$qs/internal/doctest/cmd/quickstart" "$qs/packaging/ci" "$qs/bin" "$qs/path"
cp "$here/quickstart.sh" "$qs/scripts/ci/"
cat > "$qs/path/go" << 'EOF'
#!/bin/sh
# Stands in for "go build -o FILE PACKAGE": FILE is run as "FILE -o DIR".
cat > "$3" << 'END'
#!/bin/sh
[ -z "${FAKE_SCRIPT:-}" ] || printf '%s\n' "$FAKE_SCRIPT" > "$2/ci.sh"
exit "${FAKE_STATUS:-0}"
END
chmod +x "$3"
EOF
printf '#!/bin/sh\nexec "$@"\n' > "$qs/path/sudo"
printf '#!/bin/sh\nexit 1\n' > "$qs/path/systemctl"
printf '#!/bin/sh\nexec "$@"\n' > "$qs/packaging/ci/as-member.sh"
printf '#!/bin/sh\n[ "$1" != snapshot ] || echo "{}"\n' > "$qs/bin/hoststate"
chmod +x "$qs"/path/* "$qs/packaging/ci/as-member.sh" "$qs/bin/hoststate"
quickstart() { env CI=true PATH="$qs/path:$PATH" "$@" "$qs/scripts/ci/quickstart.sh" "$qs/bin"; }
if [ "$(id -u)" -eq 0 ]; then
  echo "skip  quickstart against stand-in commands: it refuses to run as root"
else
  expect "quickstart: documents that mark nothing read as absent" 127 "there is nothing to run yet" quickstart FAKE_STATUS=3
  expect "quickstart: documents that are refused are a failure" 1 "" quickstart FAKE_STATUS=1
  expect "quickstart: an extractor that could not do its work is a failure" 1 "" quickstart FAKE_STATUS=2
  expect "quickstart: no script is a failure" 1 "wrote no script" quickstart
  expect "quickstart: a script that passes" 0 "" quickstart FAKE_SCRIPT=true
  expect "quickstart: a script that fails is a failure" 1 "quick start: ci.sh failed" quickstart $'FAKE_SCRIPT=false\ntrue'
fi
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
expect "workflow: the root jobs install the commands where only root can change them" 0 'sudo -E scripts/ci/install-bin.sh bin "$SANDMETER_BIN"' job root
expect "workflow: the root jobs name the installed directory for the tests" 0 "SANDMETER_BIN: /opt/sandmeter-ci/bin" job root
expect "workflow: the root jobs install the shells the escape tests demand" 0 "apt-get install -y -qq dash busybox-static" job root
expect "workflow: the root packages come from the tree" 0 "fromJSON(needs.root-plan.outputs.packages)" job root
expect "workflow: the unit job requires the corpus" 0 "SANDMETER_REQUIRE: corpus" job unit
expect "workflow: the unit job installs the shells the escape tests demand where anything is required" 0 "apt-get install -y -qq dash busybox-static" job unit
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
