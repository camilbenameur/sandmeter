#!/usr/bin/env bash
# Checks rules of the repository that no compiler holds.
#
#   check-repo.sh [ROOT]     (default: the repository this script is in)
#
# (a) Every "uses:" of a workflow names an action by the full hash of a
#     commit, followed by its version as a comment:
#         uses: owner/repo@<40 hex digits> # v1.2.3
#     A tag can be moved to other code after it was reviewed; a commit
#     cannot. The comment is what tells a person, and the update bot, which
#     version the hash is. Actions of this repository ("./...") are exempt.
# (b) No workflow runs on "ubuntu-latest": the image behind that name
#     changes, and the documents name the images the tests ran on.
# (c) Every package with test files built only with the "integration" tag
#     compares the host around those tests: its TestMain calls
#     testhost.Main, or each of those files calls testhost.AssertClean. A call
#     that only appears in a comment or in a string does not count.
#     internal/kernelfacts is exempt: its TestMain makes its own comparison,
#     which also covers the sysctls and threads only its tests touch.
# (d) Every shell script under scripts/, packaging/ci/, internal/escape/ci/
#     and test/e2e/ is executable and passes the syntax check of the shell
#     its first line names. Files under a testdata directory are not scripts
#     of the repository.
#
# The only exceptions are the lines of pending.txt (PENDING_FILE names
# another list): "pin:<workflow file>" suspends (a) and (b) for one workflow,
# "leak:<package directory>" suspends (c) for one package. Each prints a
# warning, "pending gate NAME: passed|failed|absent"; one that reads
# "passed" or "absent" is ready to be removed.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
pending=${PENDING_FILE:-$here/pending.txt}
[ -r "$pending" ] || { echo "check-repo.sh: cannot read the list of pending gates: $pending" >&2; exit 2; }
cd "${1:-$here/../..}"

findings=0
# The pending gates that excused something, one per line.
excused=

listed() {
  local names
  names=$(sed -e 's/#.*//' -e 's/[[:space:]]//g' "$pending")
  grep -qxF -- "$1" <<< "$names"
}

# report GATE FILE LINE MESSAGE: a broken rule. It fails the check unless
# GATE is listed as pending.
report() {
  if [ -n "$1" ] && listed "$1"; then
    echo "pending ($1): $2:$3: $4"
    excused+="$1"$'\n'
    return
  fi
  echo "::error file=$2,line=$3::$4"
  findings=$((findings + 1))
}

# (a) and (b)
uses_form='^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}[[:space:]]+#[[:space:]]v[0-9]+\.[0-9]+\.[0-9]+[[:space:]]*$'
for workflow in .github/workflows/*.yml .github/workflows/*.yaml; do
  [ -f "$workflow" ] || continue
  gate="pin:$(basename "$workflow")"
  n=0
  # shellcheck disable=SC2094 # report prints the name of the workflow, it does not write to it
  while IFS= read -r line || [ -n "$line" ]; do
    n=$((n + 1))
    if [[ $line =~ ^[[:space:]]*(#|$) ]]; then
      continue
    fi
    if [[ $line =~ ^[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]*(.*)$ ]]; then
      value=${BASH_REMATCH[2]}
      if [[ $value != ./* ]] && ! [[ $value =~ $uses_form ]]; then
        report "$gate" "$workflow" "$n" "the action is not pinned by commit with its version as a comment (want \"owner/repo@<40 hex digits> # v1.2.3\"): $value"
      fi
    fi
    if [[ ${line%%#*} == *ubuntu-latest* ]]; then
      report "$gate" "$workflow" "$n" "the workflow names ubuntu-latest: name the image by its version (ubuntu-24.04, ubuntu-24.04-arm, ubuntu-22.04)"
    fi
  done < "$workflow"
done

# (c)
# strip_go FILE: the code of a Go file, without its comments and without the
# text of its strings and runes, so that a call that is only named in them is
# not taken for one.
strip_go() {
  awk '
    BEGIN { mode = "code" }
    {
      n = length($0); out = ""
      for (i = 1; i <= n; i++) {
        c = substr($0, i, 1); d = substr($0, i, 2)
        if (mode == "block") { if (d == "*/") { mode = "code"; i++ } ; continue }
        if (mode == "raw") { if (c == "`") mode = "code"; continue }
        if (mode == "str") { if (c == "\\") i++; else if (c == "\"") mode = "code"; continue }
        if (mode == "rune") { if (c == "\\") i++; else if (c == "\047") mode = "code"; continue }
        if (d == "//") break
        if (d == "/*") { mode = "block"; i++; continue }
        if (c == "`") { mode = "raw"; out = out " "; continue }
        if (c == "\"") { mode = "str"; out = out " "; continue }
        if (c == "\047") { mode = "rune"; out = out " "; continue }
        out = out c
      }
      if (mode == "str" || mode == "rune") mode = "code"
      print out
    }' "$1"
}
# calls FILE REGEX: whether the code of the file matches. The code is
# captured first: "strip_go | grep -q" under pipefail ends grep at the first
# match, awk then dies of SIGPIPE, and the pipeline reads as a failure for a
# call that is present.
calls() {
  local code
  code=$(strip_go "$1")
  grep -qE "$2" <<< "$code"
}

tagged=$(find . -type d \( -name '.?*' -o -name testdata \) -prune -o -type f -name '*_test.go' -print0 \
  | xargs -0 -r grep -lE '^//go:build (.*[ (&|])?integration($|[ )&|])' | sed 's|^\./||' | sort || true)
for dir in $(printf '%s\n' "$tagged" | sed '/^$/d' | xargs -r -n1 dirname | sort -u); do
  [ "$dir" = internal/kernelfacts ] && continue
  # The TestMain of the package and the call of testhost.Main may be in
  # different files: a package that has a TestMain for its own reasons (a
  # hidden entry point, a helper process) keeps it, and one of its root test
  # files calls the helper where the host is compared.
  has_test_main=
  has_host_main=
  for file in "$dir"/*_test.go; do
    if calls "$file" '^func TestMain\('; then
      has_test_main=1
    fi
    if calls "$file" 'testhost\.Main\('; then
      has_host_main=1
    fi
  done
  if [ -n "$has_test_main" ] && [ -n "$has_host_main" ]; then
    continue
  fi
  for file in $(printf '%s\n' "$tagged" | grep -E "^$dir/[^/]+\$"); do
    if ! calls "$file" 'testhost\.AssertClean\('; then
      report "leak:$dir" "$file" 1 "root tests that do not compare the host: call testhost.AssertClean in the tests of this file, or testhost.Main from the TestMain of the package"
    fi
  done
done

# (d)
for top in scripts packaging/ci internal/escape/ci test/e2e; do
  [ -d "$top" ] || continue
  while IFS= read -r script; do
    if [ ! -x "$script" ]; then
      report "" "$script" 1 "the script is not executable (chmod +x, and commit the mode)"
    fi
    first=$(head -n 1 "$script")
    case $first in
      '#!/bin/sh' | '#!/bin/sh '* | '#!/usr/bin/env sh') shell="sh" ;;
      '#!/bin/bash' | '#!/bin/bash '* | '#!/usr/bin/env bash') shell="bash" ;;
      *) report "" "$script" 1 "the first line names no shell this check knows (#!/bin/sh, #!/usr/bin/env bash): $first"; continue ;;
    esac
    if ! problem=$("$shell" -n "$script" 2>&1); then
      report "" "$script" 1 "$shell -n: $(printf '%s' "$problem" | head -n 1)"
    fi
  done < <(find "$top" -type d -name testdata -prune -o -type f -name '*.sh' -print | sort)
done

# What each pending exception did.
while IFS= read -r gate; do
  case $gate in
    pin:*) subject=.github/workflows/${gate#pin:} ;;
    leak:*) subject=${gate#leak:} ;;
    *) continue ;;
  esac
  if printf '%s' "$excused" | grep -qxF -- "$gate"; then
    echo "::warning::pending gate $gate: failed"
  elif [ ! -e "$subject" ]; then
    echo "::warning::pending gate $gate: absent"
  else
    echo "::warning::pending gate $gate: passed"
  fi
done < <(sed -e 's/#.*//' -e 's/[[:space:]]//g' -e '/^$/d' "$pending")

if [ "$findings" -gt 0 ]; then
  echo "check-repo.sh: $findings finding(s)" >&2
  exit 1
fi
echo "check-repo.sh: the repository holds its rules"
