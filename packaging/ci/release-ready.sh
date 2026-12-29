#!/usr/bin/env bash
# Says whether this commit may be released as VERSION. The release workflow
# runs it before anything is built or signed.
#
#   packaging/ci/release-ready.sh [--report] VERSION
#
# VERSION is the tag (v0.1.0); with --report it may be the word Unreleased.
#
# It fails when:
#   - scripts/ci/pending.txt still names a gate: a check the continuous
#     integration reports without enforcing. A release is made only from a
#     tree where every check is enforced;
#   - CHANGELOG.md has no section for VERSION, or still has entries under
#     "[Unreleased]": they describe what is in this commit, and the notes of
#     the version would not hold them;
#   - the working tree is not clean: what is built would not be the commit
#     the tag names.
#
# With --report it prints the same findings and exits 0: that is for a dry
# run of the workflow, which publishes nothing.
set -euo pipefail
export LC_ALL=C

report=0
if [ "${1:-}" = "--report" ]; then
  report=1
  shift
fi
if [ $# -ne 1 ] || [ -z "$1" ]; then
  echo "usage: release-ready.sh [--report] VERSION" >&2
  exit 2
fi
version=$1

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
cd "$root"

problems=0
problem() {
  echo "release-ready: $*" >&2
  problems=$((problems + 1))
}

# --- no pending gate -------------------------------------------------------
pending=scripts/ci/pending.txt
if [ ! -f "$pending" ]; then
  # Fail closed: without the list nothing says that every gate is enforced.
  problem "$pending is missing: it must exist and name no gate"
else
  gates=$(grep -v -E '^[[:space:]]*(#|$)' "$pending" || true)
  if [ -n "$gates" ]; then
    problem "$pending still names $(printf '%s\n' "$gates" | wc -l) gate(s) that are reported and not enforced:"
    printf '%s\n' "$gates" | sed 's/^/  /' >&2
  fi
fi

# --- notes for this version ------------------------------------------------
# Invariant: the same pattern as the signer that packaging/verify/verify-release.sh
# accepts (refs/tags/vN.N.N, with an optional pre-release part). A tag that
# this accepts and that script refuses would be built, signed and attested,
# and then fail the check of its own signature.
tag='^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
if [[ $version =~ $tag ]]; then
  # A section that has nothing to say yet holds headings and the line
  # "- Nothing yet."; anything else is an entry that waits.
  waiting=$("$root/packaging/release-notes.sh" Unreleased 2>/dev/null | grep -v -E '^(#.*|[[:space:]]*|- Nothing yet\.)$' || true)
  if [ -n "$waiting" ]; then
    problem "CHANGELOG.md still has entries under [Unreleased]: move them into the section of $version. They start with:"
    printf '%s\n' "$waiting" | sed -n '1,3s/^/  /p' >&2
  fi
elif [ "$version" = Unreleased ]; then
  # A dry run has no version: it is held to the notes written so far.
  if [ "$report" -ne 1 ]; then problem "\"Unreleased\" can only be reported on, not released"; fi
else
  problem "\"$version\" is not a version tag (vX.Y.Z, optionally followed by -pre-release)"
fi
if ! "$root/packaging/release-notes.sh" "$version" >/dev/null; then
  problem "CHANGELOG.md has no notes for $version (see the message above)"
fi

# --- the tree is the commit ------------------------------------------------
changes=$(git status --porcelain)
if [ -n "$changes" ]; then
  problem "the working tree is not clean:"
  printf '%s\n' "$changes" | sed 's/^/  /' >&2
fi

if [ "$problems" -eq 0 ]; then
  echo "release-ready: $version can be released from $(git rev-parse --short HEAD)"
  exit 0
fi
if [ "$report" -eq 1 ]; then
  echo "release-ready: $problems finding(s); reported only, because this is a dry run"
  exit 0
fi
echo "release-ready: $problems finding(s): $version is not released from this tree" >&2
exit 1
