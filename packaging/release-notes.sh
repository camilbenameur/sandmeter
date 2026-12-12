#!/usr/bin/env bash
# Prints the section of the changelog for one version: the notes of that
# release.
#
#   release-notes.sh VERSION [CHANGELOG]
#
# VERSION is a version with or without its leading "v" (0.1.0, v0.1.0), or
# the word Unreleased. The script fails when the changelog has no section
# for it, or an empty one: a release without notes is not made.
set -euo pipefail
export LC_ALL=C

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
  echo "usage: release-notes.sh VERSION [CHANGELOG]" >&2
  exit 2
fi
version=${1#v}
changelog=${2:-$(cd "$(dirname "$0")/.." && pwd)/CHANGELOG.md}

if [ ! -f "$changelog" ]; then
  echo "release-notes: $changelog: no such file" >&2
  exit 1
fi

# A section starts at "## [VERSION]" and ends before the next "## " heading
# or the link definitions at the foot of the file. Blank lines are held
# back until a line with text follows, so that the notes neither start nor
# end with one.
notes=$(awk -v want="[$version]" '
  /^## / {
    if (inside) exit
    if ($2 == want) { inside = 1 }
    next
  }
  !inside { next }
  /^\[[^]]+\]: / { exit }
  /^[[:space:]]*$/ { if (started) blank++; next }
  {
    for (; blank > 0; blank--) print ""
    started = 1
    print
  }
' "$changelog")

if [ -z "$notes" ]; then
  echo "release-notes: $changelog has no section \"## [$version]\", or the section is empty." >&2
  echo "release-notes: write what changed for a user under that heading, then run this again." >&2
  exit 1
fi
printf '%s\n' "$notes"
