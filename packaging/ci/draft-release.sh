#!/usr/bin/env bash
# Makes the draft release of TAG from the files of a release build. It is
# the last step of the release workflow: the files were checked, signed,
# attested and verified before. Publishing the draft is a person's decision.
#
#   packaging/ci/draft-release.sh TAG DIST NOTES
#
# What is uploaded is what the signed checksum file lists, that file and its
# signature, and nothing else that the build left in DIST. A tag with a
# pre-release part (v0.1.0-alpha.1) gives a prerelease.
#
# It fails before anything is made when a file is missing, and when the tag
# already has a release or a draft: GitHub would keep a second draft beside
# what a failed upload left.
#
# Needs on PATH: gh, logged in (GH_TOKEN in a workflow, with the permission
# "contents: write"); GITHUB_REPOSITORY names the repository.
set -euo pipefail
export LC_ALL=C

if [ $# -ne 3 ] || [ -z "$1" ] || [ ! -d "$2" ] || [ ! -f "$3" ]; then
  echo "usage: draft-release.sh TAG DIST NOTES" >&2
  exit 2
fi
tag=$1
dist=$2
notes=$3
if [ -z "${GITHUB_REPOSITORY:-}" ]; then
  echo "draft-release: GITHUB_REPOSITORY is not set: it names the repository of the release (owner/name)" >&2
  exit 2
fi

stop() {
  echo "draft-release: $*" >&2
  exit 1
}

[ -f "$dist/checksums.txt" ] || stop "$dist/checksums.txt is missing"
listed=$(awk '{ name = $2; sub(/^\*/, "", name); print name }' "$dist/checksums.txt")
[ -n "$listed" ] || stop "$dist/checksums.txt lists no file"
files=()
while IFS= read -r name; do
  files+=("$dist/$name")
done <<<"$listed"
files+=("$dist/checksums.txt" "$dist/checksums.txt.sigstore.json")
for file in "${files[@]}"; do
  [ -f "$file" ] || stop "$file is missing: the release would not be whole"
done

if ! existing=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases?per_page=100" --jq '.[].tag_name'); then
  stop "cannot list the releases of $GITHUB_REPOSITORY"
fi
if grep -q -x -F -- "$tag" <<<"$existing"; then
  stop "$tag already has a release or a draft: delete the draft if a failed run left it, then run this again"
fi

options=(--draft --verify-tag --title "$tag" --notes-file "$notes")
if [[ $tag == *-* ]]; then
  options+=(--prerelease)
fi
if ! gh release create "$tag" --repo "$GITHUB_REPOSITORY" "${options[@]}" "${files[@]}"; then
  stop "the draft of $tag was not made, or only in part: delete what is left of it before this is run again"
fi
echo "draft-release: drafted $tag with ${#files[@]} files; publishing it is a person's decision"
