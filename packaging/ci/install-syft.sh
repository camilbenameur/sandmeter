#!/usr/bin/env bash
# Installs syft, the program that writes the SBOMs of a release, into DIR.
#
#   packaging/ci/install-syft.sh DIR
#
# The archive is checked against syft.sha256, which is committed, and not
# against a checksum fetched with it: whoever can replace the archive can
# replace a checksum that lies beside it. No script of the vendor runs: the
# job that calls this can sign a release.
#
# The release and its checksum change together: syft.sha256 holds the line of
# the checksum file that the vendor publishes with the release, read once
# when the release was chosen. Only the architecture of the runner that makes
# the release is there.
#
# Needs on PATH: curl, awk, sha256sum, tar, gzip. It changes nothing outside
# DIR.
set -euo pipefail
export LC_ALL=C

if [ $# -ne 1 ] || [ -z "$1" ]; then
  echo "usage: install-syft.sh DIR" >&2
  exit 2
fi
dir=$1
here=$(cd "$(dirname "$0")" && pwd)

SYFT_RELEASE=1.57.2
archive=syft_${SYFT_RELEASE}_linux_amd64.tar.gz

line=$(awk -v archive="$archive" '$2 == archive' "$here/syft.sha256")
if [ -z "$line" ]; then
  echo "install-syft: syft.sha256 has no line for $archive: add the checksum of that release" >&2
  exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 3 -o "$work/$archive" \
  "https://github.com/anchore/syft/releases/download/v$SYFT_RELEASE/$archive"
(cd "$work" && sha256sum --check --strict - <<<"$line")
tar -xzf "$work/$archive" -C "$work" --no-same-owner syft
mkdir -p "$dir"
install -m 0755 "$work/syft" "$dir/syft"
echo "install-syft: syft $SYFT_RELEASE in $dir"
