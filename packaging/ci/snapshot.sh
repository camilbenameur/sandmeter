#!/usr/bin/env bash
# Builds a snapshot of the release (every archive and package, nothing
# signed, nothing published) and checks what came out. It needs no
# privilege and changes nothing outside dist/ (and, with --check-only,
# nothing at all).
#
#   packaging/ci/snapshot.sh
#   packaging/ci/snapshot.sh --check-only DIST
#
# With --check-only nothing is built: the checks below run on the files
# that a release build left in DIST. The release workflow does that between
# the build and the signature, so that the bytes that get signed and
# attested are the bytes these checks were made on.
#
# Needs on PATH: go, goreleaser (not with --check-only), dpkg-deb, tar,
# readelf; syft if the SBOMs are to be built too.
#
# Memory: one build of the whole set needs about 3 GiB, mostly to compile
# the model SDK of the lab, and the default is to build all eight targets
# at once. SNAPSHOT_PARALLELISM bounds the number of builds that run at
# once: set it to 1 on a host with less than 8 GiB. A build that is killed
# for memory fails the script, it never passes with a part missing.
#
# What it holds the release to:
#   - both architectures have their product archive, lab archive and package;
#   - every binary is static, and reports the stamped version where its
#     command declares one;
#   - archives and package contain exactly the listed files, the binaries in
#     them are the ones that were checked, and nothing has a setuid, setgid
#     or sticky bit or is writable by group or others;
#   - the package has no maintainer script;
#   - every archive has its SBOM, listed in the checksum file (a build
#     without syft has none, and says so);
#   - THIRD_PARTY_NOTICES matches what the binaries link;
#   - the checksum file verifies.
set -euo pipefail
export LC_ALL=C

# The directory the checks read. It is resolved before the script changes
# directory, so that a relative path means what the caller meant.
check_only=0
dist=dist
case ${1:-} in
  "") ;;
  --check-only)
    if [ $# -ne 2 ] || [ ! -d "$2" ]; then
      echo "usage: snapshot.sh [--check-only DIST]" >&2
      exit 2
    fi
    check_only=1
    dist=$(cd "$2" && pwd)
    ;;
  *)
    echo "usage: snapshot.sh [--check-only DIST]" >&2
    exit 2
    ;;
esac

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
cd "$root"
[ "$check_only" -eq 1 ] || dist=$root/dist

failures=0
fail() {
  echo "snapshot: FAIL: $*" >&2
  failures=$((failures + 1))
}
note() {
  echo "snapshot: $*"
}

tools="go dpkg-deb tar readelf sha256sum"
[ "$check_only" -eq 1 ] || tools="$tools goreleaser"
for tool in $tools; do
  if ! command -v "$tool" >/dev/null; then
    echo "snapshot: $tool is not on PATH" >&2
    exit 1
  fi
done

architectures="amd64 arm64"
# Commands a release builds; one whose directory is absent is not expected.
commands=""
for command in sandmeter sandmeterd sandmeter-probe sandmeter-lab; do
  if [ -d "cmd/$command" ]; then commands="$commands $command"; fi
done

# --- build -----------------------------------------------------------------
if [ "$check_only" -eq 0 ]; then
  goreleaser check

  skip=sign,publish
  if ! command -v syft >/dev/null; then
    skip=$skip,sbom
    note "syft is not on PATH: the SBOMs are not built in this run"
  fi
  goreleaser release --snapshot --clean --skip="$skip" ${SNAPSHOT_PARALLELISM:+--parallelism "$SNAPSHOT_PARALLELISM"}
fi

version=""
if [ -f "$dist/metadata.json" ]; then
  version=$(sed -n 's/.*"version":"\([^"]*\)".*/\1/p' "$dist/metadata.json")
fi
if [ -z "$version" ]; then
  echo "snapshot: cannot read the version from $dist/metadata.json" >&2
  exit 1
fi
note "version $version"

# --- SBOMs -----------------------------------------------------------------
# One SPDX document per archive, in the checksum file, so that the signature
# of that file covers it. The files of a release always have them; a build
# has them when syft was there to write them.
if [ "$check_only" -eq 1 ] || command -v syft >/dev/null; then
  for arch in $architectures; do
    for name in sandmeter sandmeter-lab; do
      sbom="${name}_${version}_linux_${arch}.tar.gz.sbom.json"
      if [ ! -s "$dist/$sbom" ]; then
        fail "$dist/$sbom is missing or empty"
      elif ! grep -q -F '"spdxVersion"' "$dist/$sbom"; then
        fail "$dist/$sbom is not an SPDX document"
      elif ! grep -q -E "^[0-9a-f]{64}  $sbom\$" "$dist/checksums.txt"; then
        fail "$dist/checksums.txt does not list $sbom"
      fi
    done
  done
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# --- binaries: static and stamped ------------------------------------------
native=$(go env GOHOSTARCH)

# built COMMAND ARCH prints the path of the binary of that build.
built() {
  local found
  found=$(find "$dist" -mindepth 2 -maxdepth 2 -type f -name "$1" -path "$dist/$1_linux_$2*" | sort)
  if [ "$(printf '%s\n' "$found" | grep -c .)" -ne 1 ]; then
    echo "snapshot: expected one binary $1 for $2 under $dist, found: ${found:-none}" >&2
    exit 1
  fi
  printf '%s\n' "$found"
}

# stamped COMMAND: whether the command declares the variable the linker
# sets. sandmeter and sandmeter-lab must. sandmeterd and sandmeter-probe do
# not yet, and their stamp is not asserted; the check starts by itself on
# the day they declare it, and the day they do, they belong in the loop
# below so that dropping the variable fails the build.
stamped() {
  grep -q -E '^var version( |$)' "cmd/$1"/*.go
}
for command in sandmeter sandmeter-lab; do
  if [ -d "cmd/$command" ] && ! stamped "$command"; then
    fail "cmd/$command no longer declares \"var version\": its binary cannot report its version"
  fi
done

for command in $commands; do
  for arch in $architectures; do
    binary=$(built "$command" "$arch")
    info=$(go version -m "$binary")
    for setting in "CGO_ENABLED=0" "GOOS=linux" "GOARCH=$arch" "-trimpath=true"; do
      if ! grep -q -E "^[[:space:]]*build[[:space:]]+$setting\$" <<<"$info"; then
        fail "$binary was not built with $setting"
      fi
    done
    # Static: no interpreter to load and no dynamic section.
    headers=$(readelf --program-headers --wide "$binary")
    if grep -q -E '^[[:space:]]*(INTERP|DYNAMIC)[[:space:]]' <<<"$headers"; then
      fail "$binary is not static (it has an INTERP or DYNAMIC program header)"
    fi
    if stamped "$command"; then
      # The value given to the linker is in the file as it was written.
      if ! grep -q -a -F -- "$version" "$binary"; then
        fail "$binary does not contain the version $version: the stamp did not reach it"
      fi
      if [ "$arch" = "$native" ]; then
        reported=$("$binary" version)
        if [ "$reported" != "$version" ]; then
          fail "$binary version prints \"$reported\", want \"$version\""
        fi
      fi
    else
      # Not a pass: the claim "released binaries report their version" holds
      # for sandmeter and sandmeter-lab only until this command declares
      # "var version" (see stamped, above), and from then on it is checked.
      note "WARNING: $command declares no version variable: its stamp is not checked, and it will report no release version"
    fi
  done
done

# --- archives --------------------------------------------------------------
# wanted FILE prints a list without its comments and blank lines.
wanted() {
  grep -v -E '^[[:space:]]*(#|$)' "$1"
}

# check_archive ARCHIVE LIST ARCH COMMAND...: members, modes, and that each
# binary inside is the one checked above.
check_archive() {
  local archive=$1 list=$2 arch=$3 top
  shift 3
  if [ ! -f "$archive" ]; then
    fail "$archive is missing"
    return
  fi
  top=$(basename "$archive" .tar.gz)
  # "mode owner/group path", the path relative to the directory the
  # archive unpacks into.
  tar -tvzf "$archive" | awk -v top="$top/" '{ p = $NF; sub("^" top, "", p); print $1, $2, p }' | sort -k3 >"$work/members"
  if ! diff -u <(wanted "$list" | sort -k3) "$work/members" >"$work/diff"; then
    fail "$archive does not hold what $list says:"
    cat "$work/diff" >&2
  fi
  if awk '{ print $1 }' "$work/members" | grep -q -E '[sStT]|^.....w|^........w'; then
    fail "$archive has a member with a special mode bit or writable by group or others"
  fi
  rm -rf "$work/unpacked"
  mkdir "$work/unpacked"
  tar -xzf "$archive" -C "$work/unpacked"
  local command
  for command in "$@"; do
    if ! cmp -s "$work/unpacked/$top/$command" "$(built "$command" "$arch")"; then
      fail "$archive: $command is not the binary that was built and checked"
    fi
  done
}

product=""
for command in $commands; do
  if [ "$command" != sandmeter-lab ]; then product="$product $command"; fi
done
for arch in $architectures; do
  # shellcheck disable=SC2086
  check_archive "$dist/sandmeter_${version}_linux_${arch}.tar.gz" "$here/expected-archive.txt" "$arch" $product
  check_archive "$dist/sandmeter-lab_${version}_linux_${arch}.tar.gz" "$here/expected-lab-archive.txt" "$arch" sandmeter-lab
done

# --- package ---------------------------------------------------------------
for arch in $architectures; do
  deb="$dist/sandmeter_${version}_linux_${arch}.deb"
  if [ ! -f "$deb" ]; then
    fail "$deb is missing"
    continue
  fi
  dpkg-deb --contents "$deb" | awk '{ p = $NF; sub(/^\./, "", p); print $1, $2, p }' | sort -k3 >"$work/contents"
  if ! diff -u <(wanted "$here/expected-files.txt" | sort -k3) "$work/contents" >"$work/diff"; then
    fail "$deb does not hold what packaging/ci/expected-files.txt says:"
    cat "$work/diff" >&2
  fi
  # Invariant: nothing in the package runs with more than its caller's
  # rights. No setuid, setgid or sticky bit, nothing owned by anybody but
  # root, nothing writable by group or others.
  if awk '{ print $1 }' "$work/contents" | grep -q -E '[sStT]|^.....w|^........w'; then
    fail "$deb has an entry with a special mode bit or writable by group or others"
  fi
  if awk '$2 != "root/root"' "$work/contents" | grep -q .; then
    fail "$deb has an entry that root does not own"
  fi
  # Invariant: installing the package runs nothing. The control archive
  # holds its description, its checksums and its list of configuration
  # files; a preinst, postinst, prerm, postrm, config or triggers file
  # would be code or behaviour that runs as root at install time.
  dpkg-deb --ctrl-tarfile "$deb" | tar -t | sed 's|^\./||' | grep -v '^$' | sort >"$work/control"
  if ! diff -u <(printf 'conffiles\ncontrol\nmd5sums\n') "$work/control" >"$work/diff"; then
    fail "$deb: the control archive holds more than control, md5sums and conffiles:"
    cat "$work/diff" >&2
  fi
  if [ "$(dpkg-deb --ctrl-tarfile "$deb" | tar -xO ./conffiles)" != "/etc/sandmeter/config.toml" ]; then
    fail "$deb: the only configuration file must be /etc/sandmeter/config.toml"
  fi
  if [ "$(dpkg-deb --field "$deb" Package)" != sandmeter ] || [ "$(dpkg-deb --field "$deb" Architecture)" != "$arch" ]; then
    fail "$deb: wrong package name or architecture"
  fi
  for field in Pre-Depends Depends; do
    if [ -n "$(dpkg-deb --field "$deb" "$field")" ]; then
      fail "$deb: the package must not require another one ($field is set)"
    fi
  done
  # No personal name or address in the package.
  if dpkg-deb --field "$deb" Maintainer | grep -q '[<@]'; then
    fail "$deb: the Maintainer field holds an address"
  fi
  rm -rf "$work/root"
  mkdir "$work/root"
  dpkg-deb --fsys-tarfile "$deb" | tar -x -C "$work/root" ./usr/bin ./usr/lib/sandmeter
  while read -r path command; do
    [ -d "cmd/$command" ] || continue
    if ! cmp -s "$work/root$path" "$(built "$command" "$arch")"; then
      fail "$deb: $path is not the binary that was built and checked"
    fi
  done <<'EOF'
/usr/bin/sandmeter sandmeter
/usr/bin/sandmeterd sandmeterd
/usr/lib/sandmeter/sandmeter-probe sandmeter-probe
EOF
done

# --- checksums, notices ----------------------------------------------------
if [ ! -f "$dist/checksums.txt" ]; then
  fail "$dist/checksums.txt is missing"
fi
for arch in $architectures; do
  for file in "sandmeter_${version}_linux_${arch}.tar.gz" "sandmeter-lab_${version}_linux_${arch}.tar.gz" "sandmeter_${version}_linux_${arch}.deb"; do
    if ! grep -q -E "^[0-9a-f]{64}  $file\$" "$dist/checksums.txt"; then
      fail "$dist/checksums.txt does not list $file"
    fi
  done
done

if ! "$root/packaging/notices/gen.sh" --check --binaries "$dist"; then
  fail "THIRD_PARTY_NOTICES does not match the binaries of this build"
fi
if ! "$root/packaging/verify/verify-release.sh" --snapshot "$dist"; then
  fail "the checksums of $dist do not verify"
fi

if [ "$failures" -ne 0 ]; then
  echo "snapshot: $failures check(s) failed" >&2
  exit 1
fi
note "ok: $(find "$dist" -maxdepth 1 -type f \( -name '*.tar.gz' -o -name '*.deb' \) | wc -l) archives and packages in $dist, all checks passed"
