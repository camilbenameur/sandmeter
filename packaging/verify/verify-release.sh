#!/usr/bin/env bash
# Verifies a downloaded release of sandmeter.
#
#   verify-release.sh [--snapshot] DIR
#
# DIR holds what you downloaded from one release: checksums.txt,
# checksums.txt.sigstore.json, and the archives or packages you want. Three
# checks are made, and the commands that make them start at the left margin
# below, so that they can be read and run by hand:
#
#   1. checksums    every downloaded file has the SHA-256 that checksums.txt
#                   lists (sha256sum);
#   2. signature    checksums.txt was signed by the release workflow of this
#                   repository, running for a version tag (cosign 3 or
#                   later: the bundle is the format cosign 3 writes, and no
#                   older release is claimed to read it; no account needed);
#   3. provenance   each downloaded file has a build provenance attestation
#                   from that workflow, made for the tag that the file names
#                   carry, vX.Y.Z for sandmeter_X.Y.Z_... (GitHub CLI; "gh
#                   auth login" first: the command needs an account,
#                   whatever the repository).
#
# What a pass means: the files are the ones the release workflow built from
# the tagged commit. It does not mean they are free of flaws, and sandmeter
# has not been audited by a third party. It also depends on who could make a
# tag: anyone who can push a tag can run a copy of the workflow on a branch
# and get a signature that passes these checks. Which tags can be created,
# and who approves a run, is set in the repository settings (a tag ruleset
# and the environment "release"), and nothing in the files can check it.
#
# --snapshot is for the output of a snapshot build, which is neither signed
# nor attested: only the checksums are checked, and the other two are
# reported as skipped.
#
# Exit status: 0 every check passed (with --snapshot: the checksums did);
# 1 a check failed; 3 nothing failed, but a check could not be made (a tool
# is missing). A check that was not made is never reported as verified.
set -uo pipefail
export LC_ALL=C

# The repository whose release workflow must have signed the files.
repo=camilbenameur/sandmeter
if [ -n "${SANDMETER_VERIFY_REPO:-}" ] && [ "$SANDMETER_VERIFY_REPO" != "$repo" ]; then
  # For rehearsing a release in another repository. Never set it to check
  # a real download: it replaces the identity the signature is held to.
  repo=$SANDMETER_VERIFY_REPO
  echo "verify-release: WARNING: verifying against the repository $repo, not the project's own" >&2
fi
# Invariant: the signer is the file release.yml of that repository, run for
# a tag that looks like a version. A signature made by any other workflow,
# by a branch, or by another repository does not match. The dots are
# escaped: an unescaped one would also accept look-alike names.
identity="^https://github\\.com/${repo//./\\.}/\\.github/workflows/release\\.yml@refs/tags/v[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?\$"
issuer=https://token.actions.githubusercontent.com

snapshot=0
if [ "${1:-}" = "--snapshot" ]; then
  snapshot=1
  shift
fi
if [ $# -ne 1 ] || [ ! -d "$1" ]; then
  echo "usage: verify-release.sh [--snapshot] DIR" >&2
  exit 2
fi
cd "$1" || exit 2

results=()
failed=0
skipped=0
# record NAME STATUS [REASON]: STATUS is the exit status of the check, or
# the word "skipped".
record() {
  if [ "$2" = skipped ]; then
    results+=("$1: skipped ($3)")
    skipped=1
  elif [ "$2" -eq 0 ]; then
    results+=("$1: verified")
  else
    results+=("$1: FAILED")
    failed=1
  fi
}

# What was downloaded: everything a release publishes except the checksum
# file and its signature.
files=()
for file in *.tar.gz *.deb *.sbom.json; do
  [ -f "$file" ] && files+=("$file")
done

# --- 1. checksums ----------------------------------------------------------
if [ ! -f checksums.txt ]; then
  echo "verify-release: no checksums.txt in $PWD: download it from the same release" >&2
  record checksums 1
elif [ ${#files[@]} -eq 0 ]; then
  echo "verify-release: no archive or package in $PWD: nothing to verify" >&2
  record checksums 1
else
  status=0
  # A file that checksums.txt does not list would be skipped in silence by
  # the command below: it is not part of the release.
  for file in "${files[@]}"; do
    if ! awk -v f="$file" '{ name = $2; sub(/^\*/, "", name) } name == f { hit = 1 } END { exit !hit }' checksums.txt; then
      echo "verify-release: $file is not listed in checksums.txt: it is not part of this release" >&2
      status=1
    fi
  done
sha256sum --check --ignore-missing checksums.txt
  record checksums $((status | $?))
fi

# --- 2. signature ----------------------------------------------------------
if [ "$snapshot" -eq 1 ]; then
  record signature skipped "a snapshot build is not signed"
elif [ ! -f checksums.txt ] || [ ! -f checksums.txt.sigstore.json ]; then
  echo "verify-release: checksums.txt.sigstore.json is missing: download it from the same release" >&2
  record signature 1
elif ! command -v cosign >/dev/null; then
  record signature skipped "cosign is not installed"
else
cosign verify-blob --bundle checksums.txt.sigstore.json --certificate-oidc-issuer "$issuer" --certificate-identity-regexp "$identity" checksums.txt
  record signature $?
fi

# --- 3. provenance ---------------------------------------------------------
# Invariant: the attestation is held to the same ref as the signature: the
# tag whose version the file names carry. An attestation made by this
# workflow on a branch or another ref does not pass.
attested() {
gh attestation verify "$1" --repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml" --source-ref "refs/tags/$2"
}
# release_tag prints the tag of the downloaded files, vX.Y.Z, from their
# names (sandmeter_X.Y.Z_linux_amd64.deb); nothing if they name none or
# more than one version.
release_tag() {
  local file found="" re='^sandmeter(-lab)?_([0-9][^_]*)_linux_'
  for file in "${files[@]}"; do
    if [[ $file =~ $re ]]; then
      if [ -n "$found" ] && [ "$found" != "${BASH_REMATCH[2]}" ]; then
        return 0
      fi
      found=${BASH_REMATCH[2]}
    fi
  done
  if [ -n "$found" ]; then echo "v$found"; fi
}
if [ "$snapshot" -eq 1 ]; then
  record provenance skipped "a snapshot build has no attestation"
elif ! command -v gh >/dev/null; then
  record provenance skipped "the GitHub CLI is not installed"
elif ! gh auth status >/dev/null 2>&1; then
  record provenance skipped "the GitHub CLI is not logged in: run gh auth login"
elif [ ${#files[@]} -eq 0 ]; then
  record provenance 1
elif [ -z "$(release_tag)" ]; then
  echo "verify-release: the file names do not carry exactly one version (sandmeter_X.Y.Z_linux_...): the tag the provenance must name cannot be told" >&2
  record provenance 1
else
  status=0
  tag=$(release_tag)
  for file in "${files[@]}"; do
    # SBOM files are covered by the signed checksum file; the attestation
    # names what the checksum file lists, which includes them.
    attested "$file" "$tag" || status=1
  done
  record provenance $status
fi

echo
echo "verify-release: $PWD"
for line in "${results[@]}"; do
  echo "  $line"
done
if [ "$failed" -ne 0 ]; then
  echo "verify-release: FAILED. Do not install these files." >&2
  exit 1
fi
if [ "$snapshot" -eq 1 ]; then
  exit 0
fi
if [ "$skipped" -ne 0 ]; then
  echo "verify-release: incomplete: a skipped check proves nothing. Install the missing tool and run this again." >&2
  exit 3
fi
exit 0
