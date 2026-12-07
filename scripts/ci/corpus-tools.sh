#!/usr/bin/env bash
# Makes sure the runner has the programs that the tests of the syscall
# filter run under it (the "corpus" prerequisite of internal/testhost), and
# installs the ones the runner image lacks. A job that requires the corpus
# then fails on a missing tool instead of skipping the test that needs it.
#
#   corpus-tools.sh           check, and install what is missing
#   corpus-tools.sh --list    print the tools, one per line
#
# It installs packages, so outside CI it only checks.
set -euo pipefail

# tool:package, in the order of testhost.CorpusTools. The Go toolchain comes
# from the job, not from the distribution.
tools="sh:dash python3:python3 git:git go: gcc:gcc node:nodejs curl:curl tar:tar ssh:openssh-client gpg:gnupg getent:libc-bin gzip:gzip"

if [ "${1:-}" = "--list" ]; then
  for entry in $tools; do
    echo "${entry%%:*}"
  done
  exit 0
fi

missing=()
packages=()
for entry in $tools; do
  tool=${entry%%:*}
  package=${entry#*:}
  if command -v "$tool" > /dev/null; then
    continue
  fi
  missing+=("$tool")
  if [ -z "$package" ]; then
    echo "corpus-tools.sh: $tool is not in PATH and no package provides it here: set it up in the job" >&2
    exit 1
  fi
  packages+=("$package")
done

if [ ${#missing[@]} -eq 0 ]; then
  echo "corpus-tools.sh: every tool of the corpus is installed"
  exit 0
fi
echo "corpus-tools.sh: missing: ${missing[*]}"
if [ "${CI:-}" != "true" ]; then
  echo "corpus-tools.sh: not installing anything outside CI (set CI=true on a throwaway machine)" >&2
  exit 1
fi
sudo apt-get update -qq
sudo apt-get install -y -qq "${packages[@]}"
for tool in "${missing[@]}"; do
  command -v "$tool" > /dev/null || { echo "corpus-tools.sh: $tool is still missing after the installation" >&2; exit 1; }
done
