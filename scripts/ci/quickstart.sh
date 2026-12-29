#!/usr/bin/env bash
# Runs the quick start of the documents as a user would: the shell blocks
# are extracted from the page by the documents' own tool and each is run as
# the unprivileged calling user, with the group of the package active,
# against the installed package. Then the host must be as it was.
#
#   quickstart.sh [BIN]     (default: $SANDMETER_BIN, then bin)
#
# BIN holds the built hoststate (scripts/ci/build.sh). The package must be
# installed (packaging/ci/install.sh, which also writes
# packaging/ci/as-member.sh).
#
# Exit status 127 means that the extractor, the installed package or a marked
# quick start is not there yet, so that a pending gate reads "absent" and not
# "failed".
set -euo pipefail

if [ "${CI:-}" != "true" ]; then
  echo "quickstart.sh: refusing to run outside CI: it runs the documented commands against the installed service (set CI=true on a throwaway machine)" >&2
  exit 1
fi

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
repo=$PWD
bin=$(cd "${1:-${SANDMETER_BIN:-bin}}" 2> /dev/null && pwd) || {
  echo "quickstart.sh: no directory of built commands (run scripts/ci/build.sh)" >&2
  exit 127
}
[ -x "$bin/hoststate" ] || { echo "quickstart.sh: $bin/hoststate is not built" >&2; exit 127; }
if [ ! -d internal/doctest/cmd/quickstart ]; then
  echo "quickstart.sh: internal/doctest/cmd/quickstart does not exist: the quick start cannot be extracted yet" >&2
  exit 127
fi
if [ ! -x packaging/ci/as-member.sh ]; then
  echo "quickstart.sh: packaging/ci/as-member.sh does not exist: the package was not installed by packaging/ci/install.sh" >&2
  exit 127
fi
if [ "$(id -u)" -eq 0 ]; then
  echo "quickstart.sh: run it as the unprivileged user of the job: the quick start is what a user without root does" >&2
  exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/scripts" "$work/project"

# Built first: "go run" ends with 1 whatever the status of the command.
go build -o "$work/extract" ./internal/doctest/cmd/quickstart
status=0
"$work/extract" -o "$work/scripts" || status=$?
case $status in
  0) ;;
  3) echo "quickstart.sh: no document marks a quick start: there is nothing to run yet" >&2; exit 127 ;;
  *) exit 1 ;;
esac
found=0
for script in "$work/scripts"/*; do
  [ -f "$script" ] && found=$((found + 1))
done
if [ "$found" -eq 0 ]; then
  echo "::error::quick start: the extractor wrote no script: nothing would be tested"
  exit 1
fi

# The service starts on the first connection and stays. It is started here,
# before the snapshot, so that it is part of what the host looked like and
# only what the commands leave behind is a difference. A service that cannot
# be started is a failure here, not a baseline without it: the documented
# commands would start it and the comparison would report it as a leftover.
# The documented commands must not restart it either: a restart changes the
# pid that its process line carries.
if systemctl cat sandmeter.service > /dev/null 2>&1; then
  sudo systemctl start sandmeter.service
fi
# shellcheck disable=SC2024 # the file is this user's on purpose; only the reading needs root
# The helpers of the root side are named "exe" by the kernel: only the files
# the snapshot is told to look for find them.
sudo "$bin/hoststate" snapshot -binary /usr/bin/sandmeter -binary /usr/bin/sandmeterd > "$work/before.json"

status=0
for script in "$work/scripts"/*; do
  [ -f "$script" ] || continue
  echo "::group::quick start: $(basename "$script")"
  # In a directory of the user's own, as a first project would be.
  if ! (cd "$work/project" && "$repo/packaging/ci/as-member.sh" sh -eu "$script"); then
    echo "::error::quick start: $(basename "$script") failed as $(id -un)"
    status=1
  fi
  echo "::endgroup::"
done

if ! sudo "$bin/hoststate" diff "$work/before.json"; then
  echo "::error::quick start: the documented commands did not leave the host as they found it"
  status=1
fi
exit "$status"
