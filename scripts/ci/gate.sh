#!/usr/bin/env bash
# Runs one named gate of the continuous integration.
#
#   gate.sh NAME -- CMD [ARG...]
#
# A gate that is not listed in pending.txt is enforced: CMD runs and its
# status is the status of the gate. A command that does not exist is a
# failure, never a gate that silently did not run.
#
# A gate listed in pending.txt is one whose subject does not exist yet. CMD
# still runs when it exists, the result is printed as a warning on the run,
#
#   ::warning::pending gate NAME: passed|failed|absent
#
# and the status is 0. "absent" means CMD does not exist, or said so itself
# with status 127. A pending gate that reads "passed" is ready to be
# enforced: remove its line from pending.txt.
#
# PENDING_FILE names another list (the tests of this script use it).
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
pending=${PENDING_FILE:-$here/pending.txt}

usage() {
  echo "usage: gate.sh NAME -- CMD [ARG...]" >&2
  exit 2
}

if [ $# -lt 3 ] || [ "$2" != "--" ]; then
  usage
fi
name=$1
shift 2
case $name in
  *[!a-z0-9:._/-]* | "") echo "gate.sh: \"$name\" is not a gate name (lower-case letters, digits and : . _ / -)" >&2; exit 2 ;;
esac

if [ ! -r "$pending" ]; then
  # Without the list every gate would read as enforced or as pending by
  # accident of the caller's directory.
  echo "gate.sh: cannot read the list of pending gates: $pending" >&2
  exit 2
fi

# listed NAME: whether the list names the gate. A line holds one name; what
# follows a "#" is a comment.
listed() {
  # The names are captured first: "sed | grep -q" under pipefail reads as a
  # failure when grep stops at the first match and sed dies of SIGPIPE.
  local names
  names=$(sed -e 's/#.*//' -e 's/[[:space:]]//g' "$pending")
  grep -qxF -- "$1" <<< "$names"
}

# exists CMD: whether the command can be started at all.
exists() {
  case $1 in
    */*) [ -e "$1" ] ;;
    *) command -v -- "$1" > /dev/null 2>&1 ;;
  esac
}

if ! listed "$name"; then
  if ! exists "$1"; then
    echo "::error::gate $name: $1 does not exist. An enforced gate must run; if its subject is not built yet, list the gate in scripts/ci/pending.txt with the condition that removes it."
    exit 1
  fi
  exec "$@"
fi

if ! exists "$1"; then
  echo "::warning::pending gate $name: absent"
  exit 0
fi
status=0
"$@" || status=$?
case $status in
  0) echo "::warning::pending gate $name: passed" ;;
  127) echo "::warning::pending gate $name: absent" ;;
  *) echo "::warning::pending gate $name: failed" ;;
esac
exit 0
