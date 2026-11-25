#!/usr/bin/env bash
# Runs a command with the group "sandmeter" active.
#
#   packaging/ci/as-member.sh COMMAND [ARGUMENT...]
#
# A user added to a group gets it at the next login. A CI job that has just
# run packaging/ci/install.sh is still in the old session: this wrapper
# gives the steps that follow the group without a new login. It needs no
# privilege: "sg" lets a member of a group run a command under it.
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "usage: as-member.sh COMMAND [ARGUMENT...]" >&2
  exit 2
fi

group=sandmeter

# Already active in this process: nothing to switch.
if id -Gn | tr ' ' '\n' | grep -q -x -F "$group"; then
  exec "$@"
fi

if ! getent group "$group" >/dev/null; then
  echo "as-member: the group $group does not exist: run packaging/ci/install.sh first" >&2
  exit 1
fi
if ! getent group "$group" | cut -d: -f4 | tr ',' '\n' | grep -q -x -F "$(id -un)"; then
  echo "as-member: $(id -un) is not a member of $group: run packaging/ci/install.sh first" >&2
  exit 1
fi

# sg takes one string and hands it to sh. Each argument is wrapped in
# single quotes, with every single quote inside it written '\'', so that
# the command arrives word for word whatever it contains.
line=""
for word in "$@"; do
  line="$line '$(printf '%s' "$word" | sed "s/'/'\\\\''/g")'"
done
exec sg "$group" -c "exec$line"
