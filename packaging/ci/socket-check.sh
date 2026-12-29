#!/usr/bin/env bash
# Checks, on a CI runner where the package is installed and the socket is
# enabled, who can reach the control socket.
#
#   packaging/ci/socket-check.sh
#
# It holds four things:
#   1. the socket exists as root:sandmeter with mode 0660, and is there
#      again after a reboot;
#   2. a user outside the group is refused at connect, by the mode of the
#      socket itself;
#   3. a member of the group connects;
#   4. without the group the socket unit fails and no socket exists: there
#      is no wider mode to fall back to.
#
# Whether a service answers behind the socket is not looked at here: that is
# service-check.sh.
#
# Step 4 deletes the group and puts it back, with the same number and the
# same members, whatever happens in between. The script changes the host:
# it refuses to run unless CI=true.
set -euo pipefail
export LC_ALL=C

if [ "${CI:-}" != "true" ]; then
  echo "socket-check: refusing to run outside CI: this deletes and restores a group and restarts a unit (set CI=true on a throwaway machine)" >&2
  exit 1
fi

here=$(cd "$(dirname "$0")" && pwd)
connect=$(cat "$here/connect.py")
socket=/run/sandmeter/sandmeter.sock
group=sandmeter
unit=sandmeter.socket
# An account that exists everywhere and is in no group of interest.
outsider=nobody

failures=0
fail() {
  echo "socket-check: FAIL: $*" >&2
  failures=$((failures + 1))
}

for tool in python3 getent systemctl stat; do
  if ! command -v "$tool" >/dev/null; then
    echo "socket-check: $tool is not on PATH" >&2
    exit 1
  fi
done

# describe prints what is at the socket path, for a failure message.
describe() {
  stat -c '%F, mode %a, owner %U, group %G' "$socket" 2>/dev/null || echo "nothing at $socket"
}

# --- 1. the socket as systemd made it ---------------------------------------
if ! systemctl is-active --quiet "$unit"; then
  fail "$unit is not active: $(systemctl is-active "$unit" || true)"
  systemctl status "$unit" --no-pager >&2 || true
fi
# is-enabled exits 0 for more than one state, so the word is compared.
enabled=$(systemctl is-enabled "$unit" 2>/dev/null || true)
if [ "$enabled" != enabled ]; then
  fail "$unit is not enabled (${enabled:-unknown}): the socket would be gone after a reboot"
fi
if [ "$(stat -c '%F %a %U %G' "$socket" 2>/dev/null)" != "socket 660 root $group" ]; then
  fail "$socket must be a socket, mode 660, owner root, group $group; found: $(describe)"
fi

# --- 2. a user outside the group --------------------------------------------
if id -Gn "$outsider" | tr ' ' '\n' | grep -q -x -F "$group"; then
  fail "the account $outsider is a member of $group: it cannot stand for an outsider"
fi
# The outsider can see the socket: the refusal below comes from the mode
# of the socket, not from a directory that hides it.
if ! sudo -u "$outsider" test -e "$socket"; then
  fail "$outsider cannot see $socket: the directory above it is closed, so the next check would prove nothing about the socket's own mode"
fi
# connect(2) must fail with EACCES. connect.py says what its statuses mean.
status=0
sudo -u "$outsider" python3 -I -c "$connect" "$socket" || status=$?
case $status in
  3) echo "socket-check: $outsider is refused at connect with EACCES" ;;
  0) fail "$outsider, who is not in $group, connected to $socket" ;;
  *) fail "the connect of $outsider failed for a reason other than EACCES (see above)" ;;
esac

# --- 3. a member of the group -----------------------------------------------
# The same program, the same socket: what differs is the group. Without this
# step a socket that refuses everybody would pass the one above.
if "$here/as-member.sh" python3 -I -c "$connect" "$socket"; then
  echo "socket-check: a member of $group connects"
else
  fail "$(id -un), who is a member of $group, cannot connect to $socket"
fi

# --- 4. without the group ---------------------------------------------------
entry=$(getent group "$group" || true)
if [ -z "$entry" ]; then
  fail "the group $group does not exist"
  echo "socket-check: $failures check(s) failed" >&2
  exit 1
fi
gid=$(printf '%s' "$entry" | cut -d: -f3)
members=$(printf '%s' "$entry" | cut -d: -f4)

restored=0
restore() {
  if [ "$restored" -eq 1 ]; then return; fi
  restored=1
  if ! getent group "$group" >/dev/null; then
    sudo groupadd --system --gid "$gid" "$group"
    if [ -n "$members" ]; then
      sudo gpasswd --members "$members" "$group" >/dev/null
    fi
  fi
  sudo systemctl reset-failed 'sandmeter.*'
  sudo systemctl start "$unit"
}
trap restore EXIT

sudo systemctl stop "$unit" sandmeter.service
# The connection of step 3 started the service. If that failed, systemd may
# have closed the socket for good, and the unit would refuse to start below
# for that reason and not for the missing group.
sudo systemctl reset-failed 'sandmeter.*'
sudo groupdel "$group"
if sudo systemctl start "$unit" 2>/dev/null; then
  fail "$unit started although the group $group does not exist; at the socket path: $(describe)"
else
  echo "socket-check: without the group, $unit fails to start"
fi
if sudo test -e "$socket"; then
  fail "without the group a socket exists all the same: $(describe)"
fi

restore
trap - EXIT
if [ "$(getent group "$group" | cut -d: -f3,4)" != "$gid:$members" ]; then
  fail "the group $group was not restored as it was ($gid:$members): $(getent group "$group" || echo absent)"
fi
if [ "$(stat -c '%F %a %U %G' "$socket" 2>/dev/null)" != "socket 660 root $group" ]; then
  fail "after the group came back, $socket is not root:$group 660 again; found: $(describe)"
fi

if [ "$failures" -ne 0 ]; then
  echo "socket-check: $failures check(s) failed" >&2
  exit 1
fi
echo "socket-check: ok"
