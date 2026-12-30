#!/usr/bin/env bash
# Installs the snapshot package on a CI runner the documented way, checks
# what that put on the host, removes it the documented way, and checks that
# what is left is exactly what packaging/footprint.txt says.
#
#   packaging/ci/install-check.sh DIST
#
# The script changes the host: it refuses to run unless CI=true.
set -euo pipefail
export LC_ALL=C

if [ "${CI:-}" != "true" ]; then
  echo "install-check: refusing to run outside CI: this installs and removes a package (set CI=true on a throwaway machine)" >&2
  exit 1
fi
if [ $# -ne 1 ] || [ ! -d "$1" ]; then
  echo "usage: install-check.sh DIST" >&2
  exit 2
fi

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
dist=$(cd "$1" && pwd)
cd "$root"

failures=0
fail() {
  echo "install-check: FAIL: $*" >&2
  failures=$((failures + 1))
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# host_state prints one line per thing on this host that belongs to
# sandmeter, in the vocabulary of packaging/footprint.txt: an absolute path,
# or "group:NAME". Besides those, lines the footprint can never list: a unit
# file systemd knows, a unit that is not inactive (a failed one outlives its
# file), the package in dpkg's records.
#
# Paths are found by name, anywhere a package or an administrator's command
# puts files. Left out: /home and /tmp, where this checkout and the build
# live; /proc, /sys and /dev; and /run/systemd, where systemd keeps its own
# notes about units for the time they are loaded.
host_state() {
  sudo find /etc /usr /var /opt /srv /root /boot /run -xdev \
    -path /run/systemd -prune -o -path '*sandmeter*' -print 2>/dev/null || true
  getent group | awk -F: '$1 ~ /sandmeter/ { print "group:" $1 }'
  getent passwd | awk -F: '$1 ~ /sandmeter/ { print "user:" $1 }'
  # Each of the three commands below may exit non-zero when it finds
  # nothing, which is the answer wanted here.
  { systemctl list-unit-files --no-legend --no-pager 'sandmeter*' || true; } | awk '{ print "unit-file:" $1 ":" $2 }'
  { systemctl list-units --no-legend --no-pager --plain 'sandmeter*' || true; } | awk '{ print "unit:" $1 ":" $3 }'
  { dpkg-query --show --showformat='package:${Package}:${db:Status-Abbrev}\n' sandmeter 2>/dev/null || true; } | tr -d ' '
}

host_state | sort -u >"$work/before"
if [ -s "$work/before" ]; then
  echo "install-check: note: this host already holds something of sandmeter before the installation:"
  sed 's/^/  /' "$work/before"
fi

# --- install ---------------------------------------------------------------
# The hosted runner images leave some system directories writable by
# everybody (/usr/share and /usr/share/doc are mode 777 there), and dpkg
# keeps the mode of a directory that exists already. The package does not
# own these directories and the check below holds them to the mode of an
# ordinary host, so on this throwaway machine the shared directories the
# package installs into get that mode first.
while read -r mode _ path; do
  path=${path%/}
  case $mode in d*) ;; *) continue ;; esac
  if [ -d "$path" ] && [ ! -L "$path" ] && [ -n "$(find "$path" -maxdepth 0 -perm /022)" ]; then
    sudo chmod go-w "$path"
  fi
done < <(grep -v -E '^[[:space:]]*(#|$)' "$here/expected-files.txt")
"$here/install.sh" "$dist"

# --- what the installation put on the host ---------------------------------
# Every entry of the package is there with the mode and the owner the
# package states.
while read -r mode owner path; do
  path=${path%/}
  found=$(stat -c '%A %U/%G' "$path" 2>/dev/null || echo missing)
  if [ "$found" != "$mode $owner" ]; then
    fail "$path: want $mode $owner, found $found"
  fi
done < <(grep -v -E '^[[:space:]]*(#|$)' "$here/expected-files.txt")

programs="/usr/bin/sandmeter /usr/bin/sandmeterd /usr/lib/sandmeter/sandmeter-probe"

# Invariant: no installed program carries a privilege of its own. No setuid
# or setgid bit, and no file capability: the root side is started by
# systemd or by root, never by a bit on a file anybody can execute.
for program in $programs; do
  if [ -n "$(find "$program" -perm /6000)" ]; then
    fail "$program has a setuid or setgid bit"
  fi
done
if command -v getcap >/dev/null; then
  # shellcheck disable=SC2086
  capabilities=$(getcap $programs 2>&1)
  if [ -n "$capabilities" ]; then
    fail "an installed program has a file capability: $capabilities"
  fi
elif command -v getfattr >/dev/null; then
  for program in $programs; do
    if sudo getfattr --absolute-names -n security.capability "$program" >/dev/null 2>&1; then
      fail "$program has a file capability"
    fi
  done
else
  fail "neither getcap nor getfattr is installed: the absence of file capabilities was not checked"
fi

# The operator file decides what members may do: only root may change it,
# or replace it by renaming something over it.
for path in /etc/sandmeter /etc/sandmeter/config.toml; do
  if [ "$(stat -c '%U' "$path")" != root ] || [ -n "$(find "$path" -maxdepth 0 -perm /022)" ]; then
    fail "$path must belong to root and not be writable by group or others: $(stat -c '%A %U/%G' "$path")"
  fi
done

# The group exists, and the installing user was added to it.
if ! getent group sandmeter | cut -d: -f4 | tr ',' '\n' | grep -q -x -F "$(id -un)"; then
  fail "after the installation $(id -un) is not a member of sandmeter: $(getent group sandmeter || echo 'no such group')"
fi
# The sysusers file creates the group and no account.
if getent passwd | awk -F: '$1 ~ /sandmeter/' | grep -q .; then
  fail "the installation created an account: $(getent passwd | awk -F: '$1 ~ /sandmeter/ { print $1 }')"
fi

# The wrapper for the steps that follow in the same job.
if [ "$("$here/as-member.sh" id -Gn | tr ' ' '\n' | grep -c -x -F sandmeter)" -ne 1 ]; then
  fail "as-member.sh does not run its command with the group sandmeter"
fi

# --- who reaches the socket ------------------------------------------------
if ! "$here/socket-check.sh"; then
  fail "the socket check failed"
fi

# --- the checks can fail ---------------------------------------------------
# A check that passes whatever is installed proves nothing. The installation
# is broken here on purpose, one way at a time, and the check must exit 1 and
# name what is wrong. Status 127 of the service check is not a failure to it.
must_fail() { # WHAT MESSAGE CHECK
  local status=0
  "$here/$3" >"$work/broken" 2>&1 || status=$?
  if [ "$status" -eq 1 ] && grep -q -F "$2" "$work/broken"; then
    echo "install-check: $3 fails with $1"
    return
  fi
  fail "$3 with $1: status $status, want 1 and \"$2\"; it said:"
  sed 's/^/  /' "$work/broken" >&2
}
restart_socket() {
  sudo systemctl daemon-reload
  sudo systemctl stop sandmeter.socket sandmeter.service
  sudo systemctl reset-failed 'sandmeter.*'
  sudo systemctl start sandmeter.socket
}
# must_fail_with UNIT LINES MESSAGE CHECK: LINES are added to the unit from
# /run, where they outlive neither this step nor a reboot.
must_fail_with() {
  local drop_in=/run/systemd/system/$1.d
  sudo mkdir -p "$drop_in"
  printf '%s\n' "$2" | sudo tee "$drop_in/broken.conf" >/dev/null
  restart_socket
  must_fail "$1: ${2//$'\n'/ }" "$3" "$4"
  sudo rm -r "$drop_in"
  restart_socket
}
sudo systemctl disable sandmeter.socket
must_fail "a socket that is not enabled" "sandmeter.socket is not enabled" socket-check.sh
sudo systemctl enable sandmeter.socket
must_fail_with sandmeter.socket $'[Socket]\nSocketMode=0666' "who is not in sandmeter, connected to" socket-check.sh
must_fail_with sandmeter.socket $'[Socket]\nSocketMode=0600' "who is a member of sandmeter, cannot connect to" socket-check.sh
must_fail_with sandmeter.service $'[Service]\nExecStart=\nExecStart=/bin/false' "sandmeter.service did not stay up" service-check.sh
must_fail_with sandmeter.service $'[Service]\nExecStart=\nExecStart=/bin/sleep 600' "has not taken the connection" service-check.sh

# --- whether a service takes a connection to it ------------------------------
# Last before the removal, which so meets a host where the service has run.
if ! "$root/scripts/ci/gate.sh" package-service -- "$here/service-check.sh"; then
  fail "the service check failed"
fi

# --- remove ----------------------------------------------------------------
"$here/uninstall.sh"

host_state | sort -u >"$work/after"

# --- what is left ----------------------------------------------------------
# Something that was there before and is gone: the removal took more than
# the installation brought.
comm -23 "$work/before" "$work/after" >"$work/taken"
if [ -s "$work/taken" ]; then
  fail "the removal took away what was on the host before the installation:"
  sed 's/^/  /' "$work/taken" >&2
fi
comm -13 "$work/before" "$work/after" >"$work/left"
grep -v -E '^[[:space:]]*(#|$)' "$root/packaging/footprint.txt" >"$work/footprint"
# An item covers itself and, for a directory, everything below it.
while read -r item; do
  if ! awk -v item="$item" '$1 == item || index(item, $1 "/") == 1 { hit = 1 } END { exit !hit }' "$work/footprint"; then
    fail "left on the host and not in packaging/footprint.txt: $item"
  fi
done <"$work/left"
while read -r item when _; do
  if [ "$when" = always ] && ! grep -q -x -F -- "$item" "$work/left"; then
    fail "packaging/footprint.txt says $item always remains, and it did not"
  elif [ "$when" != always ] && [ "$when" != maybe ]; then
    fail "packaging/footprint.txt: the line for $item says \"$when\", want always or maybe"
  fi
done <"$work/footprint"

echo "install-check: left on the host after the removal:"
if [ -s "$work/left" ]; then sed 's/^/  /' "$work/left"; else echo "  nothing"; fi

if [ "$failures" -ne 0 ]; then
  echo "install-check: $failures check(s) failed" >&2
  exit 1
fi
echo "install-check: ok"
