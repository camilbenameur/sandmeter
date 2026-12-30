#!/usr/bin/env bash
# Checks, on a CI runner where the package is installed and the socket is
# enabled, that a connection of a member starts the service, that the service
# stays and that it takes the connection.
#
#   packaging/ci/service-check.sh
#
# It is the command of the gate package-service. It says nothing about what
# the service answers: that belongs to the gates quickstart and e2e.
#
# Exit status: 0 the service runs and has taken the connection; 1 a check failed; 127
# the service said that it is not built in this version, and nothing else is
# wrong. scripts/ci/gate.sh reports 127 as "absent". A service that ends for
# any other reason, or without a word, is a failure.
#
# The units are left as the connection left them, running or failed: the
# removal that install-check.sh tests next has to cope with both. The script
# starts a service as root: it refuses to run unless CI=true.
set -euo pipefail
export LC_ALL=C

if [ "${CI:-}" != "true" ]; then
  echo "service-check: refusing to run outside CI: this starts a service (set CI=true on a throwaway machine)" >&2
  exit 1
fi

# Looked for before anything: a missing command would end the script with 127,
# which the gate reads as "absent".
if ! command -v ss >/dev/null; then
  echo "service-check: ss is not on PATH" >&2
  exit 1
fi

here=$(cd "$(dirname "$0")" && pwd)
socket=/run/sandmeter/sandmeter.sock
state=/var/lib/sandmeter
service=sandmeter.service
# What cmd/sandmeterd says while it has no service to run.
not_built="the root service is not built in this version"

failures=0
fail() {
  echo "service-check: FAIL: $*" >&2
  failures=$((failures + 1))
}

main_pid() { systemctl show --property=MainPID --value "$service"; }

# waiting prints how many connections to the socket nobody has taken yet: the
# receive queue of the listening socket, and nothing if nothing listens.
waiting() {
  ss -xlH | awk -v path="$socket" '{ for (i = 3; i <= NF; i++) if ($i == path) print $(i - 2) }'
}

# A service that runs already would pass for one the connection started.
sudo systemctl stop sandmeter.socket "$service"
sudo systemctl reset-failed 'sandmeter.*'
sudo systemctl start sandmeter.socket

since="@$(date +%s.%6N)"
if ! "$here/as-member.sh" python3 -I -c "$(cat "$here/connect.py")" "$socket"; then
  fail "$(id -un) cannot connect to $socket"
fi

# The service starts within ten seconds, and two seconds later the same
# process is still there. systemd calls a program that is about to end
# "active" too, and starts it again for as long as the connection waits.
for _ in $(seq 20); do
  case "$(systemctl is-active "$service" || true)" in
    active | failed) break ;;
  esac
  sleep 0.5
done
pid=$(main_pid)
sleep 2
stays=no
if systemctl is-active --quiet "$service" && [ "$pid" != 0 ] && [ "$(main_pid)" = "$pid" ]; then
  stays=yes
  if ! systemctl is-active --quiet sandmeter.socket; then
    fail "the service runs and its socket is $(systemctl is-active sandmeter.socket || true)"
  fi
  # systemd holds the socket, so the connect above succeeds whether or not the
  # service ever accepts: a service that hangs stays up too.
  queued=$(waiting)
  for _ in $(seq 20); do
    [ "$queued" != 0 ] || break
    sleep 0.5
    queued=$(waiting)
  done
  if [ "$queued" != 0 ]; then
    fail "the service runs and has not taken the connection; waiting at $socket: ${queued:-nothing listens}"
  fi
fi

# systemd creates the state directory before the program starts. It will
# hold the key that signs receipts.
found=$(sudo stat -c '%F %a %U %G' "$state" 2>/dev/null || echo missing)
if [ "$found" != "directory 700 root root" ]; then
  fail "$state must be a directory, mode 700, owner root, group root; found: $found"
fi

if [ "$stays" = no ]; then
  sudo journalctl --sync
  said=$(sudo journalctl --unit="$service" --since="$since" --output=cat --no-pager)
  if [ "$failures" -eq 0 ] && grep -q -F "$not_built" <<<"$said"; then
    echo "service-check: the service ends at once and says that it is not built"
    exit 127
  fi
  fail "$service did not stay up after a member connected; its log:"
  printf '%s\n' "$said" >&2
  systemctl status "$service" --no-pager >&2 || true
fi

if [ "$failures" -ne 0 ]; then
  echo "service-check: $failures check(s) failed" >&2
  exit 1
fi
echo "service-check: ok"
