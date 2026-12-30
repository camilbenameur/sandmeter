package packaging

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The checks of an installed package run as root on a throwaway CI runner.
// Here they run against a simulated host: the commands that would read or
// change the system are stand-ins that keep their state in files, and the
// PATH holds nothing else, so no real sudo or systemctl can be reached.
type host struct {
	t     *testing.T
	state string
	env   []string
}

// newHost is a host with the package installed as documented: the socket is
// enabled and listens, and the service behind it is of the given kind:
// "stays" runs, "unbuilt" says that it is not built and ends, "ends" says
// something else and ends, "silent" ends without a word, "restarts" is
// running again under another process each time it is looked at.
func newHost(t *testing.T, service string) *host {
	t.Helper()
	m := regexp.MustCompile(`(?m)^not_built="(.+)"$`).FindStringSubmatch(read(t, "packaging/ci/service-check.sh"))
	if m == nil {
		t.Fatal("service-check.sh does not say what an unbuilt service prints")
	}
	h := &host{t: t, state: t.TempDir()}
	for name, content := range map[string]string{
		"socket-enabled":  "enabled",
		"socket-mode":     "660",
		"socket-up":       "",
		"group":           "sandmeter:x:999:tester",
		"service":         service,
		"service-was":     service,
		"service-state":   "inactive",
		"journal":         "",
		"pid":             "4242",
		"state-directory": "directory 700 root root",
	} {
		h.set(name, content)
	}
	tools := toolbox(t, "bash", "cat", "cut", "date", "dirname", "grep", "seq", "sed", "tr")
	rm := toolbox(t, "rm") + "/rm"
	for name, body := range map[string]string{
		"sleep": `exit 0`,
		"sudo": `if [ "$1" = -u ]; then SIM_USER=$2; export SIM_USER; shift 2; fi
exec "$@"`,
		"test": `[ -e "$SIM/socket-up" ]`,
		"id": `case "$1 $2" in
"-Gn nobody") echo nogroup ;;
"-Gn ") echo "tester sandmeter" ;;
"-un ") echo tester ;;
*) exit 9 ;;
esac`,
		"getent":   `[ "$1 $2" = "group sandmeter" ] && [ -e "$SIM/group" ] || exit 2; cat "$SIM/group"`,
		"groupdel": rm + ` "$SIM/group"`,
		"groupadd": `echo "sandmeter:x:$3:" > "$SIM/group"`,
		"gpasswd":  `read -r line < "$SIM/group"; echo "$line$2" > "$SIM/group"`,
		"journalctl": `[ "$1" = --sync ] && exit 0
cat "$SIM/journal"`,
		"stat": `case "$3" in
/var/lib/sandmeter) cat "$SIM/state-directory" ;;
/run/sandmeter/sandmeter.sock)
  [ -e "$SIM/socket-up" ] || exit 1
  read -r mode < "$SIM/socket-mode"
  echo "socket $mode root sandmeter" ;;
*) exit 1 ;;
esac`,
		// The program of connect.py: what the mode of the socket lets in,
		// and what a connection does to the service behind it.
		"python3": `[ -e "$SIM/socket-up" ] || exit 1
read -r mode < "$SIM/socket-mode"
if [ "$SIM_USER" = nobody ]; then case $mode in *6) exit 0 ;; *) exit 3 ;; esac; fi
case $mode in ?6?) ;; *) exit 3 ;; esac
read -r service < "$SIM/service"
case $service in
stays | restarts) echo active > "$SIM/service-state" ;;
unbuilt) echo failed > "$SIM/service-state"; echo "sandmeterd: ` + m[1] + `" > "$SIM/journal" ;;
ends) echo failed > "$SIM/service-state"; echo "sandmeterd: cannot read the operator file" > "$SIM/journal" ;;
*) echo failed > "$SIM/service-state" ;;
esac`,
		"systemctl": `verb=$1; shift
case $verb in
is-active)
  quiet=
  if [ "$1" = --quiet ]; then quiet=1; shift; fi
  case $1 in
  sandmeter.socket) if [ -e "$SIM/socket-up" ]; then word=active; else word=inactive; fi ;;
  *) read -r word < "$SIM/service-state" ;;
  esac
  [ -n "$quiet" ] || echo "$word"
  [ "$word" = active ] ;;
is-enabled) read -r word < "$SIM/socket-enabled"; echo "$word"; [ "$word" = enabled ] ;;
show)
  read -r word < "$SIM/service-state"
  read -r service < "$SIM/service"
  read -r pid < "$SIM/pid"
  if [ "$service" = restarts ]; then echo $((pid + 1)) > "$SIM/pid"; fi
  if [ "$word" = active ]; then echo "$pid"; else echo 0; fi ;;
start) [ -e "$SIM/group" ] || exit 1; : > "$SIM/socket-up" ;;
stop)
  for unit in "$@"; do
    case $unit in
    sandmeter.socket) ` + rm + ` -f "$SIM/socket-up" ;;
    sandmeter.service) echo inactive > "$SIM/service-state" ;;
    esac
  done ;;
enable) [ -n "$SIM_BREAKS_NOTHING" ] || echo enabled > "$SIM/socket-enabled" ;;
disable) [ -n "$SIM_BREAKS_NOTHING" ] || echo disabled > "$SIM/socket-enabled" ;;
reset-failed | status | daemon-reload) ;;
*) echo "systemctl $verb is not simulated" >&2; exit 9 ;;
esac`,
	} {
		stub(t, tools, name, body)
	}
	h.env = []string{"PATH=" + tools, "CI=true", "SIM=" + h.state}
	return h
}

func (h *host) set(name, content string) {
	h.t.Helper()
	if content != "" {
		content += "\n"
	}
	write(h.t, filepath.Join(h.state, name), content)
}

// TestServiceCheckExcusesOnlyTheUnbuiltService: service-check.sh reads as
// "absent" when the service says that it is not built, in the words of
// cmd/sandmeterd, and nothing else is wrong. If the words of the program
// change, a service that is not there reads as a broken one; once the service
// is built, the exception must go, and the line of the gate in pending.txt
// with it.
func TestServiceCheckExcusesOnlyTheUnbuiltService(t *testing.T) {
	m := regexp.MustCompile(`(?m)^not_built="(.+)"$`).FindStringSubmatch(read(t, "packaging/ci/service-check.sh"))
	if m == nil {
		t.Fatal("service-check.sh does not say what an unbuilt service prints")
	}
	if !strings.Contains(read(t, "cmd/sandmeterd/main.go"), m[1]) {
		t.Errorf("cmd/sandmeterd no longer prints %q: if the service is built, remove the exception from service-check.sh, package-service from scripts/ci/pending.txt and the second section of docs/install.md", m[1])
	}

	for _, c := range []struct {
		what    string
		service string
		state   string
		want    int
		says    string
	}{
		{"a service that stays", "stays", "", 0, "service-check: ok"},
		{"a service that says it is not built", "unbuilt", "", 127, "says that it is not built"},
		{"a service that ends for another reason", "ends", "", 1, "did not stay up"},
		{"a service that ends without a word", "silent", "", 1, "did not stay up"},
		{"a service that is started again and again", "restarts", "", 1, "did not stay up"},
		{"an unbuilt service and an open state directory", "unbuilt", "directory 755 root root", 1, "must be a directory, mode 700"},
	} {
		h := newHost(t, c.service)
		if c.state != "" {
			h.set("state-directory", c.state)
		}
		r := run(t, ".", h.env, script(t, "ci/service-check.sh"))
		if r.code != c.want || !strings.Contains(r.stdout+r.stderr, c.says) {
			t.Errorf("%s: status %d, output %q, stderr %q; want status %d and %q", c.what, r.code, r.stdout, r.stderr, c.want, c.says)
		}
	}
}
