package packaging

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The checks of an installed package run as root on a throwaway CI runner.
// Here they run against a simulated host: the commands that would read or
// change the system are stand-ins that keep their state in files, and the
// PATH holds nothing else, so no real sudo or systemctl can be reached. A
// state file that is empty stands for a thing that is not there.
type host struct {
	t     *testing.T
	state string
	env   []string
}

// newHost is a host with the package installed as documented: the socket is
// enabled and listens, and the service behind it is of the given kind:
// "stays" runs, "unbuilt" says that it is not built and ends, "ends" says
// something else and ends, "silent" ends without a word, "restarts" is
// running again under another process each time it is looked at, "deaf" runs
// and never accepts.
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
		"socket-up":       "up",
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
	tools := toolbox(t, "awk", "bash", "cat", "cut", "date", "dirname", "grep", "seq", "sed", "tr")
	for name, body := range map[string]string{
		"sleep": `exit 0`,
		// A drop-in of the install check changes what the host does, and
		// removing it undoes that. With SIM_BREAKS_NOTHING set, the steps
		// that break the host leave it as it was.
		"mkdir": `exit 0`,
		"tee": `[ -n "$SIM_BREAKS_NOTHING" ] && exec cat
case $(cat) in
*SocketMode=0666*) echo 666 > "$SIM/socket-mode" ;;
*SocketMode=0600*) echo 600 > "$SIM/socket-mode" ;;
*ExecStart=/bin/false*) echo silent > "$SIM/service" ;;
*"ExecStart=/bin/sleep 600"*) echo deaf > "$SIM/service" ;;
*) echo "this drop-in is not simulated" >&2; exit 9 ;;
esac`,
		"rm": `echo 660 > "$SIM/socket-mode"; cat "$SIM/service-was" > "$SIM/service"`,
		"sudo": `if [ "$1" = -u ]; then SIM_USER=$2; export SIM_USER; shift 2; fi
exec "$@"`,
		"test": `[ -s "$SIM/socket-up" ]`,
		"id": `case "$1 $2" in
"-Gn nobody") echo nogroup ;;
"-Gn ") echo "tester sandmeter" ;;
"-un ") echo tester ;;
*) exit 9 ;;
esac`,
		"getent":   `[ "$1 $2" = "group sandmeter" ] && [ -s "$SIM/group" ] || exit 2; cat "$SIM/group"`,
		"groupdel": `: > "$SIM/group"`,
		"groupadd": `echo "sandmeter:x:$3:" > "$SIM/group"`,
		"gpasswd":  `read -r line < "$SIM/group"; echo "$line$2" > "$SIM/group"`,
		"journalctl": `[ "$1" = --sync ] && exit 0
cat "$SIM/journal"`,
		// The queue of the listening socket holds the connection of a
		// service that never accepts.
		"ss": `[ -s "$SIM/socket-up" ] || exit 0
read -r service < "$SIM/service"
queued=0
[ "$service" != deaf ] || queued=1
echo "u_str LISTEN $queued 4096 /run/sandmeter/sandmeter.sock 4242 * 0"`,
		"stat": `case "$3" in
/var/lib/sandmeter) cat "$SIM/state-directory" ;;
/run/sandmeter/sandmeter.sock)
  [ -s "$SIM/socket-up" ] || exit 1
  read -r mode < "$SIM/socket-mode"
  echo "socket $mode root sandmeter" ;;
*) exit 1 ;;
esac`,
		// The program of connect.py: what the mode of the socket lets in,
		// and what a connection does to the service behind it.
		"python3": `[ -s "$SIM/socket-up" ] || exit 1
read -r mode < "$SIM/socket-mode"
if [ "$SIM_USER" = nobody ]; then case $mode in *6) exit 0 ;; *) exit 3 ;; esac; fi
case $mode in ?6?) ;; *) exit 3 ;; esac
read -r service < "$SIM/service"
# The journal holds what this start said, as the check reads it since then.
: > "$SIM/journal"
case $service in
stays | restarts | deaf) echo active > "$SIM/service-state" ;;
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
  sandmeter.socket) if [ -s "$SIM/socket-up" ]; then word=active; else word=inactive; fi ;;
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
start) [ -s "$SIM/group" ] || exit 1; echo up > "$SIM/socket-up" ;;
stop)
  for unit in "$@"; do
    case $unit in
    sandmeter.socket) : > "$SIM/socket-up" ;;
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
		{"a service that stays and never accepts", "deaf", "", 1, "has not taken the connection"},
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

// TestInstallJobBreaksWhatItsChecksLookFor: a check that passes whatever is
// installed proves nothing, so the install job breaks the installation and
// expects status 1 and the fault by name. That part of install-check.sh runs
// here against the simulated host, with the two checks as they are: each
// break must be caught, and must be reported when it has no effect.
func TestInstallJobBreaksWhatItsChecksLookFor(t *testing.T) {
	h := newHost(t, "unbuilt")
	if r := run(t, ".", h.env, script(t, "ci/socket-check.sh")); r.code != 0 || !strings.Contains(r.stdout, "socket-check: ok") {
		t.Fatalf("the socket check on a host installed as documented: status %d, output %q, stderr %q", r.code, r.stdout, r.stderr)
	}

	text := read(t, "packaging/ci/install-check.sh")
	start := strings.Index(text, "\n# --- the checks can fail")
	end := strings.Index(text, "\n# --- whether a service ")
	report := regexp.MustCompile(`(?ms)^fail\(\) \{\n.*?^\}\n`).FindString(text)
	if start < 0 || end < start || report == "" {
		t.Fatal("install-check.sh no longer has its fail function or the section that breaks the installation")
	}
	section := filepath.Join(t.TempDir(), "breaks.sh")
	write(t, section, "set -euo pipefail\nhere='"+script(t, "ci")+"'\nwork='"+t.TempDir()+"'\nfailures=0\n"+
		report+text[start:end]+"\necho \"failures: $failures\"\n")

	breaks := []string{
		"socket-check.sh fails with a socket that is not enabled",
		"socket-check.sh fails with sandmeter.socket: [Socket] SocketMode=0666",
		"socket-check.sh fails with sandmeter.socket: [Socket] SocketMode=0600",
		"service-check.sh fails with sandmeter.service: [Service] ExecStart= ExecStart=/bin/false",
		"service-check.sh fails with sandmeter.service: [Service] ExecStart= ExecStart=/bin/sleep 600",
	}
	r := run(t, ".", newHost(t, "unbuilt").env, "bash", section)
	if r.code != 0 || !strings.Contains(r.stdout, "failures: 0\n") {
		t.Errorf("the breaks are not all caught: status %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	for _, b := range breaks {
		if !strings.Contains(r.stdout, "install-check: "+b+"\n") {
			t.Errorf("the install check no longer shows that %s", b)
		}
	}
	// The same steps on a host they do not break: each must be a failure of
	// the install check.
	r = run(t, ".", append(newHost(t, "unbuilt").env, "SIM_BREAKS_NOTHING=1"), "bash", section)
	if want := fmt.Sprintf("failures: %d\n", len(breaks)); r.code != 0 || !strings.Contains(r.stdout, want) {
		t.Errorf("breaks without effect are not reported, want %q: status %d\n%s%s", want, r.code, r.stdout, r.stderr)
	}
}

// TestServiceCheckCountsTheConnectionsNotTaken: the function of
// service-check.sh that reads the queue of a listening socket, run with the
// ss of this machine on a socket of the test.
func TestServiceCheckCountsTheConnectionsNotTaken(t *testing.T) {
	if _, err := exec.LookPath("ss"); err != nil {
		t.Skip("ss is not installed")
	}
	waiting := regexp.MustCompile(`(?ms)^waiting\(\) \{\n.*?^\}\n`).FindString(read(t, "packaging/ci/service-check.sh"))
	if waiting == "" {
		t.Fatal("service-check.sh no longer has its function waiting")
	}
	// A short directory: the path of a socket has little more than 100 bytes.
	dir, err := os.MkdirTemp("", "q")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "s.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	count := func(path string) string {
		r := run(t, ".", os.Environ(), "bash", "-c", "set -euo pipefail\nsocket=$1\n"+waiting+"waiting", "bash", path)
		if r.code != 0 {
			t.Fatalf("waiting: status %d, stderr %q", r.code, r.stderr)
		}
		return strings.TrimSpace(r.stdout)
	}
	client, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	client.Close()
	if got := count(socket); got != "1" {
		t.Errorf("with one connection nobody accepted: %q, want 1", got)
	}
	taken, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	taken.Close()
	if got := count(socket); got != "0" {
		t.Errorf("once it is accepted: %q, want 0", got)
	}
	if got := count(socket + ".gone"); got != "" {
		t.Errorf("a socket nothing listens on: %q, want nothing", got)
	}
}
