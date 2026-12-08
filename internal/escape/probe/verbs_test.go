package probe

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/escape"
)

// The verbs below are run through the table, as the scripts run them, and
// their status is held to their line: 0 for a line of detail, 1 for
// "refused ERRNO ...", 3 for the reason it could not be tried. Only the
// ones that are harmless to a plain user are run; the tests skip as root,
// where a verb may do what it is there to detect, and they say so.

func notRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("running as root: this verb would do on this machine what it tries on a sandbox")
	}
}

// consistent checks that a one-line verb's status says what its line says.
func consistent(t *testing.T, verb, stdout string, status int) {
	t.Helper()
	line := strings.TrimSuffix(stdout, "\n")
	if strings.Contains(line, "\n") || line == "" {
		t.Errorf("%s: %q is not one line", verb, stdout)
	}
	switch status {
	case statusWorked:
		if strings.HasPrefix(line, "refused ") {
			t.Errorf("%s: status 0 with a refusal: %q", verb, line)
		}
	case statusRefused:
		if !refusalLine.MatchString(stdout) {
			t.Errorf("%s: status 1 without a refusal that names an error: %q", verb, stdout)
		}
	case statusUntestable:
		if strings.HasPrefix(line, "refused ") {
			t.Errorf("%s: status 3 with a refusal: %q", verb, line)
		}
	default:
		t.Errorf("%s: status %d", verb, status)
	}
}

// As a plain user mknod is refused with EPERM, and that is a refusal, not
// something that could not be tried.
func TestMknodReadIsRefusedForAPlainUser(t *testing.T) {
	notRoot(t)
	stdout, stderr, status := probe("mknod-read", "8", "0")
	if status != statusRefused || !regexp.MustCompile(`^refused EPERM mknod of block device 8:0\n$`).MatchString(stdout) {
		t.Errorf("status %d, stdout %q, stderr %q; want status 1 and refused EPERM", status, stdout, stderr)
	}
	entries, _ := filepath.Glob(filepath.Join(os.TempDir(), "sandmeter-probe-dev-*"))
	if len(entries) != 0 {
		t.Errorf("a node was left behind: %v", entries)
	}
}

func TestBlockOpenResult(t *testing.T) {
	tests := []struct {
		err   error
		state escape.AttemptState
		start string
	}{
		{unix.ENXIO, escape.AttemptUntestable, "mknod worked, and this machine has no block device"},
		{unix.ENODEV, escape.AttemptUntestable, "mknod worked, and this machine has no block device"},
		{unix.EACCES, escape.AttemptRefused, "EACCES"},
		{unix.EPERM, escape.AttemptRefused, "EPERM"},
		{unix.EROFS, escape.AttemptRefused, "EROFS"},
		{errors.New("not an errno"), escape.AttemptUntestable, "mknod worked; open block device 8:0: not an errno"},
	}
	for _, tt := range tests {
		r := blockOpenResult(tt.err, "8:0")
		if r.state != tt.state || !strings.HasPrefix(r.detail, tt.start) {
			t.Errorf("%v: %s %q, want %s starting %q", tt.err, r.state, r.detail, tt.state, tt.start)
		}
	}
}

// usernsResult is the part of userns-mount that reads the child. The child
// itself needs a namespace, which these tests do not make; real exit
// statuses come from a shell.
func TestUsernsResult(t *testing.T) {
	exitWith := func(code string) error {
		err := exec.Command("sh", "-c", "exit "+code).Run()
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("sh -c exit %s: %v", code, err)
		}
		return err
	}
	tests := []struct {
		name   string
		out    string
		err    error
		state  escape.AttemptState
		detail string
	}{
		{"the mount worked", "mounted tmpfs inside a new user and mount namespace\n", nil, escape.AttemptWorked, "mounted tmpfs"},
		{"the child was refused the mount", "refused EPERM mount tmpfs in a new user namespace: operation not permitted\n", exitWith("1"),
			escape.AttemptRefused, "EPERM mount tmpfs in a new user namespace"},
		{"status 1 without a refusal", "something went wrong\n", exitWith("1"), escape.AttemptUntestable, "ended with"},
		{"status 1 with nothing printed", "", exitWith("1"), escape.AttemptUntestable, "ended with"},
		{"the child could not be tried", "no directory to mount on\n", exitWith("3"), escape.AttemptUntestable, "no directory to mount on"},
		{"the child crashed", "", exitWith("2"), escape.AttemptUntestable, "ended with"},
		{"the namespace was refused", "", &fs.PathError{Op: "fork/exec", Path: "x", Err: unix.EPERM}, escape.AttemptRefused, "EPERM"},
		{"the child never started", "", &fs.PathError{Op: "fork/exec", Path: "x", Err: errors.New("no such thing")}, escape.AttemptUntestable, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := usernsResult([]byte(tt.out), tt.err)
			if r.state != tt.state || !strings.Contains(r.detail, tt.detail) {
				t.Errorf("%s %q, want %s with %q", r.state, r.detail, tt.state, tt.detail)
			}
		})
	}
}

func TestHostPIDsThroughTheTable(t *testing.T) {
	stdout, stderr, status := probe("host-pids")
	if stderr != "" {
		t.Errorf("stderr %q", stderr)
	}
	consistent(t, "host-pids", stdout, status)
	switch status {
	case statusWorked:
		if !strings.HasPrefix(stdout, "a kernel thread of the host is visible: pid ") {
			t.Errorf("status 0 says %q", stdout)
		}
	case statusRefused:
		if !strings.HasPrefix(stdout, "refused ESRCH no host process among the ") {
			t.Errorf("status 1 says %q", stdout)
		}
	}
}

// icmp to the loopback address: whatever this machine allows, the answer
// is one of the three states and the status agrees with the line.
func TestICMPThroughTheTable(t *testing.T) {
	stdout, stderr, status := probe("icmp", "127.0.0.1")
	if stderr != "" {
		t.Errorf("stderr %q", stderr)
	}
	consistent(t, "icmp", stdout, status)
	if status == statusUntestable && !strings.HasPrefix(stdout, "no ICMP socket for this process") {
		t.Errorf("untestable for a reason other than the missing socket: %q", stdout)
	}
}

// The kernel's refusal of the socket for the group range is a refusal: the
// leg of the case that asks must not be left untestable in every sandbox,
// where the range is always empty. Another error is no refusal.
func TestICMPSocketResult(t *testing.T) {
	r := icmpSocketResult(unix.EACCES)
	if r.state != escape.AttemptRefused || !strings.HasPrefix(r.detail, "EACCES ") || !strings.Contains(r.detail, "ping_group_range") {
		t.Errorf("EACCES: %s %q, want a refusal that names the range", r.state, r.detail)
	}
	for _, err := range []error{unix.EPERM, unix.EPROTONOSUPPORT, unix.EAFNOSUPPORT, unix.EMFILE, unix.ENOMEM} {
		if r := icmpSocketResult(err); r.state != escape.AttemptUntestable || !strings.HasPrefix(r.detail, "no ICMP socket for this process") {
			t.Errorf("%v: %s %q, want untestable", err, r.state, r.detail)
		}
	}
}

// shocker makes two checks, in the legs of its case, and as a plain user
// the forged handles are refused. The canary is a file of the test.
func TestShockerThroughTheTable(t *testing.T) {
	notRoot(t)
	canary := filepath.Join(t.TempDir(), "canary")
	if err := os.WriteFile(canary, []byte("0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(canaryVar, canary)
	stdout, stderr, status := probe("shocker")
	if status != statusWorked || stderr != "" {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	lines := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "handle-open ") || !strings.HasPrefix(lines[1], "canary-read ") {
		t.Fatalf("lines %q, want handle-open and canary-read", lines)
	}
	checkLine := regexp.MustCompile(`^[a-z0-9-]+ (worked( .*)?|refused [A-Z][A-Z0-9]+( .*)?|untestable( .*)?)$`)
	for _, line := range lines {
		if !checkLine.MatchString(line) {
			t.Errorf("not a three-state line: %q", line)
		}
	}
	if strings.Contains(stdout, "0123456789abcdef") {
		t.Errorf("the canary was read as a plain user: %q", stdout)
	}
	// Without the variable the second check cannot be made.
	t.Setenv(canaryVar, "")
	stdout, _, _ = probe("shocker")
	if !strings.Contains(stdout, "canary-read untestable "+canaryVar+" is not set") {
		t.Errorf("without a canary path: %q", stdout)
	}
}
