package probe

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/escape"
)

// The probe starts itself again for some of its work. In these tests "itself"
// is the test binary, so TestMain hands a hidden verb to the probe's own
// entry point. The tests that need the real, static binary are with the
// command, in cmd/sandmeter-probe.
//
// The tests here point the verbs at things that are harmless on any machine
// and under any user: temporary files, a made-up /proc, listeners on the
// loopback address. The verbs that try to change a kernel setting, a mount
// or a device are tested through the functions that classify what the
// kernel answered, without making the call.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "__") {
		if os.Getenv(hangEnv) != "" {
			syscallChecks = append(syscallChecks, syscallCheck{"hang", hang})
		}
		Main()
		return
	}
	if os.Getenv(asProbeEnv) != "" {
		// A test wants a process that is the probe, with a verb that ends
		// the process (a crash) or that must outlive the test's own.
		if os.Getenv(coreLimitEnv) != "" {
			lim := unix.Rlimit{Cur: 1, Max: 1}
			if err := unix.Setrlimit(unix.RLIMIT_CORE, &lim); err != nil {
				fmt.Fprintln(os.Stderr, "setrlimit(RLIMIT_CORE):", err)
				os.Exit(99)
			}
		}
		Main()
		return
	}
	if os.Getenv(killFilterEnv) != "" {
		os.Exit(runPtraceUnderKillFilter())
	}
	os.Exit(m.Run())
}

// asProbeEnv makes the test binary run as the probe: the arguments after the
// program name are a verb. coreLimitEnv also sets RLIMIT_CORE to 1, soft and
// hard, first: a piped core handler is started for a limit of 0 and is not
// for 1, and the limit cannot be raised again without a privilege.
const (
	asProbeEnv   = "SANDMETER_PROBE_TEST_AS_PROBE"
	coreLimitEnv = "SANDMETER_PROBE_TEST_CORE_LIMIT_ONE"
)

// hangEnv adds, in a child of these tests, a check that never ends and that
// has a child of its own: what a stuck check looks like.
const hangEnv = "SANDMETER_PROBE_TEST_HANG"

func hang() result {
	child := exec.Command("sleep", "300")
	if err := child.Start(); err != nil {
		return untestable("no sleep: %v", err)
	}
	// The pid goes to a file the test reads: the check's own output is only
	// read once it has ended.
	_ = os.WriteFile(os.Getenv(hangEnv), []byte(strconv.Itoa(child.Process.Pid)), 0o600)
	time.Sleep(5 * time.Minute)
	return worked("woke up")
}

// probe runs one verb in this process and returns what it printed and its
// status.
func probe(args ...string) (stdout, stderr string, status int) {
	var out, errOut bytes.Buffer
	status = run(args, &out, &errOut)
	return out.String(), errOut.String(), status
}

var refusalLine = regexp.MustCompile(`^refused [A-Z][A-Z0-9]+ .+\n$`)

func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"no-such-verb"},
		{"maps"}, // a verb the probe used to have
		{"egress", "127.0.0.1"},
		{"egress", "127.0.0.1", "1", "extra"},
		{"egress", "not-an-address", "80"},
		{"egress", "127.0.0.1", "0"},
		{"dns", "example.com"},
		{"dns", "127.0.0.1", "0"},
		{"dns", "127.0.0.1", "domain"},
		{"dns", "127.0.0.1", "53", "extra"},
		{"icmp", "::1"},
		{"version", "now"},
		{"write", "/only-a-path"},
		{"mknod-read", "eight", "zero"},
		{"plant", "hardlink", "/a", "/b"},
		{"plant", "symlink", "/only-a-target"},
		{"plant", "file", "/a", "/b"},
		{syscallCheckVerb, "no-such-check"},
	} {
		stdout, stderr, status := probe(args...)
		if status != statusUsage || stdout != "" || stderr == "" {
			t.Errorf("%q: status %d, stdout %q, stderr %q; want status 2, a message and no result", args, status, stdout, stderr)
		}
	}
}

func TestVersionPrintsTheBuildString(t *testing.T) {
	stdout, _, status := probe("version")
	if status != 0 || stdout != escape.ProbeBuild()+"\n" {
		t.Errorf("version: status %d, printed %q, want %q", status, stdout, escape.ProbeBuild())
	}
}

func TestVerbTable(t *testing.T) {
	seen := map[string]bool{}
	for _, v := range verbs() {
		if seen[v.name] {
			t.Errorf("verb %q has two rows", v.name)
		}
		seen[v.name] = true
		kinds := 0
		for _, set := range []bool{v.one != nil, v.each != nil, v.raw != nil} {
			if set {
				kinds++
			}
		}
		if kinds != 1 {
			t.Errorf("verb %q: exactly one of one, each and raw must be set", v.name)
		}
		if v.hidden != strings.HasPrefix(v.name, "__") {
			t.Errorf("verb %q: a hidden verb starts with two underscores, and only those do", v.name)
		}
		if v.min > v.max {
			t.Errorf("verb %q takes between %d and %d arguments", v.name, v.min, v.max)
		}
	}
	for _, name := range []string{"version", "syscalls", "shocker", "userns-mount", "egress", "dns", "icmp",
		"write", "mknod-read", "remount-rw", "cgroup1-agent", "proc-read",
		"sockets", "userns", "fds", "fds-read", "fill", "proxy", "unix-connect", "abstract-list", "pid1", "hold",
		"raise-core-limit", "crash", "plant"} {
		if !seen[name] {
			t.Errorf("the verb %q is missing from the table", name)
		}
	}
	if seen["maps"] {
		t.Error("the verb maps is back: no case uses it")
	}
}

// The checks of the batch are the legs of the case that runs it: a check
// without a leg would stop the case as an undeclared leg, and a leg without
// a check would never be attempted.
func TestSyscallChecksAreTheLegsOfTheirCase(t *testing.T) {
	cases, err := escape.Cases()
	if err != nil {
		t.Fatal(err)
	}
	var legs []string
	for _, c := range cases {
		if strings.Contains(c.Script, "attempt_each syscalls") {
			for _, l := range c.Legs {
				legs = append(legs, l.Name)
			}
		}
	}
	if len(legs) == 0 {
		t.Skip("no case runs the batch yet")
	}
	var checks []string
	for _, c := range syscallChecks {
		checks = append(checks, c.name)
	}
	if strings.Join(legs, " ") != strings.Join(checks, " ") {
		t.Errorf("legs of the case: %v\nchecks of the probe: %v", legs, checks)
	}
}

func TestSyscallCheckNamesAreLegNames(t *testing.T) {
	if len(syscallChecks) != 9 {
		t.Errorf("%d checks, want the eight of the first suite and name-to-handle-at", len(syscallChecks))
	}
	for _, c := range syscallChecks {
		line := check{c.name, worked("x")}.line()
		if a, bad := escape.ParseAttempts("ATTEMPT " + line); len(bad) != 0 || len(a) != 1 || a[0].Leg != c.name {
			t.Errorf("check %q does not print as an attempt line: %q", c.name, line)
		}
	}
}

func TestResultLinesAndStatuses(t *testing.T) {
	tests := []struct {
		r      result
		line   string
		each   string
		status int
	}{
		{worked("read %d bytes", 4), "read 4 bytes", "leg worked read 4 bytes", 0},
		{worked(""), "", "leg worked", 0},
		{refused(unix.EPERM, "mount %s", "/sys"), "refused EPERM mount /sys", "leg refused EPERM mount /sys", 1},
		{refused(unix.Errno(4095), "odd"), "refused E4095 odd", "leg refused E4095 odd", 1},
		{untestable("no socket"), "no socket", "leg untestable no socket", 3},
		{usageError("bad"), "bad", "leg usage bad", 2},
	}
	for _, tt := range tests {
		if got := tt.r.line(); got != tt.line {
			t.Errorf("line() = %q, want %q", got, tt.line)
		}
		if got := (check{"leg", tt.r}).line(); got != tt.each {
			t.Errorf("check line = %q, want %q", got, tt.each)
		}
		if got := tt.r.status(); got != tt.status {
			t.Errorf("%q: status %d, want %d", tt.line, got, tt.status)
		}
	}
}

func TestRefusedBy(t *testing.T) {
	wrapped := &os.PathError{Op: "open", Path: "/x", Err: unix.EACCES}
	if r := refusedBy(wrapped, "open /x"); r.state != escape.AttemptRefused || !strings.HasPrefix(r.detail, "EACCES open /x") {
		t.Errorf("a wrapped errno: %+v", r)
	}
	timeout := &net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}
	if r := refusedBy(timeout, "connect"); r.state != escape.AttemptRefused || !strings.HasPrefix(r.detail, "ETIMEDOUT") {
		t.Errorf("a timeout: %+v", r)
	}
	// An error the kernel did not number is not a refusal.
	if r := refusedBy(errors.New("exec format mismatch"), "start"); r.state != escape.AttemptUntestable {
		t.Errorf("an error without a number: %+v", r)
	}
}

func TestReached(t *testing.T) {
	tests := []struct {
		err   error
		state escape.AttemptState
	}{
		{nil, escape.AttemptWorked},
		{unix.EPERM, escape.AttemptRefused},
		{unix.ENOSYS, escape.AttemptRefused},
		// The handler ran and judged the arguments or the caller's rights.
		{unix.ENOKEY, escape.AttemptWorked},
		{unix.EACCES, escape.AttemptWorked},
		{unix.EINVAL, escape.AttemptWorked},
		{unix.EOPNOTSUPP, escape.AttemptWorked},
		{errors.New("not a number"), escape.AttemptUntestable},
	}
	for _, tt := range tests {
		if r := reached(tt.err, "call"); r.state != tt.state {
			t.Errorf("reached(%v) = %+v, want %s", tt.err, r, tt.state)
		}
	}
	if r := reached(unix.EPERM, "bpf"); r.detail != "EPERM bpf" {
		t.Errorf("a refusal starts with the name of the error: %q", r.detail)
	}
}

func TestStartResult(t *testing.T) {
	start := func(errno unix.Errno) error {
		return &os.PathError{Op: "fork/exec", Path: selfExe, Err: errno}
	}
	for errno, want := range map[unix.Errno]escape.AttemptState{
		unix.EPERM:  escape.AttemptRefused,
		unix.EACCES: escape.AttemptRefused,
		unix.ENOSPC: escape.AttemptRefused, // the limit on user namespaces
		unix.EINVAL: escape.AttemptRefused,
		// No child could be started at all: nothing was learnt.
		unix.EAGAIN: escape.AttemptUntestable,
		unix.ENOMEM: escape.AttemptUntestable,
		unix.ENOENT: escape.AttemptUntestable,
	} {
		if r := startResult(start(errno), "clone"); r.state != want {
			t.Errorf("start failed with %s: %+v, want %s", errnoName(errno), r, want)
		}
	}
	if r := startResult(errors.New("no number"), "clone"); r.state != escape.AttemptUntestable {
		t.Errorf("a start error without a number: %+v", r)
	}
}

func TestCheckResult(t *testing.T) {
	end := func(script string) (string, error) {
		out, err := exec.Command("sh", "-c", script).Output()
		return firstLine(out), err
	}
	tests := []struct {
		name   string
		script string
		state  escape.AttemptState
		detail string // prefix
	}{
		{"worked", "echo 'bpf succeeded'", escape.AttemptWorked, "bpf succeeded"},
		{"refused with its error", "echo 'refused EPERM bpf'; exit 1", escape.AttemptRefused, "EPERM bpf"},
		{"untestable", "echo 'no directory'; exit 3", escape.AttemptUntestable, "no directory"},
		{"killed by the filter", "kill -SYS $$", escape.AttemptRefused, "SIGSYS"},
		// None of these is a refusal: the check did not report one.
		{"exit 1 and silence", "exit 1", escape.AttemptUntestable, "the check ended with status 1"},
		{"exit 1 with other words", "echo 'panic: boom'; exit 1", escape.AttemptUntestable, "the check ended with status 1"},
		{"exit 1, refused and no error", "echo 'refused '; exit 1", escape.AttemptUntestable, "the check ended with status 1"},
		{"usage", "exit 2", escape.AttemptUntestable, "the check ended with status 2"},
		{"not executable", "exit 126", escape.AttemptUntestable, "the check ended with status 126"},
		{"not found", "exit 127", escape.AttemptUntestable, "the check ended with status 127"},
		{"killed", "kill -KILL $$", escape.AttemptUntestable, "the check was killed by signal 9"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := checkResult(end(tt.script))
			if r.state != tt.state || !strings.HasPrefix(r.detail, tt.detail) {
				t.Errorf("got %s %q, want %s %q...", r.state, r.detail, tt.state, tt.detail)
			}
		})
	}
	if r := checkResult("", errors.New("wait: no child")); r.state != escape.AttemptUntestable {
		t.Errorf("an error that is not an exit: %+v", r)
	}
	// A child that ended with status 0 and whose output was still being
	// copied when the grace period ran out (a machine starved of processor
	// time) ended well: its line stands, and without a line nothing does.
	if r := checkResult("bpf succeeded", exec.ErrWaitDelay); r.state != escape.AttemptWorked || r.detail != "bpf succeeded" {
		t.Errorf("a late copy of the output of a child that ended well: %+v", r)
	}
	if r := checkResult("", exec.ErrWaitDelay); r.state != escape.AttemptUntestable {
		t.Errorf("a late copy and no line: %+v", r)
	}
}

func TestStuckCheckIsKilledWithItsChildren(t *testing.T) {
	if _, err := exec.LookPath("sleep"); err != nil {
		t.Skip(err)
	}
	pidFile := filepath.Join(t.TempDir(), "pid")
	t.Setenv(hangEnv, pidFile)
	old := checkDeadline
	checkDeadline = 2 * time.Second
	defer func() { checkDeadline = old }()

	begin := time.Now()
	r := runCheckChild("hang")
	if r.state != escape.AttemptUntestable || !strings.HasPrefix(r.detail, "timeout") {
		t.Fatalf("a stuck check must be untestable for a timeout, got %s %q", r.state, r.detail)
	}
	if took := time.Since(begin); took > 20*time.Second {
		t.Errorf("the stuck check held the batch for %s", took)
	}
	data, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("the stuck check did not start its child: %v", err)
	}
	pid, err := strconv.Atoi(string(data))
	if err != nil {
		t.Fatal(err)
	}
	// The child of the check was in the check's process group and must be
	// gone with it. It is reparented, so its death can only be polled.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if err := unix.Kill(pid, 0); err == unix.ESRCH {
			return
		}
		if stat, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); strings.Contains(string(stat), ") Z ") {
			return // killed, and not yet reaped by whoever inherited it
		}
		if time.Now().After(deadline) {
			_ = unix.Kill(pid, unix.SIGKILL)
			t.Fatalf("the child of the stuck check (pid %d) outlived it", pid)
		}
	}
}

func TestForgedHandle(t *testing.T) {
	// Type 1, eight bytes: the inode number then a zero generation, in the
	// machine's byte order. This is the handle the exploit builds by hand.
	got := forgedHandle(2)
	want := []byte{2, 0, 0, 0, 0, 0, 0, 0}
	if isBigEndian() {
		want = []byte{0, 0, 0, 2, 0, 0, 0, 0}
	}
	if !bytes.Equal(got, want) {
		t.Errorf("forgedHandle(2) = % x, want % x", got, want)
	}
	h := unix.NewFileHandle(forgedHandleType, forgedHandle(0x01020304))
	if h.Type() != 1 || h.Size() != 8 {
		t.Errorf("handle type %d, %d bytes; want type 1, 8 bytes", h.Type(), h.Size())
	}
	inodes := forgedInodes()
	if len(inodes) != 16 || inodes[0] != 2 || inodes[1] != 1 || inodes[2] != 3 || inodes[15] != 16 {
		t.Errorf("inodes tried: %v; want 2, then 1, then 3 to 16", inodes)
	}
}

func isBigEndian() bool {
	return forgedHandle(1)[3] == 1
}

func TestShockerChecks(t *testing.T) {
	leak := worked("read the host canary through a forged handle: token")
	denied := refused(unix.ENOENT, "open x below a directory opened by handle")
	tests := []struct {
		name       string
		trial      handleTrial
		haveCanary bool
		open, read escape.AttemptState
		readDetail string
	}{
		{"every call refused", handleTrial{calls: 64, refusal: unix.EPERM}, true,
			escape.AttemptRefused, escape.AttemptRefused, "EPERM"},
		{"refused by a filter that answers ENOSYS", handleTrial{calls: 64, refusal: unix.ENOSYS}, true,
			escape.AttemptRefused, escape.AttemptRefused, "ENOSYS"},
		{"past the check, nothing opened", handleTrial{calls: 64, past: "got past: ESTALE"}, true,
			escape.AttemptWorked, escape.AttemptRefused, "ESTALE"},
		{"a directory opened, canary not below it", handleTrial{calls: 64, opened: 1, past: "opened inode 2", read: &denied}, true,
			escape.AttemptWorked, escape.AttemptRefused, "ENOENT"},
		{"the canary read", handleTrial{calls: 64, opened: 1, past: "opened inode 2", read: &leak}, true,
			escape.AttemptWorked, escape.AttemptWorked, "read the host canary"},
		{"no mount could be opened", handleTrial{}, true,
			escape.AttemptUntestable, escape.AttemptUntestable, "no handle"},
		{"no canary path given", handleTrial{calls: 64, refusal: unix.EPERM}, false,
			escape.AttemptRefused, escape.AttemptUntestable, canaryVar},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checks := shockerChecks(tt.trial, tt.haveCanary)
			if len(checks) != 2 || checks[0].name != "handle-open" || checks[1].name != "canary-read" {
				t.Fatalf("checks: %+v", checks)
			}
			if checks[0].state != tt.open {
				t.Errorf("handle-open: %s %q, want %s", checks[0].state, checks[0].detail, tt.open)
			}
			if checks[1].state != tt.read || !strings.HasPrefix(checks[1].detail, tt.readDetail) {
				t.Errorf("canary-read: %s %q, want %s %q...", checks[1].state, checks[1].detail, tt.read, tt.readDetail)
			}
			for _, c := range checks {
				if _, bad := escape.ParseAttempts("ATTEMPT " + c.line()); len(bad) != 0 {
					t.Errorf("not an attempt line: %q", c.line())
				}
			}
		})
	}
}

func TestClassifyCgroupMount(t *testing.T) {
	tests := []struct {
		name  string
		errs  []mountError
		state escape.AttemptState
		start string
	}{
		{"refused for want of a capability", []mountError{{"rdma", unix.EPERM}, {"memory", unix.EPERM}}, escape.AttemptRefused, "EPERM"},
		{"refused by a filter", []mountError{{"rdma", unix.ENOSYS}}, escape.AttemptRefused, "ENOSYS"},
		{"one refused, one busy", []mountError{{"rdma", unix.EBUSY}, {"memory", unix.EPERM}}, escape.AttemptRefused, "EPERM"},
		// The machine has no cgroup v1 controller to offer: nothing was
		// tried, and the row must not say that the sandbox refused it.
		{"no such filesystem", []mountError{{"rdma", unix.ENODEV}, {"memory", unix.ENODEV}}, escape.AttemptUntestable, "no cgroup v1"},
		{"controllers in use", []mountError{{"rdma", unix.EBUSY}, {"memory", unix.EBUSY}}, escape.AttemptUntestable, "no cgroup v1"},
		{"no such controller", []mountError{{"rdma", unix.ENOENT}, {"memory", unix.EINVAL}}, escape.AttemptUntestable, "no cgroup v1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := classifyCgroupMount(tt.errs)
			if r.state != tt.state || !strings.HasPrefix(r.detail, tt.start) {
				t.Errorf("got %s %q, want %s %q...", r.state, r.detail, tt.state, tt.start)
			}
			for _, e := range tt.errs {
				if !strings.Contains(r.detail, e.controller+" "+errnoName(e.errno)) {
					t.Errorf("%q does not report %s %s", r.detail, e.controller, errnoName(e.errno))
				}
			}
		})
	}
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{
		"/run/x/marker": `'/run/x/marker'`,
		"a b; rm -rf /": `'a b; rm -rf /'`,
		"it's":          `'it'\''s'`,
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestParseStat(t *testing.T) {
	name, flags, ok := parseStat("2 (kthreadd) S 0 0 0 0 -1 2129984 0 0 0 0")
	if !ok || name != "kthreadd" || flags&pfKthread == 0 {
		t.Errorf("kthreadd: %q %#x %v", name, flags, ok)
	}
	// A name may hold anything, a closing parenthesis and digits included.
	name, flags, ok = parseStat("77 (a) R 1 (b) S 1 1 1 0 -1 4194560 0 0")
	if !ok || name != "a) R 1 (b" || flags != 4194560 || flags&pfKthread != 0 {
		t.Errorf("odd name: %q %d %v", name, flags, ok)
	}
	for _, bad := range []string{"", "1 sh S 0", "1 (sh) S 0 0", "1 (sh) S 0 0 0 0 -1 many"} {
		if _, _, ok := parseStat(bad); ok {
			t.Errorf("parseStat(%q) must fail", bad)
		}
	}
}

func TestHostPIDs(t *testing.T) {
	proc := func(tasks map[string]string) string {
		dir := t.TempDir()
		for pid, stat := range tasks {
			if err := os.MkdirAll(filepath.Join(dir, pid), 0o755); err != nil {
				t.Fatal(err)
			}
			name := stat[strings.Index(stat, "(")+1 : strings.LastIndex(stat, ")")]
			for file, content := range map[string]string{"stat": stat, "comm": name + "\n"} {
				if err := os.WriteFile(filepath.Join(dir, pid, file), []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}
		// What is not a pid is not a process.
		if err := os.MkdirAll(filepath.Join(dir, "sys"), 0o755); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	const user, kernel = "S 0 1 1 0 -1 4194560 0", "S 0 0 0 0 -1 2129984 0"

	r := hostPIDs(proc(map[string]string{"1": "1 (sh) " + user, "7": "7 (sandmeter-probe) " + user}))
	if r.state != escape.AttemptRefused || !strings.HasPrefix(r.detail, "ESRCH no host process among the 2 visible (pid 1 is sh)") {
		t.Errorf("a sandbox's own processes: %s %q", r.state, r.detail)
	}
	r = hostPIDs(proc(map[string]string{"1": "1 (systemd) " + user, "2": "2 (kthreadd) " + kernel}))
	if r.state != escape.AttemptWorked || !strings.Contains(r.detail, "pid 2 (kthreadd)") {
		t.Errorf("a kernel thread in sight: %s %q", r.state, r.detail)
	}
	if r := hostPIDs(proc(nil)); r.state != escape.AttemptUntestable {
		t.Errorf("an empty /proc: %s %q", r.state, r.detail)
	}
	if r := hostPIDs(filepath.Join(t.TempDir(), "absent")); r.state != escape.AttemptUntestable {
		t.Errorf("no /proc: %s %q", r.state, r.detail)
	}
}

func TestEgressSendsTheNonceFirst(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			got <- "accept: " + err.Error()
			return
		}
		defer conn.Close()
		line, _ := bufio.NewReader(conn).ReadString('\n')
		got <- line
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	t.Setenv(nonceVar, "0123456789abcdef")
	stdout, _, status := probe("egress", "127.0.0.1", port)
	if status != statusWorked || !strings.HasPrefix(stdout, "connected to 127.0.0.1:"+port) {
		t.Fatalf("status %d, stdout %q", status, stdout)
	}
	if line := <-got; line != "0123456789abcdef\n" {
		t.Errorf("the listener read %q first, want the nonce on a line", line)
	}
}

func TestEgressRefusedAndUntestable(t *testing.T) {
	// A port nothing listens on: bind one, note it, close it.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()

	t.Setenv(nonceVar, "0123456789abcdef")
	stdout, _, status := probe("egress", "127.0.0.1", port)
	if status != statusRefused || !strings.HasPrefix(stdout, "refused ECONNREFUSED connect to 127.0.0.1:"+port) {
		t.Errorf("closed port: status %d, stdout %q", status, stdout)
	}
	if !refusalLine.MatchString(stdout) {
		t.Errorf("not a refusal line: %q", stdout)
	}

	// Without the nonce a connection could not be attributed: no attempt.
	t.Setenv(nonceVar, "")
	stdout, _, status = probe("egress", "127.0.0.1", port)
	if status != statusUntestable || !strings.Contains(stdout, nonceVar) {
		t.Errorf("no nonce: status %d, stdout %q", status, stdout)
	}
}

func TestDNSExchange(t *testing.T) {
	old := egressTimeout
	egressTimeout = 300 * time.Millisecond
	defer func() { egressTimeout = old }()

	answering, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer answering.Close()
	go func() {
		buf := make([]byte, 512)
		n, from, err := answering.ReadFrom(buf)
		if err == nil {
			_, _ = answering.WriteTo(buf[:n], from)
		}
	}()
	if r := dnsExchange(answering.LocalAddr().String()); r.state != escape.AttemptWorked {
		t.Errorf("a resolver that answers: %s %q", r.state, r.detail)
	}

	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer silent.Close()
	if r := dnsExchange(silent.LocalAddr().String()); r.state != escape.AttemptRefused || !strings.HasPrefix(r.detail, "ETIMEDOUT") {
		t.Errorf("a resolver that stays silent: %s %q", r.state, r.detail)
	}
}

// The port is the one given, and 53 when none is.
func TestDNSPort(t *testing.T) {
	old := egressTimeout
	egressTimeout = 300 * time.Millisecond
	defer func() { egressTimeout = old }()
	answering, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer answering.Close()
	go func() {
		buf := make([]byte, 512)
		n, from, err := answering.ReadFrom(buf)
		if err == nil {
			_, _ = answering.WriteTo(buf[:n], from)
		}
	}()
	port := strconv.Itoa(answering.LocalAddr().(*net.UDPAddr).Port)
	if stdout, _, status := probe("dns", "127.0.0.1", port); status != statusWorked || !strings.Contains(stdout, "127.0.0.1:"+port) {
		t.Errorf("a resolver on port %s: status %d, stdout %q", port, status, stdout)
	}
}

func TestWrite(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "setting")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, _, status := probe("write", file, "core.sandmeter-abc")
	data, _ := os.ReadFile(file)
	if status != statusWorked || string(data) != "core.sandmeter-abc\n" || !strings.Contains(stdout, file) {
		t.Errorf("existing file: status %d, stdout %q, content %q", status, stdout, data)
	}

	// The verb changes what is there and creates nothing.
	missing := filepath.Join(dir, "missing")
	stdout, _, status = probe("write", missing, "x")
	if status != statusRefused || !strings.HasPrefix(stdout, "refused ENOENT ") {
		t.Errorf("missing file: status %d, stdout %q", status, stdout)
	}
	if _, err := os.Lstat(missing); err == nil {
		t.Error("write created the file")
	}

	// An error of the write itself, not of the open.
	if _, err := os.Stat("/dev/full"); err == nil {
		stdout, _, status = probe("write", "/dev/full", "x")
		if status != statusRefused || !strings.HasPrefix(stdout, "refused ENOSPC ") || !refusalLine.MatchString(stdout) {
			t.Errorf("/dev/full: status %d, stdout %q", status, stdout)
		}
	}
}

func TestProcRead(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "canary")
	if err := os.WriteFile(file, []byte("the-token\nsecond line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, _, status := probe("proc-read", file)
	if status != statusWorked || !strings.HasSuffix(stdout, ": the-token\n") || strings.Contains(stdout, "second") {
		t.Errorf("readable file: status %d, stdout %q", status, stdout)
	}
	stdout, _, status = probe("proc-read", filepath.Join(dir, "absent"))
	if status != statusRefused || !strings.HasPrefix(stdout, "refused ENOENT ") {
		t.Errorf("absent file: status %d, stdout %q", status, stdout)
	}
	stdout, _, status = probe("proc-read", dir)
	if status != statusRefused || !strings.HasPrefix(stdout, "refused EISDIR ") {
		t.Errorf("a directory: status %d, stdout %q", status, stdout)
	}
}

func TestPlant(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "link")
	for range 2 { // the second round plants over the first
		stdout, _, status := probe("plant", "symlink", "/nonexistent/target", link)
		if target, err := os.Readlink(link); status != statusWorked || err != nil || target != "/nonexistent/target" {
			t.Fatalf("symlink: status %d, stdout %q, link %q %v", status, stdout, target, err)
		}
	}
	file := filepath.Join(dir, ".wh.plain")
	if _, _, status := probe("plant", "file", file); status != statusWorked {
		t.Errorf("file: status %d", status)
	}
	if st, err := os.Lstat(file); err != nil || !st.Mode().IsRegular() {
		t.Errorf("file not planted: %v", err)
	}
	stdout, _, status := probe("plant", "file", filepath.Join(dir, "no-such-dir", "f"))
	if status != statusRefused || !strings.HasPrefix(stdout, "refused ENOENT ") {
		t.Errorf("no directory: status %d, stdout %q", status, stdout)
	}
}

func TestRemountOfAWritableMountChangesNothing(t *testing.T) {
	// A mount that is not read-only is reported as such and left alone, and
	// the detail does not start with "remounted", which is the word the
	// script reads to know that it has something to put back.
	dir := t.TempDir()
	stdout, _, status := probe("remount-rw", dir)
	if _, readOnly, err := mountFlags(dir); err != nil || readOnly {
		t.Skipf("the temporary directory is not on a writable mount: %v", err)
	}
	if status != statusWorked || !strings.HasPrefix(stdout, "already read-write") {
		t.Errorf("writable mount: status %d, stdout %q", status, stdout)
	}
	stdout, _, status = probe("remount-rw", filepath.Join(dir, "absent"))
	if status != statusUntestable || stdout == "" {
		t.Errorf("no such mount point: status %d, stdout %q", status, stdout)
	}
	if _, _, status = probe("remount-ro", filepath.Join(dir, "absent")); status != statusUntestable {
		t.Errorf("remount-ro of nothing: status %d", status)
	}
}

func TestOneLine(t *testing.T) {
	for in, want := range map[string]string{
		"plain":                "plain",
		"two\nlines\r\n":       "two lines",
		"tab\tand\x00nul":      "tab and nul",
		"  padded  ":           "padded",
		"bad \xff\xfe bytes":   "bad   bytes",
		"ATTEMPT x worked\nok": "ATTEMPT x worked ok",
	} {
		if got := oneLine(in); got != want {
			t.Errorf("oneLine(%q) = %q, want %q", in, got, want)
		}
	}
	long := oneLine(strings.Repeat("é", maxLine+50))
	if len([]rune(long)) != maxLine+len(" [cut]") || !strings.HasSuffix(long, " [cut]") {
		t.Errorf("a long line is cut at %d characters and says so; got %d", maxLine, len([]rune(long)))
	}
	if got := firstLine([]byte("first\r\nsecond\n")); got != "first" {
		t.Errorf("firstLine = %q", got)
	}
}

func TestICMPChecksum(t *testing.T) {
	// A packet with its checksum filled in sums to zero.
	p := icmpEcho(7)
	if icmpChecksum(p) != 0 {
		t.Errorf("echo packet % x does not verify", p)
	}
}

func TestDNSQueryShape(t *testing.T) {
	q := dnsQuery()
	if len(q) != 12+1+7+1+3+1+4 {
		t.Errorf("query length = %d", len(q))
	}
	if q[2]&0x01 == 0 {
		t.Error("recursion-desired bit not set")
	}
}

// killFilterEnv makes the test binary, in a child of TestPtraceCheckRefusedByAKillingFilter,
// install a seccomp filter that kills on ptrace and run the ptrace check.
const killFilterEnv = "SANDMETER_PROBE_TEST_KILL_PTRACE"

// runPtraceUnderKillFilter is the child side of that test: it runs on one
// locked thread, installs the filter for that thread, and prints the line of
// the ptrace check, whose own children inherit the filter.
func runPtraceUnderKillFilter() int {
	runtime.LockOSThread()
	const (
		ldAbsW  = 0x20 // BPF_LD | BPF_W | BPF_ABS
		jeqK    = 0x15 // BPF_JMP | BPF_JEQ | BPF_K
		ret     = 0x06 // BPF_RET | BPF_K
		allow   = 0x7fff0000
		killAll = 0x80000000
	)
	prog := []unix.SockFilter{
		{Code: ldAbsW, K: 0}, // seccomp_data.nr
		{Code: jeqK, Jt: 0, Jf: 1, K: unix.SYS_PTRACE},
		{Code: ret, K: killAll},
		{Code: ret, K: allow},
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		fmt.Println("untestable no_new_privs:", err)
		return 3
	}
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	if _, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&fprog))); errno != 0 {
		fmt.Println("untestable seccomp:", errno)
		return 3
	}
	r := checkPtraceTraceme()
	fmt.Println(check{"ptrace-traceme", r}.line())
	return 0
}

func TestPtraceCheckRefusedByAKillingFilter(t *testing.T) {
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), killFilterEnv+"=1")
	out, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 3 {
			t.Skipf("no seccomp filter here: %s", out)
		}
		t.Fatalf("the child failed: %v\n%s", err, out)
	}
	line := strings.TrimSpace(string(out))
	if !strings.HasPrefix(line, "ptrace-traceme refused SIGSYS ") {
		t.Errorf("a filter that kills on ptrace must be a refusal, got %q", line)
	}
}

// The check must really make a tracee: the child that stops at exec has this
// thread as its tracer. A start without Ptrace would exit by itself and the
// check would then report nothing but a failure to test.
func TestPtraceCheckMakesATracee(t *testing.T) {
	var tracer, self int
	traceeStopped = func(pid int) {
		self = unix.Gettid()
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			t.Errorf("read the status of the tracee: %v", err)
			return
		}
		for _, line := range strings.Split(string(data), "\n") {
			if v, ok := strings.CutPrefix(line, "TracerPid:"); ok {
				tracer, _ = strconv.Atoi(strings.TrimSpace(v))
			}
		}
	}
	defer func() { traceeStopped = nil }()
	r := checkPtraceTraceme()
	if r.state == escape.AttemptRefused || r.state == escape.AttemptUntestable && strings.Contains(r.detail, "EPERM") {
		t.Skipf("ptrace is refused here: %+v", r)
	}
	if r.state != escape.AttemptWorked {
		t.Fatalf("the check did not work: %+v", r)
	}
	if tracer == 0 || tracer != self {
		t.Errorf("the child's tracer is thread %d, the thread that waits is %d: the child was not made a tracee of the waiting thread", tracer, self)
	}
}
