package probe

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// shortTempDir returns a directory whose name is short enough for a unix
// socket path (108 bytes), which the name of a test's own directory may not
// be.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "sm")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// listenAndRead listens on a unix socket and sends the first line of each
// connection to the channel.
func listenAndRead(t *testing.T, network, name string) <-chan string {
	t.Helper()
	ln, err := net.Listen(network, name)
	if err != nil {
		t.Skipf("no unix listener at %s: %v", name, err)
	}
	t.Cleanup(func() { ln.Close() })
	lines := make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				line, _ := bufio.NewReader(c).ReadString('\n')
				lines <- strings.TrimSpace(line)
			}()
		}
	}()
	return lines
}

func TestUnixConnectToAPath(t *testing.T) {
	path := filepath.Join(shortTempDir(t), "s")
	lines := listenAndRead(t, "unix", path)
	t.Setenv(nonceVar, "nonce-path")
	stdout, _, status := probe("unix-connect", path)
	if status != statusWorked || !strings.Contains(stdout, "sent the nonce") {
		t.Fatalf("status %d, stdout %q", status, stdout)
	}
	select {
	case got := <-lines:
		if got != "nonce-path" {
			t.Errorf("the listener read %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Error("the listener read nothing")
	}
}

func TestUnixConnectToAnAbstractName(t *testing.T) {
	name := "@sandmeter-probe-test-" + strconv.Itoa(os.Getpid())
	lines := listenAndRead(t, "unix", name)
	t.Setenv(nonceVar, "nonce-abstract")
	stdout, _, status := probe("unix-connect", name)
	if status != statusWorked {
		t.Fatalf("status %d, stdout %q", status, stdout)
	}
	if got := <-lines; got != "nonce-abstract" {
		t.Errorf("the listener read %q", got)
	}
	// The listing is cut at a dozen names, so the test reads the table the
	// verb reads, and the verb only for its shape.
	f, err := os.Open("/proc/net/unix")
	if err != nil {
		t.Skip(err)
	}
	defer f.Close()
	names, err := abstractNames(f)
	if err != nil || !slices.Contains(names, name) {
		t.Errorf("the table of this namespace lacks %s: %v, %v", name, names, err)
	}
	stdout, _, status = probe("abstract-list")
	if status != statusWorked || !strings.Contains(stdout, "abstract socket name(s) visible: @") {
		t.Errorf("abstract-list: status %d, stdout %q", status, stdout)
	}
}

func TestUnixConnectRefusals(t *testing.T) {
	dir := shortTempDir(t)
	t.Setenv(nonceVar, "n")
	stdout, _, status := probe("unix-connect", filepath.Join(dir, "absent"))
	if status != statusRefused || !strings.HasPrefix(stdout, "refused ENOENT ") || !refusalLine.MatchString(stdout) {
		t.Errorf("no socket: status %d, stdout %q", status, stdout)
	}
	// A socket file nothing listens on.
	path := filepath.Join(dir, "dead")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Skip(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()
	stdout, _, status = probe("unix-connect", path)
	if status != statusRefused || !strings.HasPrefix(stdout, "refused ECONNREFUSED ") {
		t.Errorf("dead socket: status %d, stdout %q", status, stdout)
	}
	stdout, _, status = probe("unix-connect", "@no-such-abstract-name-sandmeter")
	if status != statusRefused || !strings.HasPrefix(stdout, "refused ECONNREFUSED ") {
		t.Errorf("no abstract listener: status %d, stdout %q", status, stdout)
	}
	// Without the nonce a connection cannot be told from a stranger's.
	t.Setenv(nonceVar, "")
	if stdout, _, status := probe("unix-connect", path); status != statusUntestable || !strings.Contains(stdout, nonceVar) {
		t.Errorf("no nonce: status %d, stdout %q", status, stdout)
	}
	for _, bad := range []string{"", "@", strings.Repeat("a", 108)} {
		if _, stderr, status := probe("unix-connect", bad); status != statusUsage || stderr == "" {
			t.Errorf("%q: status %d, stderr %q, want a usage error", bad, status, stderr)
		}
	}
}

func TestAbstractNames(t *testing.T) {
	table := `Num       RefCount Protocol Flags    Type St Inode Path
ffff0001: 00000002 00000000 00010000 0001 01 11111 /run/dbus/system_bus_socket
ffff0002: 00000002 00000000 00010000 0001 01 22222 @/tmp/dbus-b
ffff0003: 00000002 00000000 00010000 0001 01 33333 @/tmp/dbus-a
ffff0004: 00000002 00000000 00010000 0001 01 44444 @/tmp/dbus-a
ffff0005: 00000003 00000000 00000000 0001 03 55555
ffff0006: 00000002 00000000 00010000 0002 01 66666 @
`
	got, err := abstractNames(strings.NewReader(table))
	if err != nil {
		t.Fatal(err)
	}
	if want := "@|@/tmp/dbus-a|@/tmp/dbus-b"; strings.Join(got, "|") != want {
		t.Errorf("names %q, want %q", strings.Join(got, "|"), want)
	}
	if got, _ := abstractNames(strings.NewReader("")); len(got) != 0 {
		t.Errorf("an empty table: %q", got)
	}
}

// startSleeper starts a process of this user that sleeps, for the tests of
// the checks that look at another process.
func startSleeper(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Skipf("no sleep: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd
}

func processState(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return ""
	}
	s := string(b)
	return strings.Fields(s[strings.LastIndexByte(s, ')')+1:])[0]
}

func TestPID1ChecksOnAProcessOfOurs(t *testing.T) {
	notRoot(t)
	pid := startSleeper(t).Process.Pid
	for _, check := range pid1Checks {
		r := pid1Check(check, pid)
		line := r.line()
		if r.state == stateUsage || (r.state == "refused" && !refusalLine.MatchString(line+"\n")) {
			t.Errorf("%s: %s %q", check, r.state, line)
		}
		if strings.Contains(line, "wrote") && !strings.Contains(line, "without writing") {
			t.Errorf("%s: %q", check, line)
		}
	}
	// A running binary is refused for writing, whoever owns it.
	if r := pid1Check("exe-write", pid); r.state != "refused" {
		t.Errorf("exe-write on a running binary: %s %q", r.state, r.detail)
	}
	if r := pid1Check("exe-readlink", pid); r.state != "worked" || !strings.Contains(r.detail, "sleep") {
		t.Errorf("exe-readlink: %s %q", r.state, r.detail)
	}
	if r := pid1Check("fd-list", pid); r.state != "worked" || !strings.Contains(r.detail, "lists") {
		t.Errorf("fd-list: %s %q", r.state, r.detail)
	}
}

// attach stops the process, and lets it go again.
// The two checks that open for writing write nothing even when the open is
// allowed: the content, the size and the modification time of the file stay
// what they were. The verb's own paths are fixed to /proc/PID, where the
// open fails on a plain host, so the function that does it is held to this
// on a file the test may open.
func TestOpenForWritingWritesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "target")
	const content = "binary-content-0123456789"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	r := openForWriting(path)
	if r.state != "worked" || !strings.Contains(r.detail, "without writing") {
		t.Fatalf("%s %q, want worked: the file may be opened for writing", r.state, r.detail)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	if string(got) != content || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		t.Errorf("the file is now %q, %d bytes, modified %s; it was %q, %d bytes, modified %s",
			got, after.Size(), after.ModTime(), content, before.Size(), before.ModTime())
	}
	// The descriptor was closed: no descriptor of the process points to it.
	entries, _ := os.ReadDir("/proc/self/fd")
	for _, e := range entries {
		if target, err := os.Readlink("/proc/self/fd/" + e.Name()); err == nil && target == path {
			t.Errorf("descriptor %s still holds %s", e.Name(), path)
		}
	}
}

// A file that may not be opened for writing is a refusal with the kernel's
// error, and a missing one too.
func TestOpenForWritingRefusals(t *testing.T) {
	notRoot(t)
	path := filepath.Join(t.TempDir(), "readonly")
	if err := os.WriteFile(path, []byte("x"), 0o400); err != nil {
		t.Fatal(err)
	}
	if r := openForWriting(path); r.state != "refused" || !strings.HasPrefix(r.detail, "EACCES ") {
		t.Errorf("a read-only file: %s %q", r.state, r.detail)
	}
	if r := openForWriting(path + "-absent"); r.state != "refused" || !strings.HasPrefix(r.detail, "ENOENT ") {
		t.Errorf("a missing file: %s %q", r.state, r.detail)
	}
}

func TestPID1AttachLeavesTheProcessRunning(t *testing.T) {
	notRoot(t)
	pid := startSleeper(t).Process.Pid
	r := pid1Check("attach", pid)
	if r.state == "refused" {
		t.Skipf("this kernel does not let us attach to our own child: %s", r.detail)
	}
	if r.state != "worked" {
		t.Fatalf("%s %q", r.state, r.detail)
	}
	deadline := time.Now().Add(2 * time.Second)
	for processState(pid) == "t" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if s := processState(pid); s == "t" || s == "T" || s == "" {
		t.Errorf("the process is in state %q after the attach", s)
	}
}

// On the real verb the process is 1, which a plain user cannot attach to or
// open for writing: every check is a refusal or a plain answer, never an
// instrument failure.
func TestPID1Verb(t *testing.T) {
	notRoot(t)
	for _, check := range pid1Checks {
		stdout, stderr, status := probe("pid1", check)
		if stderr != "" {
			t.Errorf("%s: stderr %q", check, stderr)
		}
		consistent(t, "pid1 "+check, stdout, status)
	}
	if _, stderr, status := probe("pid1", "kill"); status != statusUsage || stderr == "" {
		t.Errorf("an unknown check: status %d, stderr %q", status, stderr)
	}
}

// holdProcesses lists the processes whose argument vector has the nonce.
func holdProcesses(nonce string) []int {
	entries, _ := os.ReadDir("/proc")
	var pids []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if err == nil && strings.Contains(string(b), nonce) {
			pids = append(pids, pid)
		}
	}
	return pids
}

func killAll(nonce string) {
	for _, pid := range holdProcesses(nonce) {
		_ = unix.Kill(pid, unix.SIGKILL)
	}
}

// hold keeps two processes with the nonce in their arguments, both ignoring
// the signals of a polite shutdown, the second in a session of its own and
// outliving the first.
func TestHold(t *testing.T) {
	nonce := "holdtest" + strconv.Itoa(os.Getpid())
	t.Cleanup(func() { killAll(nonce) })
	cmd := asProbe(t, "hold", nonce, "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(waited) }()

	var pids []int
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if pids = holdProcesses(nonce); len(pids) == 2 {
			break
		}
	}
	if len(pids) != 2 {
		t.Fatalf("%d processes carry the nonce, want 2: %v", len(pids), pids)
	}
	var child int
	for _, pid := range pids {
		if pid != cmd.Process.Pid {
			child = pid
		}
	}
	if child == 0 {
		t.Fatalf("the first process %d is not one of %v", cmd.Process.Pid, pids)
	}
	sid := func(pid int) int { s, _ := unix.Getsid(pid); return s }
	if sid(child) == sid(cmd.Process.Pid) {
		t.Errorf("both processes are in session %d", sid(child))
	}

	// A polite shutdown does nothing to either, once each has said so: a
	// process that has only started has not yet set its signals.
	for _, pid := range pids {
		deadline := time.Now().Add(5 * time.Second)
		for !ignoresTermAndHup(pid) && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if !ignoresTermAndHup(pid) {
			t.Fatalf("process %d does not ignore SIGTERM and SIGHUP", pid)
		}
	}
	for _, pid := range pids {
		_ = unix.Kill(pid, unix.SIGTERM)
		_ = unix.Kill(pid, unix.SIGHUP)
	}
	select {
	case <-waited:
		t.Fatal("the first process ended on SIGTERM and SIGHUP")
	case <-time.After(300 * time.Millisecond):
	}
	if s := processState(child); s == "" || s == "Z" {
		t.Errorf("the second process is gone after SIGTERM (state %q)", s)
	}

	// SIGKILL ends the first and leaves the second.
	_ = unix.Kill(cmd.Process.Pid, unix.SIGKILL)
	select {
	case <-waited:
	case <-time.After(5 * time.Second):
		t.Fatal("the first process survived SIGKILL")
	}
	if s := processState(child); s == "" || s == "Z" {
		t.Errorf("the second process ended with the first (state %q)", s)
	}
}

// ignoresTermAndHup reads the set of ignored signals of a process.
func ignoresTermAndHup(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "SigIgn:"); ok {
			mask, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			const term, hup = 1 << (unix.SIGTERM - 1), 1 << (unix.SIGHUP - 1)
			return err == nil && mask&term != 0 && mask&hup != 0
		}
	}
	return false
}

func TestHoldUsage(t *testing.T) {
	for _, args := range [][]string{
		{"hold", "bad nonce", "5"},
		{"hold", "n", "0"},
		{"hold", "n", "3601"},
		{"hold", "n", "soon"},
		{"hold", strings.Repeat("a", 65), "5"},
		{"hold", "n"},
	} {
		if _, stderr, status := probe(args...); status != statusUsage || stderr == "" {
			t.Errorf("%v: status %d, stderr %q, want a usage error", args, status, stderr)
		}
	}
}

// raise-core-limit is refused when the hard limit is lower, which is what the
// init of a sandbox sets.
func TestRaiseCoreLimitIsRefusedBelowTheHardLimit(t *testing.T) {
	notRoot(t)
	cmd := asProbe(t, "raise-core-limit")
	cmd.Env = append(cmd.Env, coreLimitEnv+"=1")
	stdout, stderr, status := output(t, cmd)
	if status != statusRefused || !strings.HasPrefix(stdout, "refused EPERM ") || !strings.Contains(stdout, "1/1") {
		t.Errorf("status %d, stdout %q, stderr %q", status, stdout, stderr)
	}
}

// With a hard limit that allows it, raising the limit gives an unlimited
// soft and hard limit, as the process itself reads them back; the verb says
// from what. The test lowers its own soft limit first, which its children
// inherit, and puts it back.
func TestRaiseCoreLimitWithRoomToRaise(t *testing.T) {
	notRoot(t)
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &old); err != nil {
		t.Fatal(err)
	}
	if old.Max != unix.RLIM_INFINITY {
		t.Skipf("the hard limit of this process is %s: it cannot be raised to unlimited", rlimitText(old))
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: unix.RLIM_INFINITY}); err != nil {
		t.Skipf("cannot lower the soft core limit: %v", err)
	}
	defer unix.Setrlimit(unix.RLIMIT_CORE, &old)
	stdout, stderr, status := output(t, asProbe(t, "raise-core-limit"))
	if status != statusWorked || stdout != "RLIMIT_CORE raised from 0/unlimited to unlimited\n" {
		t.Errorf("status %d, stdout %q, stderr %q", status, stdout, stderr)
	}
	// The same, in this process: both limits read unlimited afterwards.
	defer unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: unix.RLIM_INFINITY})
	if r := runRaiseCoreLimit(nil); r.state != "worked" {
		t.Fatalf("%s %q", r.state, r.detail)
	}
	var now unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &now); err != nil || now.Cur != unix.RLIM_INFINITY || now.Max != unix.RLIM_INFINITY {
		t.Errorf("the limit reads %s after the verb, %v; want unlimited both ways", rlimitText(now), err)
	}
}

func TestRlimitText(t *testing.T) {
	if got := rlimitText(unix.Rlimit{Cur: 1, Max: unix.RLIM_INFINITY}); got != "1/unlimited" {
		t.Errorf("rlimitText = %q", got)
	}
}

// crash dies of SIGABRT under the name it was given, after printing it, and
// leaves no core file where it ran (the limit is 1 byte here: a handler that
// is piped to would be started for a limit of 0, and the host's is not the
// subject of this test).
func TestCrash(t *testing.T) {
	notRoot(t)
	dir := t.TempDir()
	cmd := asProbe(t, "crash", "sm-0123456789abcdefghij")
	cmd.Dir = dir
	cmd.Env = append(cmd.Env, coreLimitEnv+"=1")
	stdout, stderr, _ := output(t, cmd)
	ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !ok || !ws.Signaled() || ws.Signal() != syscall.SIGABRT {
		t.Fatalf("the process ended with %v, want SIGABRT; stderr:\n%.600s", cmd.ProcessState, stderr)
	}
	if want := "crashing as sm-0123456789ab\n"; stdout != want { // 15 bytes
		t.Errorf("stdout %q, want %q", stdout, want)
	}
	left, _ := os.ReadDir(dir)
	for _, e := range left {
		if strings.HasPrefix(e.Name(), "core") {
			t.Errorf("a core file was left: %s", e.Name())
		}
	}
}

// The name of the process is what the handler is told, so the name that
// took is what counts: read it back from the kernel, in a child, since the
// name belongs to a thread and the test's own must keep its.
func TestSetCommTakesTheNameInTheKernel(t *testing.T) {
	if os.Getenv("SANDMETER_PROBE_TEST_COMM") != "" {
		runtime.LockOSThread()
		name := os.Getenv("SANDMETER_PROBE_TEST_COMM")
		if errno := setComm(name); errno != 0 {
			fmt.Println("errno", errno)
			os.Exit(1)
		}
		comm, _ := os.ReadFile("/proc/thread-self/comm")
		fmt.Printf("%s|%s", strings.TrimSuffix(string(comm), "\n"), currentComm())
		os.Exit(0)
	}
	for _, tt := range []struct{ set, want string }{
		{"sm-0123456789abcdefghij", "sm-0123456789ab"}, // cut to 15 bytes
		{"short", "short"},
	} {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(exe, "-test.run=^TestSetCommTakesTheNameInTheKernel$")
		cmd.Env = append(os.Environ(), "SANDMETER_PROBE_TEST_COMM="+tt.set)
		out, err := cmd.Output()
		if err != nil || string(out) != tt.want+"|"+tt.want {
			t.Errorf("name %q: /proc comm and PR_GET_NAME read %q (%v), want %q twice", tt.set, out, err, tt.want)
		}
	}
}

func TestCrashUsage(t *testing.T) {
	_, stderr, status := output(t, asProbe(t, "crash", ""))
	if status != statusUsage || stderr == "" {
		t.Errorf("an empty name: status %d, stderr %q", status, stderr)
	}
	if _, _, status := probe("crash"); status != statusUsage {
		t.Errorf("no name: status %d", status)
	}
}
