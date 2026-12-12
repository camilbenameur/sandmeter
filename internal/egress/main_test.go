package egress

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/exit"
	"github.com/camilbenameur/sandmeter/internal/hidden/entry"
	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/internal/testhost"
	"github.com/camilbenameur/sandmeter/policy"
)

// allowAll is the smallest filter program: one instruction that allows
// every system call. Installed, it puts a process in filter mode like any
// other, which is what the tests look for.
var allowAll = []unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW}}

// child is the test binary started again as the proxy process.
type child struct {
	t       *testing.T
	cmd     *exec.Cmd
	control *os.File // the parent's end of the control channel
	flowR   *os.File // the parent's end of the account stream
	stderr  *bytes.Buffer
	exited  chan struct{}
	err     error // of Wait, once exited is closed

	flows   sandbox.Flows
	flowErr error
	read    chan struct{} // closed when the account has been read to its end
}

// serviceID is the id the proxy process runs under on a default
// installation: just above the ids of the sandboxes, an id that no sandbox
// maps and no account of the host has. It comes from layout.ServiceIDs, the
// one place that adds the offset and checks that the result fits.
var serviceID = defaultEgressID()

func defaultEgressID() uint32 {
	_, egress, err := layout.ServiceIDs(layout.DefaultIDBase)
	if err != nil {
		panic(err) // the default base is a constant that always fits
	}
	return egress
}

// underServiceID starts the process with the service id as its user and
// group and no other group. Only root can.
func underServiceID(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: serviceID, Gid: serviceID}}
}

// startChild starts the proxy process with listener as its descriptor 4.
// What goes on its control channel is the caller's business.
func startChild(t *testing.T, listener *os.File, change ...func(*exec.Cmd)) *child {
	t.Helper()
	controlR, controlW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	flowR, flowW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	c := &child{t: t, control: controlW, flowR: flowR, stderr: &bytes.Buffer{}, exited: make(chan struct{}), read: make(chan struct{})}
	// The running binary, by the link the kernel keeps to it: the way the
	// root side starts its own entry points. It needs no path that the id
	// of the new process could walk.
	c.cmd = exec.Command("/proc/self/exe", entry.Egress)
	// The environment of an entry point, written out: the handshake
	// refuses any other.
	c.cmd.Env = entry.Environ(nil)
	c.cmd.Stderr = c.stderr
	c.cmd.ExtraFiles = []*os.File{controlR, listener, flowW} // descriptors 3, 4 and 5
	if os.Geteuid() == 0 {
		// The process refuses to run as root. Where the tests are root, it
		// is started the way its supervisor starts it.
		underServiceID(c.cmd)
	}
	for _, f := range change {
		f(c.cmd)
	}
	if err := c.cmd.Start(); err != nil {
		if os.Geteuid() == 0 && os.Getenv(testhost.EnvRequire) == "" {
			// Root of a user namespace that does not map the service id,
			// as in a rootless container.
			t.Skipf("this root cannot start a process under the id %d: %v", serviceID, err)
		}
		t.Fatalf("start the proxy process: %v", err)
	}
	controlR.Close()
	flowW.Close()
	go func() {
		c.flows, c.flowErr = ReadFlows(flowR)
		flowR.Close()
		close(c.read)
	}()
	go func() {
		c.err = c.cmd.Wait()
		close(c.exited)
	}()
	t.Cleanup(func() {
		c.control.Close()
		select {
		case <-c.exited:
		case <-time.After(wait):
			c.cmd.Process.Kill()
			<-c.exited
			t.Errorf("the proxy process was still running %v after its control channel closed; it was killed", wait)
		}
	})
	return c
}

// configure completes the handshake and sends a configuration, in one
// write: a process that refuses to run right after the handshake may be
// gone before a second one.
func (c *child) configure(cfg Config) {
	c.t.Helper()
	var b bytes.Buffer
	if err := entry.Offer(&b, entry.Egress); err != nil {
		c.t.Fatal(err)
	}
	if err := WriteConfig(&b, cfg); err != nil {
		c.t.Fatal(err)
	}
	if _, err := c.control.Write(b.Bytes()); err != nil {
		c.t.Fatal(err)
	}
}

// status waits for the process to end and returns its exit status.
func (c *child) status() int {
	c.t.Helper()
	select {
	case <-c.exited:
	case <-time.After(wait):
		c.cmd.Process.Kill()
		<-c.exited
		c.t.Fatalf("the proxy process did not end within %v and was killed; standard error: %s", wait, c.stderr)
	}
	var ee *exec.ExitError
	switch {
	case c.err == nil:
		return 0
	case errors.As(c.err, &ee):
		return ee.ExitCode()
	}
	c.t.Fatalf("waiting for the proxy process: %v", c.err)
	return -1
}

// refused checks that the process ended with a refusal that says why, and
// that it served nothing: its account is empty and was never closed.
func (c *child) refused(why string) {
	c.t.Helper()
	if code := c.status(); code != exit.Failure {
		c.t.Errorf("exit status %d, want %d; standard error: %s", code, exit.Failure, c.stderr)
	}
	if !strings.Contains(c.stderr.String(), why) {
		c.t.Errorf("standard error does not say %q:\n%s", why, c.stderr)
	}
	<-c.read
	if len(c.flows.Records) != 0 || c.flows.Complete {
		c.t.Errorf("a process that refused to run left an account: %+v", c.flows)
	}
}

// socketFile returns a descriptor of its own for a listener or connection.
func socketFile(t *testing.T, s interface{ File() (*os.File, error) }) *os.File {
	t.Helper()
	f, err := s.File()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// lockProxyPort serializes the tests that need the fixed port of the proxy
// process, across the test binaries that run at once on this machine (the
// packages of one "go test ./..." and the sessions that share a host). The
// lock is advisory, on a file of the temporary directory, and the kernel
// drops it when the binary dies.
func lockProxyPort(t *testing.T) {
	t.Helper()
	path := filepath.Join(os.TempDir(), "sandmeter-egress-port-"+strconv.Itoa(os.Getuid())+".lock")
	// O_NOFOLLOW: the name is predictable, in a directory everybody writes to.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		t.Fatalf("open the lock of the proxy port: %v", err)
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		f.Close()
		t.Fatalf("lock %s: %v", path, err)
	}
	t.Cleanup(func() { f.Close() })
}

// proxyListener listens where the proxy process insists its listener is.
// That is a fixed port of this machine's loopback: a test that needs it
// waits for the other test binaries that use it, and is skipped when
// something that is not a test holds it, unless the environment says the
// test must run.
func proxyListener(t *testing.T) *net.TCPListener {
	t.Helper()
	lockProxyPort(t)
	ln, err := net.Listen("tcp4", ListenAddr)
	if errors.Is(err, syscall.EADDRINUSE) {
		if os.Getenv(testhost.EnvRequire) != "" {
			t.Fatalf("%s is in use on this machine, and the proxy process accepts no other listener: %v", ListenAddr, err)
		}
		t.Skipf("%s is in use on this machine, and the proxy process accepts no other listener: %v", ListenAddr, err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln.(*net.TCPListener)
}

func anyListener(t *testing.T) *os.File {
	t.Helper()
	return socketFile(t, listen(t).(*net.TCPListener))
}

func goodConfig(t *testing.T) Config {
	t.Helper()
	return Config{Allow: dests(t, "ok.example:443"), Filter: EncodeFilter(allowAll)}
}

func TestTheProcessRequiresTheHandshake(t *testing.T) {
	t.Run("no greeting", func(t *testing.T) {
		c := startChild(t, anyListener(t))
		c.control.Close()
		c.refused("is an internal entry point")
	})
	t.Run("the greeting of another entry point", func(t *testing.T) {
		c := startChild(t, anyListener(t))
		if err := entry.Offer(c.control, entry.Fetch); err != nil {
			t.Fatal(err)
		}
		c.refused("is an internal entry point")
	})
	t.Run("a file as control channel", func(t *testing.T) {
		f, err := os.Create(filepath.Join(t.TempDir(), "control"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := entry.Offer(f, entry.Egress); err != nil {
			t.Fatal(err)
		}
		f.Seek(0, 0)
		c := startChild(t, anyListener(t), func(cmd *exec.Cmd) { cmd.ExtraFiles[0] = f })
		c.refused("is an internal entry point")
	})
	t.Run("a foreign environment", func(t *testing.T) {
		c := startChild(t, anyListener(t), func(cmd *exec.Cmd) { cmd.Env = append(cmd.Env, "HTTPS_PROXY=http://127.0.0.1:9") })
		entry.Offer(c.control, entry.Egress)
		c.refused("HTTPS_PROXY")
	})
}

func TestTheProcessRefusesABadConfiguration(t *testing.T) {
	for name, tc := range map[string]struct {
		message string
		why     string
	}{
		"nothing":                              {"", "closed before the configuration"},
		"not JSON":                             {"hello\n", "the configuration is not valid"},
		"an unknown field":                     {`{"allow":[],"filter":"BgAAAAAA/38=","unsafe":true}` + "\n", "the configuration is not valid"},
		"something after it":                   {`{"allow":[],"filter":"BgAAAAAA/38="}` + "\nmore", "followed by something else"},
		"no filter":                            {`{"allow":["ok.example:443"]}` + "\n", "does not serve without"},
		"an empty filter":                      {`{"allow":["ok.example:443"],"filter":""}` + "\n", "does not serve without"},
		"half an instruction":                  {`{"allow":[],"filter":"BgAAAA=="}` + "\n", "instructions of 8 bytes"},
		"a wildcard that is not a destination": {`{"allow":["*"],"filter":"BgAAAAAA/38="}` + "\n", "the configuration is not valid"},
		"limits out of range":                  {`{"allow":[],"limits":{"max_conns":100000},"filter":"BgAAAAAA/38="}` + "\n", "the limits are not valid"},
		"too long":                             {strings.Repeat("a", MaxConfigBytes+1), "longer than"},
	} {
		t.Run(name, func(t *testing.T) {
			c := startChild(t, anyListener(t))
			entry.Offer(c.control, entry.Egress)
			c.control.WriteString(tc.message)
			c.control.Close()
			c.refused(tc.why)
		})
	}
}

func TestTheProcessRefusesABadListener(t *testing.T) {
	cases := map[string]func(t *testing.T) *os.File{
		"a listener on another port": anyListener,
		"a socket that does not listen": func(t *testing.T) *os.File {
			conn, err := net.Dial("tcp4", listen(t).Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { conn.Close() })
			return socketFile(t, conn.(*net.TCPConn))
		},
		"a datagram socket": func(t *testing.T) *os.File {
			conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { conn.Close() })
			return socketFile(t, conn.(*net.UDPConn))
		},
		"a Unix socket": func(t *testing.T) *os.File {
			ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "s"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { ln.Close() })
			return socketFile(t, ln.(*net.UnixListener))
		},
		"a pipe": func(t *testing.T) *os.File {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { r.Close(); w.Close() })
			return r
		},
	}
	if ln, err := net.Listen("tcp6", "[::1]:3128"); err == nil {
		// The right port on the wrong loopback, where this machine has one.
		t.Cleanup(func() { ln.Close() })
		cases["an IPv6 listener on the same port"] = func(t *testing.T) *os.File { return socketFile(t, ln.(*net.TCPListener)) }
	}
	for name, open := range cases {
		t.Run(name, func(t *testing.T) {
			f := open(t)
			// In this process first: the check is a function of the
			// descriptor.
			if err := checkListener(int(f.Fd())); err == nil {
				t.Errorf("checkListener accepted it")
			}
			c := startChild(t, f)
			c.configure(goodConfig(t))
			c.refused("is not the listener of the proxy")
		})
	}
}

func TestCheckListenerAcceptsTheListenerOfTheProxy(t *testing.T) {
	f := socketFile(t, proxyListener(t))
	if err := checkListener(int(f.Fd())); err != nil {
		t.Errorf("checkListener refused a listener on %s: %v", ListenAddr, err)
	}
}

// taskStatus returns the status file of every task of a process.
func taskStatus(t *testing.T, pid int) map[string]string {
	t.Helper()
	tasks, err := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/status", pid))
	if err != nil || len(tasks) == 0 {
		t.Fatalf("no task of process %d could be listed: %v", pid, err)
	}
	out := map[string]string{}
	for _, path := range tasks {
		b, err := os.ReadFile(path)
		if err != nil {
			continue // a thread that ended meanwhile
		}
		out[path] = string(b)
	}
	if len(out) == 0 {
		t.Fatalf("no status file of process %d could be read", pid)
	}
	return out
}

// TestTheProcessServesUnderItsFilter is the whole life of a proxy process,
// started as the user who runs the tests, or under the service id where
// that user is root: handshake, configuration, confinement, a request, the
// order to stop, the account.
func TestTheProcessServesUnderItsFilter(t *testing.T) {
	lifeOfAProxyProcess(t, proxyListener(t), nil)
}

// lifeOfAProxyProcess starts the proxy process on ln, has it refuse one
// request, checks the posture the kernel reports for it while it runs,
// tells it to stop and checks how it ends and what account it leaves.
// running, when given, looks at the process while it serves.
func lifeOfAProxyProcess(t *testing.T, ln *net.TCPListener, running func(pid int), change ...func(*exec.Cmd)) {
	t.Helper()
	passed := socketFile(t, ln)
	c := startChild(t, passed, change...)
	// The process has its own descriptor now. With those of the test
	// closed, a connection is answered by the process or by nobody.
	passed.Close()
	ln.Close()
	c.configure(goodConfig(t))
	pid := c.cmd.Process.Pid

	h := &harness{t: t, addr: ListenAddr}
	resp, body := h.do("CONNECT refused.example:443 HTTP/1.1\r\n\r\n")
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get(headerDenied) != "not-allowed" {
		t.Fatalf("the process answered %d, %v, %q; want 403 not-allowed. Standard error: %s", resp.StatusCode, resp.Header, body, c.stderr)
	}

	// The posture, as the kernel reports it for every thread: the filter
	// and no_new_privs are on all of them, not only on the one that asked.
	for path, status := range taskStatus(t, pid) {
		if v, _ := statusField(status, "Seccomp"); v != "2" {
			t.Errorf("%s: Seccomp is %q, want 2 (filter mode)", path, v)
		}
		if v, _ := statusField(status, "NoNewPrivs"); v != "1" {
			t.Errorf("%s: NoNewPrivs is %q, want 1", path, v)
		}
		if v, ok := statusField(status, "Seccomp_filters"); ok && v != "1" {
			t.Errorf("%s: Seccomp_filters is %q, want the one filter of the configuration", path, v)
		}
		for _, set := range []string{"CapEff", "CapPrm"} {
			if v, _ := statusField(status, set); strings.Trim(v, "0") != "" || v == "" {
				t.Errorf("%s: %s is %q, want no capability", path, set, v)
			}
		}
	}
	// The entries of a process that is not dumpable do not belong to its
	// user any more, but to root: which shows nothing when the user who
	// looks is root.
	if os.Geteuid() != 0 {
		if fi, err := os.Stat(fmt.Sprintf("/proc/%d/fd", pid)); err != nil {
			t.Errorf("stat /proc/<pid>/fd: %v", err)
		} else if uid := fi.Sys().(*syscall.Stat_t).Uid; uid == uint32(os.Getuid()) {
			t.Errorf("/proc/<pid>/fd of the process is owned by uid %d, the user who started it: the process is still dumpable", uid)
		}
	}
	limits, err := os.ReadFile(fmt.Sprintf("/proc/%d/limits", pid))
	if err != nil {
		t.Errorf("the limits of the process cannot be read: %v", err)
	}
	seen := 0
	for _, line := range strings.Split(string(limits), "\n") {
		// "Max open files            1024                 1024                 files"
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		soft, hard := fields[len(fields)-3], fields[len(fields)-2]
		switch {
		case strings.HasPrefix(line, "Max core file size"):
			seen++
			if soft != hard || soft != "1" && soft != "0" {
				t.Errorf("the core limit of the process is %s (hard %s), want 1, or 0 where the limit it inherited was 0", soft, hard)
			}
		case strings.HasPrefix(line, "Max open files"):
			seen++
			if n, err := strconv.Atoi(soft); err != nil || soft != hard || n > nofileLimit {
				t.Errorf("the descriptor limit of the process is %s (hard %s), want at most %d", soft, hard, nofileLimit)
			}
		}
	}
	if err == nil && seen != 2 {
		t.Errorf("the limits of the process do not show its core and descriptor limits:\n%s", limits)
	}
	if running != nil {
		running(pid)
	}

	// A connection left open does not keep the process alive.
	idle := h.client()
	defer idle.Close()

	start := time.Now()
	c.control.Close()
	if code := c.status(); code != exit.OK {
		t.Errorf("exit status %d after the order to stop, want 0; standard error: %s", code, c.stderr)
	}
	if took := time.Since(start); took > time.Second+exitDelay {
		t.Errorf("the process took %v to end after its control channel closed, want less than a second (plus %v that the build of this test adds to an exit)", took, exitDelay)
	}
	<-c.read
	if c.flowErr != nil || !c.flows.Recorded || !c.flows.Complete {
		t.Errorf("the account: %+v, error %v; want it complete", c.flows, c.flowErr)
	}
	want := []sandbox.Flow{{Name: "refused.example", Port: 443, Verdict: sandbox.VerdictDenied, Reason: sandbox.FlowNotAllowed}}
	if !reflect.DeepEqual(c.flows.Records, want) {
		t.Errorf("the account holds %+v, want %+v", c.flows.Records, want)
	}
}

// TestTheProcessDoesNotServeWithoutAFilter: a program the kernel refuses
// ends the process before it accepts a connection.
func TestTheProcessDoesNotServeWithoutAFilter(t *testing.T) {
	ln := proxyListener(t)
	c := startChild(t, socketFile(t, ln))
	cfg := goodConfig(t)
	// A program that does not end in a return: the kernel rejects it.
	cfg.Filter = EncodeFilter([]unix.SockFilter{{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0}})
	c.configure(cfg)
	c.refused("install the syscall filter")

	// The listener is still this test's: nobody took the connection.
	conn, err := net.Dial("tcp4", ListenAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
	fmt.Fprint(conn, "CONNECT ok.example:443 HTTP/1.1\r\n\r\n")
	if n, err := conn.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Errorf("something answered on the listener of a process that refused to serve")
	}
}

func TestCheckUnprivileged(t *testing.T) {
	const clean = "Name:\tsandmeterd\nUid:\t1879113729\t1879113729\t1879113729\t1879113729\nGid:\t1879113729\t1879113729\t1879113729\t1879113729\nGroups:\t\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t000001ffffffffff\n"
	user := [3]int{1879113729, 1879113729, 1879113729}
	if err := checkUnprivileged(user, clean); err != nil {
		t.Errorf("an unprivileged process is refused: %v", err)
	}
	// Groups of its own are not a privilege; only the group of root is.
	if err := checkUnprivileged(user, strings.Replace(clean, "Groups:\t", "Groups:\t27 100", 1)); err != nil {
		t.Errorf("a process in other groups is refused: %v", err)
	}
	for _, tc := range []struct {
		name   string
		uids   [3]int
		status string
		why    string
	}{
		{"root", [3]int{0, 0, 0}, clean, "refuses to run as root"},
		{"effective root", [3]int{1000, 0, 1000}, clean, "refuses to run as root"},
		{"root kept as real id", [3]int{0, 1000, 1000}, clean, "refuses to run as root"},
		{"root kept as saved id", [3]int{1000, 1000, 0}, clean, "refuses to run as root"},
		{"an effective capability", user, strings.Replace(clean, "CapEff:\t0000000000000000", "CapEff:\t0000000000000400", 1), "CapEff is 0000000000000400"},
		{"a permitted capability", user, strings.Replace(clean, "CapPrm:\t0000000000000000", "CapPrm:\t0000000000001000", 1), "CapPrm is 0000000000001000"},
		{"all capabilities", user, strings.ReplaceAll(clean, "0000000000000000", "000001ffffffffff"), "refuses to run with capabilities"},
		{"no CapEff line", user, strings.Replace(clean, "CapEff:\t0000000000000000\n", "", 1), "no CapEff line"},
		{"no CapPrm line", user, strings.Replace(clean, "CapPrm:\t0000000000000000\n", "", 1), "no CapPrm line"},
		{"an empty value", user, strings.Replace(clean, "CapEff:\t0000000000000000", "CapEff:\t", 1), "refuses to run with capabilities"},
		{"an empty status", user, "", "no Gid line"},
		{"root as real group", user, strings.Replace(clean, "Gid:\t1879113729", "Gid:\t0", 1), "group of root"},
		{"root as effective group", user, strings.Replace(clean, "Gid:\t1879113729\t1879113729", "Gid:\t1879113729\t0", 1), "group of root"},
		{"root as saved group", user, strings.Replace(clean, "1879113729\t1879113729\t1879113729\t1879113729\nGroups", "1879113729\t1879113729\t0\t1879113729\nGroups", 1), "group of root"},
		{"root as file system group", user, strings.Replace(clean, "1879113729\t1879113729\t1879113729\t1879113729\nGroups", "1879113729\t1879113729\t1879113729\t0\nGroups", 1), "group of root"},
		{"root among the supplementary groups", user, strings.Replace(clean, "Groups:\t", "Groups:\t27 0 100", 1), "group of root"},
		{"a group that is not a number", user, strings.Replace(clean, "Groups:\t", "Groups:\t27 x", 1), "group of root or in a group it cannot read"},
		{"no Gid line", user, strings.Replace(clean, "Gid:\t1879113729\t1879113729\t1879113729\t1879113729\n", "", 1), "no Gid line"},
		{"no Groups line", user, strings.Replace(clean, "Groups:\t\n", "", 1), "no Groups line"},
	} {
		err := checkUnprivileged(tc.uids, tc.status)
		if err == nil || !strings.Contains(err.Error(), tc.why) {
			t.Errorf("%s: %v, want a refusal that says %q", tc.name, err, tc.why)
		}
	}

	// And on the real thing: this process, as it runs the tests.
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := statusField(string(status), "CapEff"); !ok || len(v) != 16 {
		t.Errorf("CapEff of this process reads %q, %v", v, ok)
	}
}

func TestConfigGoesThroughUnchanged(t *testing.T) {
	prog := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 4},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, Jf: 0, K: 0xc000003e},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | 38},
	}
	want := Config{
		Allow:     dests(t, "pypi.org:443", "*.pythonhosted.org:443", "203.0.113.7:8080", "ssh.example:443/raw", "db.example:5432/tls"),
		DenyExtra: []netip.Prefix{netip.MustParsePrefix("168.63.129.16/32"), netip.MustParsePrefix("203.0.113.0/24")},
		Limits:    Limits{MaxConns: 16, IdleTimeout: time.Minute},
		Filter:    EncodeFilter(prog),
	}
	var b bytes.Buffer
	if err := WriteConfig(&b, want); err != nil {
		t.Fatal(err)
	}
	if b.Len() > MaxConfigBytes || !bytes.HasSuffix(b.Bytes(), []byte("\n")) || bytes.Count(b.Bytes(), []byte("\n")) != 1 {
		t.Fatalf("the message is not one line within the bound: %d bytes", b.Len())
	}
	got, filter, err := parseConfig(bytes.TrimSuffix(b.Bytes(), []byte("\n")))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(filter, prog) {
		t.Errorf("the filter came back as %v, want %v", filter, prog)
	}
	// The limits come back completed.
	wantLimits := DefaultLimits()
	wantLimits.MaxConns, wantLimits.IdleTimeout = 16, time.Minute
	if !reflect.DeepEqual(got.Allow, want.Allow) || !reflect.DeepEqual(got.DenyExtra, want.DenyExtra) || got.Limits != wantLimits {
		t.Errorf("the configuration came back as %+v", got)
	}

	// The largest filter the kernel takes, with a long allow list, fits.
	big := Config{Filter: EncodeFilter(make([]unix.SockFilter, maxFilterInsns))}
	for i := 0; i < 500; i++ {
		big.Allow = append(big.Allow, policy.Dest{Host: fmt.Sprintf("host-%d.registry.example.org", i), Port: 443})
	}
	if err := WriteConfig(&b, big); err != nil {
		t.Errorf("a configuration with a full filter and 500 destinations: %v", err)
	}
	huge := Config{Filter: make([]byte, MaxConfigBytes)}
	if err := WriteConfig(&b, huge); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("a configuration over the bound: %v", err)
	}
	if _, err := decodeFilter(make([]byte, 8*(maxFilterInsns+1))); err == nil {
		t.Errorf("a filter longer than the kernel takes is accepted")
	}
}
