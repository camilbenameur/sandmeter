package egress

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/exit"
	"github.com/camilbenameur/sandmeter/internal/hidden/entry"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// confineAfterAMove is the process of TestConfineKeepsItsCallsOnOneThread.
// It installs a filter on itself while the scheduler is busy and gives the
// goroutine every reason to move to another thread between setting
// no_new_privs and installing the filter.
func confineAfterAMove() int {
	stop := make(chan struct{})
	for i := 0; i < 2*runtime.GOMAXPROCS(0); i++ {
		go func() {
			for {
				select {
				case <-stop:
					return
				default:
					runtime.Gosched()
				}
			}
		}()
	}
	err := confineWith(allowAll, func() {
		// A goroutine that sleeps, and whose thread other goroutines then
		// want, wakes up on whichever thread is free.
		time.Sleep(20 * time.Millisecond)
		runtime.Gosched()
	})
	close(stop)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// TestConfineKeepsItsCallsOnOneThread: no_new_privs is a flag of one
// thread, and installing a filter on all threads copies it from the
// calling one. Between the two calls the goroutine sleeps, with the
// scheduler busy: it must still be on the same thread when the filter goes
// in, or the kernel refuses an unprivileged process. Each trial is a
// process of its own, since the flag, once it is on every thread, hides
// the problem.
func TestConfineKeepsItsCallsOnOneThread(t *testing.T) {
	for i := 0; i < 12; i++ {
		var stderr strings.Builder
		cmd := exec.Command("/proc/self/exe", "confine-after-a-move")
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("trial %d: confine failed after a pause between its two calls: %v: %s", i, err, stderr.String())
		}
	}
}

// serveChild starts the proxy process with cfg on the fixed listener of the
// proxy, and returns it once it serves.
func serveChild(t *testing.T, cfg Config) *child {
	t.Helper()
	ln := proxyListener(t)
	passed := socketFile(t, ln)
	c := startChild(t, passed)
	passed.Close()
	ln.Close()
	c.configure(cfg)
	return c
}

// ask sends one request to the proxy process and returns its answer.
func ask(t *testing.T, raw string, halfClose bool) (*http.Response, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", ListenAddr, wait)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(wait))
	if _, err := io.WriteString(conn, raw); err != nil {
		t.Fatal(err)
	}
	if halfClose {
		conn.(*net.TCPConn).CloseWrite()
	}
	method, _, _ := strings.Cut(raw, " ")
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
	if err != nil {
		t.Fatalf("the answer to %q: %v", firstLine(raw), err)
	}
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

// TestTheProcessAppliesItsConfiguration: what the parent sends is what the
// process serves. Every setting of the message has a request that comes out
// otherwise when it is not applied.
func TestTheProcessAppliesItsConfiguration(t *testing.T) {
	c := serveChild(t, Config{
		Allow: dests(t, "198.51.100.9:8080", "203.0.113.9:8080", "ok.example:443"),
		// The documentation block of the first entry is denied by the
		// operator; the second entry's is not, and is only unreachable.
		DenyExtra: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		Limits:    Limits{MaxHeaderBytes: 1024, DialTimeout: 500 * time.Millisecond},
		Filter:    EncodeFilter(allowAll),
	})

	// The allow list and deny_extra: an allowed address that the operator
	// denies is refused where the address is checked, with no connection.
	resp, _ := ask(t, "CONNECT 198.51.100.9:8080 HTTP/1.1\r\n\r\n", false)
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get(headerDenied) != "special-address" {
		t.Errorf("an address of deny_extra: status %d, %s %q, want 403 special-address. Standard error: %s", resp.StatusCode, headerDenied, resp.Header.Get(headerDenied), c.stderr)
	}

	// The limits: a head over MaxHeaderBytes.
	resp, _ = ask(t, "GET http://ok.example/ HTTP/1.1\r\nX-Padding: "+strings.Repeat("a", 2048)+"\r\n\r\n", false)
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge || resp.Header.Get(headerDenied) != "limit" {
		t.Errorf("a head of 2 KiB: status %d, %s %q, want 431 limit", resp.StatusCode, headerDenied, resp.Header.Get(headerDenied))
	}

	// The server name check: an allowed name on 443 whose tunnel carries no
	// handshake. The 200 comes first, the check after it.
	conn, err := net.DialTimeout("tcp4", ListenAddr, wait)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(wait))
	io.WriteString(conn, "CONNECT ok.example:443 HTTP/1.1\r\n\r\n")
	conn.(*net.TCPConn).CloseWrite()
	if answer, _ := io.ReadAll(conn); string(answer) != established {
		t.Errorf("an allowed tunnel without a handshake: %q, want the 200 and a close", answer)
	}
	conn.Close()

	// The address check reads the host's own addresses under the filter of
	// the process: an address that passes the table and the operator's list
	// is connected to, and the connection fails for the reason that there is
	// nothing there, not because the host's addresses could not be read.
	resp, body := ask(t, "CONNECT 203.0.113.9:8080 HTTP/1.1\r\n\r\n", false)
	if resp.StatusCode == http.StatusOK {
		t.Skipf("something answers on 203.0.113.9:8080 from this host: %q", body)
	}
	if resp.Header.Get(headerFailed) != "dial-failed" {
		t.Errorf("an allowed address with nothing behind it: status %d, headers %v, %q; want a failed dial. Standard error: %s", resp.StatusCode, resp.Header, body, c.stderr)
	}

	c.control.Close()
	if code := c.status(); code != exit.OK {
		t.Errorf("exit status %d, want 0; standard error: %s", code, c.stderr)
	}
	<-c.read
	want := []sandbox.Flow{
		{Name: "198.51.100.9", Port: 8080, Verdict: sandbox.VerdictDenied, Reason: sandbox.FlowSpecialAddress},
		{Verdict: sandbox.VerdictDenied, Reason: sandbox.FlowLimit},
		{Name: "ok.example", Port: 443, Verdict: sandbox.VerdictDenied, Reason: sandbox.FlowNotTLS},
		{Name: "203.0.113.9", Port: 8080, Address: addr("203.0.113.9"), Verdict: sandbox.VerdictAllowed, Reason: sandbox.FlowDialFailed},
	}
	if c.flowErr != nil || !c.flows.Complete || fmt.Sprint(c.flows.Records) != fmt.Sprint(want) {
		t.Errorf("the account: %+v, error %v\nwant %+v", c.flows, c.flowErr, want)
	}
}

// TestTheProcessStopsWhenItCannotRecord: the proxy serves only while it can
// keep its account. With the reading end of the stream gone, the first
// record that cannot be written ends the service.
func TestTheProcessStopsWhenItCannotRecord(t *testing.T) {
	c := serveChild(t, goodConfig(t))
	c.flowR.Close()
	ask(t, "CONNECT refused.example:443 HTTP/1.1\r\n\r\n", false)
	if code := c.status(); code != exit.Failure {
		t.Errorf("exit status %d, want %d after the account could not be written; standard error: %s", code, exit.Failure, c.stderr)
	}
	if !strings.Contains(c.stderr.String(), "write the account") {
		t.Errorf("standard error does not say why:\n%s", c.stderr)
	}
}

// TestTheProcessWaitsForItsConfigurationOnlyAWhile: a parent that completes
// the handshake and then sends nothing does not hold the process for ever.
func TestTheProcessWaitsForItsConfigurationOnlyAWhile(t *testing.T) {
	c := startChild(t, anyListener(t))
	if err := entry.Offer(c.control, entry.Egress); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	c.refused("no configuration within")
	if took := time.Since(start); took > entry.Timeout+3*time.Second {
		t.Errorf("the process waited %v for a configuration, want about %v", took, entry.Timeout)
	}
}

// TestTheProcessRefusesADescriptorItDidNotAskFor: a descriptor its parent
// left open, besides the three it expects, is refused, and says which.
func TestTheProcessRefusesADescriptorItDidNotAskFor(t *testing.T) {
	stray, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer stray.Close()
	c := startChild(t, anyListener(t), func(cmd *exec.Cmd) { cmd.ExtraFiles = append(cmd.ExtraFiles, stray) })
	c.configure(goodConfig(t))
	c.refused("descriptor 6 is open")
}

func TestCheckDescriptors(t *testing.T) {
	dir, info := t.TempDir(), t.TempDir()
	link := func(fd, target string) {
		if err := os.Symlink(target, filepath.Join(dir, fd)); err != nil {
			t.Fatal(err)
		}
	}
	// flags writes the information the kernel keeps of a descriptor, in
	// the form of /proc/self/fdinfo: the open flags in octal.
	flags := func(fd, octal string) {
		text := "pos:\t0\nflags:\t" + octal + "\nmnt_id:\t29\n"
		if err := os.WriteFile(filepath.Join(info, fd), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for fd := 0; fd <= 5; fd++ {
		link(fmt.Sprint(fd), "/dev/null")
	}
	link("7", "anon_inode:[eventpoll]")
	link("8", "anon_inode:[eventfd]")
	link("9", "/sys/fs/cgroup/user.slice/cpu.max")
	flags("9", "02000000") // O_RDONLY|O_CLOEXEC
	link("10", "/nonexistent/closed-by-now")
	if err := os.Remove(filepath.Join(dir, "10")); err != nil {
		t.Fatal(err)
	}
	if err := checkDescriptors(dir, info); err != nil {
		t.Errorf("the descriptors of the runtime and of the parent's three are refused: %v", err)
	}
	for name, c := range map[string]struct{ target, flags string }{
		"a directory":                                  {"/home/someone", "02000000"},
		"a socket of the supervisor":                   {"socket:[4242]", "02000002"},
		"a file":                                       {"/etc/passwd", "02000000"},
		"a file that looks like cpu.max":               {"/etc/cpu.max.d/secret", "02000000"},
		"a cpu.max outside the cgroups":                {"/tmp/cpu.max", "02000000"},
		"a cpu.max of the cgroups, opened for writing": {"/sys/fs/cgroup/user.slice/cpu.max", "02000001"},
		"a cpu.max of the cgroups, for both":           {"/sys/fs/cgroup/user.slice/cpu.max", "02000002"},
		"a pipe":                                       {"pipe:[77]", "02000000"},
		"a pidfd":                                      {"anon_inode:[pidfd]", "02000002"},
		"a userfaultfd":                                {"anon_inode:[userfaultfd]", "02000002"},
		"an io_uring":                                  {"anon_inode:[io_uring]", "02000002"},
		"a bpf object":                                 {"anon_inode:bpf-map", "02000002"},
		"a perf event":                                 {"anon_inode:[perf_event]", "02000002"},
		"another eventpoll-like inode":                 {"anon_inode:[eventpoll2]", "02000002"},
	} {
		link("6", c.target)
		flags("6", c.flags)
		err := checkDescriptors(dir, info)
		if err == nil || !strings.Contains(err.Error(), "descriptor 6 is open ("+c.target+")") {
			t.Errorf("%s: %v, want a refusal that names descriptor 6 and what it is", name, err)
		}
		os.Remove(filepath.Join(dir, "6"))
	}

	// A cpu.max whose flags cannot be read is not waived.
	link("6", "/sys/fs/cgroup/user.slice/cpu.max")
	os.Remove(filepath.Join(info, "6"))
	if err := checkDescriptors(dir, info); err == nil {
		t.Errorf("a cpu.max with no information on its flags was waived")
	}
	os.Remove(filepath.Join(dir, "6"))
	if err := checkDescriptors(filepath.Join(dir, "absent"), info); err == nil {
		t.Errorf("a directory of descriptors that cannot be listed is not an error")
	}
}

// reusePort listens on addr with SO_REUSEPORT set.
func reusePort(t *testing.T, addr string) *net.TCPListener {
	t.Helper()
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) { serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1) }); err != nil {
			return err
		}
		return serr
	}}
	ln, err := lc.Listen(t.Context(), "tcp4", addr)
	if errors.Is(err, syscall.EADDRINUSE) {
		t.Skipf("%s is in use on this machine: %v", addr, err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln.(*net.TCPListener)
}

// TestCheckListenerRefusesWhatIsNotTheListener: on the right address, a
// socket that does not listen, and one that another socket may share.
func TestCheckListenerRefusesWhatIsNotTheListener(t *testing.T) {
	lockProxyPort(t)
	t.Run("bound and not listening", func(t *testing.T) {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		if err := unix.Bind(fd, &unix.SockaddrInet4{Port: 3128, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
			if errors.Is(err, syscall.EADDRINUSE) {
				t.Skipf("%s is in use on this machine: %v", ListenAddr, err)
			}
			t.Fatal(err)
		}
		if err := checkListener(fd); err == nil || !strings.Contains(err.Error(), "not listening") {
			t.Errorf("a socket that is bound and does not listen: %v, want a refusal that says it is not listening", err)
		}
	})
	t.Run("with SO_REUSEPORT", func(t *testing.T) {
		ln := reusePort(t, ListenAddr)
		f := socketFile(t, ln)
		if err := checkListener(int(f.Fd())); err == nil || !strings.Contains(err.Error(), "SO_REUSEPORT") {
			t.Errorf("a listener that others may share: %v, want a refusal that names SO_REUSEPORT", err)
		}
	})
}
