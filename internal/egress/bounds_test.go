package egress

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/exit"
	"github.com/camilbenameur/sandmeter/internal/hidden/entry"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"golang.org/x/sys/unix"
)

// blockedResolver never answers: it waits for its context to end.
type blockedResolver struct{ asked atomic.Int32 }

func (r *blockedResolver) LookupNetIP(ctx context.Context, _, _ string) ([]netip.Addr, error) {
	r.asked.Add(1)
	<-ctx.Done()
	return nil, ctx.Err()
}

// TestAResolverThatNeverAnswersIsGivenUp: an allowed name whose zone does
// not answer holds its request for the resolve limit, not for ever.
func TestAResolverThatNeverAnswersIsGivenUp(t *testing.T) {
	h := newHarness(t)
	res := &blockedResolver{}
	h.serve([]string{"hang.example:8080"}, func(s *Server) {
		s.Resolver = res
		s.Limits.ResolveTimeout = 200 * time.Millisecond
	})
	start := time.Now()
	resp, _ := h.do("CONNECT hang.example:8080 HTTP/1.1\r\n\r\n")
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("answered after %v, want about the 200ms of the limit", took)
	}
	if resp.StatusCode != http.StatusBadGateway || resp.Header.Get(headerFailed) != "resolve-failed" {
		t.Errorf("status %d, %s %q; want 502 resolve-failed", resp.StatusCode, headerFailed, resp.Header.Get(headerFailed))
	}
	wantFlow(t, h.flow(), sandbox.Flow{Name: "hang.example", Port: 8080, Verdict: sandbox.VerdictAllowed, Reason: sandbox.FlowResolveFailed})
	if res.asked.Load() != 1 {
		t.Errorf("the resolver was asked %d times", res.asked.Load())
	}
}

// TestADestinationThatNeverAnswersIsGivenUp: a connection that hangs is
// abandoned at the dial limit, for each address, and the request fails.
func TestADestinationThatNeverAnswersIsGivenUp(t *testing.T) {
	h := newHarness(t)
	h.resolve("hang.example", "203.0.113.50", "203.0.113.51")
	var tried atomic.Int32
	h.serve([]string{"hang.example:8080"}, func(s *Server) {
		s.Limits.DialTimeout = 200 * time.Millisecond
		s.Dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
			tried.Add(1)
			<-ctx.Done()
			return nil, ctx.Err()
		}
	})
	start := time.Now()
	resp, _ := h.do("CONNECT hang.example:8080 HTTP/1.1\r\n\r\n")
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("answered after %v, want about 2 attempts of the 200ms of the limit", took)
	}
	if resp.StatusCode != http.StatusBadGateway || resp.Header.Get(headerFailed) != "dial-failed" {
		t.Errorf("status %d, %s %q; want 502 dial-failed", resp.StatusCode, headerFailed, resp.Header.Get(headerFailed))
	}
	wantFlow(t, h.flow(), sandbox.Flow{Name: "hang.example", Port: 8080, Address: addr("203.0.113.51"), Verdict: sandbox.VerdictAllowed, Reason: sandbox.FlowDialFailed})
	if tried.Load() != 2 {
		t.Errorf("%d attempts, want one for each of the two addresses", tried.Load())
	}
}

// TestTheHeaderDeadlineEndsWithTheHead: the time a client has to send its
// head is not a time limit on what it sends after. A tunnel, a request
// body and an answer that take longer than that go on.
func TestTheHeaderDeadlineEndsWithTheHead(t *testing.T) {
	const header = 300 * time.Millisecond
	t.Run("a tunnel", func(t *testing.T) {
		h := newHarness(t)
		h.resolve("echo.example", "203.0.113.52")
		h.route("203.0.113.52:8080", echo(t))
		h.serve([]string{"echo.example:8080"}, func(s *Server) { s.Limits.HeaderTimeout = header })
		conn, br, resp := h.tunnel("echo.example:8080")
		if resp.StatusCode != 200 {
			t.Fatalf("status %d", resp.StatusCode)
		}
		for _, wait := range []time.Duration{2 * header, header} {
			time.Sleep(wait)
			if _, err := io.WriteString(conn, "x"); err != nil {
				t.Fatalf("the tunnel was closed after %v: %v", wait, err)
			}
			if _, err := br.ReadByte(); err != nil {
				t.Fatalf("the tunnel was closed after %v: %v", wait, err)
			}
		}
		conn.Close()
		if f := h.flow(); f.Verdict != sandbox.VerdictAllowed || f.Reason != "" || f.BytesUp != 2 || f.BytesDown != 2 {
			t.Errorf("record: %+v", f)
		}
	})
	t.Run("a body sent slowly", func(t *testing.T) {
		h := newHarness(t)
		site := httpSite(t, func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			io.WriteString(w, string(body))
		})
		h.resolve("api.example", "203.0.113.53")
		h.route("203.0.113.53:80", site)
		h.serve([]string{"api.example:80"}, func(s *Server) { s.Limits.HeaderTimeout = header })
		conn := h.client()
		io.WriteString(conn, "POST http://api.example/ HTTP/1.1\r\nContent-Length: 10\r\n\r\nfirst")
		time.Sleep(2 * header)
		io.WriteString(conn, "later")
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "POST"})
		if err != nil {
			t.Fatalf("the answer to a body sent over %v: %v", 2*header, err)
		}
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 || string(body) != "firstlater" {
			t.Errorf("status %d, body %q; want the whole body back", resp.StatusCode, body)
		}
		if f := h.flow(); f.Verdict != sandbox.VerdictAllowed || f.Reason != "" {
			t.Errorf("record: %+v", f)
		}
	})
}

// TestAnAnswerWithAHugeHeaderIsNotRelayed: the head of a destination's
// answer is held in memory, up to a bound, before it goes to the client.
func TestAnAnswerWithAHugeHeaderIsNotRelayed(t *testing.T) {
	h := newHarness(t)
	big := "HTTP/1.1 200 OK\r\nX-Big: " + strings.Repeat("a", 300<<10) + "\r\nContent-Length: 0\r\n\r\n"
	site, _ := captureHead(t, big)
	h.resolve("big.example", "203.0.113.54")
	h.route("203.0.113.54:80", site)
	h.serve([]string{"big.example:80"})
	resp, body := h.do("GET http://big.example/ HTTP/1.1\r\n\r\n")
	if resp.StatusCode != http.StatusBadGateway || resp.Header.Get(headerFailed) != "upstream" || strings.Contains(body, "aaaa") {
		t.Errorf("status %d, %s %q, body %.60q; want 502 upstream and nothing of the answer", resp.StatusCode, headerFailed, resp.Header.Get(headerFailed), body)
	}
	if f := h.flow(); f.Verdict != sandbox.VerdictAllowed || f.BytesDown == 0 {
		t.Errorf("record: %+v", f)
	}
}

// TestTheTrailersOfARequest: the trailer of a chunked request reaches the
// destination as it was sent, and the headers of the hop in it do not
// break the request.
func TestTheTrailersOfARequest(t *testing.T) {
	h := newHarness(t)
	site := httpSite(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		io.WriteString(w, string(body)+":"+r.Trailer.Get("X-Sum"))
	})
	h.resolve("api.example", "203.0.113.55")
	h.route("203.0.113.55:80", site)
	h.serve([]string{"api.example:80"})
	resp, body := h.do("POST http://api.example/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n5\r\nhello\r\n0\r\nX-Sum: 42\r\n\r\n")
	if resp.StatusCode != 200 || body != "hello:42" {
		t.Errorf("status %d, body %q; want the body and the trailer", resp.StatusCode, body)
	}
	h.flow()
	// A trailer the standard library forbids is a bad request, not a way
	// to smuggle a header after the body.
	resp, _ = h.do("POST http://api.example/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTrailer: Content-Length\r\n\r\n5\r\nhello\r\n0\r\nContent-Length: 99\r\n\r\n")
	if resp.StatusCode == 200 {
		t.Errorf("a request that names Content-Length as its trailer was served")
	}
	h.flow()
}

// flaky is a listener whose first accepts fail, as they do when the
// process is out of descriptors.
type flaky struct {
	net.Listener
	failures atomic.Int32
	err      error
}

func (f *flaky) Accept() (net.Conn, error) {
	if f.failures.Add(-1) >= 0 {
		return nil, &net.OpError{Op: "accept", Err: os.NewSyscallError("accept4", f.err)}
	}
	return f.Listener.Accept()
}

// TestAnExhaustedProcessKeepsServing: accept failing for want of
// descriptors is a pause, not the end of the service.
func TestAnExhaustedProcessKeepsServing(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EMFILE, syscall.ENFILE, syscall.ECONNABORTED} {
		t.Run(errno.Error(), func(t *testing.T) {
			h := newHarness(t)
			inner := listen(t)
			ln := &flaky{Listener: inner, err: errno}
			ln.failures.Store(3)
			s := &Server{Allow: dests(t, "ok.example:80"), Limits: testLimits(), Sink: h, Resolver: h, Dial: h.dial,
				HostAddrs: func() ([]netip.Addr, error) { return nil, nil }}
			h.addr = inner.Addr().String()
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- s.Serve(ctx, ln) }()
			defer func() {
				cancel()
				if err := <-done; err != nil {
					t.Errorf("Serve returned %v", err)
				}
			}()
			resp, _ := h.do("GET http://other.example/ HTTP/1.1\r\n\r\n")
			if resp.StatusCode != http.StatusForbidden {
				t.Errorf("status %d after accept failed 3 times with %v, want the request served and refused", resp.StatusCode, errno)
			}
			h.flow()
		})
	}
	t.Run("another failure ends the service", func(t *testing.T) {
		h := newHarness(t)
		ln := &flaky{Listener: listen(t), err: syscall.EBADF}
		ln.failures.Store(1)
		s := &Server{Allow: dests(t, "ok.example:80"), Limits: testLimits(), Sink: h}
		done := make(chan error, 1)
		go func() { done <- s.Serve(t.Context(), ln) }()
		select {
		case err := <-done:
			if err == nil || !errors.Is(err, syscall.EBADF) {
				t.Errorf("Serve returned %v, want the error of accept", err)
			}
		case <-time.After(wait):
			t.Fatalf("Serve did not return after an accept failure that is not a pause")
		}
	})
}

// TestTheProcessEndsWhenItsAccountCannotBeFinished: a parent that stops
// reading the account, and then orders the stop, does not keep the process
// for ever. The process says so and ends with a failure.
func TestTheProcessEndsWhenItsAccountCannotBeFinished(t *testing.T) {
	ln := proxyListener(t)
	passed := socketFile(t, ln)
	controlR, controlW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	flowR, flowW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer flowR.Close() // never read
	var stderr strings.Builder
	cmd := exec.Command("/proc/self/exe", entry.Egress)
	cmd.Env = entry.Environ(nil)
	cmd.Stderr = &stderr
	cmd.ExtraFiles = []*os.File{controlR, passed, flowW}
	if os.Geteuid() == 0 {
		underServiceID(cmd)
	}
	if err := cmd.Start(); err != nil {
		t.Skipf("start the proxy process: %v", err)
	}
	controlR.Close()
	flowW.Close()
	passed.Close()
	ln.Close()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() {
		controlW.Close()
		cmd.Process.Kill()
	})

	var b strings.Builder
	if err := entry.Offer(&b, entry.Egress); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Allow: dests(t, "ok.example:443"), Filter: EncodeFilter(allowAll)}
	var cb strings.Builder
	if err := WriteConfig(&cb, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(controlW, b.String()+cb.String()); err != nil {
		t.Fatal(err)
	}

	// Refusals until the stream, which nobody reads, is full: a pipe holds
	// 64 KiB, and a record is some 100 bytes. The write that finds it full
	// blocks the request that makes it. The requests are sent and not
	// waited for: an answer that is held up by a full stream is the
	// behaviour under test, not something the client can count on.
	for i := 0; i < 1500; i++ {
		conn, err := net.DialTimeout("tcp4", ListenAddr, wait)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(conn, "CONNECT refused.example:443 HTTP/1.1\r\n\r\n")
		conn.Close()
	}
	// Until the pipe holds all that it can: less than a record of room.
	deadline := time.Now().Add(wait)
	for {
		queued, err := unix.IoctlGetInt(int(flowR.Fd()), unix.TIOCINQ)
		if err != nil {
			t.Fatal(err)
		}
		if queued > 64<<10-MaxFlowLine {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the stream holds %d bytes after %v, it was meant to be full", queued, wait)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Time for the writer that finds it full to be the one waiting.
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	controlW.Close()
	select {
	case err := <-exited:
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != exit.Failure {
			t.Errorf("the process ended with %v, want exit status %d; standard error: %s", err, exit.Failure, &stderr)
		}
		if took := time.Since(start); took > stopGrace+3*time.Second {
			t.Errorf("the process took %v to end, want about %v", took, stopGrace)
		}
		if !strings.Contains(stderr.String(), "could not finish its account") {
			t.Errorf("standard error does not say why:\n%s", &stderr)
		}
	case <-time.After(wait):
		t.Errorf("the process did not end within %v of the order to stop; standard error: %s", wait, &stderr)
	}
}
