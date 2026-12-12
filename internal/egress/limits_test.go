package egress

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// limitFlow is the record of a request that a bound of the proxy ended
// before it was a request.
var limitFlow = sandbox.Flow{Verdict: sandbox.VerdictDenied, Reason: sandbox.FlowLimit}

// TestAHeadThatDoesNotEnd: a client that sends headers without end is
// answered 431 once the bound is passed, and the proxy has read no more
// than the bound.
func TestAHeadThatDoesNotEnd(t *testing.T) {
	h := newHarness(t)
	h.serve([]string{"ok.example:80"}, func(s *Server) { s.Limits.MaxHeaderBytes = 2048 })

	conn := h.client()
	go func() {
		io.WriteString(conn, "GET http://ok.example/ HTTP/1.1\r\n")
		line := "X-Padding: " + strings.Repeat("a", 100) + "\r\n"
		for i := 0; i < 1000; i++ {
			if _, err := io.WriteString(conn, line); err != nil {
				return
			}
		}
	}()
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge || resp.Header.Get(headerDenied) != "limit" {
		t.Errorf("status %d, %s %q; want 431 limit", resp.StatusCode, headerDenied, resp.Header.Get(headerDenied))
	}
	wantFlow(t, h.flow(), limitFlow)
}

// TestTheBoundOnTheHeadIsExact: a head of exactly the bound is served, one
// byte more is not.
func TestTheBoundOnTheHeadIsExact(t *testing.T) {
	const bound = 1500
	h := newHarness(t)
	h.resolve("ok.example", "203.0.113.70")
	site, _ := captureHead(t, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
	h.route("203.0.113.70:80", site)
	h.serve([]string{"ok.example:80"}, func(s *Server) { s.Limits.MaxHeaderBytes = bound })

	head := func(size int) string {
		const first, last = "GET http://ok.example/ HTTP/1.1\r\nX-Padding: ", "\r\n\r\n"
		return first + strings.Repeat("a", size-len(first)-len(last)) + last
	}
	resp, _ := h.do(head(bound))
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("a head of %d bytes: status %d, want it served", bound, resp.StatusCode)
	}
	if f := h.flow(); f.Verdict != sandbox.VerdictAllowed {
		t.Errorf("record: %+v", f)
	}
	resp, _ = h.do(head(bound + 1))
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("a head of %d bytes: status %d, want 431", bound+1, resp.StatusCode)
	}
	wantFlow(t, h.flow(), limitFlow)
}

func TestReadHead(t *testing.T) {
	for _, tc := range []struct {
		name    string
		in      string
		max     int
		headLen int
		tooBig  bool
		eof     bool
	}{
		{name: "CRLF", in: "GET / HTTP/1.1\r\nA: b\r\n\r\nbody", max: 100, headLen: 24},
		{name: "bare LF", in: "GET / HTTP/1.1\nA: b\n\nbody", max: 100, headLen: 21},
		{name: "mixed", in: "GET / HTTP/1.1\nA: b\r\n\nbody", max: 100, headLen: 22},
		{name: "blank line first", in: "\r\n\r\nGET", max: 100, headLen: 4},
		{name: "a carriage return alone ends nothing", in: "GET / HTTP/1.1\r\nA: b\r\n\rX\r\n\r\n", max: 100, headLen: 28},
		{name: "exactly the bound", in: "GET / HTTP/1.1\r\n\r\n", max: 18, headLen: 18},
		{name: "one over the bound", in: "GET / HTTP/1.1\r\n\r\n", max: 17, tooBig: true},
		{name: "no end within the bound", in: strings.Repeat("a", 5000), max: 4500, tooBig: true},
		{name: "ends before the head does", in: "GET / HTTP/1.1\r\nA: b\r\n", max: 100, eof: true},
		{name: "empty", in: "", max: 100, eof: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// One byte at a time, then all at once: the end of a head must
			// be found wherever the reads cut it.
			for _, r := range []io.Reader{iotest1(tc.in), strings.NewReader(tc.in)} {
				buf, n, err := readHead(r, tc.max)
				switch {
				case tc.tooBig:
					if !errors.Is(err, errHeadTooLarge) || len(buf) > tc.max {
						t.Errorf("read %d bytes, error %v; want errHeadTooLarge within %d bytes", len(buf), err, tc.max)
					}
				case tc.eof:
					if !errors.Is(err, io.EOF) || string(buf) != tc.in {
						t.Errorf("got %q, %v; want everything that was sent and io.EOF", buf, err)
					}
				default:
					if err != nil || n != tc.headLen || !strings.HasPrefix(tc.in, string(buf)) || len(buf) > tc.max {
						t.Errorf("head of %d bytes in %d read, error %v; want a head of %d", n, len(buf), err, tc.headLen)
					}
				}
			}
		})
	}
}

// iotest1 returns a reader that gives s one byte at a time.
func iotest1(s string) io.Reader { return &oneByte{r: strings.NewReader(s)} }

type oneByte struct{ r io.Reader }

func (o *oneByte) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.r.Read(p[:1])
}

// TestAHeadThatDoesNotArrive: a client that connects and then sends its
// head too slowly, or not at all, is answered 408 at the deadline.
func TestAHeadThatDoesNotArrive(t *testing.T) {
	h := newHarness(t)
	h.serve([]string{"ok.example:80"}, func(s *Server) { s.Limits.HeaderTimeout = 250 * time.Millisecond })

	for _, sent := range []string{"", "GET http://ok.example/ HTTP/1.1\r\nX-Slow: "} {
		conn := h.client()
		io.WriteString(conn, sent)
		start := time.Now()
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("after %q: %v", sent, err)
		}
		if waited := time.Since(start); waited < 150*time.Millisecond || waited > 5*time.Second {
			t.Errorf("after %q: answered after %v, want about the 250ms of the limit", sent, waited)
		}
		if resp.StatusCode != http.StatusRequestTimeout || resp.Header.Get(headerDenied) != "limit" {
			t.Errorf("after %q: status %d, %s %q; want 408 limit", sent, resp.StatusCode, headerDenied, resp.Header.Get(headerDenied))
		}
		wantFlow(t, h.flow(), limitFlow)
	}
}

// TestOneConnectionTooMany: with every place taken, the next connection is
// answered 503 at once, and served again when a place is free.
func TestOneConnectionTooMany(t *testing.T) {
	const places = 4
	h := newHarness(t)
	h.serve([]string{"ok.example:80"}, func(s *Server) { s.Limits.MaxConns = places })

	var held []net.Conn
	for i := 0; i < places; i++ {
		conn := h.client()
		// A byte, so that the proxy is known to be reading this connection.
		io.WriteString(conn, "G")
		held = append(held, conn)
	}
	// The proxy takes connections in the order they were made: the four
	// above have their places when it comes to this one.
	// It gets its answer whether it has sent nothing yet or a whole request.
	for _, sent := range []string{"", "POST http://ok.example/ HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello"} {
		resp, body := h.do(sent)
		if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get(headerDenied) != "limit" || !strings.Contains(body, "limit") {
			t.Errorf("connection %d: status %d, %s %q, body %q; want 503 limit", places+1, resp.StatusCode, headerDenied, resp.Header.Get(headerDenied), body)
		}
		wantFlow(t, h.flow(), limitFlow)
	}

	// A place comes back when a connection ends: a moment after its record
	// is written.
	held[0].Close()
	wantFlow(t, h.flow(), sandbox.Flow{Verdict: sandbox.VerdictDenied, Reason: sandbox.FlowBadRequest})
	for try := 0; ; try++ {
		resp, _ := h.do("GET http://other.example/ HTTP/1.1\r\n\r\n")
		f := h.flow()
		if resp.StatusCode == http.StatusForbidden && f.Reason == sandbox.FlowNotAllowed {
			break
		}
		if try == 200 {
			t.Fatalf("after a place was freed: status %d, record %+v; want the request decided (403 not-allowed)", resp.StatusCode, f)
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, conn := range held[1:] {
		conn.Close()
		wantFlow(t, h.flow(), sandbox.Flow{Verdict: sandbox.VerdictDenied, Reason: sandbox.FlowBadRequest})
	}
}

// TestAnIdleTunnelIsClosed: a tunnel on which nothing moves for the idle
// time is closed, and one on which bytes keep moving is not.
func TestAnIdleTunnelIsClosed(t *testing.T) {
	const idle = time.Second
	h := newHarness(t)
	h.resolve("quiet.example", "203.0.113.71")
	h.route("203.0.113.71:8080", echo(t))
	h.serve([]string{"quiet.example:8080"}, func(s *Server) { s.Limits.IdleTimeout = idle })

	conn, br, resp := h.tunnel("quiet.example:8080")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	// A byte every 150ms, for longer than the idle time, keeps it open.
	const rounds = 9
	for i := 0; i < rounds; i++ {
		if _, err := io.WriteString(conn, "x"); err != nil {
			t.Fatalf("the tunnel was closed while bytes were moving (write %d): %v", i, err)
		}
		if _, err := br.ReadByte(); err != nil {
			t.Fatalf("the tunnel was closed while bytes were moving (read %d): %v", i, err)
		}
		time.Sleep(150 * time.Millisecond)
	}
	start := time.Now()
	expectClosed(t, br)
	if waited := time.Since(start); waited > 8*time.Second {
		t.Errorf("the idle tunnel was closed after %v, want about %v", waited, idle)
	}
	wantFlow(t, h.flow(), sandbox.Flow{
		Name: "quiet.example", Port: 8080, Address: addr("203.0.113.71"),
		Verdict: sandbox.VerdictAllowed, Reason: sandbox.FlowLimit, BytesUp: rounds, BytesDown: rounds,
	})
}

// TestAnIdleRequestIsClosed: the same bound on a plain HTTP request whose
// destination accepts it and then says nothing.
func TestAnIdleRequestIsClosed(t *testing.T) {
	h := newHarness(t)
	silent := listen(t)
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			conn, err := silent.Accept()
			if err != nil {
				close(accepted)
				return
			}
			accepted <- conn
		}
	}()
	t.Cleanup(func() {
		silent.Close()
		for conn := range accepted {
			conn.Close()
		}
	})
	h.resolve("mute.example", "203.0.113.72")
	h.route("203.0.113.72:80", silent)
	h.serve([]string{"mute.example:80"}, func(s *Server) { s.Limits.IdleTimeout = 300 * time.Millisecond })

	conn := h.client()
	io.WriteString(conn, "GET http://mute.example/ HTTP/1.1\r\n\r\n")
	expectClosed(t, conn)
	f := h.flow()
	if f.Verdict != sandbox.VerdictAllowed || f.Reason != sandbox.FlowLimit || f.BytesUp == 0 || f.BytesDown != 0 {
		t.Errorf("record: %+v", f)
	}
}

func TestLimits(t *testing.T) {
	d := DefaultLimits()
	if d.MaxConns != 128 || d.MaxHeaderBytes != 32<<10 || d.HeaderTimeout != 10*time.Second || d.IdleTimeout != 5*time.Minute ||
		d.MaxHelloBytes != 16<<10 || d.HelloTimeout != 10*time.Second || d.ResolveTimeout != 5*time.Second || d.DialTimeout != 10*time.Second {
		t.Errorf("the default limits are %+v", d)
	}
	if err := d.validate(); err != nil {
		t.Errorf("the default limits are refused: %v", err)
	}
	got, err := Limits{MaxConns: 7, IdleTimeout: time.Second}.withDefaults()
	want := d
	want.MaxConns, want.IdleTimeout = 7, time.Second
	if err != nil || got != want {
		t.Errorf("withDefaults: %+v, %v", got, err)
	}
	if _, err := (Limits{HelloTimeout: -1}).withDefaults(); err == nil {
		t.Errorf("a negative limit is accepted")
	}
	for name, change := range map[string]func(*Limits){
		"too many connections for the descriptors": func(l *Limits) { l.MaxConns = 257 },
		"a head larger than a megabyte":            func(l *Limits) { l.MaxHeaderBytes = 1<<20 + 1 },
		"a head too small for any request":         func(l *Limits) { l.MaxHeaderBytes = 100 },
		"a hello too small for any handshake":      func(l *Limits) { l.MaxHelloBytes = 100 },
		"a timeout of days":                        func(l *Limits) { l.IdleTimeout = 48 * time.Hour },
		"a timeout of nanoseconds":                 func(l *Limits) { l.DialTimeout = 5 },
	} {
		l := DefaultLimits()
		change(&l)
		if err := l.validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Two descriptors per connection, and room for the rest.
	if 2*maxConnsCeiling+64 > nofileLimit {
		t.Errorf("%d connections do not fit in %d descriptors", maxConnsCeiling, nofileLimit)
	}
}

func TestEnv(t *testing.T) {
	want := []string{
		"HTTP_PROXY=http://127.0.0.1:3128", "HTTPS_PROXY=http://127.0.0.1:3128",
		"http_proxy=http://127.0.0.1:3128", "https_proxy=http://127.0.0.1:3128",
		"NO_PROXY=localhost,127.0.0.1", "no_proxy=localhost,127.0.0.1",
	}
	if got := Env(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("Env() = %q, want %q", got, want)
	}
	if got := ListenAddr; got != "127.0.0.1:3128" {
		t.Errorf("ListenAddr = %q", ListenAddr)
	}
}
