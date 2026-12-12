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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/hidden/entry"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/internal/testhost"
	"github.com/camilbenameur/sandmeter/policy"
)

// TestMain hands the process over to the proxy when the test binary was
// started as one: the tests of the entry point start the binary again with
// the name of the entry point as its first argument.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == entry.Egress {
		Main()
	}
	if len(os.Args) > 1 && os.Args[1] == "confine-after-a-move" {
		os.Exit(confineAfterAMove())
	}
	os.Exit(testhost.Main(m))
}

// wait is how long a test waits for something that should happen at once.
const wait = 10 * time.Second

// harness is a proxy under test and everything around it that a test
// decides: what names resolve to, which listener of the test stands behind
// which address, and where the records go.
type harness struct {
	t    *testing.T
	addr string

	mu sync.Mutex
	// names maps an absolute name to the answer of the resolver. A name
	// that is not in it must not be asked about: the proxy resolves only
	// what the allow list admits, and a test lists everything it admits.
	names map[string][]netip.Addr
	// asked and dialled are what the proxy asked the resolver and what it
	// connected to, in order.
	asked   []string
	dialled []string
	// routes maps a destination address to the listener of the test that
	// stands for it.
	routes map[string]string

	flows chan sandbox.Flow
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return &harness{
		t:      t,
		names:  map[string][]netip.Addr{},
		routes: map[string]string{},
		flows:  make(chan sandbox.Flow, 2*MaxFlowRecords),
	}
}

// resolve makes name resolve to addrs.
func (h *harness) resolve(name string, addrs ...string) {
	h.t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	var list []netip.Addr
	for _, a := range addrs {
		list = append(list, netip.MustParseAddr(a))
	}
	h.names[name+"."] = list
}

// route makes connections to dest ("address:port") arrive at ln.
func (h *harness) route(dest string, ln net.Listener) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.routes[dest] = ln.Addr().String()
}

// LookupNetIP implements Resolver.
func (h *harness) LookupNetIP(_ context.Context, network, host string) ([]netip.Addr, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.asked = append(h.asked, host)
	if network != "ip4" {
		h.t.Errorf("the resolver was asked on network %q, want ip4", network)
	}
	addrs, ok := h.names[host]
	if !ok {
		h.t.Errorf("the resolver was asked about %q, a name no test made resolvable: nothing but an allowed name, in absolute form, is ever resolved", host)
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	if len(addrs) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return addrs, nil
}

func (h *harness) dial(ctx context.Context, network, address string) (net.Conn, error) {
	h.mu.Lock()
	h.dialled = append(h.dialled, address)
	to, ok := h.routes[address]
	h.mu.Unlock()
	if network != "tcp4" {
		h.t.Errorf("the proxy dialled on network %q, want tcp4", network)
	}
	if !ok {
		return nil, errors.New("connection refused (no route in this test)")
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", to)
}

// Record implements Sink.
func (h *harness) Record(f sandbox.Flow) { h.flows <- f }

func (h *harness) askedNames() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.asked...)
}

func (h *harness) dialledAddrs() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.dialled...)
}

func dests(t *testing.T, entries ...string) []policy.Dest {
	t.Helper()
	var out []policy.Dest
	for _, e := range entries {
		d, err := policy.ParseDest(e)
		if err != nil {
			t.Fatalf("allow-list entry %q: %v", e, err)
		}
		out = append(out, d)
	}
	return out
}

// testLimits are the limits of a proxy under test: the defaults, with
// waits short enough for a test that expects one to expire.
func testLimits() Limits {
	l := DefaultLimits()
	l.HeaderTimeout = 5 * time.Second
	l.HelloTimeout = 5 * time.Second
	l.ResolveTimeout = 2 * time.Second
	l.DialTimeout = 2 * time.Second
	l.IdleTimeout = 30 * time.Second
	return l
}

// serve starts the proxy with the given allow list. By default the
// resolver and the connections are the harness's and the host has no
// address; change may set the fields of the server otherwise. The proxy is
// stopped, and its records are checked to have all been looked at, when the
// test ends.
func (h *harness) serve(allow []string, change ...func(*Server)) {
	h.t.Helper()
	s := &Server{
		Allow:     dests(h.t, allow...),
		Limits:    testLimits(),
		Sink:      h,
		Resolver:  h,
		HostAddrs: func() ([]netip.Addr, error) { return nil, nil },
		Dial:      h.dial,
	}
	for _, f := range change {
		f(s)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		h.t.Fatal(err)
	}
	h.addr = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	h.t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				h.t.Errorf("Serve returned %v", err)
			}
		case <-time.After(wait):
			h.t.Errorf("Serve did not return within %v of its context ending", wait)
			return
		}
		for {
			select {
			case f := <-h.flows:
				h.t.Errorf("a record the test did not expect: %+v", f)
			default:
				return
			}
		}
	})
}

// flow returns the next record of the proxy.
func (h *harness) flow() sandbox.Flow {
	h.t.Helper()
	select {
	case f := <-h.flows:
		return f
	case <-time.After(wait):
		h.t.Fatalf("no record within %v", wait)
		return sandbox.Flow{}
	}
}

// client opens a connection to the proxy.
func (h *harness) client() net.Conn {
	h.t.Helper()
	conn, err := net.DialTimeout("tcp4", h.addr, wait)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(wait))
	return conn
}

// do sends one request, written out by the test, and returns the answer
// with its body read.
func (h *harness) do(raw string) (*http.Response, string) {
	h.t.Helper()
	conn := h.client()
	defer conn.Close()
	if _, err := io.WriteString(conn, raw); err != nil {
		h.t.Fatal(err)
	}
	method, _, _ := strings.Cut(raw, " ")
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
	if err != nil {
		h.t.Fatalf("reading the answer to %q: %v", firstLine(raw), err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatalf("reading the body of the answer to %q: %v", firstLine(raw), err)
	}
	return resp, string(body)
}

func firstLine(raw string) string {
	line, _, _ := strings.Cut(raw, "\r\n")
	return line
}

// tunnel sends "CONNECT target" and returns the connection, a reader for
// what follows the answer, and the answer.
func (h *harness) tunnel(target string) (net.Conn, *bufio.Reader, *http.Response) {
	h.t.Helper()
	conn := h.client()
	if _, err := io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"); err != nil {
		h.t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		h.t.Fatalf("reading the answer to CONNECT %s: %v", target, err)
	}
	return conn, br, resp
}

// expectClosed checks that the proxy closes the connection without sending
// anything more.
func expectClosed(t *testing.T, r io.Reader) {
	t.Helper()
	b, err := io.ReadAll(r)
	if err != nil && !errors.Is(err, io.EOF) && !strings.Contains(err.Error(), "reset") {
		t.Errorf("the connection did not end: %v", err)
	}
	if len(b) != 0 {
		t.Errorf("the proxy sent %d bytes on a tunnel it should only close: %q", len(b), b)
	}
}

// listen returns a listener of the test on the loopback.
func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// echo is a destination that sends back what it receives.
func echo(t *testing.T) net.Listener {
	t.Helper()
	ln := listen(t)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return ln
}

// capture is a destination that reads everything its client sends, up to
// the end, hands it to the test, and then answers reply.
func capture(t *testing.T, reply string) (net.Listener, <-chan []byte) {
	t.Helper()
	ln := listen(t)
	got := make(chan []byte, 16)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				b, _ := io.ReadAll(conn)
				got <- b
				_, _ = io.WriteString(conn, reply)
			}()
		}
	}()
	return ln, got
}

// captureHead is a destination that reads the head of one HTTP request,
// hands it to the test and answers reply.
func captureHead(t *testing.T, reply string) (net.Listener, <-chan []byte) {
	t.Helper()
	ln := listen(t)
	got := make(chan []byte, 16)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(wait))
				head, _, _ := readHead(conn, 1<<20)
				got <- head
				_, _ = io.WriteString(conn, reply)
			}()
		}
	}()
	return ln, got
}

// received returns what a capture destination got from its next client.
func received(t *testing.T, got <-chan []byte) []byte {
	t.Helper()
	select {
	case b := <-got:
		return b
	case <-time.After(wait):
		t.Fatalf("the destination received nothing within %v", wait)
		return nil
	}
}

// never is a destination that must not be reached.
func never(t *testing.T) net.Listener {
	t.Helper()
	ln := listen(t)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			t.Errorf("a destination that must not be reached got a connection from %s", conn.RemoteAddr())
			conn.Close()
		}
	}()
	return ln
}

// wantFlow compares a record with what a test expects of it.
func wantFlow(t *testing.T, got, want sandbox.Flow) {
	t.Helper()
	if got != want {
		t.Errorf("record\n got  %+v\n want %+v", got, want)
	}
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

// waitFor polls until cond holds.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(wait); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("still waiting after %v", wait)
		}
	}
}
