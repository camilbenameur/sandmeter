package egress

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// httpSite is a destination that speaks HTTP.
func httpSite(t *testing.T, handler http.HandlerFunc) net.Listener {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv.Listener
}

// TestTheEnvironmentsProxyIsNotUsed: the proxy process may be started on a
// host whose environment names an upstream proxy. Requests of a sandbox
// must not go through it: it would resolve names itself and connect
// wherever it likes, past the address guard.
func TestTheEnvironmentsProxyIsNotUsed(t *testing.T) {
	trap := never(t)
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(name, "http://"+trap.Addr().String())
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	h := newHarness(t)
	site, got := captureHead(t, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	h.resolve("plain.example", "203.0.113.30")
	h.route("203.0.113.30:80", site)
	h.route("203.0.113.30:8080", echo(t))
	h.serve([]string{"plain.example:80", "plain.example:8080"})

	conn := h.client()
	io.WriteString(conn, "GET http://plain.example/x HTTP/1.1\r\nHost: plain.example\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "ok" {
		t.Errorf("status %d, body %q", resp.StatusCode, body)
	}
	conn.Close()
	// A request sent to an upstream proxy would keep its absolute URL. The
	// destination got the path alone: it was reached directly.
	request := string(received(t, got))
	if !strings.HasPrefix(request, "GET /x HTTP/1.1\r\n") {
		t.Errorf("the destination received %q, want a request for /x", request)
	}
	if f := h.flow(); f.Verdict != sandbox.VerdictAllowed || f.Address != addr("203.0.113.30") {
		t.Errorf("record: %+v", f)
	}

	tun, br, tresp := h.tunnel("plain.example:8080")
	if tresp.StatusCode != 200 {
		t.Fatalf("CONNECT: status %d", tresp.StatusCode)
	}
	io.WriteString(tun, "ping")
	pong := make([]byte, 4)
	if _, err := io.ReadFull(br, pong); err != nil || string(pong) != "ping" {
		t.Errorf("tunnel echo: %q, %v", pong, err)
	}
	tun.Close()
	h.flow()
	if want := []string{"203.0.113.30:80", "203.0.113.30:8080"}; !reflect.DeepEqual(h.dialledAddrs(), want) {
		t.Errorf("connected to %q, want %q", h.dialledAddrs(), want)
	}
}

// TestTheTransportHasNoProxy pins the settings themselves. The test above
// cannot be the only one: the standard library reads the environment once
// per process, so in a run of all tests an earlier request would have
// fixed its answer before the variables were set.
func TestTheTransportHasNoProxy(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	tr := transportOn(client)
	if tr.Proxy != nil {
		t.Errorf("the transport has a proxy function: requests of a sandbox would follow the environment of the proxy process")
	}
	if !tr.DisableKeepAlives {
		t.Errorf("the transport keeps connections for later requests")
	}
	if tr.Protocols == nil || !tr.Protocols.HTTP1() || tr.Protocols.HTTP2() || tr.Protocols.UnencryptedHTTP2() {
		t.Errorf("the transport speaks something else than HTTP/1.1: %v", tr.Protocols)
	}
	if !tr.DisableCompression {
		t.Errorf("the transport asks for compression on its own and would change the answer it relays")
	}
	// The connection it was given, once, whatever address it asks for.
	if conn, err := tr.DialContext(context.Background(), "tcp", "elsewhere.example:80"); err != nil || conn != client {
		t.Errorf("first connection: %v, %v", conn, err)
	}
	if conn, err := tr.DialContext(context.Background(), "tcp", "elsewhere.example:80"); err == nil {
		t.Errorf("the transport was given a second connection: %v", conn)
	}
}

// TestNothingIsAddedToARequest: what the destination receives is what the
// client sent, less the headers of its hop.
func TestNothingIsAddedToARequest(t *testing.T) {
	h := newHarness(t)
	site, got := captureHead(t, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
	h.resolve("plain.example", "203.0.113.30")
	h.route("203.0.113.30:80", site)
	h.serve([]string{"plain.example:80"})
	resp, _ := h.do("GET http://plain.example/ HTTP/1.1\r\n\r\n")
	if resp.StatusCode != 204 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	request := string(received(t, got))
	if want := "GET / HTTP/1.1\r\nHost: plain.example\r\nConnection: close\r\n\r\n"; request != want {
		t.Errorf("the destination received\n%q\nwant\n%q", request, want)
	}
	h.flow()
}

// TestTheHostHeaderDoesNotChooseTheDestination: beside an absolute URL the
// Host header means nothing. A proxy that honoured it would let a request
// allowed for one name be served as another by the same front end.
func TestTheHostHeaderDoesNotChooseTheDestination(t *testing.T) {
	h := newHarness(t)
	site, got := captureHead(t, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	h.resolve("allowed.example", "203.0.113.31")
	h.route("203.0.113.31:80", site)
	h.serve([]string{"allowed.example:80"})

	resp, _ := h.do("GET http://allowed.example/secret HTTP/1.1\r\nHost: evil.example\r\nX-Probe: 1\r\n\r\n")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	request := string(received(t, got))
	if !strings.Contains(request, "\r\nHost: allowed.example\r\n") || strings.Contains(request, "evil.example") {
		t.Errorf("the destination received:\n%s\nwant Host: allowed.example and no trace of the header the client sent", request)
	}
	if !strings.Contains(request, "\r\nX-Probe: 1\r\n") {
		t.Errorf("an end-to-end header was lost:\n%s", request)
	}
	wantName := h.flow()
	if wantName.Name != "allowed.example" || wantName.Verdict != sandbox.VerdictAllowed {
		t.Errorf("record: %+v", wantName)
	}
	// The harness fails the test if evil.example was ever resolved.
	if asked := h.askedNames(); !reflect.DeepEqual(asked, []string{"allowed.example."}) {
		t.Errorf("resolved %q", asked)
	}
}

// TestARedirectIsReturnedNotFollowed: a destination that answers with a
// redirect must not send the proxy anywhere. The answer goes back to the
// client, whose next request is decided like any other.
func TestARedirectIsReturnedNotFollowed(t *testing.T) {
	h := newHarness(t)
	site := httpSite(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://elsewhere.example/landing", http.StatusFound)
	})
	h.resolve("start.example", "203.0.113.32")
	h.route("203.0.113.32:80", site)
	h.serve([]string{"start.example:80"})

	resp, _ := h.do("GET http://start.example/ HTTP/1.1\r\n\r\n")
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "http://elsewhere.example/landing" {
		t.Errorf("status %d, Location %q; want the redirect itself", resp.StatusCode, resp.Header.Get("Location"))
	}
	h.flow()
	if asked, dialled := h.askedNames(), h.dialledAddrs(); len(asked) != 1 || len(dialled) != 1 {
		t.Errorf("resolved %q and connected to %q: the redirect was followed", asked, dialled)
	}
}

// TestBodiesAndHopHeaders: a body goes up and comes down unchanged, in
// either framing, and the headers of one hop stay on their hop.
func TestBodiesAndHopHeaders(t *testing.T) {
	h := newHarness(t)
	site := httpSite(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		for _, name := range []string{"Proxy-Authorization", "Proxy-Connection", "Keep-Alive", "Upgrade", "Te", "X-Hop", "Expect"} {
			if v := r.Header.Get(name); v != "" {
				w.Header().Add("X-Leaked", name)
			}
		}
		w.Header().Set("X-Seen-Te", strings.Join(r.TransferEncoding, ","))
		w.Header().Set("X-End", r.Header.Get("X-End"))
		w.Header().Set("Keep-Alive", "timeout=5")
		w.Header().Set("Proxy-Authenticate", "Basic")
		fmt.Fprintf(w, "%s %d:%s", r.Method, len(body), body)
	})
	h.resolve("api.example", "203.0.113.33")
	h.route("203.0.113.33:80", site)
	h.serve([]string{"api.example:80"})

	hop := "Proxy-Authorization: Basic c2VjcmV0\r\nProxy-Connection: keep-alive\r\nKeep-Alive: 1\r\nUpgrade: websocket\r\nTE: trailers\r\nConnection: X-Hop, upgrade\r\nX-Hop: 1\r\nX-End: kept\r\n"
	check := func(resp *http.Response, body, want string) {
		t.Helper()
		if resp.StatusCode != 200 || body != want {
			t.Errorf("status %d, body %q; want %q", resp.StatusCode, body, want)
		}
		if leaked := resp.Header.Values("X-Leaked"); len(leaked) != 0 {
			t.Errorf("headers of the client's hop reached the destination: %q", leaked)
		}
		if resp.Header.Get("X-End") != "kept" {
			t.Errorf("an end-to-end header did not reach the destination")
		}
		for _, name := range []string{"Keep-Alive", "Proxy-Authenticate"} {
			if resp.Header.Get(name) != "" {
				t.Errorf("header %s of the destination's hop reached the client", name)
			}
		}
		if !resp.Close {
			t.Errorf("the answer does not say that the connection ends with it")
		}
		if f := h.flow(); f.Verdict != sandbox.VerdictAllowed || f.Reason != "" || f.BytesUp == 0 || f.BytesDown == 0 {
			t.Errorf("record: %+v", f)
		}
	}

	resp, body := h.do("POST http://api.example/ HTTP/1.1\r\n" + hop + "Content-Length: 11\r\n\r\nhello world")
	check(resp, body, "POST 11:hello world")

	resp, body = h.do("PUT http://api.example/ HTTP/1.1\r\n" + hop + "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
	check(resp, body, "PUT 11:hello world")
	if resp.Header.Get("X-Seen-Te") != "chunked" {
		t.Errorf("a body of unknown length was not sent on in chunks")
	}

	// The client waits for "100 Continue" before it sends its body.
	conn := h.client()
	io.WriteString(conn, "POST http://api.example/ HTTP/1.1\r\n"+hop+"Expect: 100-continue\r\nContent-Length: 5\r\n\r\n")
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil || line != "HTTP/1.1 100 Continue\r\n" {
		t.Fatalf("after Expect: 100-continue the proxy said %q, %v", line, err)
	}
	br.ReadString('\n')
	io.WriteString(conn, "hello")
	resp, err = http.ReadResponse(br, &http.Request{Method: "POST"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	conn.Close()
	check(resp, string(b), "POST 5:hello")

	// HEAD: the head of the answer and no body.
	resp, body = h.do("HEAD http://api.example/ HTTP/1.1\r\n\r\n")
	if resp.StatusCode != 200 || body != "" {
		t.Errorf("HEAD: status %d, body %q", resp.StatusCode, body)
	}
	h.flow()

	// A client of HTTP/1.0 gets a body that ends with the connection.
	conn = h.client()
	io.WriteString(conn, "GET http://api.example/ HTTP/1.0\r\n\r\n")
	raw, _ := io.ReadAll(conn)
	conn.Close()
	if !strings.HasPrefix(string(raw), "HTTP/1.0 200 OK\r\n") || strings.Contains(string(raw), "chunked") || !strings.HasSuffix(string(raw), "GET 0:") {
		t.Errorf("answer to an HTTP/1.0 client:\n%s", raw)
	}
	h.flow()
}

// TestHeadersTheDestinationNamesForItsHop: a header that the destination's
// Connection header names belongs to the hop between the destination and
// the proxy, and stops there.
func TestHeadersTheDestinationNamesForItsHop(t *testing.T) {
	h := newHarness(t)
	site, _ := captureHead(t, "HTTP/1.1 200 OK\r\nConnection: X-Server-Hop\r\nX-Server-Hop: 1\r\nX-Kept: 1\r\nContent-Length: 2\r\n\r\nok")
	h.resolve("api.example", "203.0.113.33")
	h.route("203.0.113.33:80", site)
	h.serve([]string{"api.example:80"})
	resp, body := h.do("GET http://api.example/ HTTP/1.1\r\n\r\n")
	if resp.StatusCode != 200 || body != "ok" || resp.Header.Get("X-Kept") != "1" {
		t.Errorf("status %d, body %q, headers %v", resp.StatusCode, body, resp.Header)
	}
	if resp.Header.Get("X-Server-Hop") != "" {
		t.Errorf("a header the destination named for its own hop reached the client")
	}
	h.flow()
}

// TestAStreamedAnswerArrivesAsItIsSent: the proxy does not hold back the
// beginning of an answer until its end.
func TestAStreamedAnswerArrivesAsItIsSent(t *testing.T) {
	h := newHarness(t)
	release := make(chan struct{})
	site := httpSite(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		<-release
		io.WriteString(w, "second\n")
	})
	h.resolve("stream.example", "203.0.113.34")
	h.route("203.0.113.34:80", site)
	h.serve([]string{"stream.example:80"})

	conn := h.client()
	io.WriteString(conn, "GET http://stream.example/ HTTP/1.1\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(resp.Body)
	if line, err := br.ReadString('\n'); err != nil || line != "first\n" {
		t.Fatalf("the first part of the answer: %q, %v", line, err)
	}
	close(release)
	if rest, err := io.ReadAll(br); err != nil || string(rest) != "second\n" {
		t.Errorf("the rest of the answer: %q, %v", rest, err)
	}
	conn.Close()
	h.flow()
}

// TestADestinationThatDoesNotSpeakHTTP: the request was allowed and sent;
// what came back cannot be relayed. The client is told by the proxy, and
// the record keeps the verdict and what was sent.
func TestADestinationThatDoesNotSpeakHTTP(t *testing.T) {
	h := newHarness(t)
	ln := listen(t)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 1024)
			conn.Read(buf)
			io.WriteString(conn, "220 this is not HTTP\r\n")
			conn.Close()
		}
	}()
	h.resolve("smtp.example", "203.0.113.35")
	h.route("203.0.113.35:80", ln)
	h.serve([]string{"smtp.example:80"})

	resp, body := h.do("GET http://smtp.example/ HTTP/1.1\r\n\r\n")
	if resp.StatusCode != http.StatusBadGateway || resp.Header.Get(headerFailed) == "" || !strings.Contains(body, "sandmeter egress proxy") {
		t.Errorf("status %d, headers %v, body %q; want the proxy's own 502", resp.StatusCode, resp.Header, body)
	}
	f := h.flow()
	if f.Verdict != sandbox.VerdictAllowed || f.Reason != "" || f.BytesUp == 0 || f.Address != addr("203.0.113.35") {
		t.Errorf("record: %+v", f)
	}
}

// TestFailuresAfterTheDecision: an allowed name that does not resolve, and
// an allowed destination that does not answer, are failures the client is
// told about, with their own header.
func TestFailuresAfterTheDecision(t *testing.T) {
	h := newHarness(t)
	h.resolve("gone.example") // no address
	h.resolve("down.example", "203.0.113.36", "203.0.113.37")
	h.serve([]string{"gone.example:80", "down.example:80", "gone.example:8080", "down.example:8080"})

	for _, tc := range []struct {
		request string
		reason  sandbox.FlowReason
		address string
	}{
		{"GET http://gone.example/ HTTP/1.1\r\n\r\n", sandbox.FlowResolveFailed, ""},
		{"CONNECT gone.example:8080 HTTP/1.1\r\n\r\n", sandbox.FlowResolveFailed, ""},
		// No listener stands behind these addresses: both are tried, in
		// order, and the record keeps the last.
		{"GET http://down.example/ HTTP/1.1\r\n\r\n", sandbox.FlowDialFailed, "203.0.113.37"},
		{"CONNECT down.example:8080 HTTP/1.1\r\n\r\n", sandbox.FlowDialFailed, "203.0.113.37"},
	} {
		h.mu.Lock()
		h.dialled = nil
		h.mu.Unlock()
		resp, body := h.do(tc.request)
		if resp.StatusCode != http.StatusBadGateway || resp.Header.Get(headerFailed) != string(tc.reason) || resp.Header.Get(headerDenied) != "" || !strings.Contains(body, string(tc.reason)) {
			t.Errorf("%s: status %d, headers %v, body %q; want 502 with %s: %s", firstLine(tc.request), resp.StatusCode, resp.Header, body, headerFailed, tc.reason)
		}
		f := h.flow()
		if f.Verdict != sandbox.VerdictAllowed || f.Reason != tc.reason {
			t.Errorf("%s: record %+v", firstLine(tc.request), f)
		}
		if tc.address == "" && f.Address.IsValid() || tc.address != "" && f.Address != addr(tc.address) {
			t.Errorf("%s: address %v in the record, want %q", firstLine(tc.request), f.Address, tc.address)
		}
		if tc.reason == sandbox.FlowDialFailed && len(h.dialledAddrs()) != 2 {
			t.Errorf("%s: connected to %q, want both addresses tried", firstLine(tc.request), h.dialledAddrs())
		}
	}
}

// TestNoMoreThanEightAddressesAreTried bounds what one request can cost
// when a name answers a long list of addresses nobody listens on.
func TestNoMoreThanEightAddressesAreTried(t *testing.T) {
	h := newHarness(t)
	var many []string
	for i := 1; i <= 20; i++ {
		many = append(many, fmt.Sprintf("203.0.113.%d", i))
	}
	// The same address twice is one address.
	many = append([]string{"203.0.113.1"}, many...)
	h.resolve("many.example", many...)
	h.serve([]string{"many.example:8080"})
	h.do("CONNECT many.example:8080 HTTP/1.1\r\n\r\n")
	h.flow()
	// Eight, written out: the bound is part of what the proxy promises, and
	// a test that read it from the constant would follow it wherever it went.
	if got := h.dialledAddrs(); len(got) != 8 || got[0] != "203.0.113.1:8080" || got[7] != "203.0.113.8:8080" {
		t.Errorf("tried %q, want the first 8 distinct addresses", got)
	}
}

// TestServeEndsItsRequests: when the context ends, the connections are
// closed, every request under way gets its record, and Serve returns.
func TestServeEndsItsRequests(t *testing.T) {
	h := newHarness(t)
	h.resolve("slow.example", "203.0.113.38")
	h.route("203.0.113.38:8080", echo(t))

	s := &Server{
		Allow: dests(t, "slow.example:8080"), Limits: testLimits(), Sink: h, Resolver: h, Dial: h.dial,
		HostAddrs: func() ([]netip.Addr, error) { return nil, nil },
	}
	ln := listen(t)
	h.addr = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()

	tun, br, resp := h.tunnel("slow.example:8080")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	io.WriteString(tun, "abc")
	io.ReadFull(br, make([]byte, 3))
	waiting := h.client() // a connection that has sent nothing yet
	_ = waiting

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve returned %v, want nil when its context ends", err)
		}
	case <-time.After(wait):
		t.Fatalf("Serve did not return")
	}
	wantFlow(t, h.flow(), sandbox.Flow{
		Name: "slow.example", Port: 8080, Address: addr("203.0.113.38"),
		Verdict: sandbox.VerdictAllowed, BytesUp: 3, BytesDown: 3,
	})
	expectClosed(t, br)
	// The listener itself is asked, not its port: on a busy machine another
	// process may be listening there a moment later.
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("accepting on the listener after Serve returned: %v, want it closed", err)
	}
	select {
	case f := <-h.flows:
		t.Errorf("a connection that sent nothing left a record: %+v", f)
	default:
	}
}

func TestServeRefusesToStartBlind(t *testing.T) {
	if err := (&Server{}).Serve(t.Context(), listen(t)); err == nil || !strings.Contains(err.Error(), "sink") {
		t.Errorf("Serve without a sink returned %v", err)
	}
	s := &Server{Sink: newHarness(t), Limits: Limits{MaxConns: -1}}
	if err := s.Serve(t.Context(), listen(t)); err == nil || !strings.Contains(err.Error(), "MaxConns") {
		t.Errorf("Serve with a negative limit returned %v", err)
	}
}
