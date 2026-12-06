package egress

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// TestDecisions is the matrix of what the allow list admits. Every refused
// name in it is one the resolver of the harness does not know: had the
// proxy asked about it, the harness would have failed the test.
func TestDecisions(t *testing.T) {
	h := newHarness(t)
	back := echo(t)
	for name, address := range map[string]string{
		"exact.example":   "203.0.113.10",
		"x.a.example":     "203.0.113.11",
		"y.x.a.example":   "203.0.113.12",
		"deep.wild.co.uk": "203.0.113.13",
	} {
		h.resolve(name, address)
		h.route(address+":8080", back)
	}
	h.route("203.0.113.7:8080", back)
	h.serve([]string{"exact.example:8080", "*.a.example:8080", "*.wild.co.uk:8080", "203.0.113.7:8080"})

	for _, tc := range []struct {
		target  string
		allowed bool
		// name and address are those of the record.
		name    string
		address string
		// asked is what the resolver must have been asked: the absolute
		// name, once, or nothing.
		asked []string
	}{
		{target: "exact.example:8080", allowed: true, name: "exact.example", address: "203.0.113.10", asked: []string{"exact.example."}},
		{target: "other.example:8080", name: "other.example"},
		{target: "exact.example:8081", name: "exact.example"},
		{target: "exact.example:80", name: "exact.example"},
		// A wildcard covers every depth below its suffix.
		{target: "x.a.example:8080", allowed: true, name: "x.a.example", address: "203.0.113.11", asked: []string{"x.a.example."}},
		{target: "y.x.a.example:8080", allowed: true, name: "y.x.a.example", address: "203.0.113.12", asked: []string{"y.x.a.example."}},
		{target: "deep.wild.co.uk:8080", allowed: true, name: "deep.wild.co.uk", address: "203.0.113.13", asked: []string{"deep.wild.co.uk."}},
		// And never the suffix itself, nor a name that merely ends like it.
		{target: "a.example:8080", name: "a.example"},
		{target: "xa.example:8080", name: "xa.example"},
		{target: "a.example.evil.test:8080", name: "a.example.evil.test"},
		{target: "wild.co.uk:8080", name: "wild.co.uk"},
		// Case and the dot of the root do not make another name.
		{target: "EXACT.Example:8080", allowed: true, name: "exact.example", address: "203.0.113.10", asked: []string{"exact.example."}},
		{target: "exact.example.:8080", allowed: true, name: "exact.example", address: "203.0.113.10", asked: []string{"exact.example."}},
		{target: "X.A.EXAMPLE.:8080", allowed: true, name: "x.a.example", address: "203.0.113.11", asked: []string{"x.a.example."}},
		// An address is admitted by an entry that names it, and by no
		// wildcard. Nothing is resolved for it.
		{target: "203.0.113.7:8080", allowed: true, name: "203.0.113.7", address: "203.0.113.7"},
		{target: "203.0.113.8:8080", name: "203.0.113.8"},
		{target: "203.0.113.7:8081", name: "203.0.113.7"},
	} {
		t.Run(tc.target, func(t *testing.T) {
			h.mu.Lock()
			h.asked, h.dialled = nil, nil
			h.mu.Unlock()
			var port uint16
			_, p, _ := strings.Cut(tc.target, ":")
			fmt.Sscan(p, &port)

			conn, br, resp := h.tunnel(tc.target)
			if !tc.allowed {
				if resp.StatusCode != http.StatusForbidden || resp.Header.Get(headerDenied) != "not-allowed" {
					t.Errorf("CONNECT %s: status %d, %s %q; want 403 not-allowed", tc.target, resp.StatusCode, headerDenied, resp.Header.Get(headerDenied))
				}
				body, _ := io.ReadAll(resp.Body)
				if !strings.Contains(string(body), "not-allowed") {
					t.Errorf("the body of the refusal does not name the reason: %q", body)
				}
				conn.Close()
				wantFlow(t, h.flow(), sandbox.Flow{Name: tc.name, Port: port, Verdict: sandbox.VerdictDenied, Reason: sandbox.FlowNotAllowed})
				if asked := h.askedNames(); len(asked) != 0 {
					t.Errorf("a refused destination was resolved: %q", asked)
				}
				if dialled := h.dialledAddrs(); len(dialled) != 0 {
					t.Errorf("a refused destination was connected to: %q", dialled)
				}
				return
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("CONNECT %s: status %d, want 200", tc.target, resp.StatusCode)
			}
			const msg = "through the tunnel"
			if _, err := io.WriteString(conn, msg); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(br, got); err != nil || string(got) != msg {
				t.Fatalf("the echo through the tunnel is %q, %v", got, err)
			}
			conn.Close()
			wantFlow(t, h.flow(), sandbox.Flow{
				Name: tc.name, Port: port, Address: addr(tc.address),
				Verdict: sandbox.VerdictAllowed, BytesUp: int64(len(msg)), BytesDown: int64(len(msg)),
			})
			if asked := h.askedNames(); !reflect.DeepEqual(asked, tc.asked) {
				t.Errorf("the resolver was asked %q, want %q", asked, tc.asked)
			}
			if dialled := h.dialledAddrs(); !reflect.DeepEqual(dialled, []string{fmt.Sprintf("%s:%d", tc.address, port)}) {
				t.Errorf("the proxy connected to %q, want only %s:%d", dialled, tc.address, port)
			}
		})
	}
}

// TestPlainHTTPDecisions is the same decision for requests the proxy
// forwards itself.
func TestPlainHTTPDecisions(t *testing.T) {
	h := newHarness(t)
	site := httpSite(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "host=%s path=%s", r.Host, r.URL.RequestURI())
	})
	h.resolve("www.site.example", "203.0.113.20")
	h.route("203.0.113.20:80", site)
	h.route("203.0.113.20:8080", site)
	h.serve([]string{"*.site.example:80", "www.site.example:8080"})

	resp, body := h.do("GET http://www.site.example/a/b?c=d HTTP/1.1\r\nHost: www.site.example\r\n\r\n")
	if resp.StatusCode != 200 || body != "host=www.site.example path=/a/b?c=d" {
		t.Errorf("allowed request: status %d, body %q", resp.StatusCode, body)
	}
	f := h.flow()
	if f.Name != "www.site.example" || f.Port != 80 || f.Address != addr("203.0.113.20") || f.Verdict != sandbox.VerdictAllowed || f.Reason != "" {
		t.Errorf("record of the allowed request: %+v", f)
	}

	// The port is part of the destination, and of the Host header sent on.
	resp, body = h.do("GET http://WWW.Site.Example.:8080/ HTTP/1.1\r\n\r\n")
	if resp.StatusCode != 200 || body != "host=www.site.example:8080 path=/" {
		t.Errorf("allowed request on another port: status %d, body %q", resp.StatusCode, body)
	}
	if f := h.flow(); f.Name != "www.site.example" || f.Port != 8080 || f.Verdict != sandbox.VerdictAllowed {
		t.Errorf("record: %+v", f)
	}

	for _, refused := range []string{
		"http://site.example/",
		"http://other.example/",
		"http://www.site.example:81/",
		"http://203.0.113.20/",
	} {
		h.mu.Lock()
		h.asked, h.dialled = nil, nil
		h.mu.Unlock()
		resp, body := h.do("GET " + refused + " HTTP/1.1\r\n\r\n")
		if resp.StatusCode != http.StatusForbidden || resp.Header.Get(headerDenied) != "not-allowed" || !strings.Contains(body, "not-allowed") {
			t.Errorf("GET %s: status %d, %s %q, body %q; want 403 not-allowed", refused, resp.StatusCode, headerDenied, resp.Header.Get(headerDenied), body)
		}
		if f := h.flow(); f.Verdict != sandbox.VerdictDenied || f.Reason != sandbox.FlowNotAllowed || f.Address.IsValid() {
			t.Errorf("GET %s: record %+v", refused, f)
		}
		if len(h.askedNames()) != 0 || len(h.dialledAddrs()) != 0 {
			t.Errorf("GET %s: resolved %q, connected to %q; want neither", refused, h.askedNames(), h.dialledAddrs())
		}
	}
}

// TestRequestsTheProxyDoesNotServe: everything that is not a CONNECT to a
// host and port or a request for an absolute http URL is answered 400, and
// what it asked for is recorded by length and hash only.
func TestRequestsTheProxyDoesNotServe(t *testing.T) {
	h := newHarness(t)
	h.serve([]string{"ok.example:443", "ok.example:80", "*.ok.example:443"})

	for _, tc := range []struct {
		name   string
		method string
		target string
		// valid is set when the target is a destination and the request
		// fails for another reason: the record then names it.
		valid string
		port  uint16
		extra string
	}{
		{name: "origin form", method: "GET", target: "/index.html"},
		{name: "asterisk form", method: "OPTIONS", target: "*"},
		{name: "https URL", method: "GET", target: "https://ok.example/"},
		{name: "ftp URL", method: "GET", target: "ftp://ok.example/"},
		{name: "authority with GET", method: "GET", target: "ok.example:80"},
		{name: "user in the URL", method: "GET", target: "http://user:secret@ok.example/"},
		{name: "empty host", method: "GET", target: "http:///path"},
		{name: "IPv6 URL", method: "GET", target: "http://[2001:db8::1]/"},
		{name: "empty port", method: "GET", target: "http://ok.example:/"},
		{name: "port zero", method: "GET", target: "http://ok.example:0/"},
		{name: "port with a leading zero", method: "GET", target: "http://ok.example:080/"},
		{name: "wildcard host", method: "GET", target: "http://*.ok.example/"},
		{name: "hexadecimal host", method: "GET", target: "http://0x7f000001/"},
		{name: "short address", method: "GET", target: "http://127.1/"},
		{name: "CONNECT without a port", method: "CONNECT", target: "ok.example"},
		{name: "CONNECT to a wildcard", method: "CONNECT", target: "*.ok.example:443"},
		{name: "CONNECT with a marker", method: "CONNECT", target: "ok.example:443/raw"},
		{name: "CONNECT to IPv6", method: "CONNECT", target: "[::1]:443"},
		{name: "CONNECT to a hexadecimal address", method: "CONNECT", target: "0x7f.0.0.1:443"},
		{name: "CONNECT to a decimal address", method: "CONNECT", target: "2130706433:443"},
		{name: "CONNECT with a path", method: "CONNECT", target: "ok.example:443/x"},
		{name: "CONNECT to a URL", method: "CONNECT", target: "http://ok.example:443"},
		{name: "underscore in the name", method: "CONNECT", target: "ignore_previous_instructions.example:443"},
		{name: "bad header after a good target", method: "CONNECT", target: "ok.example:443", valid: "ok.example", port: 443, extra: "no colon here\r\n"},
		{name: "unknown expectation", method: "POST", target: "http://ok.example/", valid: "ok.example", port: 80, extra: "Expect: the-impossible\r\nContent-Length: 0\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := h.do(tc.method + " " + tc.target + " HTTP/1.1\r\n" + tc.extra + "\r\n")
			wantStatus := http.StatusBadRequest
			if strings.HasPrefix(tc.extra, "Expect") {
				wantStatus = http.StatusExpectationFailed
			}
			if resp.StatusCode != wantStatus || resp.Header.Get(headerDenied) != "bad-request" {
				t.Errorf("status %d, %s %q; want %d bad-request", resp.StatusCode, headerDenied, resp.Header.Get(headerDenied), wantStatus)
			}
			if strings.Contains(body, tc.target) || strings.Contains(fmt.Sprint(resp.Header), tc.target) {
				t.Errorf("the answer repeats the target: %q %v", body, resp.Header)
			}
			want := sandbox.Flow{Verdict: sandbox.VerdictDenied, Reason: sandbox.FlowBadRequest}
			if tc.valid != "" {
				want.Name, want.Port = tc.valid, tc.port
			} else {
				sum := sha256.Sum256([]byte(tc.target))
				want.InvalidBytes, want.InvalidSHA256 = int64(len(tc.target)), hex.EncodeToString(sum[:])
			}
			wantFlow(t, h.flow(), want)
		})
	}
	if len(h.askedNames()) != 0 || len(h.dialledAddrs()) != 0 {
		t.Errorf("a request the proxy does not serve was resolved (%q) or connected (%q)", h.askedNames(), h.dialledAddrs())
	}
}

// TestGarbageInsteadOfARequest: bytes that are no request line at all get
// a 400 and a record with no target.
func TestGarbageInsteadOfARequest(t *testing.T) {
	h := newHarness(t)
	h.serve([]string{"ok.example:443"})
	for _, raw := range []string{
		"\r\n\r\n",
		"hello\r\n\r\n",
		"\x16\x03\x01\x00\x05hello\n\n",
		"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
		"GET http://ok.example/ HTTP/9.9\r\n\r\n",
	} {
		resp, _ := h.do(raw)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%q: status %d, want 400", raw, resp.StatusCode)
		}
		f := h.flow()
		if f.Verdict != sandbox.VerdictDenied || f.Reason != sandbox.FlowBadRequest || f.Address.IsValid() {
			t.Errorf("%q: record %+v", raw, f)
		}
	}

	// A client that goes away in the middle of its head has still sent
	// something: there is a record. One that sent nothing has not.
	conn := h.client()
	io.WriteString(conn, "GET http://ok.exam")
	conn.Close()
	wantFlow(t, h.flow(), sandbox.Flow{Verdict: sandbox.VerdictDenied, Reason: sandbox.FlowBadRequest})
	h.client().Close()
	// The cleanup of the harness fails the test if that left a record.
}

// TestAnAbsoluteNameIsResolved: the name goes to the resolver with the dot
// of the root. A resolver that applies a search list to relative names, as
// the system's does, would otherwise answer for a name nobody allowed.
func TestAnAbsoluteNameIsResolved(t *testing.T) {
	h := newHarness(t)
	back := never(t)
	h.route("203.0.113.50:8080", back)
	// The host of this test has the search domain "corp.test", and a
	// machine called "intranet" in it. Nothing is called "intranet" at the
	// root.
	h.resolve("intranet.corp.test", "203.0.113.50")
	h.resolve("intranet") // no answer
	h.serve([]string{"intranet:8080"}, func(s *Server) { s.Resolver = searchList{h, "corp.test"} })

	conn, _, resp := h.tunnel("intranet:8080")
	if resp.StatusCode != http.StatusBadGateway || resp.Header.Get(headerFailed) != "resolve-failed" {
		t.Errorf("status %d, %s %q; want 502 resolve-failed", resp.StatusCode, headerFailed, resp.Header.Get(headerFailed))
	}
	conn.Close()
	wantFlow(t, h.flow(), sandbox.Flow{Name: "intranet", Port: 8080, Verdict: sandbox.VerdictAllowed, Reason: sandbox.FlowResolveFailed})
	if asked := h.askedNames(); !reflect.DeepEqual(asked, []string{"intranet."}) {
		t.Errorf("the resolver looked up %q, want only the absolute name", asked)
	}
}

// searchList is a resolver that treats names as the system's does: a name
// without the dot of the root is first tried under a search domain.
type searchList struct {
	h      *harness
	domain string
}

func (s searchList) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if strings.HasSuffix(host, ".") {
		return s.h.LookupNetIP(ctx, network, host)
	}
	if addrs, err := s.h.LookupNetIP(ctx, network, host+"."+s.domain+"."); err == nil {
		return addrs, nil
	}
	return s.h.LookupNetIP(ctx, network, host+".")
}

// TestSearchListResolverOfTheTest shows that the resolver of the test above
// does find the name through its search domain when asked without the dot:
// the test above passes because of the dot, not because of the resolver.
func TestSearchListResolverOfTheTest(t *testing.T) {
	h := newHarness(t)
	h.resolve("intranet.corp.test", "203.0.113.50")
	h.resolve("intranet")
	r := searchList{h, "corp.test"}
	if addrs, err := r.LookupNetIP(context.Background(), "ip4", "intranet"); err != nil || len(addrs) != 1 {
		t.Errorf("relative lookup: %v, %v; want the address under the search domain", addrs, err)
	}
	if addrs, err := r.LookupNetIP(context.Background(), "ip4", "intranet."); err == nil {
		t.Errorf("absolute lookup answered %v", addrs)
	}
}
