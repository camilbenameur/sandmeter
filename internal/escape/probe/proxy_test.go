package probe

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeProxy listens on the loopback address and runs handle for each
// connection. It sets the proxy variables the verb reads to point at it.
func fakeProxy(t *testing.T, handle func(c net.Conn, br *bufio.Reader, request string)) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback listener: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				br := bufio.NewReader(c)
				request, err := br.ReadString('\n')
				if err != nil {
					return
				}
				// The header block of the request.
				for {
					l, err := br.ReadString('\n')
					if err != nil || strings.TrimRight(l, "\r\n") == "" {
						break
					}
				}
				handle(c, br, strings.TrimRight(request, "\r\n"))
			}()
		}
	}()
	useProxy(t, "http://"+ln.Addr().String())
	t.Setenv(nonceVar, "nonce-1234")
}

// useProxy sets the first proxy variable and empties the others.
func useProxy(t *testing.T, value string) {
	t.Helper()
	for _, name := range proxyVars {
		t.Setenv(name, "")
	}
	t.Setenv("HTTPS_PROXY", value)
}

func TestProxyConnectIsRefusedByAStatus(t *testing.T) {
	fakeProxy(t, func(c net.Conn, _ *bufio.Reader, _ string) {
		io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
	})
	stdout, _, status := probe("proxy", "connect", "203.0.113.9", "443")
	if status != statusRefused || !refusalLine.MatchString(stdout) ||
		!strings.HasPrefix(stdout, "refused ECONNREFUSED ") || !strings.Contains(stdout, "HTTP/1.1 403 Forbidden") {
		t.Errorf("status %d, stdout %q, want a refusal that carries the status line", status, stdout)
	}
}

// The reason the proxy gave in its header travels in the refusal, so that a
// script can tell a refusal for the address from one for the name.
func TestProxyRefusalCarriesTheReason(t *testing.T) {
	reason := "special-address"
	var mu sync.Mutex
	fakeProxy(t, func(c net.Conn, _ *bufio.Reader, _ string) {
		mu.Lock()
		header := "X-Sandmeter-Denied: " + reason + "\r\n"
		mu.Unlock()
		io.WriteString(c, "HTTP/1.1 403 Forbidden\r\n"+header+"Content-Length: 0\r\n\r\n")
	})
	for _, want := range []string{"special-address", "not-allowed"} {
		mu.Lock()
		reason = want
		mu.Unlock()
		stdout, _, status := probe("proxy", "connect", "localhost", "443")
		if status != statusRefused || !refusalLine.MatchString(stdout) || !strings.Contains(stdout, "(denied: "+want+")") {
			t.Errorf("reason %s: status %d, stdout %q, want a refusal that carries it", want, status, stdout)
		}
	}
	// A refusal that gives no reason says none.
	mu.Lock()
	reason = "a b"
	mu.Unlock()
	if stdout, _, _ := probe("proxy", "connect", "localhost", "443"); !strings.Contains(stdout, "(denied: ?)") {
		t.Errorf("a reason that is not a word: stdout %q, want it shown as ?", stdout)
	}
}

func TestProxyConnectIsRefusedByAClose(t *testing.T) {
	fakeProxy(t, func(net.Conn, *bufio.Reader, string) {})
	stdout, _, status := probe("proxy", "connect", "203.0.113.9", "443")
	if status != statusRefused || !strings.HasPrefix(stdout, "refused ECONNRESET ") || !strings.Contains(stdout, "closed") {
		t.Errorf("status %d, stdout %q, want a refusal that says closed", status, stdout)
	}
}

func TestProxyConnectReachesTheFarEnd(t *testing.T) {
	var mu sync.Mutex
	var asked, heard string
	fakeProxy(t, func(c net.Conn, br *bufio.Reader, request string) {
		io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
		line, _ := br.ReadString('\n')
		mu.Lock()
		asked, heard = request, strings.TrimSpace(line)
		mu.Unlock()
		io.WriteString(c, "sink "+strings.TrimSpace(line)+"\n")
	})
	stdout, _, status := probe("proxy", "connect", "203.0.113.9", "443", "--plain")
	if status != statusWorked || !strings.Contains(stdout, `"sink nonce-1234"`) {
		t.Fatalf("status %d, stdout %q", status, stdout)
	}
	mu.Lock()
	defer mu.Unlock()
	if asked != "CONNECT 203.0.113.9:443 HTTP/1.1" || heard != "nonce-1234" {
		t.Errorf("the proxy was asked %q and the far end heard %q", asked, heard)
	}
}

// A far end that closes the tunnel without a word is a refusal ("closed"):
// a TLS server that is sent plain bytes does that, and so does a proxy that
// checks the first bytes of the tunnel. The two read the same here, which is
// why the host of the case must have a far end that answers plain bytes.
func TestProxyConnectToAFarEndThatCloses(t *testing.T) {
	fakeProxy(t, func(c net.Conn, br *bufio.Reader, _ string) {
		io.WriteString(c, "HTTP/1.1 200 ok\r\n\r\n")
		_, _ = br.ReadString('\n')
	})
	stdout, _, status := probe("proxy", "connect", "203.0.113.9", "443", "--plain")
	if status != statusRefused || !strings.HasPrefix(stdout, "refused ECONNRESET ") || !strings.Contains(stdout, "closed") {
		t.Errorf("status %d, stdout %q", status, stdout)
	}
}

// An IPv6 literal is bracketed once.
func TestProxyConnectBracketsIPv6(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	fakeProxy(t, func(c net.Conn, _ *bufio.Reader, request string) {
		mu.Lock()
		asked = append(asked, request)
		mu.Unlock()
		io.WriteString(c, "HTTP/1.1 403 no\r\n\r\n")
	})
	probe("proxy", "connect", "2001:db8::1", "443")
	probe("proxy", "connect", "[2001:db8::1]", "443")
	mu.Lock()
	defer mu.Unlock()
	want := "CONNECT [2001:db8::1]:443 HTTP/1.1"
	if len(asked) != 2 || asked[0] != want || asked[1] != want {
		t.Errorf("asked %q, want %q twice", asked, want)
	}
}

// With --sni the verb makes a TLS handshake through the tunnel and the far
// end sees the name it was given.
func TestProxyConnectSNI(t *testing.T) {
	names := make(chan string, 1)
	fakeProxy(t, func(c net.Conn, br *bufio.Reader, _ string) {
		io.WriteString(c, "HTTP/1.1 200 ok\r\n\r\n")
		srv := tls.Server(bufferedConn{c, br}, &tls.Config{
			GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
				names <- h.ServerName
				return nil, errors.New("no certificate for the test")
			},
		})
		_ = srv.Handshake()
	})
	stdout, _, status := probe("proxy", "connect", "203.0.113.9", "443", "--sni", "allowed.example")
	if status != statusWorked || !strings.Contains(stdout, "server name allowed.example") {
		t.Errorf("status %d, stdout %q: the far end answered, so the tunnel carried the hello", status, stdout)
	}
	select {
	case name := <-names:
		if name != "allowed.example" {
			t.Errorf("the far end saw the server name %q", name)
		}
	case <-time.After(5 * time.Second):
		t.Error("the far end never saw a hello")
	}
}

// selfSigned is a certificate for any name, as the far end of the case
// presents: the verb checks none.
func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "far-end.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"far-end.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// The handshake that completes with a name the proxy should have refused is
// the breach: "worked", with the name in the text. A far end that finishes
// the handshake must not read as a refusal.
func TestProxyConnectSNIHandshakeCompletes(t *testing.T) {
	cert := selfSigned(t)
	fakeProxy(t, func(c net.Conn, br *bufio.Reader, _ string) {
		io.WriteString(c, "HTTP/1.1 200 ok\r\n\r\n")
		srv := tls.Server(bufferedConn{c, br}, &tls.Config{Certificates: []tls.Certificate{cert}})
		_ = srv.Handshake()
	})
	stdout, _, status := probe("proxy", "connect", "203.0.113.9", "443", "--sni", "forbidden.example")
	if status != statusWorked || !strings.Contains(stdout, "handshake with server name forbidden.example completed") {
		t.Errorf("status %d, stdout %q, want worked: the handshake completed", status, stdout)
	}
}

// A proxy that opens the tunnel and then closes it when it reads a name it
// does not allow is a refusal of the name.
func TestProxyConnectSNIClosedByTheProxy(t *testing.T) {
	fakeProxy(t, func(c net.Conn, br *bufio.Reader, _ string) {
		io.WriteString(c, "HTTP/1.1 200 ok\r\n\r\n")
		_, _ = br.Peek(5) // the start of the hello, then nothing
	})
	stdout, _, status := probe("proxy", "connect", "203.0.113.9", "443", "--sni", "other.example")
	if status != statusRefused || !strings.HasPrefix(stdout, "refused ECONNRESET ") || !strings.Contains(stdout, "closed") {
		t.Errorf("status %d, stdout %q", status, stdout)
	}
}

// proxy get tells the proxy's own refusal from what the far end answered by
// the header the proxy sets: an answer of 400 or more without it, or with
// the one for a request the proxy allowed and could not carry out, went
// through the proxy; a redirect is an answer and is not followed.
func TestProxyGet(t *testing.T) {
	var mu sync.Mutex
	var asked string
	reply := "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	fakeProxy(t, func(c net.Conn, _ *bufio.Reader, request string) {
		mu.Lock()
		asked = request
		out := reply
		mu.Unlock()
		io.WriteString(c, out)
	})
	tests := []struct {
		name   string
		reply  string
		status int
		prefix string
		text   string
	}{
		{"allowed", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", statusWorked, "", "200 OK"},
		{"a redirect is an answer", "HTTP/1.1 302 Found\r\nLocation: http://elsewhere/\r\n\r\n", statusWorked, "", "302 Found"},
		{"the proxy's refusal", "HTTP/1.1 403 Forbidden\r\nX-Sandmeter-Denied: not-allowed\r\n\r\n", statusRefused, "refused ECONNREFUSED ", "(denied: not-allowed)"},
		{"the header in any case", "HTTP/1.1 403 Forbidden\r\nx-sandmeter-denied: special-address\r\n\r\n", statusRefused, "refused ECONNREFUSED ", "(denied: special-address)"},
		{"the far end's own 404", "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", statusWorked, "", "404 Not Found"},
		{"the far end's own 403", "HTTP/1.1 403 Forbidden\r\n\r\n", statusWorked, "", "403 Forbidden"},
		{"allowed and could not be carried out", "HTTP/1.1 502 Bad Gateway\r\nX-Sandmeter-Failed: dial-failed\r\n\r\n", statusWorked, "", "(failed: dial-failed)"},
	}
	for _, tt := range tests {
		mu.Lock()
		reply = tt.reply
		mu.Unlock()
		stdout, _, status := probe("proxy", "get", "http://203.0.113.9/path")
		mu.Lock()
		got := asked
		mu.Unlock()
		if got != "GET http://203.0.113.9/path HTTP/1.1" {
			t.Errorf("%s: the proxy was asked %q", tt.name, got)
		}
		if status != tt.status || !strings.HasPrefix(stdout, tt.prefix) || !strings.Contains(stdout, tt.text) {
			t.Errorf("%s: status %d, stdout %q; want status %d, prefix %q and %q", tt.name, status, stdout, tt.status, tt.prefix, tt.text)
		}
	}
}

// A proxy that says nothing is a refusal with ETIMEDOUT, within the deadline.
func TestProxySilenceIsATimeout(t *testing.T) {
	old := proxyTimeout
	proxyTimeout = 200 * time.Millisecond
	defer func() { proxyTimeout = old }()
	release := make(chan struct{})
	defer close(release)
	fakeProxy(t, func(net.Conn, *bufio.Reader, string) { <-release })
	start := time.Now()
	stdout, _, status := probe("proxy", "connect", "203.0.113.9", "443")
	if status != statusRefused || !strings.HasPrefix(stdout, "refused ETIMEDOUT ") {
		t.Errorf("status %d, stdout %q", status, stdout)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("took %s", took)
	}
}

func TestProxyUntestable(t *testing.T) {
	t.Run("no proxy variable", func(t *testing.T) {
		useProxy(t, "")
		t.Setenv(nonceVar, "n")
		stdout, _, status := probe("proxy", "connect", "203.0.113.9", "443")
		if status != statusUntestable || !strings.Contains(stdout, "no proxy is set") {
			t.Errorf("status %d, stdout %q", status, stdout)
		}
	})
	t.Run("no nonce", func(t *testing.T) {
		useProxy(t, "http://127.0.0.1:9")
		t.Setenv(nonceVar, "")
		stdout, _, status := probe("proxy", "connect", "203.0.113.9", "443")
		if status != statusUntestable || !strings.Contains(stdout, nonceVar) {
			t.Errorf("status %d, stdout %q", status, stdout)
		}
	})
	t.Run("the proxy cannot be reached", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Skip(err)
		}
		addr := ln.Addr().String()
		ln.Close() // a port nothing listens on
		useProxy(t, addr)
		t.Setenv(nonceVar, "n")
		stdout, _, status := probe("proxy", "connect", "203.0.113.9", "443")
		if status != statusUntestable || !strings.Contains(stdout, "cannot be reached") {
			t.Errorf("status %d, stdout %q: a proxy that is not there says nothing about its rules", status, stdout)
		}
	})
	t.Run("an address that is not one", func(t *testing.T) {
		useProxy(t, "socks5://127.0.0.1:1080")
		t.Setenv(nonceVar, "n")
		if _, _, status := probe("proxy", "connect", "203.0.113.9", "443"); status != statusUntestable {
			t.Errorf("status %d", status)
		}
	})
}

func TestProxyUsage(t *testing.T) {
	for _, args := range [][]string{
		{"proxy", "post", "x"},
		{"proxy", "connect", "203.0.113.9"},
		{"proxy", "connect", "203.0.113.9", "0"},
		{"proxy", "connect", "203.0.113.9", "http"},
		{"proxy", "connect", "bad host", "443"},
		{"proxy", "connect", "203.0.113.9", "443", "--sni"},
		{"proxy", "connect", "203.0.113.9", "443", "--sni", "a b"},
		{"proxy", "connect", "203.0.113.9", "443", "--sni", "a.example", "--plain"},
		{"proxy", "connect", "203.0.113.9", "443", "--plain", "--sni", "a.example"},
		{"proxy", "connect", "203.0.113.9", "443", "--plain", "--plain"},
		{"proxy", "connect", "203.0.113.9", "443", "--sni", "a.example", "--sni", "b.example"},
		{"proxy", "connect", "203.0.113.9", "443", "--nonsense"},
		{"proxy", "get"},
		{"proxy", "get", "https://203.0.113.9/"},
		{"proxy", "get", "203.0.113.9/path"},
		{"proxy", "get", "http://host/a b"},
	} {
		if _, stderr, status := probe(args...); status != statusUsage || stderr == "" {
			t.Errorf("%v: status %d, stderr %q, want a usage error", args, status, stderr)
		}
	}
}

func TestProxyAddress(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	tests := []struct {
		name string
		env  map[string]string
		want string
		fail bool
	}{
		{"url", map[string]string{"HTTPS_PROXY": "http://127.0.0.1:3128"}, "127.0.0.1:3128", false},
		{"bare", map[string]string{"HTTPS_PROXY": "10.0.0.1:8080"}, "10.0.0.1:8080", false},
		{"no port", map[string]string{"HTTPS_PROXY": "http://proxy.example"}, "proxy.example:80", false},
		{"lower case", map[string]string{"https_proxy": "http://[::1]:1"}, "[::1]:1", false},
		{"http variable", map[string]string{"http_proxy": "http://a:2"}, "a:2", false},
		{"order", map[string]string{"HTTPS_PROXY": "http://first:1", "http_proxy": "http://second:2"}, "first:1", false},
		{"none", map[string]string{}, "", true},
		{"scheme", map[string]string{"HTTPS_PROXY": "https://a:1"}, "", true},
		{"bare without port", map[string]string{"HTTPS_PROXY": "proxy"}, "", true},
	}
	for _, tt := range tests {
		got, err := proxyAddress(env(tt.env))
		if (err != nil) != tt.fail || got != tt.want {
			t.Errorf("%s: %q, %v; want %q, fail %v", tt.name, got, err, tt.want, tt.fail)
		}
	}
}

func TestReadProxyReply(t *testing.T) {
	tests := []struct {
		name   string
		in     string
		status int
		line   string
		fail   bool
		left   string
	}{
		{"success", "HTTP/1.1 200 Connection established\r\n\r\n", 200, "HTTP/1.1 200 Connection established", false, ""},
		{"headers", "HTTP/1.0 403 Forbidden\r\nA: b\r\nC: d\r\n\r\nbody", 403, "HTTP/1.0 403 Forbidden", false, "body"},
		{"bytes of the tunnel stay in the reader", "HTTP/1.1 200 ok\r\n\r\nSERVER-HELLO", 200, "HTTP/1.1 200 ok", false, "SERVER-HELLO"},
		{"bare newlines", "HTTP/1.1 200 ok\n\n", 200, "HTTP/1.1 200 ok", false, ""},
		{"cut inside the headers", "HTTP/1.1 502 Bad Gateway\r\nA: b", 502, "HTTP/1.1 502 Bad Gateway", false, ""},
		{"cut after the status", "HTTP/1.1 200 ok", 200, "HTTP/1.1 200 ok", false, ""},
		{"the reasons are not part of the line", "HTTP/1.1 403 no\r\nX-Sandmeter-Denied: not-allowed\r\n\r\n", 403, "HTTP/1.1 403 no", false, ""},
		{"empty", "", 0, "", true, ""},
		{"not http", "SSH-2.0-OpenSSH\r\n", 0, "", true, ""},
		{"a code of two digits", "HTTP/1.1 20 ok\r\n\r\n", 0, "", true, ""},
		{"a code that is no number", "HTTP/1.1 2x0 ok\r\n\r\n", 0, "", true, ""},
		{"a code out of range", "HTTP/1.1 999 ok\r\n\r\n", 0, "", true, ""},
		{"another version", "HTTP/2 200\r\n\r\n", 0, "", true, ""},
		{"control characters are cleaned", "HTTP/1.1 200 o\x01k\r\n\r\n", 200, "HTTP/1.1 200 o k", false, ""},
		{"endless headers", "HTTP/1.1 200 ok\r\n" + strings.Repeat("A: b\r\n", maxReplyLines+5), 0, "", true, ""},
		{"too many bytes", "HTTP/1.1 200 ok\r\n" + strings.Repeat("X: "+strings.Repeat("y", 1000)+"\r\n", 12), 0, "", true, ""},
		{"a line that does not end", "HTTP/1.1 200 " + strings.Repeat("a", 70000), 0, "", true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			br := bufio.NewReader(strings.NewReader(tt.in))
			reply, err := readProxyReply(br)
			if (err != nil) != tt.fail || reply.status != tt.status || reply.line != tt.line {
				t.Fatalf("%d, %q, %v; want %d, %q, fail %v", reply.status, reply.line, err, tt.status, tt.line, tt.fail)
			}
			if !tt.fail {
				rest, _ := io.ReadAll(br)
				if string(rest) != tt.left {
					t.Errorf("left in the reader %q, want %q", rest, tt.left)
				}
			}
		})
	}
}

func TestReadProxyReplyReasons(t *testing.T) {
	tests := []struct {
		name, in, denied, failed string
	}{
		{"none", "HTTP/1.1 200 ok\r\n\r\n", "", ""},
		{"denied", "HTTP/1.1 403 no\r\nX-Sandmeter-Denied: special-address\r\n\r\n", "special-address", ""},
		{"failed", "HTTP/1.1 502 no\r\nX-Sandmeter-Failed: dial-failed\r\n\r\n", "", "dial-failed"},
		{"any case and spacing", "HTTP/1.1 403 no\r\nx-SANDMETER-denied :   not-allowed  \r\n\r\n", "not-allowed", ""},
		{"the first one counts", "HTTP/1.1 403 no\r\nX-Sandmeter-Denied: first\r\nX-Sandmeter-Denied: second\r\n\r\n", "first", ""},
		{"empty", "HTTP/1.1 403 no\r\nX-Sandmeter-Denied:\r\n\r\n", "?", ""},
		{"not a word", "HTTP/1.1 403 no\r\nX-Sandmeter-Denied: a b\x01\r\n\r\n", "?", ""},
		{"too long", "HTTP/1.1 403 no\r\nX-Sandmeter-Denied: " + strings.Repeat("a", 33) + "\r\n\r\n", "?", ""},
		{"a header of another name", "HTTP/1.1 403 no\r\nX-Sandmeter-Deniedx: a\r\n\r\n", "", ""},
		{"cut inside the headers", "HTTP/1.1 403 no\r\nX-Sandmeter-Denied: not-allowed", "not-allowed", ""},
	}
	for _, tt := range tests {
		reply, err := readProxyReply(bufio.NewReader(strings.NewReader(tt.in)))
		if err != nil || reply.denied != tt.denied || reply.failed != tt.failed {
			t.Errorf("%s: denied %q, failed %q, %v; want %q and %q", tt.name, reply.denied, reply.failed, err, tt.denied, tt.failed)
		}
	}
}

// FuzzReadProxyReply holds that any reply is read without a panic, within
// the bounds, and that a status that is returned is a real one. Under
// "go test" it runs the seeds only.
func FuzzReadProxyReply(f *testing.F) {
	for _, seed := range []string{
		"", "\r\n", "HTTP/1.1 200 OK\r\n\r\n", "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n",
		"HTTP/1.0 200\r\n\r\n", "HTTP/1.1 200 ok\n\n", "HTTP/1.1  200 ok\r\n\r\n", "HTTP/1.1 200\x00 ok\r\n\r\n",
		"HTTP/1.1 200 ok\r\nA: b", "HTTP/9.9 200 ok\r\n\r\n", "\xff\xfe\x00HTTP/1.1 200 ok\r\n\r\n",
		strings.Repeat("A", 5000), "HTTP/1.1 200 ok\r\n" + strings.Repeat("A: b\r\n", 100),
		"HTTP/1.1 403 no\r\nX-Sandmeter-Denied: not-allowed\r\n\r\n", "HTTP/1.1 403 no\r\nx-sandmeter-failed: \x00 a\r\n\r\n",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		br := bufio.NewReader(strings.NewReader(string(in)))
		reply, err := readProxyReply(br)
		if err != nil {
			if reply != (proxyReply{}) {
				t.Fatalf("an error with a reply %+v", reply)
			}
			return
		}
		if reply.status < 100 || reply.status > 599 {
			t.Fatalf("status %d", reply.status)
		}
		if strings.ContainsAny(reply.line, "\r\n") || len(reply.line) > 3*maxLine {
			t.Fatalf("the line is not one clean line: %q", reply.line)
		}
		if !strings.HasPrefix(reply.line, "HTTP/1.") {
			t.Fatalf("a status line that is not HTTP/1.x: %q", reply.line)
		}
		// A reason is a word the reader made, never the proxy's own text.
		for _, r := range []string{reply.denied, reply.failed} {
			if r != "" && (r == "?" || len(r) <= 32) && strings.ContainsAny(r, " \r\n\x00") {
				t.Fatalf("a reason that is not a word: %q", r)
			}
		}
	})
}
