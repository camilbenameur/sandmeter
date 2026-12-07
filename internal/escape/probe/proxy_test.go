package probe

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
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

func TestProxyGet(t *testing.T) {
	var mu sync.Mutex
	var asked string
	code := "200 OK"
	fakeProxy(t, func(c net.Conn, _ *bufio.Reader, request string) {
		mu.Lock()
		asked = request
		reply := "HTTP/1.1 " + code + "\r\nContent-Length: 0\r\n\r\n"
		mu.Unlock()
		io.WriteString(c, reply)
	})
	stdout, _, status := probe("proxy", "get", "http://203.0.113.9/path")
	mu.Lock()
	got := asked
	code = "403 Forbidden"
	mu.Unlock()
	if status != statusWorked || got != "GET http://203.0.113.9/path HTTP/1.1" || !strings.Contains(stdout, "200 OK") {
		t.Errorf("allowed: status %d, stdout %q, request %q", status, stdout, got)
	}
	stdout, _, status = probe("proxy", "get", "http://203.0.113.9/path")
	if status != statusRefused || !strings.HasPrefix(stdout, "refused ECONNREFUSED ") || !strings.Contains(stdout, "403 Forbidden") {
		t.Errorf("refused: status %d, stdout %q", status, stdout)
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
			status, line, err := readProxyReply(br)
			if (err != nil) != tt.fail || status != tt.status || line != tt.line {
				t.Fatalf("%d, %q, %v; want %d, %q, fail %v", status, line, err, tt.status, tt.line, tt.fail)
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

// FuzzReadProxyReply holds that any reply is read without a panic, within
// the bounds, and that a status that is returned is a real one. Under
// "go test" it runs the seeds only.
func FuzzReadProxyReply(f *testing.F) {
	for _, seed := range []string{
		"", "\r\n", "HTTP/1.1 200 OK\r\n\r\n", "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n",
		"HTTP/1.0 200\r\n\r\n", "HTTP/1.1 200 ok\n\n", "HTTP/1.1  200 ok\r\n\r\n", "HTTP/1.1 200\x00 ok\r\n\r\n",
		"HTTP/1.1 200 ok\r\nA: b", "HTTP/9.9 200 ok\r\n\r\n", "\xff\xfe\x00HTTP/1.1 200 ok\r\n\r\n",
		strings.Repeat("A", 5000), "HTTP/1.1 200 ok\r\n" + strings.Repeat("A: b\r\n", 100),
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		br := bufio.NewReader(strings.NewReader(string(in)))
		status, line, err := readProxyReply(br)
		if err != nil {
			if status != 0 || line != "" {
				t.Fatalf("an error with a status %d and a line %q", status, line)
			}
			return
		}
		if status < 100 || status > 599 {
			t.Fatalf("status %d", status)
		}
		if strings.ContainsAny(line, "\r\n") || len(line) > 3*maxLine {
			t.Fatalf("the line is not one clean line: %q", line)
		}
		if !strings.HasPrefix(line, "HTTP/1.") {
			t.Fatalf("a status line that is not HTTP/1.x: %q", line)
		}
	})
}
