package egress

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// clientHello returns the ClientHello that a client of the standard
// library sends with cfg: the whole first record, as it goes on the wire.
func clientHello(t testing.TB, cfg *tls.Config) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		_ = tls.Client(client, cfg).Handshake()
		client.Close()
	}()
	_ = server.SetDeadline(time.Now().Add(wait))
	header := make([]byte, 5)
	if _, err := io.ReadFull(server, header); err != nil {
		t.Fatalf("reading the client's first record: %v", err)
	}
	body := make([]byte, binary.BigEndian.Uint16(header[3:]))
	if _, err := io.ReadFull(server, body); err != nil {
		t.Fatalf("reading the client's first record: %v", err)
	}
	if header[0] != 22 || body[0] != 1 {
		t.Fatalf("the client's first record is not a ClientHello (record type %d, message type %d)", header[0], body[0])
	}
	return append(header, body...)
}

func helloFor(t testing.TB, serverName string) []byte {
	t.Helper()
	return clientHello(t, &tls.Config{ServerName: serverName, InsecureSkipVerify: true})
}

// hiddenHello returns a ClientHello that names publicName in clear and
// carries its real server name encrypted, for a front end that would have
// the key: the handshake of a client that uses Encrypted Client Hello.
func hiddenHello(t testing.TB, publicName, realName string) []byte {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// An ECHConfig (RFC 9849, section 4) for X25519, HKDF-SHA256 and
	// AES-128-GCM, in a list of one.
	var contents []byte
	contents = append(contents, 7)       // config_id
	contents = append(contents, 0, 0x20) // kem_id: DHKEM(X25519, HKDF-SHA256)
	contents = binary.BigEndian.AppendUint16(contents, uint16(len(key.PublicKey().Bytes())))
	contents = append(contents, key.PublicKey().Bytes()...)
	contents = append(contents, 0, 4, 0, 1, 0, 1) // cipher_suites: HKDF-SHA256, AES-128-GCM
	contents = append(contents, 64)               // maximum_name_length
	contents = append(contents, byte(len(publicName)))
	contents = append(contents, publicName...)
	contents = append(contents, 0, 0) // extensions
	config := []byte{0xfe, 0x0d}
	config = binary.BigEndian.AppendUint16(config, uint16(len(contents)))
	config = append(config, contents...)
	list := binary.BigEndian.AppendUint16(nil, uint16(len(config)))
	list = append(list, config...)
	return clientHello(t, &tls.Config{
		ServerName:                     realName,
		InsecureSkipVerify:             true,
		MinVersion:                     tls.VersionTLS13,
		EncryptedClientHelloConfigList: list,
	})
}

// withExtension returns hello, a ClientHello in one record, with one more
// extension at the end of its list, and the lengths of the three levels
// that hold it (extensions, handshake message and record) corrected.
func withExtension(t testing.TB, hello []byte, id uint16, data []byte) []byte {
	t.Helper()
	// Record header (5), handshake header (4), version (2), random (32).
	at := 5 + 4 + 2 + 32
	skip := func(lengthSize int) {
		n := 0
		for _, b := range hello[at : at+lengthSize] {
			n = n<<8 | int(b)
		}
		at += lengthSize + n
	}
	skip(1) // session id
	skip(2) // cipher suites
	skip(1) // compression methods
	extLen := int(binary.BigEndian.Uint16(hello[at:]))
	if at+2+extLen != len(hello) {
		t.Fatalf("the ClientHello of the test is not one record that ends with its extensions")
	}
	ext := binary.BigEndian.AppendUint16(nil, id)
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(data)))
	ext = append(ext, data...)
	out := append(append([]byte(nil), hello...), ext...)
	binary.BigEndian.PutUint16(out[at:], uint16(extLen+len(ext)))
	binary.BigEndian.PutUint16(out[3:], uint16(len(out)-5))
	hs := len(out) - 9
	out[6], out[7], out[8] = byte(hs>>16), byte(hs>>8), byte(hs)
	return out
}

func TestReadHello(t *testing.T) {
	plain := helloFor(t, "tls.example")
	for _, tc := range []struct {
		name       string
		bytes      []byte
		max        int
		parsed     bool
		serverName string
		hidden     bool
	}{
		{name: "a name", bytes: plain, parsed: true, serverName: "tls.example"},
		{name: "the name as the client spelled it", bytes: helloFor(t, "TLS.Example"), parsed: true, serverName: "TLS.Example"},
		{name: "no name", bytes: helloFor(t, ""), parsed: true},
		{name: "an address, which a client does not send as a name", bytes: helloFor(t, "203.0.113.7"), parsed: true},
		{name: "a hidden name", bytes: hiddenHello(t, "tls.example", "secret.example"), parsed: true, serverName: "tls.example", hidden: true},
		{name: "the extension of the drafts before Encrypted Client Hello", bytes: withExtension(t, plain, 0xffce, []byte{1, 2, 3}), parsed: true, serverName: "tls.example", hidden: true},
		{name: "an unknown extension next to those", bytes: withExtension(t, plain, 0xffcf, []byte{1, 2, 3}), parsed: true, serverName: "tls.example"},
		{name: "an unknown extension before them", bytes: withExtension(t, plain, 0xfe0c, []byte{1, 2, 3}), parsed: true, serverName: "tls.example"},
		{name: "followed by more", bytes: append(append([]byte(nil), plain...), "more bytes"...), parsed: true, serverName: "tls.example"},
		{name: "cut short", bytes: plain[:len(plain)-1]},
		{name: "only a record header", bytes: plain[:5]},
		{name: "nothing"},
		{name: "an HTTP request", bytes: []byte("GET / HTTP/1.1\r\nHost: tls.example\r\n\r\n")},
		{name: "an SSH banner", bytes: []byte("SSH-2.0-OpenSSH_9.9\r\n")},
		{name: "a record that is not a handshake", bytes: append([]byte{23, 3, 3, 0, 5}, "hello"...)},
		{name: "a handshake that is not a ClientHello", bytes: []byte{22, 3, 3, 0, 4, 2, 0, 0, 0}},
		{name: "longer than the bound", bytes: plain, max: len(plain) - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			max := tc.max
			if max == 0 {
				max = 16 << 10
			}
			src := bytes.NewReader(tc.bytes)
			h := readHello(src, max)
			if h.parsed != tc.parsed || h.serverName != tc.serverName || h.hidden != tc.hidden {
				t.Errorf("readHello: parsed %v, server name %q, hidden %v; want %v, %q, %v", h.parsed, h.serverName, h.hidden, tc.parsed, tc.serverName, tc.hidden)
			}
			consumed := len(tc.bytes) - src.Len()
			if consumed > max {
				t.Errorf("readHello consumed %d bytes, more than its bound of %d", consumed, max)
			}
			if !bytes.Equal(h.raw, tc.bytes[:consumed]) {
				t.Errorf("readHello kept %d bytes that are not the %d it consumed", len(h.raw), consumed)
			}
		})
	}
}

func TestSameName(t *testing.T) {
	for _, tc := range []struct {
		serverName, host string
		want             bool
	}{
		{"tls.example", "tls.example", true},
		{"TLS.Example", "tls.example", true},
		{"tls.example.", "tls.example", false},
		{"tls.example:443", "tls.example", false},
		{"xtls.example", "tls.example", false},
		{"tls.exampl", "tls.example", false},
		// Names of the same length that differ in one byte, wherever it
		// is: a check that compared lengths only, or stopped one byte
		// short, would let them through.
		{"tlz.example", "tls.example", false},
		{"uls.example", "tls.example", false},
		{"tls.exampld", "tls.example", false},
		{"tls.examplf", "tls.example", false},
		{"tls-example", "tls.example", false},
		{"tls.exampLf", "tls.example", false},
		{"Uls.example", "tls.example", false},
		{"TLS.EXAMPLF", "tls.example", false},
		{"", "tls.example", false},
		// The Kelvin sign lower-cases to "k" in Unicode. It is not the
		// letter.
		{"K.example", "k.example", false},
		{"K", "k", false},
	} {
		if got := sameName(tc.serverName, tc.host); got != tc.want {
			t.Errorf("sameName(%q, %q) = %v, want %v", tc.serverName, tc.host, got, tc.want)
		}
	}
}

// tlsHarness is a proxy that admits tls.example on port 443, with a
// destination that hands the test what it received.
func tlsHarness(t *testing.T, allow ...string) (*harness, <-chan []byte) {
	t.Helper()
	return tlsHarnessWith(t, nil, allow...)
}

// tlsHarnessWith is tlsHarness with the limits changed by change. The
// tests that send a ClientHello slowly, in many pieces, run under the
// ordinary limits: a shorter wait would make them depend on how busy the
// machine is. Only the test that waits for the limit shortens it.
func tlsHarnessWith(t *testing.T, change func(*Limits), allow ...string) (*harness, <-chan []byte) {
	t.Helper()
	h := newHarness(t)
	back, got := capture(t, "from the destination")
	h.resolve("tls.example", "203.0.113.40")
	h.resolve("sub.tls.example", "203.0.113.40")
	for _, port := range []string{"443", "8443", "80"} {
		h.route("203.0.113.40:"+port, back)
		h.route("203.0.113.7:"+port, back)
	}
	if len(allow) == 0 {
		allow = []string{"tls.example:443"}
	}
	h.serve(allow, func(s *Server) {
		if change != nil {
			change(&s.Limits)
		}
	})
	return h, got
}

// through opens a tunnel, sends chunks one after the other, ends its side
// and returns everything the proxy sent back after its 200.
func through(t *testing.T, h *harness, target string, chunks ...[]byte) string {
	t.Helper()
	conn, br, resp := h.tunnel(target)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT %s: status %d", target, resp.StatusCode)
	}
	for _, c := range chunks {
		if _, err := conn.Write(c); err != nil {
			break // the proxy has closed already
		}
		time.Sleep(5 * time.Millisecond)
	}
	_ = conn.(*net.TCPConn).CloseWrite()
	back, _ := io.ReadAll(br)
	return string(back)
}

// TestTheServerNameMustBeTheRequestsHost is the check that binds a TLS
// tunnel to the name that was allowed.
func TestTheServerNameMustBeTheRequestsHost(t *testing.T) {
	good := helloFor(t, "tls.example")
	payload := []byte("the rest of the handshake and everything after")

	t.Run("the same name passes and the bytes arrive unchanged", func(t *testing.T) {
		h, got := tlsHarness(t)
		back := through(t, h, "tls.example:443", good, payload)
		if want := append(append([]byte(nil), good...), payload...); !bytes.Equal(received(t, got), want) {
			t.Errorf("the destination did not receive the client's bytes as they were sent")
		}
		if back != "from the destination" {
			t.Errorf("the client received %q", back)
		}
		wantFlow(t, h.flow(), sandbox.Flow{
			Name: "tls.example", Port: 443, Address: addr("203.0.113.40"), Verdict: sandbox.VerdictAllowed,
			BytesUp: int64(len(good) + len(payload)), BytesDown: int64(len("from the destination")),
		})
	})

	t.Run("letter case does not make another name", func(t *testing.T) {
		h, got := tlsHarness(t)
		hello := helloFor(t, "TLS.Example")
		through(t, h, "Tls.Example:443", hello)
		if !bytes.Equal(received(t, got), hello) {
			t.Errorf("the destination did not receive the ClientHello")
		}
		if f := h.flow(); f.Verdict != sandbox.VerdictAllowed || f.Name != "tls.example" {
			t.Errorf("record: %+v", f)
		}
	})

	t.Run("a ClientHello split across many reads", func(t *testing.T) {
		h, got := tlsHarness(t)
		var chunks [][]byte
		for i := 0; i < len(good); i += 97 {
			chunks = append(chunks, good[i:min(i+97, len(good))])
		}
		through(t, h, "tls.example:443", chunks...)
		if !bytes.Equal(received(t, got), good) {
			t.Errorf("the destination did not receive the ClientHello")
		}
		if f := h.flow(); f.Verdict != sandbox.VerdictAllowed {
			t.Errorf("record: %+v", f)
		}
	})

	t.Run("a ClientHello sent with the request", func(t *testing.T) {
		h, got := tlsHarness(t)
		conn := h.client()
		conn.Write(append([]byte("CONNECT tls.example:443 HTTP/1.1\r\n\r\n"), good...))
		conn.(*net.TCPConn).CloseWrite()
		raw, _ := io.ReadAll(conn)
		if string(raw) != established+"from the destination" {
			t.Errorf("the client received %q", raw)
		}
		if !bytes.Equal(received(t, got), good) {
			t.Errorf("the destination did not receive the ClientHello")
		}
		if f := h.flow(); f.Verdict != sandbox.VerdictAllowed || f.BytesUp != int64(len(good)) {
			t.Errorf("record: %+v", f)
		}
	})

	// Every tunnel below is closed before anything is resolved or
	// connected: the destination never hears of it.
	for _, tc := range []struct {
		name   string
		chunks [][]byte
		reason sandbox.FlowReason
	}{
		{"another name", [][]byte{helloFor(t, "evil.example")}, sandbox.FlowSNIMismatch},
		{"a name of the same length that differs in the first byte", [][]byte{helloFor(t, "uls.example")}, sandbox.FlowSNIMismatch},
		{"a name of the same length that differs in the middle", [][]byte{helloFor(t, "tls-example")}, sandbox.FlowSNIMismatch},
		{"a name of the same length that differs in the last byte", [][]byte{helloFor(t, "tls.examplf")}, sandbox.FlowSNIMismatch},
		{"a longer name", [][]byte{helloFor(t, "tls.example.evil.test")}, sandbox.FlowSNIMismatch},
		{"a name above", [][]byte{helloFor(t, "example")}, sandbox.FlowSNIMismatch},
		{"no name", [][]byte{helloFor(t, "")}, sandbox.FlowSNIMismatch},
		{"the right name in clear and another one hidden", [][]byte{hiddenHello(t, "tls.example", "evil.example")}, sandbox.FlowSNIMismatch},
		{"the right name in clear and the extension of the older drafts", [][]byte{withExtension(t, good, 0xffce, []byte{0, 1, 2})}, sandbox.FlowSNIMismatch},
		{"plain HTTP", [][]byte{[]byte("GET / HTTP/1.1\r\nHost: tls.example\r\n\r\n")}, sandbox.FlowNotTLS},
		{"16 KiB of something else", [][]byte{bytes.Repeat([]byte{0x16, 0x03, 0x01, 0x40, 0x00, 0xAA, 0x55, 0x00}, 2048)}, sandbox.FlowNotTLS},
		{"16 KiB of noise", [][]byte{noise(16 << 10)}, sandbox.FlowNotTLS},
		{"a ClientHello that stops half way", [][]byte{good[:len(good)/2]}, sandbox.FlowNotTLS},
		{"nothing at all", nil, sandbox.FlowNotTLS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := tlsHarness(t)
			never := never(t)
			h.route("203.0.113.40:443", never)
			if back := through(t, h, "tls.example:443", tc.chunks...); back != "" {
				t.Errorf("the proxy relayed %q on a tunnel it should have closed", back)
			}
			wantFlow(t, h.flow(), sandbox.Flow{Name: "tls.example", Port: 443, Verdict: sandbox.VerdictDenied, Reason: tc.reason})
			if asked, dialled := h.askedNames(), h.dialledAddrs(); len(asked) != 0 || len(dialled) != 0 {
				t.Errorf("resolved %q and connected to %q for a tunnel that failed the check", asked, dialled)
			}
		})
	}
}

func noise(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	// Not by chance the first byte of a handshake record.
	b[0] = 0xff
	return b
}

// TestAStalledClientHelloEndsAtTheDeadline: a client that opens a tunnel
// and then sends half a handshake, or nothing, holds a connection only for
// as long as the limit says.
func TestAStalledClientHelloEndsAtTheDeadline(t *testing.T) {
	h, _ := tlsHarnessWith(t, func(l *Limits) { l.HelloTimeout = 300 * time.Millisecond })
	// The limit starts when the proxy has answered the CONNECT, so the
	// time is taken before the request: what the client measures is then
	// never shorter than the limit, whatever the machine is doing.
	start := time.Now()
	conn, br, resp := h.tunnel("tls.example:443")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	good := helloFor(t, "tls.example")
	conn.Write(good[:40])
	expectClosed(t, br)
	if waited := time.Since(start); waited < 290*time.Millisecond || waited > 5*time.Second {
		t.Errorf("the tunnel was closed after %v, want about the 300ms of the limit", waited)
	}
	wantFlow(t, h.flow(), sandbox.Flow{Name: "tls.example", Port: 443, Verdict: sandbox.VerdictDenied, Reason: sandbox.FlowNotTLS})
}

// TestWhichTunnelsAreChecked: port 443 unless the entry says "/raw", and
// any port whose entry says "/tls". The marker of the allow list decides,
// through the entry that admits the request.
func TestWhichTunnelsAreChecked(t *testing.T) {
	notTLS := []byte("SSH-2.0-OpenSSH_9.9\r\n")
	for _, tc := range []struct {
		name    string
		allow   string
		target  string
		checked bool
	}{
		{"port 443", "tls.example:443", "tls.example:443", true},
		{"port 443 under a wildcard", "*.tls.example:443", "sub.tls.example:443", true},
		{"port 80 is not inspected", "tls.example:80", "tls.example:80", false},
		{"another port is not inspected", "tls.example:8443", "tls.example:8443", false},
		{"another port marked tls", "tls.example:8443/tls", "tls.example:8443", true},
		{"port 443 marked raw", "tls.example:443/raw", "tls.example:443", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, got := tlsHarness(t, tc.allow)
			host, _, _ := strings.Cut(tc.target, ":")
			good := helloFor(t, host)
			back := through(t, h, tc.target, notTLS)
			f := h.flow()
			if tc.checked {
				if back != "" || f.Reason != sandbox.FlowNotTLS || f.Verdict != sandbox.VerdictDenied {
					t.Errorf("bytes that are not TLS: relayed %q, record %+v; want the tunnel closed as not-tls", back, f)
				}
				// And a handshake for the right name passes.
				through(t, h, tc.target, good)
				if !bytes.Equal(received(t, got), good) {
					t.Errorf("the destination did not receive the ClientHello")
				}
				if f := h.flow(); f.Verdict != sandbox.VerdictAllowed {
					t.Errorf("record of the good handshake: %+v", f)
				}
				return
			}
			if !bytes.Equal(received(t, got), notTLS) || back != "from the destination" || f.Verdict != sandbox.VerdictAllowed || f.Reason != "" {
				t.Errorf("an unchecked tunnel: relayed back %q, record %+v", back, f)
			}
		})
	}
}

// TestATunnelToAnAddress: a client that connects to an address sends no
// server name, and a handshake that carries one is naming something else
// than what was allowed.
func TestATunnelToAnAddress(t *testing.T) {
	h, got := tlsHarness(t, "203.0.113.7:443")
	bare := helloFor(t, "")
	through(t, h, "203.0.113.7:443", bare)
	if !bytes.Equal(received(t, got), bare) {
		t.Errorf("the destination did not receive the ClientHello")
	}
	wantFlow(t, h.flow(), sandbox.Flow{
		Name: "203.0.113.7", Port: 443, Address: addr("203.0.113.7"), Verdict: sandbox.VerdictAllowed,
		BytesUp: int64(len(bare)), BytesDown: int64(len("from the destination")),
	})

	if back := through(t, h, "203.0.113.7:443", helloFor(t, "evil.example")); back != "" {
		t.Errorf("the proxy relayed %q", back)
	}
	wantFlow(t, h.flow(), sandbox.Flow{Name: "203.0.113.7", Port: 443, Verdict: sandbox.VerdictDenied, Reason: sandbox.FlowSNIMismatch})
	if len(h.askedNames()) != 0 {
		t.Errorf("an address was resolved: %q", h.askedNames())
	}
}

// TestPlainHTTPToADestinationThatRequiresTLS: the request is refused
// before anything is sent.
func TestPlainHTTPToADestinationThatRequiresTLS(t *testing.T) {
	h, _ := tlsHarness(t, "tls.example:443", "tls.example:8443/tls")
	for _, url := range []string{"http://tls.example:443/", "http://tls.example:8443/"} {
		resp, body := h.do("POST " + url + " HTTP/1.1\r\nContent-Length: 6\r\n\r\nsecret")
		if resp.StatusCode != http.StatusForbidden || resp.Header.Get(headerDenied) != "not-tls" || !strings.Contains(body, "not-tls") {
			t.Errorf("%s: status %d, headers %v, body %q", url, resp.StatusCode, resp.Header, body)
		}
		if f := h.flow(); f.Verdict != sandbox.VerdictDenied || f.Reason != sandbox.FlowNotTLS || f.Name != "tls.example" {
			t.Errorf("%s: record %+v", url, f)
		}
	}
	if len(h.askedNames()) != 0 || len(h.dialledAddrs()) != 0 {
		t.Errorf("resolved %q, connected to %q", h.askedNames(), h.dialledAddrs())
	}
}

// TestARealHandshakeThroughTheTunnel runs TLS end to end through the proxy
// against a server of the standard library: the proxy reads the first
// message and lets the rest be.
func TestARealHandshakeThroughTheTunnel(t *testing.T) {
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "over TLS, for "+r.TLS.ServerName)
	}))
	t.Cleanup(site.Close)
	h := newHarness(t)
	h.resolve("tls.example", "203.0.113.41")
	h.route("203.0.113.41:443", site.Listener)
	h.serve([]string{"tls.example:443"})

	conn, br, resp := h.tunnel("tls.example:443")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	client := tls.Client(&bufferedConn{Conn: conn, r: br}, &tls.Config{ServerName: "tls.example", InsecureSkipVerify: true})
	if err := client.Handshake(); err != nil {
		t.Fatalf("handshake through the tunnel: %v", err)
	}
	io.WriteString(client, "GET / HTTP/1.1\r\nHost: tls.example\r\nConnection: close\r\n\r\n")
	answer, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(answer.Body)
	if string(body) != "over TLS, for tls.example" {
		t.Errorf("body %q", body)
	}
	client.Close()
	if f := h.flow(); f.Verdict != sandbox.VerdictAllowed || f.Reason != "" || f.BytesUp == 0 || f.BytesDown == 0 {
		t.Errorf("record: %+v", f)
	}
}

// bufferedConn reads through a reader that may hold bytes already taken
// from the connection.
type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }
