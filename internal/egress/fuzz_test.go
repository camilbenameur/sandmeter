package egress

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/policy"
)

// chunked gives its bytes a few at a time, as a network does.
type chunked struct {
	b     []byte
	size  int
	given int
}

func (c *chunked) Read(p []byte) (int, error) {
	if c.given == len(c.b) {
		return 0, io.EOF
	}
	n := min(len(p), c.size, len(c.b)-c.given)
	copy(p, c.b[c.given:c.given+n])
	c.given += n
	return n, nil
}

// FuzzClientHello: whatever the first bytes of a tunnel are, reading them
// does not panic, takes no more than the bound, and keeps exactly what it
// took, so that a tunnel that passes the check starts with the client's own
// bytes.
func FuzzClientHello(f *testing.F) {
	good := helloFor(f, "tls.example")
	f.Add(good, uint8(0))
	f.Add(good, uint8(7))
	f.Add(good[:len(good)/2], uint8(1))
	f.Add(helloFor(f, ""), uint8(0))
	f.Add(hiddenHello(f, "tls.example", "secret.example"), uint8(0))
	f.Add(append(append([]byte(nil), good...), good...), uint8(0))
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"), uint8(3))
	f.Add([]byte{22, 3, 1, 0xff, 0xff}, uint8(0))
	f.Add([]byte{22, 3, 3, 0, 4, 1, 0, 0, 0}, uint8(0))
	f.Add(bytes.Repeat([]byte{22, 3, 3, 0, 1, 1}, 4096), uint8(0))
	f.Fuzz(func(t *testing.T, data []byte, chunk uint8) {
		const bound = 4096
		size := int(chunk)
		if size == 0 {
			size = len(data) + 1
		}
		src := &chunked{b: data, size: size}
		h := readHello(src, bound)
		if src.given > bound {
			t.Fatalf("readHello took %d bytes, more than its bound of %d", src.given, bound)
		}
		if !bytes.Equal(h.raw, data[:src.given]) {
			t.Fatalf("readHello kept %d bytes that are not the %d it took", len(h.raw), src.given)
		}
		if !h.parsed && (h.serverName != "" || h.hidden) {
			t.Fatalf("readHello reports a server name (%q) or a hidden one (%v) for bytes it did not parse", h.serverName, h.hidden)
		}
		// The check that follows must not panic either, whatever the name.
		_ = sameName(h.serverName, "tls.example")
	})
}

// fuzzWorld is what the proxy of FuzzTarget sees outside itself, with a
// rule of its own for what may be asked of it. The rule is written here
// from the allow list of the test, without the code under test:
//
//	ok.example:8080, *.wild.example:80, 203.0.113.7:8080
type fuzzWorld struct {
	t     *testing.T
	mu    sync.Mutex
	flows []sandbox.Flow
}

func (w *fuzzWorld) LookupNetIP(_ context.Context, network, host string) ([]netip.Addr, error) {
	switch {
	case network != "ip4":
		w.t.Errorf("lookup on network %q", network)
	case host == "ok.example.":
		return []netip.Addr{netip.MustParseAddr("203.0.113.1")}, nil
	case strings.HasSuffix(host, ".wild.example.") && len(host) > len(".wild.example."):
		return []netip.Addr{netip.MustParseAddr("203.0.113.2")}, nil
	default:
		w.t.Errorf("the proxy resolved %q, a name the allow list does not admit", host)
	}
	return nil, errors.New("no such host")
}

func (w *fuzzWorld) dial(_ context.Context, network, address string) (net.Conn, error) {
	switch address {
	case "203.0.113.1:8080", "203.0.113.2:80", "203.0.113.7:8080":
	default:
		w.t.Errorf("the proxy connected to %s, which no entry of the allow list leads to", address)
	}
	if network != "tcp4" {
		w.t.Errorf("the proxy connected over %q", network)
	}
	return nil, errors.New("connection refused")
}

func (w *fuzzWorld) Record(f sandbox.Flow) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.flows = append(w.flows, f)
}

// FuzzTarget: whatever a client writes where the target of a request goes,
// the proxy does not panic, resolves and connects only what the allow list
// admits, and records either a name in the parser's own form or no name.
func FuzzTarget(f *testing.F) {
	for _, seed := range []string{
		"ok.example:8080", "OK.Example.:8080", "ok.example:80", "ok.example", "evil.example:8080",
		"a.wild.example:80", "b.a.wild.example:80", "wild.example:80", "xwild.example:80", "a.wild.example:8080",
		"203.0.113.7:8080", "203.0.113.8:8080", "0xcb.0.113.7:8080", "3405803783:8080", "203.0.113.7.:8080",
		"*.wild.example:80", "ok.example:8080/raw", "ok.example:8080/tls", "[::1]:8080", "ok.example:08080",
		"http://ok.example:8080/", "http://a.wild.example/x?y=z", "http://user@ok.example:8080/", "http://ok.example:8080",
		"https://ok.example:8080/", "http://ok.example%2eevil.test:8080/", "http://ok.example:8080@evil.test/",
		"http://evil.test#@ok.example:8080/", "http://ok.example:8080\\@evil.test/", "/", "*", "",
		"ok.example:8080 HTTP/1.1\r\nHost: evil.test\r\n\r\nGET http://evil.test/", "ok.example:8080\x00.evil.test",
		"ok.example\t:8080", "ok.example:8080#", "ok.example:8080?", "ok.examKple:8080", "ＯＫ.example:8080",
	} {
		f.Add(true, seed)
		f.Add(false, seed)
	}
	allow := []policy.Dest{
		{Host: "ok.example", Port: 8080},
		{Host: "wild.example", Wildcard: true, Port: 80},
		{Host: "203.0.113.7", Port: 8080},
	}
	f.Fuzz(func(t *testing.T, tunnel bool, raw string) {
		// The parser alone: what it accepts is a destination in the form
		// the policy's parser gives back unchanged.
		for _, method := range []string{"CONNECT", "GET"} {
			if d, _, ok := target(method, raw); ok {
				back, err := policy.ParseDest(d.String())
				if err != nil || back != d || d.Wildcard || d.Transport != policy.TransportAuto || d.Host == "" || d.Port == 0 {
					t.Fatalf("target(%q, %q) returned %+v, which the parser of destinations reads back as %+v, %v", method, raw, d, back, err)
				}
			}
		}

		// The whole proxy, on a connection in memory.
		w := &fuzzWorld{t: t}
		s := &Server{
			Allow: allow, Sink: w, Resolver: w, Dial: w.dial,
			HostAddrs: func() ([]netip.Addr, error) { return nil, nil },
			Limits:    Limits{HeaderTimeout: 5 * time.Second, HelloTimeout: 50 * time.Millisecond, IdleTimeout: time.Second},
		}
		p, err := s.proxy()
		if err != nil {
			t.Fatal(err)
		}
		method := "GET"
		if tunnel {
			method = "CONNECT"
		}
		client, server := net.Pipe()
		var clientDone sync.WaitGroup
		clientDone.Add(2)
		go func() {
			defer clientDone.Done()
			_, _ = io.WriteString(client, method+" "+raw+" HTTP/1.1\r\nHost: ok.example:8080\r\n\r\n")
		}()
		go func() {
			defer clientDone.Done()
			_, _ = io.Copy(io.Discard, client)
		}()
		p.handle(context.Background(), server, 1)
		server.Close()
		clientDone.Wait()
		client.Close()

		w.mu.Lock()
		defer w.mu.Unlock()
		if len(w.flows) != 1 {
			t.Fatalf("%d records for one request: %+v", len(w.flows), w.flows)
		}
		fl := w.flows[0]
		if fl.Name != "" {
			d, err := policy.ParseDest(net.JoinHostPort(fl.Name, strconv.Itoa(int(fl.Port))))
			if err != nil || d.Host != fl.Name || d.Port != fl.Port || d.Wildcard || d.Transport != policy.TransportAuto {
				t.Fatalf("the record names %q port %d, which is not a destination in the parser's form", fl.Name, fl.Port)
			}
			if fl.InvalidBytes != 0 || fl.InvalidSHA256 != "" {
				t.Fatalf("the record has a name and an invalid target: %+v", fl)
			}
		}
		if fl.Verdict == sandbox.VerdictAllowed || fl.Reason == sandbox.FlowSpecialAddress || fl.Address.IsValid() {
			admitted := fl.Name == "ok.example" && fl.Port == 8080 ||
				strings.HasSuffix(fl.Name, ".wild.example") && fl.Port == 80 ||
				fl.Name == "203.0.113.7" && fl.Port == 8080
			if !admitted {
				t.Fatalf("the proxy went past its allow list for %+v", fl)
			}
		}
	})
}

// FuzzReadFlows: whatever a proxy that was taken over writes as its
// account, reading it does not panic, keeps at most MaxFlowRecords records
// and at most half of them for each verdict, never calls an account
// complete without its closing line, and reports no error for an account
// it calls complete.
func FuzzReadFlows(f *testing.F) {
	var good bytes.Buffer
	w := NewFlowWriter(&good)
	for _, fl := range someFlows() {
		w.Record(fl)
	}
	w.Close()
	f.Add(good.Bytes(), uint8(0))
	f.Add(good.Bytes(), uint8(5))
	f.Add(good.Bytes()[:good.Len()/2], uint8(1))
	f.Add(bytes.TrimSuffix(good.Bytes(), []byte("\n")), uint8(0))
	f.Add(append(append([]byte(nil), good.Bytes()...), good.Bytes()...), uint8(0))
	f.Add([]byte(`{"end":{"allowed":1,"denied":0,"recorded":0}}`+"\n"), uint8(0))
	f.Add([]byte(`{"flow":{"name":"a.example","port":80,"verdict":"allowed"}}{"end":{}}`+"\n"), uint8(0))
	f.Add([]byte(`{"flow":{"seq":18446744073709551615,"name":"a.example","port":80,"verdict":"allowed"}}`+"\n"), uint8(2))
	f.Add(bytes.Repeat([]byte("{"), 5000), uint8(0))
	f.Fuzz(func(t *testing.T, data []byte, chunk uint8) {
		size := int(chunk)
		if size == 0 {
			size = len(data) + 1
		}
		got, err := ReadFlows(&chunked{b: data, size: size})
		if !got.Recorded {
			t.Fatalf("Recorded is false")
		}
		if len(got.Records) > MaxFlowRecords {
			t.Fatalf("%d records kept, more than %d", len(got.Records), MaxFlowRecords)
		}
		var allowed, denied int
		for _, r := range got.Records {
			if r.Verdict == sandbox.VerdictAllowed {
				allowed++
			} else {
				denied++
			}
		}
		if allowed > maxRecordsPerVerdict || denied > maxRecordsPerVerdict {
			t.Fatalf("%d allowed and %d denied records kept, more than %d of a verdict", allowed, denied, maxRecordsPerVerdict)
		}
		if got.Complete && (err != nil || got.Incomplete != "" || !bytes.Contains(data, []byte(`"end"`)) || !bytes.HasSuffix(data, []byte("\n"))) {
			t.Fatalf("complete without a closing line, or with an error %v and the reason %q", err, got.Incomplete)
		}
		if !got.Complete && got.Incomplete == "" {
			t.Fatalf("incomplete without a reason")
		}
	})
}

// FuzzReadHead: however a client splits and shapes the head of its
// request, readHead never reads more than its bound, keeps what it read,
// and ends the head where the parser of the standard library does.
func FuzzReadHead(f *testing.F) {
	for _, seed := range []string{
		"GET / HTTP/1.1\r\n\r\n", "GET / HTTP/1.1\n\n", "GET / HTTP/1.1\r\n\n", "GET / HTTP/1.1\n\r\n",
		"GET / HTTP/1.1\r\nHost: a\r\n\r\nbody", "GET / HTTP/1.1\r\n\r\n\r\n", "CONNECT a:1 HTTP/1.1\r\r\n\r\r\n",
		"GET / HTTP/1.1\r\nHost: a\r\n", "\n\n", "\r\n\r\n", "",
	} {
		f.Add([]byte(seed), uint8(0), uint16(64))
		f.Add([]byte(seed), uint8(1), uint16(8))
	}
	f.Fuzz(func(t *testing.T, data []byte, chunk uint8, bound uint16) {
		max := int(bound)%8192 + 1
		size := int(chunk)
		if size == 0 {
			size = len(data) + 1
		}
		src := &chunked{b: data, size: size}
		buf, n, err := readHead(src, max)
		if len(buf) > max {
			t.Fatalf("read %d bytes, more than the bound %d", len(buf), max)
		}
		if !bytes.HasPrefix(data, buf) {
			t.Fatalf("the bytes returned are not the start of the input")
		}
		if err != nil {
			if n != 0 {
				t.Fatalf("a head of %d bytes and the error %v", n, err)
			}
			if end := headEnd(buf, 0); end != 0 {
				t.Fatalf("the error %v, and a head ends at %d in what was read", err, end)
			}
			return
		}
		if n <= 0 || n > len(buf) || headEnd(buf, 0) != n || headEnd(buf[:n-1], 0) != 0 {
			t.Fatalf("the head is %d bytes of %d, and the first blank line ends at %d", n, len(buf), headEnd(buf, 0))
		}
		// Where the standard library accepts the head, it ends it where
		// readHead does: nothing of the head is left unread, and the
		// head does not end before its last byte.
		br := bufio.NewReader(bytes.NewReader(buf[:n]))
		if _, err := http.ReadRequest(br); err == nil && br.Buffered() != 0 {
			t.Fatalf("readHead ends the head at %d bytes, and the standard library left %d of them unread", n, br.Buffered())
		}
	})
}
