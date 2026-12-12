package image

import (
	"bufio"
	"bytes"
	cryptotls "crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func requestLine(t *testing.T, req request) io.Reader {
	t.Helper()
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(append(b, '\n'))
}

// A fetcher that finds it is root leaves before it reads a request, restricts
// itself or opens a connection.
func TestTheFetcherDoesNotRunAsRoot(t *testing.T) {
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
	}))
	defer srv.Close()
	called := false
	h := hooks{
		euid:     func() int { return 0 },
		restrict: func() error { called = true; return nil },
		filter:   func([]byte) error { called = true; return nil },
	}
	var out bytes.Buffer
	ctl := requestLine(t, request{Ref: strings.TrimPrefix(srv.URL, "http://") + "/a/b:c", OS: "linux", Architecture: runtime.GOARCH, PlainHTTP: true})
	err := runFetch(ctl, &out, h)
	if !errors.Is(err, errRoot) {
		t.Fatalf("runFetch = %v, want errRoot", err)
	}
	if called || out.Len() != 0 || asked.Load() != 0 {
		t.Errorf("as root it restricted or filtered (%v), wrote %d bytes, made %d requests", called, out.Len(), asked.Load())
	}
	if !strings.Contains(err.Error(), "id_base") {
		t.Errorf("the message does not say what to do: %v", err)
	}
}

func TestTheFetcherRefusesPlainHTTPUnlessTold(t *testing.T) {
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked.Add(1) }))
	defer srv.Close()
	h := newProcSpawner().hooks
	err := runFetch(requestLine(t, request{Ref: strings.TrimPrefix(srv.URL, "http://") + "/a/b:c", OS: "linux", Architecture: runtime.GOARCH}), io.Discard, h)
	if err == nil || !strings.Contains(err.Error(), "plain HTTP") || asked.Load() != 0 {
		t.Fatalf("runFetch = %v after %d requests", err, asked.Load())
	}
}

func TestTheFetcherAppliesTheFilterBeforeItSpeaksToAnybody(t *testing.T) {
	var order []string
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		order = append(order, "request")
		asked.Add(1)
		http.NotFound(w, r)
	}))
	defer srv.Close()
	h := hooks{
		euid:     func() int { return 1000 },
		restrict: func() error { order = append(order, "restrict"); return nil },
		filter: func(p []byte) error {
			order = append(order, "filter")
			return errors.New("this program cannot be installed")
		},
	}
	err := runFetch(requestLine(t, request{
		Ref: strings.TrimPrefix(srv.URL, "http://") + "/a/b:c", OS: "linux", Architecture: runtime.GOARCH, PlainHTTP: true, Filter: []byte("xxxxxxxx"),
	}), io.Discard, h)
	if err == nil || !strings.Contains(err.Error(), "cannot be installed") {
		t.Fatalf("runFetch = %v", err)
	}
	if strings.Join(order, ",") != "restrict,filter" || asked.Load() != 0 {
		t.Errorf("order %v, %d requests: the filter has to come after the restrictions and before the first request", order, asked.Load())
	}
}

func TestInstallFilterRefusesWhatIsNotAProgram(t *testing.T) {
	for name, prog := range map[string][]byte{
		"empty":        nil,
		"odd length":   make([]byte, 13),
		"too long":     make([]byte, 8*4097),
		"not a number": make([]byte, 5),
	} {
		// None of these reaches the kernel: the process stays unfiltered.
		if err := installFilter(prog); err == nil {
			t.Errorf("%s: a program of %d bytes was accepted", name, len(prog))
		}
	}
}

func TestFrames(t *testing.T) {
	var buf bytes.Buffer
	for _, f := range []struct {
		typ     byte
		payload []byte
	}{{frameManifest, []byte("m")}, {frameLayerData, bytes.Repeat([]byte{1}, maxDataFrame)}, {frameLayerEnd, nil}, {frameDone, nil}} {
		if err := writeFrame(&buf, f.typ, f.payload); err != nil {
			t.Fatal(err)
		}
	}
	r := newFrameReader(&buf)
	for _, want := range []byte{frameManifest, frameLayerData, frameLayerEnd, frameDone} {
		typ, _, err := r.next()
		if err != nil || typ != want {
			t.Fatalf("next = %q, %v; want %q", typ, err, want)
		}
	}
	if _, _, err := r.next(); !errors.Is(err, io.EOF) {
		t.Errorf("at the end: %v", err)
	}

	// What may not be written, and what may not be read.
	if err := writeFrame(io.Discard, frameLayerData, make([]byte, maxDataFrame+1)); err == nil {
		t.Error("an oversized data frame was written")
	}
	if err := writeFrame(io.Discard, '?', nil); err == nil {
		t.Error("a frame of an unknown type was written")
	}
	for name, raw := range map[string][]byte{
		"unknown type":      {'?', 0, 0, 0, 0},
		"data over bound":   binary.BigEndian.AppendUint32([]byte{frameLayerData}, maxDataFrame+1),
		"doc over bound":    binary.BigEndian.AppendUint32([]byte{frameConfig}, maxDocFrame+1),
		"huge":              binary.BigEndian.AppendUint32([]byte{frameManifest}, 1<<31),
		"end with payload":  binary.BigEndian.AppendUint32([]byte{frameLayerEnd}, 1),
		"start with 5":      binary.BigEndian.AppendUint32([]byte{frameLayerStart}, 5),
		"error over bound":  binary.BigEndian.AppendUint32([]byte{frameError}, maxErrorFrame+1),
		"done with payload": binary.BigEndian.AppendUint32([]byte{frameDone}, 2),
	} {
		_, _, err := newFrameReader(bytes.NewReader(raw)).next()
		if !errors.Is(err, errProtocol) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A short header or payload is not a clean end.
	if _, _, err := newFrameReader(bytes.NewReader([]byte{frameDone, 0})).next(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("short header: %v", err)
	}
	cut := append(binary.BigEndian.AppendUint32([]byte{frameManifest}, 10), 1, 2, 3)
	if _, _, err := newFrameReader(bytes.NewReader(cut)).next(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("short payload: %v", err)
	}
}

func TestReadLineIsBounded(t *testing.T) {
	line, err := readLine(bufio.NewReaderSize(strings.NewReader("hello\nrest"), 16), 100)
	if err != nil || string(line) != "hello" {
		t.Fatalf("readLine = %q, %v", line, err)
	}
	if _, err := readLine(bufio.NewReaderSize(strings.NewReader(strings.Repeat("x", 1000)+"\n"), 16), 100); err == nil {
		t.Error("a line over the bound was read")
	}
	if _, err := readLine(bufio.NewReaderSize(strings.NewReader("no newline"), 16), 100); err == nil {
		t.Error("a line without its newline was read")
	}
	if _, err := readLine(bufio.NewReaderSize(strings.NewReader(""), 16), 100); !errors.Is(err, io.EOF) {
		t.Errorf("an empty stream: %v", err)
	}
}

func TestACommandThatIsNotOneEndsTheFetcher(t *testing.T) {
	tr := newRegistry(t)
	img := makeImage(t, tarLayer(t, fileE("a", "x", 0o644)))
	ref := tr.push(t, "test/cmd", "v1", img)
	for _, cmd := range []string{"layer 9", "layer -1", "layer x", "bogus", ""} {
		var out bytes.Buffer
		req, _ := json.Marshal(request{Ref: ref, OS: "linux", Architecture: runtime.GOARCH, PlainHTTP: true})
		err := runFetch(strings.NewReader(string(req)+"\n"+cmd+"\n"), &out, newProcSpawner().hooks)
		if err == nil {
			t.Errorf("command %q was served", cmd)
		}
	}
}

func TestAnIdleBodyIsCut(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(200)
		w.Write([]byte("some"))
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	tr := newTransport(5*time.Second, 200*time.Millisecond, true)
	req, _ := http.NewRequest("GET", srv.URL+"/v2/x/blobs/sha256:00", nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	start := time.Now()
	_, err = io.ReadAll(resp.Body)
	if err == nil || !strings.Contains(err.Error(), "nothing for") {
		t.Fatalf("ReadAll = %v", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("the stalled body was cut after %v", d)
	}
}

func TestAStalledHeaderIsCut(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	tr := newTransport(200*time.Millisecond, time.Minute, true)
	req, _ := http.NewRequest("GET", srv.URL+"/v2/", nil)
	start := time.Now()
	if _, err := tr.RoundTrip(req); err == nil {
		t.Fatal("a registry that never answered was waited for")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("the header timeout fired after %v", d)
	}
}

func TestDocumentsAreCapped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// No Content-Length: the size is not announced.
		w.Header().Set("Transfer-Encoding", "chunked")
		chunk := make([]byte, 1<<20)
		for range 6 {
			w.Write(chunk)
			w.(http.Flusher).Flush()
		}
	}))
	defer srv.Close()
	tr := newTransport(time.Second, time.Second, true)
	tr.capManifests(maxDocFrame)
	req, _ := http.NewRequest("GET", srv.URL+"/v2/x/manifests/latest", nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err == nil || !strings.Contains(err.Error(), "longer") || n > maxDocFrame+1 {
		t.Fatalf("read %d bytes, error %v", n, err)
	}

	// A body of exactly the cap is fine, and so is no cap.
	exact := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(make([]byte, 100))
	}))
	defer exact.Close()
	tr.capManifests(100)
	req, _ = http.NewRequest("GET", exact.URL+"/v2/x/manifests/latest", nil)
	resp, err = tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(resp.Body); err != nil || len(b) != 100 {
		t.Errorf("a body of exactly the cap: %d bytes, %v", len(b), err)
	}
	resp.Body.Close()
	// A declared length over the cap is refused before a byte is read.
	tr.capManifests(50)
	req, _ = http.NewRequest("GET", exact.URL+"/v2/x/manifests/latest", nil)
	if _, err := tr.RoundTrip(req); err == nil || !strings.Contains(err.Error(), "declares") {
		t.Errorf("a declared length over the cap: %v", err)
	}
}

func TestTheTransportReadsNoProxyFromTheEnvironment(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer srv.Close()
	tr := newTransport(time.Second, time.Second, true)
	if tr.base.Proxy != nil {
		t.Fatal("the transport has a proxy function")
	}
	req, _ := http.NewRequest("GET", srv.URL, nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

// The invariant that nothing is fetched without TLS holds for every request
// the client makes, the ones it makes after a redirect included.
func TestTheTransportSpeaksOnlyHTTPS(t *testing.T) {
	var asked atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		w.Write([]byte("internal"))
	}))
	defer plain.Close()

	// A registry over TLS that sends the client to an address in clear text.
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/latest/meta-data/", http.StatusTemporaryRedirect)
	}))
	defer secure.Close()
	pool := x509.NewCertPool()
	pool.AddCert(secure.Certificate())

	tr := newTransport(time.Second, time.Second, false)
	// The servers of the test are on the loopback, which only the registry
	// may be.
	tr.setRegistry(secure.Listener.Addr().String())
	tr.base.TLSClientConfig = &cryptotls.Config{RootCAs: pool}
	client := &http.Client{Transport: tr}
	resp, err := client.Get(secure.URL + "/v2/x/manifests/latest")
	if err == nil {
		resp.Body.Close()
		t.Fatal("a redirect from https to http was followed")
	}
	if !strings.Contains(err.Error(), plain.URL) || !strings.Contains(err.Error(), "https") {
		t.Errorf("the error does not name the address it refused: %v", err)
	}
	if asked.Load() != 0 {
		t.Errorf("the address in clear text was asked %d times", asked.Load())
	}

	// Without a redirect, https works, so the refusal is of the scheme.
	ok := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer ok.Close()
	pool.AddCert(ok.Certificate())
	tr.setRegistry(ok.Listener.Addr().String())
	resp, err = client.Get(ok.URL)
	if err != nil {
		t.Fatalf("a request over https: %v", err)
	}
	resp.Body.Close()

	// A transport told that this is a test goes where it is sent.
	tr = newTransport(time.Second, time.Second, true)
	resp, err = (&http.Client{Transport: tr}).Get(plain.URL)
	if err != nil {
		t.Fatalf("a test transport: %v", err)
	}
	resp.Body.Close()
}

// The greeting comes after the fetcher has narrowed itself and before it
// reads anything, and the limit on the tasks of its id before the filter,
// which could forbid it.
func TestTheFetcherGreetsAndLimitsItsTasksBeforeItReadsMore(t *testing.T) {
	var order []string
	h := hooks{
		euid:     func() int { return 1000 },
		restrict: func() error { order = append(order, "restrict"); return nil },
		filter:   func([]byte) error { order = append(order, "filter"); return nil },
		limitTasks: func(n uint64) error {
			order = append(order, fmt.Sprintf("tasks %d", n))
			return nil
		},
	}
	var out bytes.Buffer
	// A request that cannot be fetched: everything up to there is what is
	// looked at.
	err := runFetch(requestLine(t, request{Ref: "not a reference", OS: "linux", Architecture: runtime.GOARCH, MaxTasks: 4096, Filter: []byte("xxxxxxxx")}), &out, h)
	if err == nil {
		t.Fatal("a request for nothing was served")
	}
	if got := out.Bytes(); !bytes.Equal(got, []byte{frameHello, 0, 0, 0, 0}) {
		t.Errorf("the fetcher wrote %q before it failed, want the greeting alone", got)
	}
	if want := "restrict,tasks 4096,filter"; strings.Join(order, ",") != want {
		t.Errorf("order %v, want %s", order, want)
	}

	// Without a limit in the request, none is set.
	order = nil
	_ = runFetch(requestLine(t, request{Ref: "not a reference", OS: "linux", Architecture: runtime.GOARCH}), io.Discard, h)
	if strings.Contains(strings.Join(order, ","), "tasks") {
		t.Errorf("a limit was set without being asked: %v", order)
	}
}
