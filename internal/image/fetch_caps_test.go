package image

import (
	cryptotls "crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Every body that is read whole has a cap, whatever its address says it is:
// the answer of a token service, a ping, a configuration that a registry
// sends from a host with no trace of "blobs" in its path. Only a layer, which
// is passed on as it arrives, has none.
func TestEveryBodyThatIsNotALayerIsCapped(t *testing.T) {
	var cdnSize atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/v2/x/blobs/"):
			http.Redirect(w, r, "/cdn/object", http.StatusTemporaryRedirect)
		case r.URL.Path == "/token-redirect":
			http.Redirect(w, r, "/cdn/object", http.StatusTemporaryRedirect)
		case r.URL.Path == "/cdn/object":
			w.Write(make([]byte, cdnSize.Load()))
		default:
			// A token, a ping, an error page: endless, as far as the client
			// is concerned. No length is announced.
			w.Header().Set("Transfer-Encoding", "chunked")
			chunk := make([]byte, 1<<20)
			for range 8 {
				if _, err := w.Write(chunk); err != nil {
					return
				}
				w.(http.Flusher).Flush()
			}
		}
	}))
	defer srv.Close()

	tr := newTransport(time.Second, time.Second, true)
	get := func(path string) (int64, error) {
		resp, err := (&http.Client{Transport: tr}).Get(srv.URL + path)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		return io.Copy(io.Discard, resp.Body)
	}
	for _, path := range []string{"/token?scope=x", "/v2/", "/anything/at/all"} {
		if n, err := get(path); err == nil || !strings.Contains(err.Error(), "longer") || n > maxAuxBody+1 {
			t.Errorf("GET %s: read %d bytes, error %v; want a cap of %d", path, n, err, maxAuxBody)
		}
	}

	// A configuration sent from another address: the redirect leads from a
	// path of blobs, so the cap of a configuration applies.
	tr.capBlobs(1000)
	cdnSize.Store(1000)
	if n, err := get("/v2/x/blobs/sha256:aa"); err != nil || n != 1000 {
		t.Errorf("a configuration of the declared size: %d bytes, %v", n, err)
	}
	cdnSize.Store(1001)
	if _, err := get("/v2/x/blobs/sha256:aa"); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("a configuration over its cap, sent from another address: %v", err)
	}
	// An address that has nothing to do with a blob, reached by a redirect
	// from a token service, does not borrow the cap of one.
	cdnSize.Store(maxAuxBody + 10)
	tr.capBlobs(0)
	if _, err := get("/token-redirect"); err == nil || !strings.Contains(err.Error(), "longer") {
		t.Errorf("a token answer sent by redirect: %v", err)
	}

	// A layer is not read whole: with the cap of blobs lifted, it passes,
	// whether it comes from the registry's path or from another address.
	cdnSize.Store(3 << 20)
	if n, err := get("/v2/x/blobs/sha256:aa"); err != nil || n != 3<<20 {
		t.Errorf("a layer: %d bytes, %v", n, err)
	}
}

func TestInternalAddresses(t *testing.T) {
	for _, tc := range []struct {
		addr     string
		internal bool
	}{
		{"127.0.0.1", true},
		{"::1", true},
		{"10.1.2.3", true},
		{"172.16.0.1", true},
		{"192.168.1.1", true},
		{"169.254.169.254", true},
		{"100.64.0.1", true},
		{"0.0.0.0", true},
		{"::", true},
		{"fe80::1", true},
		{"fd00::1", true},
		{"::ffff:10.0.0.1", true},
		{"::ffff:8.8.8.8", false},
		{"64:ff9b::a00:1", true},
		{"64:ff9b::808:808", false},
		{"2002:0a00:0001::1", true},
		{"224.0.0.1", true},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"104.16.0.1", false},
		{"2606:4700::1111", false},
		{"2a00:1450:4007::65", false},
	} {
		if got := isInternal(netip.MustParseAddr(tc.addr)); got != tc.internal {
			t.Errorf("isInternal(%s) = %v, want %v", tc.addr, got, tc.internal)
		}
	}
}

// A registry cannot send the fetcher to a host of the machine's own
// networks: not by a redirect, not by the realm of a token service. The
// registry itself, wherever it is, is spoken to.
func TestARedirectToAnInternalAddressIsRefused(t *testing.T) {
	var asked atomic.Int32
	internal := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		w.Write([]byte("internal"))
	}))
	defer internal.Close()
	registry := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/self" {
			w.Write([]byte("registry"))
			return
		}
		http.Redirect(w, r, internal.URL+"/secret", http.StatusTemporaryRedirect)
	}))
	defer registry.Close()
	pool := x509.NewCertPool()
	pool.AddCert(registry.Certificate())
	pool.AddCert(internal.Certificate())

	tr := newTransport(time.Second, time.Second, false)
	tr.base.TLSClientConfig = &cryptotls.Config{RootCAs: pool}
	tr.setRegistry(registry.Listener.Addr().String())
	client := &http.Client{Transport: tr}

	resp, err := client.Get(registry.URL + "/self")
	if err != nil {
		t.Fatalf("the registry itself: %v", err)
	}
	resp.Body.Close()

	resp, err = client.Get(registry.URL + "/v2/x/manifests/latest")
	if err == nil {
		resp.Body.Close()
		t.Fatal("a redirect to an address of this machine was followed")
	}
	if !strings.Contains(err.Error(), "refusing to connect to 127.0.0.1") {
		t.Errorf("the error does not say what was refused: %v", err)
	}
	if asked.Load() != 0 {
		t.Errorf("the internal server was asked %d times", asked.Load())
	}

	// Told that this is a test, a transport goes where it is sent.
	tr = newTransport(time.Second, time.Second, true)
	tr.base.TLSClientConfig = &cryptotls.Config{RootCAs: pool}
	resp, err = (&http.Client{Transport: tr}).Get(internal.URL)
	if err != nil {
		t.Fatalf("a test transport: %v", err)
	}
	resp.Body.Close()
}
