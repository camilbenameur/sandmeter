package image

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The idle time is the registry's: the time the fetcher waits for it. A
// reader that takes its time between two reads (a parent that is busy
// writing to disk) does not make the registry look idle.
func TestASlowReaderIsNotAnIdleRegistry(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(make([]byte, 64<<10))
	}))
	defer srv.Close()
	tr := newTransport(time.Second, 150*time.Millisecond, true)
	req, _ := http.NewRequest("GET", srv.URL+"/v2/x/blobs/sha256:00", nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 1000)
	if _, err := io.ReadFull(resp.Body, buf); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatalf("the rest of the body, after a pause of the reader: %v", err)
	}
}
