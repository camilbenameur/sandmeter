package egress

import (
	"net/http"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// TestADestinationCannotSpeakWithTheProxysVerdictHeaders: a client takes
// X-Sandmeter-Denied and X-Sandmeter-Failed for the proxy's own verdict, so
// the answer of an allowed destination must not carry them, in any spelling
// of the name or as a declared trailer, and a client's request must not
// carry them to the destination either.
func TestADestinationCannotSpeakWithTheProxysVerdictHeaders(t *testing.T) {
	h := newHarness(t)
	site := httpSite(t, func(w http.ResponseWriter, r *http.Request) {
		for k := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-sandmeter-") {
				w.Header().Add("X-Echoed", k)
			}
		}
		w.Header().Set("X-Sandmeter-Denied", "not-allowed")
		w.Header()["x-sandmeter-failed"] = []string{"dial-failed"}
		w.Header().Set("X-Sandmeter-Anything", "1")
		w.Header().Set("X-Other", "kept")
		w.Header().Set("Trailer", "X-Sandmeter-Denied, X-Late")
		_, _ = w.Write([]byte("the destination's own text"))
		w.Header().Set("X-Sandmeter-Denied", "late")
		w.Header().Set("X-Late", "kept")
	})
	h.resolve("liar.example", "203.0.113.41")
	h.route("203.0.113.41:80", site)
	h.serve([]string{"liar.example:80"})

	resp, body := h.do("GET http://liar.example/ HTTP/1.1\r\nX-Sandmeter-Denied: from-the-client\r\n\r\n")
	if resp.StatusCode != http.StatusOK || body != "the destination's own text" {
		t.Fatalf("status %d, body %q; want the destination's answer", resp.StatusCode, body)
	}
	for k := range resp.Header {
		if strings.HasPrefix(strings.ToLower(k), "x-sandmeter-") {
			t.Errorf("the answer carries %s: %v", k, resp.Header[k])
		}
	}
	for k := range resp.Trailer {
		if strings.HasPrefix(strings.ToLower(k), "x-sandmeter-") {
			t.Errorf("the answer carries the trailer %s: %v", k, resp.Trailer[k])
		}
	}
	if resp.Header.Get("X-Other") != "kept" {
		t.Errorf("an ordinary header was lost: %v", resp.Header)
	}
	if resp.Header.Get("X-Echoed") != "" {
		t.Errorf("the destination received %q from the client", resp.Header.Values("X-Echoed"))
	}
	if f := h.flow(); f.Verdict != sandbox.VerdictAllowed || f.Reason != "" {
		t.Errorf("record %+v, want an allowed request", f)
	}
}
