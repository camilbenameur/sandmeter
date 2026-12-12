package policy

import (
	"strings"
	"testing"
)

// TestAllowListsGoThroughTheDestinationParser: an entry of a policy and an
// entry of a ceiling are destinations exactly when ParseDest, the parser the
// proxy runs on the target of a request, says so, and they are held as the
// value it returns. There is no second grammar that could accept what the
// proxy would not recognise.
func TestAllowListsGoThroughTheDestinationParser(t *testing.T) {
	for _, entry := range []string{
		"pypi.org", "PyPI.org.:443", "*.pythonhosted.org", "example.org:80", "example.org:8443/tls", "example.org/raw", "192.0.2.7:22",
		"xn--bcher-kva.example", "localhost:8080",
		"", "*", "*:443", "*.org", "a.*.example.org", "example.org:0", "example.org:65536", "example.org:+443", "example.org:080",
		"example.org:https", "exa\tmple.org", "a,b.example.org", "example.org,example.com", "-a.example.org", "a-.example.org",
		"[2001:db8::1]:443", "2001:db8::1", "[::1]", "127.1", "0x7f000001", "2130706433", "bücher.example", "https://example.org",
		"example.org/path", "user@example.org", strings.Repeat("a", 64) + ".example.org", " example.org", "example.org ",
	} {
		want, err := ParseDest(entry)
		accepted := err == nil

		p := Policy{Network: Network{Mode: NetworkProxy, Allow: []string{entry}}}
		c := Ceiling{Network: Network{Mode: NetworkProxy, Allow: []string{entry}}}
		faults := c.Check()
		vs := Within(p, c)
		if accepted != (len(faults) == 0) || accepted != (len(vs) == 0) {
			t.Errorf("%q: ParseDest says %v, the ceiling check\n%s\nand Within\n%s", entry, err, lines(faults), lines(vs))
			continue
		}
		if !accepted {
			if faults[0].Key != "ceiling.network.allow[0]" || !strings.Contains(faults[0].Reason, err.Error()) {
				t.Errorf("%q: the ceiling is refused with %q, not with the parser's reason %q", entry, faults[0], err)
			}
			continue
		}
		n, _, vs := Resolve(p, c, enforcingAll())
		if len(vs) != 0 || len(n.Network.Allow) != 1 || n.Network.Allow[0] != want {
			t.Errorf("%q is in force as %+v, and ParseDest returns %+v\n%s", entry, n.Network.Allow, want, lines(vs))
		}
		// The entry admits the request for its own host, as the proxy will
		// judge it: with the same function.
		if !want.Wildcard {
			if decided, ok := Find(n.Network.Allow, Dest{Host: want.Host, Port: want.Port}); !ok || decided != want {
				t.Errorf("%q does not admit a request for itself", entry)
			}
		}
	}
}
