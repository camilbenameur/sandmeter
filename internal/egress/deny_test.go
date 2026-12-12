package egress

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

type discardSink struct{}

func (discardSink) Record(sandbox.Flow) {}

// TestADenyPrefixOfAnotherFamilyIsNotSilentlyUseless: the guard tests IPv4
// addresses, and a prefix of another family contains none. A mapped prefix
// stands for the IPv4 prefix it names; an IPv6 prefix is refused, with its
// index, rather than accepted and ignored.
func TestADenyPrefixOfAnotherFamilyIsNotSilentlyUseless(t *testing.T) {
	for _, tc := range []struct {
		prefix, want string
	}{
		{"203.0.113.0/24", "203.0.113.0/24"},
		{"::ffff:203.0.113.0/120", "203.0.113.0/24"},
		{"::ffff:203.0.113.77/128", "203.0.113.77/32"},
		{"::ffff:0.0.0.0/96", "0.0.0.0/0"},
		{"::ffff:0:0/80", ""},
		{"2001:db8::/32", ""},
		{"::/0", ""},
		{"::1/128", ""},
	} {
		p := netip.MustParsePrefix(tc.prefix)
		got, err := denyPrefix(3, p)
		switch {
		case tc.want == "" && (err == nil || !strings.Contains(err.Error(), "denied prefix 3")):
			t.Errorf("%s: got %v, %v; want an error naming prefix 3", tc.prefix, got, err)
		case tc.want != "" && (err != nil || got.String() != tc.want):
			t.Errorf("%s: got %v, %v; want %s", tc.prefix, got, err, tc.want)
		}
	}
}

// TestAMappedDenyPrefixForbidsWhatItSays goes through the guard of a
// Server, and through the configuration message of the process.
func TestAMappedDenyPrefixForbidsWhatItSays(t *testing.T) {
	s := &Server{Sink: discardSink{}, HostAddrs: noHostAddrs, DenyExtra: []netip.Prefix{netip.MustParsePrefix("::ffff:203.0.113.0/120")}}
	p, err := s.proxy()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.guard.check(addr("203.0.113.9")); err == nil || !strings.Contains(err.Error(), "operator") {
		t.Errorf("an address of a mapped deny_extra prefix: %v, want a refusal by the operator's list", err)
	}
	if err := p.guard.check(addr("203.0.114.9")); err != nil {
		t.Errorf("an address outside it: %v", err)
	}
	s.DenyExtra = []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}
	if _, err := s.proxy(); err == nil || !strings.Contains(err.Error(), "denied prefix 0") {
		t.Errorf("an IPv6 deny_extra prefix: %v, want an error naming prefix 0", err)
	}

	parse := func(prefixes ...string) (Config, error) {
		var c Config
		for _, p := range prefixes {
			c.DenyExtra = append(c.DenyExtra, netip.MustParsePrefix(p))
		}
		c.Filter = EncodeFilter([]unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW}})
		var b bytes.Buffer
		if err := WriteConfig(&b, c); err != nil {
			t.Fatal(err)
		}
		got, _, err := parseConfig(bytes.TrimSuffix(b.Bytes(), []byte("\n")))
		return got, err
	}
	c, err := parse("198.51.100.0/24", "::ffff:203.0.113.0/120")
	if err != nil || c.DenyExtra[1].String() != "203.0.113.0/24" {
		t.Errorf("a mapped prefix in the configuration: %+v, %v; want it as 203.0.113.0/24", c.DenyExtra, err)
	}
	if _, err := parse("198.51.100.0/24", "2001:db8::/32"); err == nil || !strings.Contains(err.Error(), "denied prefix 1") {
		t.Errorf("an IPv6 prefix in the configuration: %v, want an error naming prefix 1", err)
	}
}
