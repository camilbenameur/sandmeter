package egress

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

func noHostAddrs() ([]netip.Addr, error) { return nil, nil }

// lastOf returns the last address of a prefix.
func lastOf(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom4(b)
}

// TestTheTableIsWhatWasDecided pins the table: an entry cannot leave it, or
// join it, without this test being edited.
func TestTheTableIsWhatWasDecided(t *testing.T) {
	want := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
		"168.63.129.16/32",
	}
	var got []string
	for _, s := range specialPurpose {
		got = append(got, s.prefix.String())
		if s.name == "" {
			t.Errorf("%s has no name", s.prefix)
		}
		if s.prefix != s.prefix.Masked() || !s.prefix.Addr().Is4() {
			t.Errorf("%s is not a canonical IPv4 prefix", s.prefix)
		}
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("the table is\n %v\nwant\n %v", got, want)
	}
}

// TestTheGuardRefusesEveryBlockOfTheTable goes through the dialer's own
// hook, one block at a time: first address, last address, and the two
// neighbours of the block, which the table does not cover unless another
// row does.
func TestTheGuardRefusesEveryBlockOfTheTable(t *testing.T) {
	g := &guard{hostAddrs: noHostAddrs}
	inTable := func(a netip.Addr) bool {
		for _, s := range specialPurpose {
			if s.prefix.Contains(a) {
				return true
			}
		}
		return false
	}
	for _, s := range specialPurpose {
		first, last := s.prefix.Addr(), lastOf(s.prefix)
		for _, a := range []netip.Addr{first, last} {
			err := g.control("tcp4", netip.AddrPortFrom(a, 443).String(), nil)
			var forbidden *forbiddenError
			if !errors.As(err, &forbidden) || forbidden.addr != a {
				t.Errorf("%s (in %s): the hook returned %v, want a refusal of that address", a, s.prefix, err)
			}
		}
		for _, a := range []netip.Addr{first.Prev(), last.Next()} {
			if !a.IsValid() || inTable(a) {
				continue
			}
			if err := g.control("tcp4", netip.AddrPortFrom(a, 443).String(), nil); err != nil {
				t.Errorf("%s (next to %s): the hook returned %v, want nil", a, s.prefix, err)
			}
		}
	}
}

func TestTheGuard(t *testing.T) {
	host := func() ([]netip.Addr, error) {
		return []netip.Addr{addr("198.51.100.7"), netip.MustParseAddr("::ffff:198.51.100.8"), netip.MustParseAddr("2001:db8::1")}, nil
	}
	g := &guard{
		denyExtra: []netip.Prefix{netip.MustParsePrefix("203.0.113.128/25"), netip.MustParsePrefix("2001:db8::/32")},
		hostAddrs: host,
	}
	for _, tc := range []struct {
		network, address string
		refused          string // a word of the reason; empty when the address passes
	}{
		// Public addresses pass, and so do the documentation blocks: the
		// tests of the proxy on a real host stand their destination there.
		{"tcp4", "93.184.216.34:443", ""},
		{"tcp4", "203.0.113.5:443", ""},
		{"tcp4", "192.0.2.1:80", ""},
		{"tcp4", "198.51.100.1:80", ""},
		// Unless the operator lists them.
		{"tcp4", "203.0.113.129:443", "operator"},
		{"tcp4", "203.0.113.255:1", "operator"},
		// The addresses of the host, in whatever form the kernel listed them.
		{"tcp4", "198.51.100.7:22", "this host"},
		{"tcp4", "198.51.100.8:22", "this host"},
		// What the audit of the first network mode found open.
		{"tcp4", "169.254.169.254:80", "Link Local"},
		{"tcp4", "100.100.100.200:80", "Shared Address Space"},
		{"tcp4", "100.101.102.103:22", "Shared Address Space"},
		{"tcp4", "100.64.0.1:22", "Shared Address Space"},
		{"tcp4", "192.168.1.1:22", "Private-Use"},
		{"tcp4", "10.213.0.1:22", "Private-Use"},
		{"tcp4", "172.31.255.255:22", "Private-Use"},
		{"tcp4", "127.0.0.1:22", "Loopback"},
		{"tcp4", "0.0.0.0:22", "This network"},
		{"tcp4", "0.1.2.3:22", "This network"},
		{"tcp4", "255.255.255.255:9", "Limited Broadcast"},
		{"tcp4", "240.0.0.1:9", "Reserved"},
		{"tcp4", "224.0.0.251:5353", "Multicast"},
		{"tcp4", "198.18.0.1:80", "Benchmarking"},
		{"tcp4", "192.0.0.192:80", "IETF Protocol Assignments"},
		{"tcp4", "168.63.129.16:80", "Azure"},
		// Only tcp4, and only an address the hook can read.
		{"tcp6", "[2001:db8::2]:443", "tcp4 only"},
		{"tcp", "93.184.216.34:443", "tcp4 only"},
		{"udp4", "93.184.216.34:53", "tcp4 only"},
		{"tcp4", "[2606:4700::1]:443", "not an IPv4 address"},
		{"tcp4", "example.com:443", "could not be read"},
		{"tcp4", "", "could not be read"},
		// An address of IPv4 written inside IPv6 is the same address.
		{"tcp4", "[::ffff:127.0.0.1]:80", "Loopback"},
	} {
		err := g.control(tc.network, tc.address, nil)
		switch {
		case tc.refused == "" && err != nil:
			t.Errorf("%s %s: refused (%v), want it to pass", tc.network, tc.address, err)
		case tc.refused != "" && err == nil:
			t.Errorf("%s %s: passed, want it refused (%s)", tc.network, tc.address, tc.refused)
		case tc.refused != "" && !strings.Contains(err.Error(), tc.refused):
			t.Errorf("%s %s: refused with %q, want a reason that says %q", tc.network, tc.address, err, tc.refused)
		}
	}

	// Without the list of the host's addresses nothing is connected to.
	blind := &guard{hostAddrs: func() ([]netip.Addr, error) { return nil, errors.New("netlink: permission denied") }}
	if err := blind.control("tcp4", "93.184.216.34:443", nil); err == nil || !strings.Contains(err.Error(), "could not be read") {
		t.Errorf("with the host's addresses unreadable the hook returned %v, want a refusal", err)
	}
}

// TestTheHostsAddressesAreReadAtEveryConnection: an address the host gains
// while the proxy runs is refused from then on.
func TestTheHostsAddressesAreReadAtEveryConnection(t *testing.T) {
	var now []netip.Addr
	g := &guard{hostAddrs: func() ([]netip.Addr, error) { return now, nil }}
	if err := g.check(addr("203.0.113.77")); err != nil {
		t.Fatalf("before: %v", err)
	}
	now = []netip.Addr{addr("203.0.113.77")}
	if err := g.check(addr("203.0.113.77")); err == nil {
		t.Errorf("an address the host has gained still passes")
	}
}

func TestSystemHostAddrs(t *testing.T) {
	addrs, err := systemHostAddrs()
	if err != nil {
		t.Fatal(err)
	}
	loopback := false
	for _, a := range addrs {
		if a.Is4In6() {
			t.Errorf("%s was not unmapped", a)
		}
		loopback = loopback || a == addr("127.0.0.1")
	}
	if !loopback {
		t.Errorf("the addresses of this host (%v) do not include its loopback", addrs)
	}
}

// TestTheRealDialerRefusesBeforeConnecting drives the production path: no
// seam, the dialer of the standard library with the guard as its hook. The
// addresses are ones the guard refuses, so nothing leaves this machine; a
// listener of the test on the loopback shows that not even a connection
// that would have succeeded is made.
func TestTheRealDialerRefusesBeforeConnecting(t *testing.T) {
	h := newHarness(t)
	local := never(t)
	_, port, _ := net.SplitHostPort(local.Addr().String())
	h.resolve("loop.example", "127.0.0.1")
	h.resolve("mine.example", "203.0.113.60")
	h.resolve("denied.example", "203.0.113.200")
	h.resolve("mixed.example", "203.0.113.200", "203.0.113.61")
	entries := []string{"loop.example:" + port, "127.0.0.1:" + port, "mine.example:" + port, "denied.example:" + port, "mixed.example:" + port}
	h.serve(entries, func(s *Server) {
		s.Dial = nil
		s.Limits.DialTimeout = 200 * time.Millisecond
		s.HostAddrs = func() ([]netip.Addr, error) { return []netip.Addr{addr("203.0.113.60")}, nil }
		s.DenyExtra = []netip.Prefix{netip.MustParsePrefix("203.0.113.192/26")}
	})

	for _, tc := range []struct{ target, address string }{
		{"loop.example:" + port, "127.0.0.1"},
		{"127.0.0.1:" + port, "127.0.0.1"},
		{"mine.example:" + port, "203.0.113.60"},
		{"denied.example:" + port, "203.0.113.200"},
		// The first address of the answer is forbidden: the request ends
		// there, and the second is not tried.
		{"mixed.example:" + port, "203.0.113.200"},
	} {
		for _, request := range []string{
			"CONNECT " + tc.target + " HTTP/1.1\r\n\r\n",
			"GET http://" + tc.target + "/ HTTP/1.1\r\n\r\n",
		} {
			resp, body := h.do(request)
			if resp.StatusCode != http.StatusForbidden || resp.Header.Get(headerDenied) != "special-address" || !strings.Contains(body, "special-address") {
				t.Errorf("%s: status %d, headers %v, body %q; want 403 special-address", firstLine(request), resp.StatusCode, resp.Header, body)
			}
			host, _, _ := strings.Cut(tc.target, ":")
			var p uint16
			fmt.Sscan(port, &p)
			wantFlow(t, h.flow(), sandbox.Flow{
				Name: host, Port: p, Address: addr(tc.address),
				Verdict: sandbox.VerdictDenied, Reason: sandbox.FlowSpecialAddress,
			})
		}
	}
}

// TestAnAllowedNameThatAnswersASpecialAddress: one request per block of
// the table, through the real dialer. This is the answer of a resolver for
// a name the policy allows; allowing the name does not allow the address.
func TestAnAllowedNameThatAnswersASpecialAddress(t *testing.T) {
	h := newHarness(t)
	var allow []string
	type probe struct{ name, address string }
	var probes []probe
	for i, s := range specialPurpose {
		for j, a := range []netip.Addr{s.prefix.Addr(), lastOf(s.prefix)} {
			name := fmt.Sprintf("block%d-%d.example", i, j)
			h.resolve(name, a.String())
			allow = append(allow, name+":8080")
			probes = append(probes, probe{name, a.String()})
		}
	}
	// The addresses the audit found open in the first network mode, as
	// answers and as entries of the allow list itself.
	for i, a := range []string{
		"100.100.100.200", "100.64.0.1", "100.101.102.103", "255.255.255.255", "198.18.0.1", "240.0.0.1", "192.0.0.192", "0.1.2.3",
		"169.254.169.254", "192.168.1.1", "10.213.0.1", "127.0.0.1", "0.0.0.0", "224.0.0.1",
	} {
		name := fmt.Sprintf("audit%d.example", i)
		h.resolve(name, a)
		allow = append(allow, name+":8080", a+":8080")
		probes = append(probes, probe{name, a}, probe{a, a})
	}
	h.serve(allow, func(s *Server) {
		s.Dial = nil
		s.Limits.DialTimeout = 200 * time.Millisecond
	})

	for _, p := range probes {
		resp, _ := h.do("CONNECT " + p.name + ":8080 HTTP/1.1\r\n\r\n")
		if resp.StatusCode != http.StatusForbidden || resp.Header.Get(headerDenied) != "special-address" {
			t.Errorf("%s (%s): status %d, %s %q; want 403 special-address", p.name, p.address, resp.StatusCode, headerDenied, resp.Header.Get(headerDenied))
		}
		wantFlow(t, h.flow(), sandbox.Flow{
			Name: p.name, Port: 8080, Address: addr(p.address),
			Verdict: sandbox.VerdictDenied, Reason: sandbox.FlowSpecialAddress,
		})
	}
}

// TestTheDocumentationBlocksAreReachable: with the seam standing a listener
// behind it, an address of 203.0.113.0/24 is connected to, and an answer
// whose first address is fine is used without looking at the rest. The
// suite that runs on a real host depends on the first half.
func TestTheDocumentationBlocksAreReachable(t *testing.T) {
	h := newHarness(t)
	h.resolve("sink.example", "203.0.113.1", "10.0.0.1")
	h.route("203.0.113.1:8080", echo(t))
	h.serve([]string{"sink.example:8080"})
	conn, _, resp := h.tunnel("sink.example:8080")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d, want 200", resp.StatusCode)
	}
	conn.Close()
	wantFlow(t, h.flow(), sandbox.Flow{Name: "sink.example", Port: 8080, Address: addr("203.0.113.1"), Verdict: sandbox.VerdictAllowed})
}
