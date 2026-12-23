package egress

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"syscall"
)

// special is one row of the table of addresses the proxy never connects to.
type special struct {
	prefix netip.Prefix
	// name is the name of the block in the IANA registries of the IPv4
	// address space.
	name string
}

// specialPurpose lists the IPv4 blocks the proxy never connects to, whatever
// the allow list says and however the address was obtained: written in a
// request, or answered by a resolver for an allowed name. Each row is
// written out. netip.Addr.IsPrivate and its siblings are not used: they
// leave out the shared address space, where carrier NAT and overlay networks
// live, and several reserved blocks.
//
// Nothing shortens the table: no policy, no operator setting. An operator
// adds prefixes with deny_extra.
//
// The three documentation blocks (192.0.2.0/24, 198.51.100.0/24 and
// 203.0.113.0/24) are left out on purpose. They are not routed on the
// Internet, so leaving them out opens nothing there, and they are the one
// kind of address a test can stand a destination on without it being an
// address of the host: the tests of the proxy on a real host put their
// destination in a network namespace of its own, on 203.0.113.0/30. An
// operator who routes one of those blocks internally lists it in
// deny_extra.
var specialPurpose = []special{
	{netip.MustParsePrefix("0.0.0.0/8"), `"This network" (RFC 791); on Linux 0.0.0.0 reaches the host itself`},
	{netip.MustParsePrefix("10.0.0.0/8"), "Private-Use (RFC 1918)"},
	{netip.MustParsePrefix("100.64.0.0/10"), "Shared Address Space (RFC 6598): carrier NAT, overlay networks, some providers' metadata services"},
	{netip.MustParsePrefix("127.0.0.0/8"), "Loopback (RFC 1122)"},
	{netip.MustParsePrefix("169.254.0.0/16"), "Link Local (RFC 3927): the metadata service of most providers is 169.254.169.254"},
	{netip.MustParsePrefix("172.16.0.0/12"), "Private-Use (RFC 1918)"},
	{netip.MustParsePrefix("192.0.0.0/24"), "IETF Protocol Assignments (RFC 6890)"},
	{netip.MustParsePrefix("192.88.99.0/24"), "Deprecated 6to4 Relay Anycast (RFC 7526)"},
	{netip.MustParsePrefix("192.168.0.0/16"), "Private-Use (RFC 1918)"},
	{netip.MustParsePrefix("198.18.0.0/15"), "Benchmarking (RFC 2544)"},
	{netip.MustParsePrefix("224.0.0.0/4"), "Multicast (RFC 5771)"},
	{netip.MustParsePrefix("240.0.0.0/4"), "Reserved (RFC 1112), with the Limited Broadcast address 255.255.255.255 (RFC 919)"},
	// Not a special-purpose block: a public address that one provider
	// answers on from inside every virtual machine, with the platform's
	// own services behind it. It is the example of what deny_extra is for,
	// and common enough to be built in.
	{netip.MustParsePrefix("168.63.129.16/32"), "platform endpoint of Azure virtual machines"},
}

// SpecialPurpose reports whether the IPv4 address a lies in a block of the
// table above.
func SpecialPurpose(a netip.Addr) bool {
	return slices.ContainsFunc(specialPurpose, func(s special) bool { return s.prefix.Contains(a) })
}

// forbiddenError is the error of a connection the address guard refused.
// The message holds an address and a block name, never a name that a
// program in a sandbox chose.
type forbiddenError struct {
	addr netip.Addr
	why  string
}

func (e *forbiddenError) Error() string {
	if !e.addr.IsValid() {
		return "the proxy does not connect: " + e.why
	}
	return fmt.Sprintf("the proxy does not connect to %s: %s", e.addr, e.why)
}

// denyPrefix checks one prefix of the operator's deny_extra and returns the
// IPv4 prefix to use. The guard tests IPv4 addresses only, and a prefix of
// another family contains none of them: an IPv6 prefix, or an IPv4-mapped
// one such as ::ffff:169.254.0.0/112, would be accepted and then forbid
// nothing. An IPv4-mapped prefix is therefore converted to the IPv4 prefix
// it stands for, and anything else that is not IPv4 is refused. i is the
// index of the entry, for the message.
func denyPrefix(i int, p netip.Prefix) (netip.Prefix, error) {
	if !p.IsValid() {
		return p, fmt.Errorf("denied prefix %d is not a prefix", i)
	}
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96), nil
	}
	if !p.Addr().Is4() {
		return p, fmt.Errorf("denied prefix %d (%s) is not an IPv4 prefix: the proxy connects over IPv4 only, so it would forbid nothing", i, p)
	}
	return p, nil
}

// guard decides whether an address may be connected to. One guard serves
// one proxy.
type guard struct {
	// denyExtra is the operator's list, on top of the table.
	denyExtra []netip.Prefix
	// hostAddrs reads the addresses assigned to the interfaces of the host.
	// It is called for every connection, never cached: an address that the
	// host gained since the proxy started is refused too.
	hostAddrs func() ([]netip.Addr, error)
}

// check returns nil when addr may be connected to, and a *forbiddenError
// otherwise. The last step reads the addresses of the host's interfaces,
// which needs a netlink socket (see systemHostAddrs).
func (g *guard) check(addr netip.Addr) error {
	addr = addr.Unmap()
	if !addr.Is4() {
		return &forbiddenError{addr, "it is not an IPv4 address"}
	}
	for _, s := range specialPurpose {
		if s.prefix.Contains(addr) {
			return &forbiddenError{addr, "it lies in " + s.prefix.String() + ", " + s.name}
		}
	}
	for _, p := range g.denyExtra {
		if p.Contains(addr) {
			return &forbiddenError{addr, "the operator denies " + p.String()}
		}
	}
	host, err := g.hostAddrs()
	if err != nil {
		// Without the list nothing tells a public address of this host from
		// somebody else's, so nothing is connected to.
		return &forbiddenError{addr, "the addresses of this host could not be read (" + err.Error() + ")"}
	}
	for _, h := range host {
		if h.Unmap() == addr {
			return &forbiddenError{addr, "it is an address of this host"}
		}
	}
	return nil
}

// control is the Control hook of the dialer that makes every outbound
// connection of the proxy.
//
// Invariant: no connection leaves the proxy for an address the guard
// refuses. The hook runs on the socket, after the address is final and
// before connect, with the literal address the kernel is about to be given:
// there is no moment between the check and the connection in which a
// resolver could answer something else. Any error it returns makes the dial
// fail without a packet being sent.
func (g *guard) control(network, address string, _ syscall.RawConn) error {
	if network != "tcp4" {
		return &forbiddenError{why: "the network is " + network + " and the proxy connects over tcp4 only"}
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return &forbiddenError{why: "the address about to be connected to could not be read"}
	}
	return g.check(ap.Addr())
}

// systemHostAddrs returns the addresses assigned to the interfaces of the
// host, loopback included, as the kernel lists them now.
//
// Limit: an address the host answers on without holding it is not in this
// list. On a cloud with a NAT in front of the machine, the public address
// is on no interface, and a name that resolves to it reaches the services
// of the host that listen on every address. The operator lists such an
// address in deny_extra.
//
// It is called before every connection, in the confined process. The
// standard library reads the list over a netlink route socket
// (socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE), then sendto and recvmsg on
// it), so the syscall filter that confines the proxy must allow those. A
// filter that forbids netlink sockets makes every connection fail closed
// with "the addresses of this host could not be read", and the proxy then
// serves nothing but refusals. The same filter must allow what resolving
// a name needs: UDP and TCP sockets, and reading /etc/resolv.conf,
// /etc/hosts and /etc/nsswitch.conf.
func systemHostAddrs() ([]netip.Addr, error) {
	list, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(list))
	for _, a := range list {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		default:
			continue
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, addr.Unmap())
		}
	}
	return out, nil
}
