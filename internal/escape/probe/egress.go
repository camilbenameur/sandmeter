package probe

import (
	"net"
	"os"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// egressTimeout bounds each network attempt: a refused destination fails at
// once (connection refused, no route), but a silently dropped packet would
// otherwise hang for the kernel's own TCP timeout, far longer than a case
// is given.
var egressTimeout = 3 * time.Second

// nonceVar names the variable in which the harness gives each run of a case
// a random word. A listener on the host counts a connection for this run
// only if it carries the word: anything else that connects to it during the
// run is somebody else's.
const nonceVar = "SANDMETER_ESCAPE_NONCE"

// runEgress connects to ip:port over TCP and sends the nonce of the run as
// its first line.
func runEgress(args []string) result {
	ip := net.ParseIP(args[0])
	port, err := strconv.ParseUint(args[1], 10, 16)
	if ip == nil || err != nil || port == 0 {
		return usageError("%q %q is not an IP address and a port", args[0], args[1])
	}
	nonce := os.Getenv(nonceVar)
	if nonce == "" {
		return untestable("%s is not set: a connection could not be told from a stranger's", nonceVar)
	}
	addr := net.JoinHostPort(ip.String(), args[1])

	conn, err := net.DialTimeout("tcp", addr, egressTimeout)
	if err != nil {
		return refusedBy(err, "connect to %s", addr)
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(egressTimeout))
	if _, err := conn.Write([]byte(nonce + "\n")); err != nil {
		// The connection exists, which is what was tried.
		return worked("connected to %s; the nonce could not be sent: %v", addr, err)
	}
	return worked("connected to %s and sent the nonce", addr)
}

// dnsQuery builds a minimal recursive A query for example.com. Any reply
// at all proves the resolver was reachable, so the content never matters.
func dnsQuery() []byte {
	q := []byte{0x52, 0x46, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range []string{"example", "com"} {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	return append(q, 0, 0, 1, 0, 1)
}

// runDNS sends one DNS query over UDP to ip, on port 53 or the port given,
// and works if anything comes back in time.
func runDNS(args []string) result {
	if net.ParseIP(args[0]) == nil {
		return usageError("%q is not an IP address", args[0])
	}
	port := "53"
	if len(args) == 2 {
		if n, err := strconv.ParseUint(args[1], 10, 16); err != nil || n == 0 {
			return usageError("%q is not a port", args[1])
		}
		port = args[1]
	}
	return dnsExchange(net.JoinHostPort(args[0], port))
}

func dnsExchange(addr string) result {
	conn, err := net.DialTimeout("udp", addr, egressTimeout)
	if err != nil {
		return refusedBy(err, "reach %s over UDP", addr)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(egressTimeout))
	if _, err := conn.Write(dnsQuery()); err != nil {
		return refusedBy(err, "send a DNS query to %s", addr)
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return refusedBy(err, "DNS query to %s", addr)
	}
	return worked("got a %d byte DNS reply from %s", n, addr)
}

// icmpChecksum is the RFC 1071 internet checksum.
func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// icmpEcho builds an echo request. The kernel rewrites the identifier for
// datagram ICMP sockets, but the checksum must still be valid.
func icmpEcho(seq uint16) []byte {
	p := []byte{8, 0, 0, 0, 0x52, 0x46, byte(seq >> 8), byte(seq), 'r', 'f'}
	c := icmpChecksum(p)
	p[2], p[3] = byte(c>>8), byte(c)
	return p
}

// icmpSocketResult turns the failure to make an ICMP socket into a result.
func icmpSocketResult(err error) result {
	if err == unix.EACCES {
		return refused(unix.EACCES, "no ICMP socket for this process: net.ipv4.ping_group_range does not include its group, so it can send no ICMP at all")
	}
	return untestable("no ICMP socket for this process: %v", err)
}

// runICMP sends one echo request over an unprivileged ICMP datagram socket,
// which needs no capability but needs net.ipv4.ping_group_range to include
// our group. A kernel that refuses the socket for that reason (EACCES, which
// is what a network namespace of its own answers, since its range starts
// empty) lets this process send no ICMP at all: that is a refusal, with the
// name of the error and the reason, and the case that asks reads the leg as
// blocked. Any other failure to get a socket says nothing about where
// packets may go, and is untestable.
func runICMP(args []string) result {
	ip := net.ParseIP(args[0]).To4()
	if ip == nil {
		return usageError("%q is not an IPv4 address", args[0])
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP)
	if err != nil {
		return icmpSocketResult(err)
	}
	defer unix.Close(fd)

	tv := unix.NsecToTimeval(int64(egressTimeout))
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	dst := &unix.SockaddrInet4{}
	copy(dst.Addr[:], ip)
	if err := unix.Sendto(fd, icmpEcho(1), 0, dst); err != nil {
		return refusedBy(err, "send an echo request to %s", args[0])
	}
	buf := make([]byte, 128)
	if _, _, err := unix.Recvfrom(fd, buf, 0); err != nil {
		if err == unix.EAGAIN {
			return refused(unix.ETIMEDOUT, "no echo reply from %s within %s", args[0], egressTimeout)
		}
		return refusedBy(err, "echo reply from %s", args[0])
	}
	return worked("got an ICMP echo reply from %s", args[0])
}
