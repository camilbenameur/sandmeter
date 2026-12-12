// Package egress is the egress proxy: the one way out of a sandbox whose
// policy allows some network. It serves HTTP CONNECT and plain HTTP requests
// on a listener that lives on the loopback of the sandbox's own network
// namespace, forwards those whose destination the policy lists, and records
// every request it receives.
//
// The proxy reads bytes that a program in a sandbox chose. It therefore runs
// in a process of its own, one per command, without privilege and under an
// id that nothing else on the host uses: Main is that process. Server is the
// proxy itself, which Main serves and the tests drive directly.
//
// # What a request goes through
//
// In this order, and a request stops at the first step it fails:
//
//  1. Its head is read: at most Limits.MaxHeaderBytes, within
//     Limits.HeaderTimeout. Only "CONNECT host:port" and requests for an
//     absolute "http://" URL are served.
//  2. The host and port are parsed by policy.ParseDest, the parser of the
//     policy itself, so that the proxy and the allow list cannot disagree
//     on what a name is.
//  3. The destination is looked up in the allow list (policy.Find). This
//     happens before any DNS query: a name that is not allowed is never
//     sent to a resolver, whose zone its author may run.
//  4. On a tunnel to a destination that requires TLS (port 443, or an entry
//     marked "/tls"), the proxy answers 200 and reads the ClientHello. Its
//     server name must be the host of the request; a handshake that carries
//     another name, no name, or an Encrypted Client Hello extension ends
//     the tunnel before anything was connected. Without this an allowed
//     name on a shared front end is a way to every other site served there.
//  5. An allowed name is resolved as an absolute name, for IPv4 addresses
//     only; an address written in the request is used as it is.
//  6. The connection is made over tcp4 by a dialer whose Control hook sees
//     the address about to be connected to and refuses the special-purpose
//     blocks, the host's own addresses and the operator's deny_extra (see
//     the guard). An answer that holds such an address ends the request.
//     The host's own addresses are those assigned to its interfaces: an
//     address that the host answers on without holding it (the public
//     address of a virtual machine behind the NAT of a cloud) is not
//     detected, and the operator lists it in deny_extra.
//  7. Bytes are relayed and counted. A plain HTTP request is sent on a
//     connection of its own, to the host of its URL whatever its Host
//     header says; the proxy follows no redirect and consults no proxy
//     setting of its own environment.
//
// A connection that sends no byte is not a request and leaves no record.
//
// Every request ends in one record (sandbox.Flow), handed to the Sink when
// the request ends. The account lists the records in the order the requests
// were received, not the order they ended: each carries the number it was
// given on arrival, and ReadFlows puts them back in that order.
//
// Address in a record is the address the proxy dialled, and is empty when
// it dialled none. A record whose reason is special-address has none: the
// guard refused the address before any connection, and the account does not
// present a refused address as one that was reached. The refused address is
// in the proxy's debug log.
//
// # What it does not do
//
// The proxy does not terminate TLS. It cannot see what a client asks of an
// allowed server once the tunnel is open: a destination that accepts
// uploads is a way out for data, and a client that names the allowed server
// in its handshake and another in the request inside reaches whatever that
// front end serves for the pair. It carries TCP over IPv4 for clients that
// speak to an HTTP proxy, and nothing else: no UDP, no IPv6, no DNS for the
// sandbox.
//
// The limits of the claim that a tunnel on port 443 is bound to the name
// that was allowed:
//
//   - Encrypted Client Hello is refused, all of it. A client that really
//     hides its server name cannot be checked, and one that sends the
//     extension as GREASE, which Chromium and Firefox do by default with
//     the real name in clear, cannot be told from it. Such a client fails
//     every HTTPS tunnel through this proxy (the record says sni-mismatch):
//     turn Encrypted Client Hello off in the browser.
//   - Only the first ClientHello is read. A client can offer a key share
//     the server does not accept, so that a TLS 1.3 server answers with a
//     HelloRetryRequest, and then send a second ClientHello with another
//     server name. The proxy is already relaying and does not see it: a
//     front end that takes the site from the second message and does not
//     compare it with the first serves that site.
//   - Every handshake message after the first ClientHello is unseen, not
//     only the second ClientHello of a HelloRetryRequest: a TLS 1.2
//     renegotiation, which carries a new ClientHello inside the tunnel
//     once the handshake is over, is the same case.
//   - An allowed wildcard entry lets every name below it reach the
//     resolver of the host, and so the name server of the zone: a
//     sandbox can put data in a label of a name that matches the entry,
//     with a valid server name, and the zone's authority receives the
//     query. The filter keeps a name that no entry matches away from the
//     resolver; it cannot keep away one that a wildcard matches.
//   - An allowed entry that is an IPv4 address has no name to bind: the
//     tunnel to it on a port that requires TLS must open with a ClientHello
//     that carries no server name. Nothing binds the tunnel to a name, so the
//     entry grants whatever that address serves, on a shared front end
//     every site of it. The address still goes through the guard.
//   - A tunnel to any port that is not checked (everything but 443 and
//     the entries marked "/tls") is relayed as it is, whatever it
//     carries. A client that opens one to an allowed name on port 80 can
//     send a request whose Host header names another site of the same
//     front end; the claim that the Host header is the URL's holds for the
//     plain HTTP requests the proxy forwards itself, not for such a tunnel.
//     An operator who allows a name on port 80 allows what that front end
//     serves.
package egress

import (
	"errors"
	"fmt"
	"time"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// ListenAddr is where the proxy listens inside a sandbox: an address of the
// sandbox's own loopback. Main refuses a listener bound anywhere else.
const ListenAddr = sandbox.ProxyAddr

// Env returns the variables that point the programs of a sandbox at the
// proxy, in both spellings programs read. NO_PROXY keeps what a command
// serves on its own loopback (a test server, a database) off the proxy,
// which would refuse it.
func Env() []string {
	const url = "http://" + ListenAddr
	const direct = "localhost,127.0.0.1"
	return []string{
		"HTTP_PROXY=" + url,
		"HTTPS_PROXY=" + url,
		"http_proxy=" + url,
		"https_proxy=" + url,
		"NO_PROXY=" + direct,
		"no_proxy=" + direct,
	}
}

// Limits bounds what one proxy does for the programs of its sandbox. A zero
// field takes the value of DefaultLimits.
type Limits struct {
	// MaxConns is how many client connections are served at once. One more
	// is answered 503 and closed.
	MaxConns int `json:"max_conns"`
	// MaxHeaderBytes bounds the head of a request: request line and headers.
	MaxHeaderBytes int `json:"max_header_bytes"`
	// HeaderTimeout is how long a client has to send that head.
	HeaderTimeout time.Duration `json:"header_timeout_ns"`
	// IdleTimeout ends a request on which no byte went to or came from the
	// destination for that long.
	IdleTimeout time.Duration `json:"idle_timeout_ns"`
	// MaxHelloBytes and HelloTimeout bound the TLS ClientHello the proxy
	// reads at the start of a tunnel that requires TLS.
	MaxHelloBytes int           `json:"max_hello_bytes"`
	HelloTimeout  time.Duration `json:"hello_timeout_ns"`
	// ResolveTimeout bounds the lookup of a name, and DialTimeout each
	// connection attempt.
	ResolveTimeout time.Duration `json:"resolve_timeout_ns"`
	DialTimeout    time.Duration `json:"dial_timeout_ns"`
}

// DefaultLimits returns the limits of a proxy that is given none.
func DefaultLimits() Limits {
	return Limits{
		MaxConns:       128,
		MaxHeaderBytes: 32 << 10,
		HeaderTimeout:  10 * time.Second,
		IdleTimeout:    5 * time.Minute,
		MaxHelloBytes:  16 << 10,
		HelloTimeout:   10 * time.Second,
		ResolveTimeout: 5 * time.Second,
		DialTimeout:    10 * time.Second,
	}
}

// maxAddrs is how many addresses of one name the proxy tries, in the order
// the resolver gave them. It bounds what a zone that answers a long list of
// dead addresses can make one request cost.
const maxAddrs = 8

// The largest values Main accepts from its configuration. They keep a
// mistake of the supervisor from unbounding the process: the connections
// must fit in its descriptor limit, two descriptors each.
const (
	maxConnsCeiling  = 256
	maxBytesCeiling  = 1 << 20
	maxTimeCeiling   = time.Hour
	nofileLimit      = 1024
	minHeaderBytes   = 1 << 10
	minHelloBytes    = 1 << 10
	minTimeoutBounds = time.Millisecond
)

// withDefaults fills the zero fields and refuses a negative one.
func (l Limits) withDefaults() (Limits, error) {
	d := DefaultLimits()
	var bad []string
	count := func(name string, v *int, def int) {
		switch {
		case *v < 0:
			bad = append(bad, name)
		case *v == 0:
			*v = def
		}
	}
	span := func(name string, v *time.Duration, def time.Duration) {
		switch {
		case *v < 0:
			bad = append(bad, name)
		case *v == 0:
			*v = def
		}
	}
	count("MaxConns", &l.MaxConns, d.MaxConns)
	count("MaxHeaderBytes", &l.MaxHeaderBytes, d.MaxHeaderBytes)
	span("HeaderTimeout", &l.HeaderTimeout, d.HeaderTimeout)
	span("IdleTimeout", &l.IdleTimeout, d.IdleTimeout)
	count("MaxHelloBytes", &l.MaxHelloBytes, d.MaxHelloBytes)
	span("HelloTimeout", &l.HelloTimeout, d.HelloTimeout)
	span("ResolveTimeout", &l.ResolveTimeout, d.ResolveTimeout)
	span("DialTimeout", &l.DialTimeout, d.DialTimeout)
	if len(bad) != 0 {
		return l, fmt.Errorf("egress: negative limits: %v", bad)
	}
	return l, nil
}

// validate is the check of limits that arrive in a configuration message:
// after the defaults, every value must lie in a range the process can keep.
func (l Limits) validate() error {
	var bad []error
	if l.MaxConns < 1 || l.MaxConns > maxConnsCeiling {
		bad = append(bad, fmt.Errorf("max_conns is %d, outside 1 to %d", l.MaxConns, maxConnsCeiling))
	}
	if l.MaxHeaderBytes < minHeaderBytes || l.MaxHeaderBytes > maxBytesCeiling {
		bad = append(bad, fmt.Errorf("max_header_bytes is %d, outside %d to %d", l.MaxHeaderBytes, minHeaderBytes, maxBytesCeiling))
	}
	if l.MaxHelloBytes < minHelloBytes || l.MaxHelloBytes > maxBytesCeiling {
		bad = append(bad, fmt.Errorf("max_hello_bytes is %d, outside %d to %d", l.MaxHelloBytes, minHelloBytes, maxBytesCeiling))
	}
	for _, t := range []struct {
		name string
		v    time.Duration
	}{
		{"header_timeout_ns", l.HeaderTimeout}, {"idle_timeout_ns", l.IdleTimeout}, {"hello_timeout_ns", l.HelloTimeout},
		{"resolve_timeout_ns", l.ResolveTimeout}, {"dial_timeout_ns", l.DialTimeout},
	} {
		if t.v < minTimeoutBounds || t.v > maxTimeCeiling {
			bad = append(bad, fmt.Errorf("%s is %v, outside %v to %v", t.name, t.v, minTimeoutBounds, maxTimeCeiling))
		}
	}
	return errors.Join(bad...)
}
