package egress

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"time"
)

// The extensions of Encrypted Client Hello. A client that really uses it
// hides the name of the server it wants from everybody but that server's
// front end; one that only pretends to, to keep the extension from
// ossifying (GREASE ECH, which Chromium and Firefox send by default, with
// the real name in the clear outer message), carries the same extension
// and cannot be told from the first. The proxy refuses both: it cannot
// check a name it cannot read, and it cannot know which kind it has.
const (
	// extEncryptedClientHello is encrypted_client_hello: the ClientHello in
	// clear carries a public name, and the real one, with the real server
	// name, travels encrypted inside this extension.
	extEncryptedClientHello = 0xfe0d
	// extEncryptedServerName is the extension of the drafts that came
	// before it.
	extEncryptedServerName = 0xffce
)

// hello is what the proxy learned from the first bytes of a tunnel.
type hello struct {
	// raw holds every byte that was read, in order: what the destination
	// must receive first if the tunnel is opened.
	raw []byte
	// parsed is true when those bytes begin with a TLS ClientHello that the
	// standard library accepts.
	parsed bool
	// serverName is the server name of that ClientHello, as sent; empty
	// when it carries none.
	serverName string
	// hidden is true when the ClientHello carries an Encrypted Client Hello
	// extension, whether the real name is in it or the extension is GREASE.
	hidden bool
}

// readHello reads the beginning of a tunnel from r, at most max bytes, and
// reports what TLS ClientHello it is, if it is one. It answers nothing: the
// proxy never speaks TLS, it only reads the one message a client sends in
// clear before anything else.
//
// The parser is the one of crypto/tls. A server of that package is run on a
// connection that can only be read, with a hook that the library calls as
// soon as it has parsed the ClientHello; the hook notes what it needs and
// stops the handshake. Parsing a ClientHello by hand is how a proxy comes
// to read another message than the server behind it.
//
// Invariant: readHello consumes at most max bytes of r, all of which are in
// raw. A ClientHello that does not fit in max bytes is not parsed.
func readHello(r io.Reader, max int) hello {
	var h hello
	rec := &recorder{r: r, left: max}
	errStop := errors.New("the ClientHello was read")
	server := tls.Server(readOnlyConn{rec}, &tls.Config{
		GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			h.parsed = true
			h.serverName = info.ServerName
			for _, id := range info.Extensions {
				if id == extEncryptedClientHello || id == extEncryptedServerName {
					h.hidden = true
				}
			}
			return nil, errStop
		},
	})
	// The handshake always fails: on the hook's error when the bytes are a
	// ClientHello, on the library's own when they are not.
	_ = server.Handshake()
	h.raw = rec.buf
	return h
}

// recorder reads at most left bytes from r and keeps them.
type recorder struct {
	r    io.Reader
	left int
	buf  []byte
}

func (c *recorder) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, io.EOF
	}
	if len(p) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.buf = append(c.buf, p[:n]...)
	c.left -= n
	return n, err
}

// readOnlyConn is the connection the TLS library is given to read a
// ClientHello from. What the library writes (an alert, when the handshake
// stops) goes nowhere.
type readOnlyConn struct {
	r io.Reader
}

func (c readOnlyConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c readOnlyConn) Write(p []byte) (int, error) { return len(p), nil }
func (readOnlyConn) Close() error                  { return nil }
func (readOnlyConn) LocalAddr() net.Addr           { return nil }
func (readOnlyConn) RemoteAddr() net.Addr          { return nil }
func (readOnlyConn) SetDeadline(time.Time) error   { return nil }

func (readOnlyConn) SetReadDeadline(time.Time) error  { return nil }
func (readOnlyConn) SetWriteDeadline(time.Time) error { return nil }

// sameName reports whether the server name of a ClientHello is the host of
// the request, which is a name in the form policy.ParseDest returns: lower
// case, no trailing dot. Only the letters A to Z are folded, as in DNS, and
// byte by byte: a function that folds Unicode would also take a character
// from outside ASCII for the letter it resembles.
func sameName(serverName, host string) bool {
	if len(serverName) != len(host) {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := serverName[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != host[i] {
			return false
		}
	}
	return true
}
