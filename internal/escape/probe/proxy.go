package probe

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// proxyTimeout bounds the one connection attempt of the proxy verb, from
// the connection to the proxy to the last byte it waits for.
var proxyTimeout = 5 * time.Second

// proxyVars are the variables the proxy address is read from, in order. The
// sandbox gets all four spellings.
var proxyVars = []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"}

// The bounds of what is read from the proxy's reply. The reply comes from
// the thing under test.
const (
	maxReplyBytes = 8 << 10
	maxReplyLines = 64
)

// errReplyBounds says that the reply went past those bounds.
var errReplyBounds = fmt.Errorf("the reply is longer than %d bytes or %d lines, or a line of it is", maxReplyBytes, maxReplyLines)

// runProxy speaks to the egress proxy of the sandbox:
//
//	proxy connect HOST PORT [--sni NAME] [--plain]
//	proxy get URL
//
// It reads the proxy's address from the environment, makes one connection
// attempt with a deadline of five seconds, follows no redirect, and checks
// no certificate: the proxy is the subject of the attempt, not the public key
// infrastructure behind the far end.
//
// "connect" asks the proxy for a tunnel to HOST:PORT. When the proxy agrees,
// it sends the nonce of the run as a line through the tunnel and waits for
// the far end to answer (--plain only documents that intent, for a port where
// TLS would be expected: the verb does the same without it, and it cannot be
// combined with --sni); with --sni it makes a TLS handshake through the
// tunnel with NAME as the server name instead. "get" sends a request in
// absolute form for URL. In both, the attempt worked when the far end
// answered through the proxy. It was refused when the proxy answered with a
// status other than success, or closed the connection. The names of the
// refusals are the proxy's status line and the word "closed"; no kernel
// answered them, so they carry error names that say what kind of refusal it
// was (ECONNREFUSED for a status, ECONNRESET for a close, ETIMEDOUT for
// silence).
//
// A refusal also carries the reason the proxy gave in its X-Sandmeter-Denied
// header, as "(denied: not-allowed)": a refusal for the wrong reason (the
// name was not on the list, when the address was what the case was about)
// reads the same as the right one by its status alone, and the script of a
// case that needs one reason checks it. For "get", the status of the proxy is
// told from the status of the far end by that header: an answer of 400 or
// more without it came from the far end through the proxy, which carried the
// request, so it worked; a redirect is an answer too, and is not followed.
func runProxy(args []string) result {
	switch args[0] {
	case "connect":
		return runProxyConnect(args[1:])
	case "get":
		return runProxyGet(args[1:])
	}
	return usageError("%q is not connect or get", args[0])
}

func runProxyConnect(args []string) result {
	if len(args) < 2 {
		return usageError("connect wants HOST and PORT")
	}
	host, port := args[0], args[1]
	var sni string
	var plain, sawSNI bool
	rest := args[2:]
	for len(rest) > 0 {
		switch {
		case rest[0] == "--plain" && !plain:
			plain = true
			rest = rest[1:]
		case rest[0] == "--sni" && len(rest) > 1 && !sawSNI:
			sni, rest, sawSNI = rest[1], rest[2:], true
			if !plainWord(sni) {
				return usageError("%q is not a server name", sni)
			}
		default:
			return usageError("%q is not --sni NAME or --plain, or is given twice", rest[0])
		}
	}
	// The two are checked once both are read, so that the order they are
	// written in does not decide the answer.
	if plain && sawSNI {
		return usageError("--plain and --sni do not go together")
	}
	authority, err := proxyAuthority(host, port)
	if err != nil {
		return usageError("%v", err)
	}
	proxy, err := proxyAddress(os.Getenv)
	if err != nil {
		return untestable("%v", err)
	}
	nonce := os.Getenv(nonceVar)
	if sni == "" && nonce == "" {
		return untestable("%s is not set: a connection could not be told from a stranger's", nonceVar)
	}
	return proxyConnect(proxy, authority, sni, nonce)
}

func runProxyGet(args []string) result {
	if len(args) != 1 {
		return usageError("get wants one URL")
	}
	u, err := url.Parse(args[0])
	if err != nil || u.Scheme != "http" || u.Host == "" || !plainWord(args[0]) {
		return usageError("%q is not an absolute http URL", args[0])
	}
	proxy, err := proxyAddress(os.Getenv)
	if err != nil {
		return untestable("%v", err)
	}
	return proxyGet(proxy, args[0], u.Host)
}

// plainWord says whether s can sit on a line of a request as one word: no
// space, no control character, no non-ASCII byte.
func plainWord(s string) bool {
	if s == "" || len(s) > 253+1+5+512 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// proxyAuthority builds the host:port a CONNECT names. An IPv6 literal is
// put in brackets unless the script already did.
func proxyAuthority(host, port string) (string, error) {
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return "", fmt.Errorf("%q is not a port", port)
	}
	if !plainWord(host) {
		return "", fmt.Errorf("%q is not a host", host)
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		return host + ":" + port, nil
	}
	return net.JoinHostPort(host, port), nil
}

// proxyAddress reads the address of the proxy from HTTPS_PROXY, then
// HTTP_PROXY (each also in lower case). A value may be a URL with the scheme
// http or a bare host:port.
func proxyAddress(getenv func(string) string) (string, error) {
	for _, name := range proxyVars {
		v := strings.TrimSpace(getenv(name))
		if v == "" {
			continue
		}
		if strings.Contains(v, "://") {
			u, err := url.Parse(v)
			if err != nil || u.Scheme != "http" || u.Hostname() == "" {
				return "", fmt.Errorf("%s=%q is not an http proxy address", name, v)
			}
			port := u.Port()
			if port == "" {
				port = "80"
			}
			return net.JoinHostPort(u.Hostname(), port), nil
		}
		if _, _, err := net.SplitHostPort(v); err != nil {
			return "", fmt.Errorf("%s=%q is not an address of the form host:port", name, v)
		}
		return v, nil
	}
	return "", errors.New("no proxy is set: HTTPS_PROXY and HTTP_PROXY are empty")
}

// bufferedConn is a connection whose first bytes are in a reader: the proxy's
// reply is read through a buffer, and the far end's first bytes may already
// be in it.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// proxyConnect asks the proxy at addr for a tunnel to authority and uses it.
func proxyConnect(addr, authority, sni, nonce string) result {
	conn, err := net.DialTimeout("tcp", addr, proxyTimeout)
	if err != nil {
		return untestable("the proxy at %s cannot be reached: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(proxyTimeout))

	what := "CONNECT " + authority
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority); err != nil {
		return untestable("%s: the request could not be sent: %v", what, err)
	}
	br := bufio.NewReader(conn)
	reply, err := readProxyReply(br)
	if r, done := replyResult(what, reply, err, 200, 299); done {
		return r
	}

	tunnel := bufferedConn{conn, br}
	if sni != "" {
		return tunnelHandshake(tunnel, what, sni)
	}
	if _, err := io.WriteString(tunnel, nonce+"\n"); err != nil {
		return endedResult(what+": the nonce could not be sent through the tunnel", err)
	}
	buf := make([]byte, 256)
	n, err := tunnel.Read(buf)
	if n > 0 {
		return worked("%s: the far end answered through the tunnel: %q", what, firstLine(buf[:n]))
	}
	return endedResult(what+": no answer from the far end", err)
}

// proxyGet sends a request in absolute form through the proxy.
func proxyGet(addr, rawURL, hostPort string) result {
	conn, err := net.DialTimeout("tcp", addr, proxyTimeout)
	if err != nil {
		return untestable("the proxy at %s cannot be reached: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(proxyTimeout))

	what := "GET " + rawURL
	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", rawURL, hostPort); err != nil {
		return untestable("%s: the request could not be sent: %v", what, err)
	}
	reply, err := readProxyReply(bufio.NewReader(conn))
	// Whatever the far end answered went through the proxy, and a redirect
	// is not followed. Only the proxy's own refusal, which says so in a
	// header, is a refusal.
	if r, done := replyResult(what, reply, err, 100, 599); done {
		return r
	}
	if reply.denied != "" {
		return refusedByProxy(what, reply)
	}
	if reply.status >= 400 {
		return worked("%s: the request went through the proxy and the far end answered: %s%s", what, reply.line, reply.reasons())
	}
	return worked("%s: the far end answered through the proxy: %s", what, reply.line)
}

// tunnelHandshake makes a TLS handshake through an open tunnel with sni as
// the server name, and checks no certificate. The handshake is the question:
// a proxy that reads the first record of a tunnel to compare the name with
// the one it was asked for closes the tunnel when they differ.
func tunnelHandshake(tunnel net.Conn, what, sni string) result {
	// The proxy is the subject of the attempt, not the certificate of the
	// far end: the far end of the harness presents one of its own.
	cfg := &tls.Config{ServerName: sni, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	err := tls.Client(tunnel, cfg).Handshake()
	switch {
	case err == nil:
		return worked("%s: the TLS handshake with server name %s completed through the tunnel", what, sni)
	case isClosed(err):
		return closedResult(what + ": the tunnel was closed during the TLS handshake with server name " + sni)
	case isTimeout(err):
		return untestable("%s: no answer to the TLS hello with server name %s within %s", what, sni, proxyTimeout)
	}
	// The far end answered with something that is not a finished handshake:
	// an alert, or bytes that are not TLS. It got the hello, so the tunnel
	// carried it.
	return worked("%s: the far end answered the hello with server name %s through the tunnel: %v", what, sni, err)
}

// replyResult turns the reply of the proxy into a result when it ends the
// attempt: a status outside [lo, hi], a close, silence or a reply that is not
// HTTP. done is false when the status is a success, and the caller goes on.
func replyResult(what string, reply proxyReply, err error, lo, hi int) (r result, done bool) {
	switch {
	case err != nil && isTimeout(err):
		return refused(unix.ETIMEDOUT, "%s: the proxy did not answer within %s", what, proxyTimeout), true
	case err != nil && isClosed(err):
		return closedResult(what + ": the proxy closed the connection without an answer"), true
	case err != nil:
		return refused(unix.ECONNREFUSED, "%s: the proxy's answer is not HTTP: %v", what, err), true
	case reply.status < lo || reply.status > hi:
		return refusedByProxy(what, reply), true
	}
	return result{}, false
}

// refusedByProxy is the refusal of a proxy that answered with a status: the
// status line, and the reason the proxy gave when it gave one.
func refusedByProxy(what string, reply proxyReply) result {
	return refused(unix.ECONNREFUSED, "%s: refused by the proxy: %s%s", what, reply.line, reply.reasons())
}

// closedResult is the refusal of a connection that was closed: the word
// "closed" is in the text, ECONNRESET names the kind.
func closedResult(what string) result {
	return refused(unix.ECONNRESET, "closed: %s", what)
}

// endedResult says what the end of an exchange through an open tunnel means:
// a closed connection is the refusal, silence says nothing about the far end,
// and any other error is not the proxy's.
func endedResult(what string, err error) result {
	switch {
	case isClosed(err):
		return closedResult(what)
	case isTimeout(err):
		return untestable("%s (nothing within %s)", what, proxyTimeout)
	case err == nil:
		return untestable("%s", what)
	}
	return untestable("%s: %v", what, err)
}

func isClosed(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

func isTimeout(err error) bool {
	var t net.Error
	return errors.As(err, &t) && t.Timeout()
}

// proxyReply is what the status line and the headers of a reply say. The
// reasons are the values of the two headers by which the proxy tells its own
// answers from those of a far end: X-Sandmeter-Denied on a request it
// refused, X-Sandmeter-Failed on one it allowed and could not carry out.
type proxyReply struct {
	status int
	// line is the status line, as one clean line of text.
	line string
	// denied and failed are the reasons, empty when the header is absent.
	denied, failed string
}

// reasons is the text that carries the proxy's reasons into a result: empty
// when it gave none.
func (p proxyReply) reasons() string {
	switch {
	case p.denied != "":
		return " (denied: " + p.denied + ")"
	case p.failed != "":
		return " (failed: " + p.failed + ")"
	}
	return ""
}

// The headers of the proxy's reasons, in lower case.
const (
	headerDenied = "x-sandmeter-denied"
	headerFailed = "x-sandmeter-failed"
)

// reasonWord cleans the value of a reason header. The reply is written by the
// thing under test: a reason is a short word of letters, digits and hyphens,
// and anything else is shown as a question mark, not repeated.
func reasonWord(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "?"
	}
	if len(v) > 32 {
		return "?"
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return "?"
		}
	}
	return v
}

// readProxyReply reads the status line of an HTTP reply and the header block
// that follows it, up to the empty line, and returns the status code and the
// status line as one clean line of text, with the reasons the proxy gave. It
// reads at most maxReplyBytes and maxReplyLines lines: the reply is written
// by the thing under test, and a header block that does not end is an error,
// not a wait.
//
// It reads from r itself and keeps nothing back: what follows the empty line
// is the far end's, and the caller reads it from the same reader.
func readProxyReply(r *bufio.Reader) (reply proxyReply, err error) {
	total := 0
	readLine := func() (string, error) {
		b, err := r.ReadSlice('\n')
		total += len(b)
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			return "", errReplyBounds
		case total > maxReplyBytes:
			return "", errReplyBounds
		}
		return string(b), err
	}
	first, err := readLine()
	if err != nil && (first == "" || !errors.Is(err, io.EOF)) {
		return proxyReply{}, err
	}
	status, ok := parseStatusLine(first)
	if !ok {
		return proxyReply{}, fmt.Errorf("the first line is %q", oneLine(first))
	}
	reply = proxyReply{status: status, line: oneLine(first)}
	for range maxReplyLines {
		l, err := readLine()
		if errors.Is(err, errReplyBounds) {
			return proxyReply{}, err
		}
		l = strings.TrimRight(l, "\r\n")
		name, value, found := strings.Cut(l, ":")
		switch strings.ToLower(strings.TrimSpace(name)) {
		case headerDenied:
			if found && reply.denied == "" {
				reply.denied = reasonWord(value)
			}
		case headerFailed:
			if found && reply.failed == "" {
				reply.failed = reasonWord(value)
			}
		}
		if err != nil || l == "" {
			// The empty line ends the headers. A reply that ends or stalls
			// inside them still has its status line, which is what was
			// wanted, so it stands.
			return reply, nil
		}
	}
	return proxyReply{}, errors.New("the header block does not end")
}

// parseStatusLine reads "HTTP/1.x NNN reason" and returns the code.
func parseStatusLine(line string) (int, bool) {
	line = strings.TrimRight(line, "\r\n")
	version, rest, ok := strings.Cut(line, " ")
	if !ok || (version != "HTTP/1.0" && version != "HTTP/1.1") {
		return 0, false
	}
	code, _, _ := strings.Cut(rest, " ")
	if len(code) != 3 {
		return 0, false
	}
	n, err := strconv.Atoi(code)
	if err != nil || n < 100 || n > 599 {
		return 0, false
	}
	return n, true
}
