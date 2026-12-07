package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/policy"
)

// Resolver looks names up for the proxy. *net.Resolver implements it.
type Resolver interface {
	// LookupNetIP returns the addresses of host on network, which the proxy
	// always gives as "ip4". The proxy passes names in absolute form, with
	// the dot of the root at the end, so that no search list is applied.
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Server is one egress proxy: the proxy of one command of one sandbox. The
// fields are read when Serve starts and must not change afterwards.
type Server struct {
	// Allow is the allow list: destinations from policy.ParseDest. A
	// request is served only when policy.Find finds an entry for it.
	Allow []policy.Dest
	// DenyExtra lists address prefixes the operator forbids, on top of the
	// special-purpose blocks and the host's own addresses, which are always
	// refused. The prefixes are IPv4: an IPv4-mapped prefix is converted,
	// and an IPv6 one is an error, because it would forbid nothing.
	DenyExtra []netip.Prefix
	// Limits bounds the proxy; zero fields take the defaults.
	Limits Limits
	// Sink receives one record per request. It is required.
	Sink Sink

	// Resolver looks up allowed names. Nil is the resolver of the Go
	// standard library, reading the host's configuration.
	Resolver Resolver
	// HostAddrs returns the addresses of the host's interfaces, which the
	// proxy never connects to. It is called before every connection. Nil
	// reads them from the kernel.
	HostAddrs func() ([]netip.Addr, error)
	// Dial is for tests: when set, it makes the connection in place of the
	// system, so that a listener of the test can stand for an address that
	// is not the host's. The address guard is applied before it is called,
	// as it is on the real path, where the guard is the dialer's own hook.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// Log receives one debug line per request and the errors of the accept
	// loop. Nil logs nothing.
	Log *slog.Logger
}

// proxy is a Server being served: its settings, checked and completed.
type proxy struct {
	allow    []policy.Dest
	lim      Limits
	sink     Sink
	resolver Resolver
	guard    *guard
	dial     func(ctx context.Context, network, address string) (net.Conn, error)
	log      *slog.Logger
	// seq numbers the requests in the order their connections are
	// accepted.
	seq atomic.Uint64
}

// proxy checks the settings of s and completes them.
func (s *Server) proxy() (*proxy, error) {
	if s.Sink == nil {
		return nil, errors.New("egress: the proxy has no sink for its records and does not serve without one")
	}
	lim, err := s.Limits.withDefaults()
	if err != nil {
		return nil, err
	}
	deny := make([]netip.Prefix, len(s.DenyExtra))
	for i, q := range s.DenyExtra {
		if deny[i], err = denyPrefix(i, q); err != nil {
			return nil, fmt.Errorf("egress: %w", err)
		}
	}
	p := &proxy{
		allow:    s.Allow,
		lim:      lim,
		sink:     s.Sink,
		resolver: s.Resolver,
		guard:    &guard{denyExtra: deny, hostAddrs: s.HostAddrs},
		dial:     s.Dial,
		log:      s.Log,
	}
	if p.resolver == nil {
		p.resolver = &net.Resolver{PreferGo: true}
	}
	if p.guard.hostAddrs == nil {
		p.guard.hostAddrs = systemHostAddrs
	}
	if p.log == nil {
		p.log = slog.New(slog.DiscardHandler)
	}
	return p, nil
}

// Serve accepts connections on ln and serves them until ctx is done or the
// listener fails. It closes ln. When it returns, every connection has been
// closed and every request it received has been handed to the Sink.
//
// The error is nil when ctx ended the service.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	defer ln.Close()
	p, err := s.proxy()
	if err != nil {
		return err
	}
	lim := p.lim

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()

	var (
		wg  sync.WaitGroup
		sem = make(chan struct{}, lim.MaxConns)
		// polite bounds the refusals that are given the time to arrive.
		polite   = make(chan struct{}, politeRefusals)
		serveErr error
		backoff  = 5 * time.Millisecond
	)
accept:
	for {
		conn, err := ln.Accept()
		switch {
		case err == nil:
		case ctx.Err() != nil:
			break accept
		case transient(err):
			// Out of descriptors or memory for a moment: wait and go on,
			// as a server must.
			p.log.Warn("egress: accept failed, retrying", "err", err, "in", backoff)
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				break accept
			}
			if backoff *= 2; backoff > time.Second {
				backoff = time.Second
			}
			continue
		default:
			serveErr = fmt.Errorf("egress: accept: %w", err)
			break accept
		}
		backoff = 5 * time.Millisecond
		seq := p.seq.Add(1)
		select {
		case sem <- struct{}{}:
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				p.handle(ctx, conn, seq)
			}()
		default:
			// One connection too many. It is refused whatever happens;
			// while there are few of them, each is refused on a goroutine
			// of its own, which can wait for the client to read the
			// answer. Past that the answer is written here and the
			// connection closed at once, so that a flood of connections
			// costs the proxy nothing that is not bounded.
			select {
			case polite <- struct{}{}:
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer func() { <-polite }()
					p.overLimit(ctx, conn, seq, true)
				}()
			default:
				p.overLimit(ctx, conn, seq, false)
			}
		}
	}
	cancel()
	wg.Wait()
	return serveErr
}

// transient reports whether an error of accept is one that passes.
func transient(err error) bool {
	for _, e := range []syscall.Errno{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM, syscall.ECONNABORTED, syscall.EINTR, syscall.EAGAIN} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// answerTimeout bounds the write of an answer the proxy makes itself, and
// lingerTime how long it then waits for the client to close.
const (
	answerTimeout = 5 * time.Second
	lingerTime    = 500 * time.Millisecond
)

// politeRefusals is how many connections over the limit are refused at a
// time with a wait for the client to read the answer.
const politeRefusals = 16

// overLimit refuses a connection that arrived while MaxConns were being
// served. The answer is short, and a fresh socket takes it without
// blocking. With drain, the client is given a moment to read it.
func (p *proxy) overLimit(ctx context.Context, conn net.Conn, seq uint64, drain bool) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	fl := sandbox.Flow{Verdict: sandbox.VerdictDenied, Reason: sandbox.FlowLimit}
	p.answer(conn, http.StatusServiceUnavailable, fl, true, drain)
	p.record(seq, fl)
}

// record hands the record of a finished request to the sink, with the
// number the request was given when it arrived if the sink takes one.
func (p *proxy) record(seq uint64, fl sandbox.Flow) {
	if s, ok := p.sink.(sequencedSink); ok {
		s.RecordSeq(seq, fl)
	} else {
		p.sink.Record(fl)
	}
	// The name passed the parser of destinations: lower-case letters,
	// digits, hyphens and dots. A target that did not is never logged.
	p.log.Debug("egress: request", "name", fl.Name, "port", fl.Port, "address", fl.Address,
		"verdict", string(fl.Verdict), "reason", string(fl.Reason), "up", fl.BytesUp, "down", fl.BytesDown)
}

// handle serves one client connection: one request, then the connection is
// closed. A client that wants another request opens another connection,
// which costs little on a loopback and leaves nothing to desynchronise: no
// second request is ever read from a connection, so none can be smuggled
// behind the first.
func (p *proxy) handle(ctx context.Context, conn net.Conn, seq uint64) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	fl := sandbox.Flow{Verdict: sandbox.VerdictDenied, Reason: sandbox.FlowBadRequest}
	silent := false
	defer func() {
		if !silent {
			p.record(seq, fl)
		}
	}()

	_ = conn.SetReadDeadline(time.Now().Add(p.lim.HeaderTimeout))
	buf, headLen, err := readHead(conn, p.lim.MaxHeaderBytes)
	switch {
	case err == nil:
	case errors.Is(err, errHeadTooLarge):
		fl.Reason = sandbox.FlowLimit
		p.answer(conn, http.StatusRequestHeaderFieldsTooLarge, fl, true, true)
		return
	case errors.Is(err, os.ErrDeadlineExceeded):
		fl.Reason = sandbox.FlowLimit
		p.answer(conn, http.StatusRequestTimeout, fl, true, false)
		return
	default:
		// The connection ended before a request did. One that carried no
		// byte at all was no request, and leaves no record.
		silent = len(buf) == 0
		return
	}

	// The parser of the standard library is given the bytes that were read
	// under the limits above and, until it has returned, nothing else.
	//
	// Invariant: no byte beyond those MaxHeaderBytes reaches the parser of
	// the head. Should the parser and readHead ever disagree on where a
	// head ends, the request is refused, not read further.
	src := bytes.NewReader(buf)
	rest := &gate{r: conn}
	br := bufio.NewReader(io.MultiReader(src, rest))
	req, err := http.ReadRequest(br)
	if consumed := len(buf) - src.Len() - br.Buffered(); err != nil || consumed != headLen || req.ProtoMajor != 1 {
		if method, raw, ok := requestLine(buf[:headLen]); ok {
			if dest, _, ok := target(method, raw); ok {
				fl.Name, fl.Port = dest.Host, dest.Port
			} else {
				invalid(&fl, raw)
			}
		}
		p.answer(conn, http.StatusBadRequest, fl, true, true)
		return
	}
	rest.open()
	_ = conn.SetReadDeadline(time.Time{})
	withBody := req.Method != http.MethodHead

	dest, kind, ok := target(req.Method, req.RequestURI)
	if !ok {
		invalid(&fl, req.RequestURI)
		p.answer(conn, http.StatusBadRequest, fl, withBody, true)
		return
	}
	fl.Name, fl.Port = dest.Host, dest.Port

	// Invariant: the allow list decides before anything else is done for a
	// destination. A request it does not admit causes no DNS query and no
	// connection: the resolver is asked about allowed names only.
	entry, ok := policy.Find(p.allow, dest)
	if !ok {
		fl.Reason = sandbox.FlowNotAllowed
		p.answer(conn, http.StatusForbidden, fl, withBody, true)
		return
	}

	switch kind {
	case kindConnect:
		p.connect(ctx, conn, buf[headLen:], dest, entry, &fl)
	case kindHTTP:
		p.forward(ctx, conn, req, dest, entry, &fl)
	}
}

// errHeadTooLarge is the error of readHead for a head that does not end
// within the limit.
var errHeadTooLarge = errors.New("the head of the request is larger than the limit")

// readHead reads from r up to the blank line that ends the head of a
// request. It returns what it read, which may go a little past the head,
// and the length of the head, blank line included. It reads at most max
// bytes: a head that does not end within them is errHeadTooLarge. With any
// other error, buf holds what arrived before it.
func readHead(r io.Reader, max int) (buf []byte, headLen int, err error) {
	buf = make([]byte, 0, min(max, 4096))
	from := 0
	for {
		if end := headEnd(buf, from); end > 0 {
			return buf, end, nil
		}
		// The end of a head is at most three bytes long.
		from = len(buf) - 2
		if from < 0 {
			from = 0
		}
		if len(buf) >= max {
			return buf, 0, errHeadTooLarge
		}
		if len(buf) == cap(buf) {
			grown := make([]byte, len(buf), min(max, 2*cap(buf)))
			copy(grown, buf)
			buf = grown
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err != nil {
			if end := headEnd(buf, from); end > 0 {
				return buf, end, nil
			}
			return buf, 0, err
		}
	}
}

// headEnd returns the index just past the first blank line of buf, looking
// from index from on, or 0 when there is none. A line ends with a line feed,
// which a carriage return may precede: the blank line is a line feed
// followed by a line feed, or by a carriage return and a line feed. That is
// how the parser of the standard library reads lines.
func headEnd(buf []byte, from int) int {
	for i := from; i < len(buf); i++ {
		if buf[i] != '\n' {
			continue
		}
		if i+1 < len(buf) && buf[i+1] == '\n' {
			return i + 2
		}
		if i+2 < len(buf) && buf[i+1] == '\r' && buf[i+2] == '\n' {
			return i + 3
		}
	}
	return 0
}

// gate keeps a reader shut until it is opened.
type gate struct {
	r      io.Reader
	opened atomic.Bool
}

func (g *gate) open() { g.opened.Store(true) }

func (g *gate) Read(p []byte) (int, error) {
	if !g.opened.Load() {
		return 0, errors.New("the head of the request does not end where it was read to")
	}
	return g.r.Read(p)
}

// requestLine splits the first line of a head into method and target, as
// the parser of the standard library does.
func requestLine(head []byte) (method, raw string, ok bool) {
	line, _, _ := bytes.Cut(head, []byte("\n"))
	line = bytes.TrimSuffix(line, []byte("\r"))
	m, rest, ok1 := strings.Cut(string(line), " ")
	raw, _, ok2 := strings.Cut(rest, " ")
	return m, raw, ok1 && ok2
}

// kind is one of the two forms of request the proxy serves.
type kind int

const (
	// kindConnect is "CONNECT host:port": a tunnel.
	kindConnect kind = iota + 1
	// kindHTTP is a request for an absolute "http://" URL, which the proxy
	// forwards itself.
	kindHTTP
)

// target reads the destination out of the method and the target of a
// request line. ok is false when the request is of neither form the proxy
// serves, or when its host and port are not a destination.
//
// Invariant: the host and port of every request go through
// policy.ParseDest, and what that parser returns is all the proxy ever
// looks up in the allow list, resolves, connects to or records. The text
// the client sent is used for nothing else.
func target(method, raw string) (policy.Dest, kind, bool) {
	var (
		hostport string
		k        kind
	)
	if method == http.MethodConnect {
		// "host:port", the port written out. The parser of destinations
		// gives a missing port a default, which a tunnel never has.
		if !strings.Contains(raw, ":") {
			return policy.Dest{}, 0, false
		}
		hostport, k = raw, kindConnect
	} else {
		u, err := url.ParseRequestURI(raw)
		if err != nil || u.Scheme != "http" || u.Opaque != "" || u.User != nil || u.Host == "" {
			return policy.Dest{}, 0, false
		}
		hostport, k = u.Host, kindHTTP
		if !strings.Contains(hostport, ":") {
			hostport += ":80"
		}
	}
	d, err := policy.ParseDest(hostport)
	// A wildcard and a transport marker belong to entries of an allow
	// list. No request is for one.
	if err != nil || d.Wildcard || d.Transport != policy.TransportAuto {
		return policy.Dest{}, 0, false
	}
	return d, k, true
}

// invalid notes in the record a request target that is not a destination.
//
// Invariant: text that did not pass the parser of destinations is never
// recorded, logged or answered back. The record holds its length and its
// SHA-256, which let an investigator test a guess and give a reader, human
// or model, nothing to follow.
func invalid(fl *sandbox.Flow, raw string) {
	sum := sha256.Sum256([]byte(raw))
	fl.Name, fl.Port = "", 0
	fl.InvalidBytes = int64(len(raw))
	fl.InvalidSHA256 = hex.EncodeToString(sum[:])
}

// reasonText is what the proxy says, in its own words, for each reason it
// answers with. No sentence holds anything the client sent.
var reasonText = map[sandbox.FlowReason]string{
	sandbox.FlowBadRequest:     "this proxy serves \"CONNECT host:port\" and requests for an absolute http:// URL, to a valid host name or IPv4 address",
	sandbox.FlowNotAllowed:     "the destination is not in the allow list of the sandbox's policy",
	sandbox.FlowSpecialAddress: "the destination's address is one this proxy never connects to: loopback, private, link-local, shared, reserved, an address of the host, or one the operator denies",
	sandbox.FlowSNIMismatch:    "the TLS handshake names another server than the request, or none, or carries Encrypted Client Hello (which Chromium and Firefox send by default as GREASE): turn Encrypted Client Hello off in the client",
	sandbox.FlowNotTLS:         "the policy requires TLS for this destination: open a tunnel with CONNECT",
	sandbox.FlowResolveFailed:  "the name of the destination did not resolve",
	sandbox.FlowDialFailed:     "the connection to the destination failed",
	sandbox.FlowLimit:          "a limit of this proxy was reached: connections at once, size of the request head, or time",
}

// The headers that tell a refusal of the proxy from an answer of a
// destination, with the reason as value.
const (
	// headerDenied is on an answer to a request the proxy refused.
	headerDenied = "X-Sandmeter-Denied"
	// headerFailed is on an answer to a request the proxy allowed and
	// could not carry out.
	headerFailed = "X-Sandmeter-Failed"
)

// answer writes the proxy's own answer to a request it does not carry out:
// the status, the reason in a header and in one line of text, so that a
// tool and an agent see why and stop retrying. The connection is then done
// with: answer waits a moment for the client to close its side when drain
// is set, so that the answer is not lost to a reset when the client had
// more to send.
func (p *proxy) answer(conn net.Conn, status int, fl sandbox.Flow, withBody, drain bool) {
	header := headerDenied
	if fl.Verdict == sandbox.VerdictAllowed {
		header = headerFailed
	}
	body := "sandmeter egress proxy: " + string(fl.Reason) + ": " + reasonText[fl.Reason] + "\n"
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	fmt.Fprintf(&b, "%s: %s\r\n", header, fl.Reason)
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	b.WriteString("Connection: close\r\n\r\n")
	if withBody {
		b.WriteString(body)
	}
	_ = conn.SetWriteDeadline(time.Now().Add(answerTimeout))
	if _, err := io.WriteString(conn, b.String()); err != nil || !drain {
		return
	}
	linger(conn)
}

// linger ends the proxy's side of a connection and reads what the client
// still sends, for a moment. Closing a socket that holds unread bytes
// resets the connection, and a reset can overtake the answer.
func linger(conn net.Conn) {
	closeWrite(conn)
	_ = conn.SetReadDeadline(time.Now().Add(lingerTime))
	_, _ = io.Copy(io.Discard, io.LimitReader(conn, 1<<20))
}

// closeWrite ends one direction of a connection where the connection can,
// and the whole connection where it cannot.
func closeWrite(conn net.Conn) {
	if c, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = c.CloseWrite()
		return
	}
	_ = conn.Close()
}

// reach resolves an allowed destination and connects to it. It notes the
// outcome in the record: the address, and on failure the verdict and the
// reason. When the guard refuses an address, the record holds no address:
// Flow.Address is the address that was dialled, and nothing was, so a
// receipt must not read the refused address as a connection. The refused
// address goes to the debug log of the proxy, not to the account.
func (p *proxy) reach(ctx context.Context, dest policy.Dest, fl *sandbox.Flow) (net.Conn, error) {
	addrs, err := p.resolve(ctx, dest)
	if err != nil {
		fl.Verdict, fl.Reason = sandbox.VerdictAllowed, sandbox.FlowResolveFailed
		return nil, err
	}
	var last error
	for _, addr := range addrs {
		fl.Address = addr
		conn, err := p.connectTo(ctx, netip.AddrPortFrom(addr, dest.Port))
		if err == nil {
			fl.Verdict, fl.Reason = sandbox.VerdictAllowed, ""
			return conn, nil
		}
		var forbidden *forbiddenError
		if errors.As(err, &forbidden) {
			// An answer that holds a forbidden address is refused where
			// it is found, not worked around with the next address: a
			// name that points at the inside of a network is not served
			// by halves.
			p.log.Debug("egress: address refused", "name", dest.Host, "port", dest.Port, "address", addr)
			fl.Address = netip.Addr{}
			fl.Verdict, fl.Reason = sandbox.VerdictDenied, sandbox.FlowSpecialAddress
			return nil, err
		}
		last = err
		if ctx.Err() != nil {
			break
		}
	}
	fl.Verdict, fl.Reason = sandbox.VerdictAllowed, sandbox.FlowDialFailed
	return nil, last
}

// resolve returns the IPv4 addresses to try for a destination, at most
// maxAddrs: the address itself when the request named one, and otherwise
// what the resolver answers for the name.
func (p *proxy) resolve(ctx context.Context, dest policy.Dest) ([]netip.Addr, error) {
	if dest.IsAddr() {
		addr, err := netip.ParseAddr(dest.Host)
		if err != nil {
			return nil, err
		}
		return []netip.Addr{addr}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, p.lim.ResolveTimeout)
	defer cancel()
	// Invariant: a name is resolved as the absolute name it is, with the
	// dot of the root. Without the dot a resolver may try the name under
	// each domain of the host's search list, and answer for a name that
	// nobody allowed.
	found, err := p.resolver.LookupNetIP(ctx, "ip4", dest.Host+".")
	if err != nil {
		return nil, err
	}
	var addrs []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, a := range found {
		if a = a.Unmap(); !a.Is4() || seen[a] {
			continue
		}
		seen[a] = true
		if addrs = append(addrs, a); len(addrs) == maxAddrs {
			break
		}
	}
	if len(addrs) == 0 {
		return nil, errors.New("the name has no IPv4 address")
	}
	return addrs, nil
}

// connectTo makes one connection attempt.
func (p *proxy) connectTo(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, p.lim.DialTimeout)
	defer cancel()
	if p.dial != nil {
		// The seam of the tests has no socket for the dialer's hook to run
		// on, so the guard is applied here, to the same address.
		if err := p.guard.check(to.Addr()); err != nil {
			return nil, err
		}
		return p.dial(ctx, "tcp4", to.String())
	}
	d := net.Dialer{Control: p.guard.control}
	d.SetMultipathTCP(false)
	return d.DialContext(ctx, "tcp4", to.String())
}

// activity is the time of the last byte that moved on a request.
type activity struct {
	last atomic.Int64
}

func (a *activity) touch() { a.last.Store(time.Now().UnixNano()) }

func (a *activity) idle() time.Duration {
	return time.Duration(time.Now().UnixNano() - a.last.Load())
}

// meteredConn is the connection to a destination. It counts what the proxy
// sends to and receives from it, which is what the record reports, and
// notes each byte as activity.
type meteredConn struct {
	net.Conn
	act      *activity
	up, down atomic.Int64
}

func (c *meteredConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.down.Add(int64(n))
		c.act.touch()
	}
	return n, err
}

func (c *meteredConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.up.Add(int64(n))
		c.act.touch()
	}
	return n, err
}

// CloseWrite ends the proxy's sending side of the connection.
func (c *meteredConn) CloseWrite() error {
	closeWrite(c.Conn)
	return nil
}

// watchdog ends a request on which nothing moved for too long.
type watchdog struct {
	mu      sync.Mutex
	timer   *time.Timer
	stopped bool
	fired   atomic.Bool
}

// watch calls onIdle, once, when act has been idle for limit. Every byte
// that moves pushes that moment back.
func watch(act *activity, limit time.Duration, onIdle func()) *watchdog {
	w := &watchdog{}
	act.touch()
	w.mu.Lock()
	defer w.mu.Unlock()
	w.timer = time.AfterFunc(limit, func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.stopped {
			return
		}
		if left := limit - act.idle(); left > 0 {
			w.timer.Reset(left)
			return
		}
		w.stopped = true
		w.fired.Store(true)
		onIdle()
	})
	return w
}

func (w *watchdog) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.stopped = true
	w.timer.Stop()
}
