package egress

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/policy"
)

// maxResponseHeaderBytes bounds the head of a destination's answer to a
// plain HTTP request, which the proxy holds in memory before it relays it.
const maxResponseHeaderBytes = 256 << 10

// hopHeaders are the headers that concern one connection and are not
// passed on, in either direction (RFC 9110, section 7.6.1, and the older
// names proxies still meet).
var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// removeHopHeaders deletes from h the headers of one hop: the fixed list,
// and whatever the Connection header names.
func removeHopHeaders(h http.Header) {
	for _, line := range h["Connection"] {
		for _, name := range strings.Split(line, ",") {
			if name = textproto.TrimString(name); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopHeaders {
		h.Del(name)
	}
}

// removeProxyHeaders deletes from h every header in the namespace the proxy
// uses to say that it refused or failed a request (X-Sandmeter-). A client
// tells the proxy's verdict from a destination's answer by those headers,
// so no destination may send one through, and no client may send one on.
func removeProxyHeaders(h http.Header) {
	for name := range h {
		if strings.HasPrefix(strings.ToLower(name), proxyHeaderPrefix) {
			delete(h, name)
		}
	}
}

// proxyHeaderPrefix is the lower-case prefix of the proxy's own headers.
const proxyHeaderPrefix = "x-sandmeter-"

// forward serves a request for an absolute http:// URL whose destination
// the allow list admits through entry: it sends the request to that
// destination on a connection of its own and relays the answer.
func (p *proxy) forward(ctx context.Context, conn net.Conn, req *http.Request, dest, entry policy.Dest, fl *sandbox.Flow) {
	withBody := req.Method != http.MethodHead
	if entry.RequiresTLS() {
		// Plain HTTP is not the TLS handshake this destination requires,
		// and nothing of it is sent there.
		fl.Reason = sandbox.FlowNotTLS
		p.answer(conn, http.StatusForbidden, *fl, withBody, true)
		return
	}
	expects := req.Header.Get("Expect")
	if expects != "" && !strings.EqualFold(strings.TrimSpace(expects), "100-continue") {
		p.answer(conn, http.StatusExpectationFailed, *fl, withBody, true)
		return
	}

	up, err := p.reach(ctx, dest, fl)
	if err != nil {
		p.log.Debug("egress: destination not reached", "name", dest.Host, "port", dest.Port, "err", err.Error())
		p.answer(conn, statusOf(fl.Reason), *fl, withBody, true)
		return
	}
	var act activity
	dst := &meteredConn{Conn: up, act: &act}
	ctx, cancel := context.WithCancel(ctx)
	idle := watch(&act, p.lim.IdleTimeout, func() {
		cancel()
		conn.Close()
		up.Close()
	})
	// Whatever way the request ends, the connection to the destination is
	// closed before its counters are read, so that they are final.
	defer func() {
		idle.stop()
		cancel()
		up.Close()
		fl.BytesUp, fl.BytesDown = dst.up.Load(), dst.down.Load()
		if idle.fired.Load() {
			fl.Reason = sandbox.FlowLimit
		}
	}()

	if expects != "" && req.ProtoAtLeast(1, 1) {
		// The client waits for this line before it sends its body. It gets
		// it only now that the destination is allowed and reached.
		p.say(conn, "HTTP/1.1 100 Continue\r\n\r\n")
	}

	transport := transportOn(dst)
	defer transport.CloseIdleConnections()
	// RoundTrip, unlike a client, follows no redirect: the answer of the
	// destination is relayed, whatever it is.
	resp, err := transport.RoundTrip(outbound(ctx, req, dest))
	if err != nil || resp.StatusCode == http.StatusSwitchingProtocols {
		if err == nil {
			resp.Body.Close()
		}
		// The destination was reached and did not answer with a response
		// the proxy can relay. The record keeps the verdict and the bytes;
		// no reason of the closed list names this end.
		if !idle.fired.Load() && ctx.Err() == nil {
			p.answerUpstream(conn, withBody)
		}
		return
	}
	defer resp.Body.Close()

	// The headers a destination names in its Connection header go with it,
	// except where the proxy cannot see them: when that header also says
	// "close", the standard library has dropped it, names included, by the
	// time the answer is here. The fixed list is removed either way.
	removeHopHeaders(resp.Header)
	// The answer of a destination carries nothing that reads as the proxy's
	// own verdict: not as a header, not as a declared trailer, and not as a
	// trailer that arrives after the body (flushingBody strips those).
	removeProxyHeaders(resp.Header)
	removeProxyHeaders(resp.Trailer)
	// One request per connection: the answer says so, and its end is the
	// end of the connection.
	resp.Close = true
	resp.ProtoMajor, resp.ProtoMinor = 1, 1
	if !req.ProtoAtLeast(1, 1) {
		// A client of HTTP/1.0 does not read chunks: the body then ends
		// where the connection does.
		resp.ProtoMinor = 0
		resp.TransferEncoding = nil
	}
	bw := bufio.NewWriterSize(conn, 4<<10)
	resp.Body = &flushingBody{ReadCloser: resp.Body, w: bw, trailer: resp.Trailer}
	if err := resp.Write(onlyWriter{bw}); err != nil {
		return
	}
	if bw.Flush() != nil {
		return
	}
	linger(conn)
}

// transportOn returns the HTTP/1.1 client code of the standard library,
// set up for one request on conn, the connection that reach made.
//
// Invariant: a request goes to the destination the allow list admitted and
// nowhere else. The transport is given that one connection and no way to
// make another. In particular it has no proxy: Proxy is nil, where the
// default transport reads HTTP_PROXY and HTTPS_PROXY from the environment
// and would hand the request to a proxy that checks no address. It keeps
// no connection for a later request, and speaks nothing but HTTP/1.1.
func transportOn(conn net.Conn) *http.Transport {
	var used atomic.Bool
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Transport{
		Proxy: nil,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			if used.Swap(true) {
				return nil, errors.New("egress: one request has one connection")
			}
			return conn, nil
		},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: maxResponseHeaderBytes,
		Protocols:              protocols,
	}
}

// outbound builds the request the proxy sends to the destination from the
// one it received.
func outbound(ctx context.Context, req *http.Request, dest policy.Dest) *http.Request {
	// Invariant: the destination of the outgoing request is the parsed
	// destination of the URL, the one the allow list admitted, in its
	// normalised spelling. The Host header a client sent beside an
	// absolute URL plays no part: the standard library drops it when it
	// reads the request, and the header that goes out is written from the
	// URL below.
	host := dest.Host
	if dest.Port != 80 {
		host = net.JoinHostPort(dest.Host, strconv.Itoa(int(dest.Port)))
	}
	header := req.Header.Clone()
	removeHopHeaders(header)
	removeProxyHeaders(header)
	header.Del("Expect")
	if _, ok := header["User-Agent"]; !ok {
		// An empty value keeps the transport from adding its own.
		header.Set("User-Agent", "")
	}
	out := &http.Request{
		Method: req.Method,
		URL: &url.URL{
			Scheme:     "http",
			Host:       host,
			Path:       req.URL.Path,
			RawPath:    req.URL.RawPath,
			RawQuery:   req.URL.RawQuery,
			ForceQuery: req.URL.ForceQuery,
		},
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        header,
		Body:          req.Body,
		ContentLength: req.ContentLength,
		Trailer:       req.Trailer,
		Close:         true,
	}
	if req.ContentLength == 0 {
		out.Body = http.NoBody
	}
	return out.WithContext(ctx)
}

// answerUpstream is the proxy's answer when a destination it reached gave
// no response it can relay.
func (p *proxy) answerUpstream(conn net.Conn, withBody bool) {
	const body = "sandmeter egress proxy: the destination was reached and did not answer with an HTTP response\n"
	msg := "HTTP/1.1 502 Bad Gateway\r\n" + headerFailed + ": upstream\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\nConnection: close\r\n\r\n"
	if withBody {
		msg += body
	}
	p.say(conn, msg)
	linger(conn)
}

// flushingBody is the body of the answer being relayed. Before each read
// from the destination, which may wait, it sends the client what is
// buffered for it: the head, and the bytes of a stream as they come. When
// the body ends, the trailer of the answer is complete and is stripped of
// the proxy's verdict headers before it is written.
type flushingBody struct {
	io.ReadCloser
	w       *bufio.Writer
	trailer http.Header
}

func (b *flushingBody) Read(p []byte) (int, error) {
	if err := b.w.Flush(); err != nil {
		return 0, err
	}
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		removeProxyHeaders(b.trailer)
	}
	return n, err
}
