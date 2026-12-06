package egress

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/policy"
)

// established is the answer that opens a tunnel.
const established = "HTTP/1.1 200 Connection established\r\n\r\n"

// copyBuffer is the size of the buffer of each direction of a tunnel.
const copyBuffer = 32 << 10

// connect serves "CONNECT host:port" for a destination the allow list
// admits through entry. early holds what the client sent after the head of
// its request, if anything.
func (p *proxy) connect(ctx context.Context, conn net.Conn, early []byte, dest, entry policy.Dest, fl *sandbox.Flow) {
	client := io.MultiReader(bytes.NewReader(early), conn)
	var first []byte
	answered := false

	if entry.RequiresTLS() {
		// The client sends its ClientHello only once the tunnel is said to
		// be open, so the answer comes first. Nothing is resolved or
		// connected before the handshake has been checked: a tunnel that
		// fails the check has reached nobody.
		p.say(conn, established)
		answered = true
		_ = conn.SetReadDeadline(time.Now().Add(p.lim.HelloTimeout))
		h := readHello(client, p.lim.MaxHelloBytes)
		_ = conn.SetReadDeadline(time.Time{})

		// Invariant: on a destination that requires TLS, no byte of the
		// client reaches the destination unless it begins a TLS handshake
		// that names the host of the request and nothing else. The proxy
		// allowed a name; the front end behind it chooses the site from
		// the handshake, so the two must be the same name. A handshake
		// that carries Encrypted Client Hello cannot be checked, since a
		// real one keeps its name encrypted and a GREASE one looks the
		// same, and is refused like one that names another server. For an
		// address, the handshake carries no name at all.
		fl.Verdict = sandbox.VerdictDenied
		switch {
		case !h.parsed:
			fl.Reason = sandbox.FlowNotTLS
			return
		case h.hidden:
			fl.Reason = sandbox.FlowSNIMismatch
			p.log.Info("egress: tunnel closed: the ClientHello carries Encrypted Client Hello, which includes the GREASE extension that Chromium and Firefox send by default; the proxy cannot check the server name of such a handshake, so turn Encrypted Client Hello off in the client",
				"name", dest.Host, "port", dest.Port)
			return
		case dest.IsAddr() && h.serverName != "":
			fl.Reason = sandbox.FlowSNIMismatch
			return
		case !dest.IsAddr() && !sameName(h.serverName, dest.Host):
			fl.Reason = sandbox.FlowSNIMismatch
			return
		}
		first = h.raw
	}

	up, err := p.reach(ctx, dest, fl)
	if err != nil {
		p.log.Debug("egress: destination not reached", "name", dest.Host, "port", dest.Port, "err", err.Error())
		if !answered {
			p.answer(conn, statusOf(fl.Reason), *fl, true, true)
		}
		return
	}
	defer up.Close()
	if !answered {
		p.say(conn, established)
	}
	p.tunnel(ctx, conn, client, up, first, fl)
}

// say writes a fixed answer of the proxy. An error is left for the next
// read or write of the connection to find.
func (p *proxy) say(conn net.Conn, text string) {
	_ = conn.SetWriteDeadline(time.Now().Add(answerTimeout))
	_, _ = io.WriteString(conn, text)
	_ = conn.SetWriteDeadline(time.Time{})
}

// statusOf is the status of the proxy's answer when it could not reach an
// allowed destination.
func statusOf(reason sandbox.FlowReason) int {
	if reason == sandbox.FlowSpecialAddress {
		return http.StatusForbidden
	}
	return http.StatusBadGateway
}

// tunnel relays bytes between the client and the destination until both
// directions have ended, the request has been idle for too long or the
// proxy stops. first is sent to the destination before anything else. The
// counters of the record are those of the connection to the destination.
func (p *proxy) tunnel(ctx context.Context, conn net.Conn, client io.Reader, up net.Conn, first []byte, fl *sandbox.Flow) {
	var act activity
	dst := &meteredConn{Conn: up, act: &act}
	shut := func() {
		conn.Close()
		up.Close()
	}
	idle := watch(&act, p.lim.IdleTimeout, shut)
	defer idle.stop()
	stop := context.AfterFunc(ctx, shut)
	defer stop()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.CopyBuffer(onlyWriter{conn}, onlyReader{dst}, make([]byte, copyBuffer))
		// The destination has said everything: tell the client, and let it
		// finish what it is sending.
		closeWrite(conn)
	}()
	var err error
	if len(first) > 0 {
		_, err = dst.Write(first)
	}
	if err == nil {
		_, _ = io.CopyBuffer(onlyWriter{dst}, client, make([]byte, copyBuffer))
	}
	// The client has said everything: tell the destination, and let it
	// finish its answer.
	_ = dst.CloseWrite()
	<-done

	fl.BytesUp, fl.BytesDown = dst.up.Load(), dst.down.Load()
	if idle.fired.Load() {
		fl.Reason = sandbox.FlowLimit
	}
}

// onlyWriter and onlyReader hide every method of a connection but one, so
// that io.CopyBuffer copies through the buffer it was given and through the
// counters, whatever shortcuts the two ends offer each other.
type onlyWriter struct{ io.Writer }

type onlyReader struct{ io.Reader }
