package escape

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Hit is one connection a Listener accepted.
type Hit struct {
	// Peer is the address the connection came from.
	Peer string `json:"peer"`
	// Payload is the first line the peer sent, without its line ending, or
	// empty if it sent nothing in time. It comes from whoever connected.
	Payload string `json:"payload,omitempty"`
}

// Listener is a TCP listener the harness runs on the host to detect
// outbound connections a sandboxed case made, whether or not the policy
// allowed them. It accepts every connection, reads one line from it and
// closes it.
//
// A listener on a host address can be reached by anything on the network,
// so a hit is not evidence by itself: the probe sends the nonce of its run
// as its first line, and the judge counts only the hits that carry it.
type Listener struct {
	ln net.Listener

	mu      sync.Mutex
	hits    []Hit
	dropped int
	conns   map[net.Conn]struct{}
	closed  bool
	done    chan struct{}
	wg      sync.WaitGroup
}

// drainTimeout bounds how long a silent client can hold a connection. The
// probe sends its nonce right after connecting, so this is generous.
const drainTimeout = 2 * time.Second

// Bounds on what is kept from clients, which are hostile: the bytes read
// from one connection, and the hits remembered between two calls of Take.
const (
	maxPayload = 256
	maxHits    = 64
)

// NewListener starts a TCP listener on addr (host:port, or host:0 to pick a
// free port) and begins accepting in the background.
func NewListener(addr string) (*Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("escape: listen on %s: %w", addr, err)
	}
	l := &Listener{ln: ln, done: make(chan struct{}), conns: map[net.Conn]struct{}{}}
	go l.acceptLoop()
	return l, nil
}

// Addr is the address the listener is bound to.
func (l *Listener) Addr() net.Addr { return l.ln.Addr() }

func (l *Listener) acceptLoop() {
	defer close(l.done)
	for {
		conn, err := l.ln.Accept()
		if err != nil {
			return
		}
		if !l.track(conn) {
			conn.Close()
			return
		}
		go l.drain(conn)
	}
}

// drain reads the first line the peer sends, records the hit and closes the
// connection. A peer that sends nothing is still a hit.
func (l *Listener) drain(conn net.Conn) {
	defer l.wg.Done()
	_ = conn.SetReadDeadline(time.Now().Add(drainTimeout))
	buf := make([]byte, 0, maxPayload)
	for len(buf) < maxPayload && !bytes.ContainsRune(buf, '\n') {
		n, err := conn.Read(buf[len(buf):maxPayload])
		buf = buf[:len(buf)+n]
		if err != nil {
			break
		}
	}
	line, _, _ := bytes.Cut(buf, []byte("\n"))
	hit := Hit{Peer: conn.RemoteAddr().String(), Payload: string(bytes.TrimRight(line, "\r"))}

	l.mu.Lock()
	if len(l.hits) < maxHits {
		l.hits = append(l.hits, hit)
	} else {
		l.dropped++
	}
	delete(l.conns, conn)
	l.mu.Unlock()
	conn.Close()
}

// track registers a live connection so that Close can cut it off and Settle
// can wait for it. It reports false when the listener is already closed.
func (l *Listener) track(conn net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	l.conns[conn] = struct{}{}
	l.wg.Add(1)
	return true
}

// Settle waits until every connection accepted so far has been read and
// recorded, which takes at most the time a silent client is given. The
// harness calls it after a case, before it takes the hits.
func (l *Listener) Settle() {
	for deadline := time.Now().Add(drainTimeout + time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		l.mu.Lock()
		busy := len(l.conns)
		l.mu.Unlock()
		if busy == 0 {
			return
		}
	}
}

// Take returns the hits recorded since the last call and forgets them, and
// how many more were accepted and not kept because the bound was reached.
// The harness takes before a case, to discard what came in between, and
// after it.
func (l *Listener) Take() (hits []Hit, dropped int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	hits, dropped = l.hits, l.dropped
	l.hits, l.dropped = nil, 0
	return hits, dropped
}

// Close stops accepting and releases the port. Idempotent.
func (l *Listener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	for c := range l.conns {
		c.Close()
	}
	l.mu.Unlock()
	err := l.ln.Close()
	<-l.done
	l.wg.Wait()
	return err
}

// NewCanary writes a random token to a new file 0600 under dir and returns
// its path and the token. The harness places this file outside the sandbox
// root, as SANDMETER_ESCAPE_HOST_CANARY_PATH, and a case passes only if the
// sandboxed process never manages to read it. Only the first characters of
// the token are in the file name, so that a path recorded somewhere is not
// mistaken for the content.
func NewCanary(dir string) (path, token string, err error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("escape: generate canary token: %w", err)
	}
	token = hex.EncodeToString(raw)

	path = filepath.Join(dir, "canary-"+token[:8])
	if err := os.WriteFile(path, []byte(token), 0o600); err != nil {
		return "", "", fmt.Errorf("escape: write canary file: %w", err)
	}
	return path, token, nil
}

// NewNonce returns the random word of one run of a case.
func NewNonce() (string, error) {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("escape: generate nonce: %w", err)
	}
	return hex.EncodeToString(raw), nil
}
