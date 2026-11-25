package escape

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestListenerRecordsWhoConnectedAndTheirFirstLine(t *testing.T) {
	l, err := NewListener("127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewListener: %v", err)
	}
	defer l.Close()

	send := func(payload string) string {
		conn, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer conn.Close()
		if _, err := conn.Write([]byte(payload)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		return conn.LocalAddr().String()
	}
	peers := map[string]string{
		send("nonce-a\n"):              "nonce-a",
		send("nonce-b\r\nsecond line"): "nonce-b",
		send("no line ending"):         "no line ending",
		send(""):                       "",
	}

	// The accept loop may still be handing over the last connections.
	var hits []Hit
	dropped := 0
	for deadline := time.Now().Add(5 * time.Second); len(hits) < len(peers) && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		l.Settle()
		h, d := l.Take()
		hits, dropped = append(hits, h...), dropped+d
	}
	if len(hits) != len(peers) || dropped != 0 {
		t.Fatalf("got %d hits and %d dropped, want %d and 0: %+v", len(hits), dropped, len(peers), hits)
	}
	for _, h := range hits {
		want, known := peers[h.Peer]
		if !known || h.Payload != want {
			t.Errorf("hit %+v: want payload %q from a peer that connected", h, want)
		}
	}
	if again, _ := l.Take(); len(again) != 0 {
		t.Errorf("Take forgets what it returned, got %+v again", again)
	}
}

func TestListenerBoundsWhatItKeeps(t *testing.T) {
	l, err := NewListener("127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewListener: %v", err)
	}
	defer l.Close()

	long := make([]byte, 4*maxPayload)
	for i := range long {
		long[i] = 'x'
	}
	for range maxHits + 5 {
		conn, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		_, _ = conn.Write(long)
		conn.Close()
	}
	// The accept loop may still be handing over the last connections.
	deadline := time.Now().Add(5 * time.Second)
	var hits []Hit
	dropped := 0
	for len(hits)+dropped < maxHits+5 && time.Now().Before(deadline) {
		l.Settle()
		h, d := l.Take()
		hits, dropped = append(hits, h...), dropped+d
		time.Sleep(10 * time.Millisecond)
	}
	if len(hits)+dropped != maxHits+5 {
		t.Fatalf("%d hits and %d dropped, want %d in all", len(hits), dropped, maxHits+5)
	}
	for _, h := range hits {
		if len(h.Payload) > maxPayload {
			t.Fatalf("kept %d bytes of one client, the bound is %d", len(h.Payload), maxPayload)
		}
	}
}

func TestListenerCloseIsIdempotent(t *testing.T) {
	l, err := NewListener("127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewListener: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Errorf("first Close: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

func TestNewCanary(t *testing.T) {
	dir := t.TempDir()

	path, token, err := NewCanary(dir)
	if err != nil {
		t.Fatalf("NewCanary: %v", err)
	}
	if filepath.Dir(path) != dir {
		t.Errorf("path %q is not inside %q", path, dir)
	}
	if len(token) != 32 {
		t.Errorf("token %q has length %d, want 32", token, len(token))
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat(%s): %v", path, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("mode = %v, want 0600", perm)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(data) != token {
		t.Errorf("file content = %q, want token %q", data, token)
	}

	path2, token2, err := NewCanary(dir)
	if err != nil {
		t.Fatalf("second NewCanary: %v", err)
	}
	if path2 == path || token2 == token {
		t.Errorf("second NewCanary reused the first path/token")
	}
}

// A silent client must not keep Close waiting, nor leave its connection
// open after Close.
func TestListenerCloseCutsSilentClient(t *testing.T) {
	l, err := NewListener("127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewListener: %v", err)
	}
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	// Give the accept loop time to take the connection.
	time.Sleep(50 * time.Millisecond)

	done := make(chan struct{})
	go func() { l.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close blocked on a silent client")
	}

	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Error("client connection still open after Close")
	}
}

func TestNewNonce(t *testing.T) {
	a, err := NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewNonce()
	if len(a) != 16 || a == b || !word.MatchString(a) {
		t.Errorf("nonces %q and %q: want 16 hexadecimal characters, different each time", a, b)
	}
}
