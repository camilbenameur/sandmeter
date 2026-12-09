package workspace

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"testing"
	"time"
)

// paxChain returns the blocks of one extended header (type 'x') whose
// records hold filler: the header block and its data, padded.
func paxChain(filler int) []byte {
	value := string(bytes.Repeat([]byte("a"), filler))
	rec := " comment=" + value + "\n"
	n := len(rec)
	for {
		l := len(strconv.Itoa(n)) + len(rec)
		if l == n {
			break
		}
		n = l
	}
	data := []byte(strconv.Itoa(n) + rec)
	var hdr [512]byte
	copy(hdr[0:], "PaxHeader/x")
	copy(hdr[100:], "0000644\x00")
	copy(hdr[108:], "0000000\x00")
	copy(hdr[116:], "0000000\x00")
	copy(hdr[124:], fmt.Sprintf("%011o\x00", len(data)))
	copy(hdr[136:], "00000000000\x00")
	hdr[156] = 'x'
	copy(hdr[257:], "ustar\x0000")
	for i := 148; i < 156; i++ {
		hdr[i] = ' '
	}
	sum := 0
	for _, b := range hdr {
		sum += int(b)
	}
	copy(hdr[148:], fmt.Sprintf("%06o\x00 ", sum))
	out := append(hdr[:], data...)
	if pad := len(data) % 512; pad != 0 {
		out = append(out, make([]byte, 512-pad)...)
	}
	return out
}

// endlessChain is a stream of extended headers that never ends and never
// describes an entry.
type endlessChain struct {
	block []byte
	off   int
	n     int64
}

// endlessLimit is where the stand-in for an endless stream gives up, so that
// a reader without a bound fails a test and does not hang it.
const endlessLimit = 64 << 20

func (e *endlessChain) Read(p []byte) (int, error) {
	if e.n >= endlessLimit {
		return 0, io.ErrUnexpectedEOF
	}
	if e.off == len(e.block) {
		e.off = 0
	}
	k := copy(p, e.block[e.off:])
	e.off += k
	e.n += int64(k)
	return k, nil
}

// A client that sends extended headers without end must be cut off at a
// bound that does not depend on the budget, and with a limit error.
func TestImportStopsAnEndlessChainOfExtendedHeaders(t *testing.T) {
	chain := &endlessChain{block: paxChain(900)}
	layer := t.TempDir()
	start := time.Now()
	_, err := Import(context.Background(), chain, layer, ImportOptions{noSync: true, IDBase: idBase})
	if !errors.Is(err, ErrLimit) || !errors.Is(err, ErrBadStream) {
		t.Fatalf("want a limit error that is a bad stream, got %v", err)
	}
	if chain.n > 2*headerAllowance {
		t.Errorf("%d bytes were read, the allowance is %d", chain.n, headerAllowance)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("it took %v", time.Since(start))
	}
	if left, _ := os.ReadDir(layer); len(left) != 0 {
		t.Errorf("the layer holds %d entries after the failure", len(left))
	}
}

// The context is checked on every read: a stream that goes on is left when
// the session is aborted.
func TestImportStopsWithTheContextWhileTheStreamGoesOn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	// A regular file that announces a size within the budget and is fed
	// zeros slowly enough that only the context can end the import.
	r := &slowZeros{prefix: tarHeaderOnly(t, "big", 1<<30)}
	start := time.Now()
	_, err := Import(ctx, r, t.TempDir(), ImportOptions{noSync: true, IDBase: idBase})
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want the deadline, got %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("it took %v after a 100 ms deadline", time.Since(start))
	}
}

// slowZeros serves a prefix and then zeros, a few kilobytes at a time.
type slowZeros struct {
	prefix []byte
}

func (s *slowZeros) Read(p []byte) (int, error) {
	time.Sleep(time.Millisecond)
	if len(s.prefix) > 0 {
		n := copy(p, s.prefix)
		s.prefix = s.prefix[n:]
		return n, nil
	}
	n := min(len(p), 4096)
	clear(p[:n])
	return n, nil
}

// tarHeaderOnly returns the first block of an archive of one regular file of
// the given size, without its content.
func tarHeaderOnly(t testing.TB, name string, size int64) []byte {
	t.Helper()
	var hdr [512]byte
	copy(hdr[0:], name)
	copy(hdr[100:], "0000644\x00")
	copy(hdr[108:], "0000000\x00")
	copy(hdr[116:], "0000000\x00")
	copy(hdr[124:], fmt.Sprintf("%011o\x00", size))
	copy(hdr[136:], "00000000000\x00")
	hdr[156] = '0'
	copy(hdr[257:], "ustar\x0000")
	for i := 148; i < 156; i++ {
		hdr[i] = ' '
	}
	sum := 0
	for _, b := range hdr {
		sum += int(b)
	}
	copy(hdr[148:], fmt.Sprintf("%06o\x00 ", sum))
	return hdr[:]
}

func TestApplyDeltaStopsAnEndlessChainOfExtendedHeaders(t *testing.T) {
	dir := sample(t)
	p, archive := mustPack(t, dir, Options{})
	layer, _ := mustImport(t, archive)
	head, err := encodeDeltaHeader(DeltaHeader{ManifestSHA256: p.ManifestSHA256, Entries: 1, Bytes: 1})
	if err != nil {
		t.Fatal(err)
	}
	chain := &endlessChain{block: paxChain(900)}
	r := io.MultiReader(bytes.NewReader(head), chain)
	_, err = ApplyDelta(context.Background(), r, layer, p.Manifest, ImportOptions{noSync: true, IDBase: idBase})
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("want a limit error, got %v", err)
	}
	if chain.n > 2*headerAllowance {
		t.Errorf("%d bytes were read", chain.n)
	}
	if errors.Is(err, ErrLayerInconsistent) {
		t.Errorf("nothing was changed, but the layer is reported inconsistent: %v", err)
	}
}
