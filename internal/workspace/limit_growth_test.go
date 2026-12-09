package workspace

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// countWriter counts what the transport would have been handed.
type countWriter struct{ n int64 }

func (c *countWriter) Write(p []byte) (int, error) { c.n += int64(len(p)); return len(p), nil }

// growAfterOpening makes the hook that, when the file first is opened, grows
// the file victim to size bytes: a process writing in the project between the
// walk, which measured both, and the moment the victim is opened.
func growAfterOpening(dir, first, victim string, size int64) func(string, int) {
	done := false
	return func(rel string, _ int) {
		if rel == first && !done {
			done = true
			if err := os.Truncate(filepath.Join(dir, victim), size); err != nil {
				panic(err)
			}
		}
	}
}

func smallProject(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, "a.txt", "first", 0o644)
	write(t, dir, "b.txt", "second", 0o644)
	return dir
}

// The byte limit is checked from the descriptor a file is read from, before
// anything of it is written: a file that grew after the walk does not make
// the client write the excess to the transport first.
func TestPackChecksTheByteLimitWhenAFileIsOpened(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stage int64
	}{
		{"staged in memory", 0},
		{"streamed", 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := smallProject(t)
			var w countWriter
			opt := Options{MaxBytes: 1000, stageLimit: tc.stage, afterOpen: growAfterOpening(dir, "a.txt", "b.txt", 1<<20)}
			_, err := Pack(context.Background(), dir, opt, &w)
			var le *LimitError
			if !errors.As(err, &le) || le.What != "bytes" || le.Path != "b.txt" || le.Reached != 5+(1<<20) {
				t.Fatalf("got %v", err)
			}
			if !strings.Contains(err.Error(), "--exclude") {
				t.Errorf("the error must name --exclude: %v", err)
			}
			if w.n > 4096 {
				t.Errorf("%d bytes reached the transport before the limit was checked", w.n)
			}
		})
	}
}

func TestRefreshChecksTheByteLimitWhenAFileIsOpened(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stage int64
	}{
		{"staged in memory", 0},
		{"streamed", 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := smallProject(t)
			opt := Options{MaxBytes: 1000, stageLimit: tc.stage}
			p, _ := mustPack(t, dir, opt)
			// Both files are new to the cache's trust (written a moment
			// ago), so both are read again.
			write(t, dir, "a.txt", "first, edited", 0o644)
			opt.afterOpen = growAfterOpening(dir, "a.txt", "b.txt", 1<<20)
			var buf bytes.Buffer
			_, err := Refresh(context.Background(), dir, opt, p.Cache, &buf)
			var le *LimitError
			if !errors.As(err, &le) || le.What != "bytes" || le.Path != "b.txt" {
				t.Fatalf("got %v", err)
			}
			if buf.Len() != 0 {
				t.Errorf("a refused refresh wrote %d bytes", buf.Len())
			}
		})
	}
}

// A file the cache lets Refresh skip still counts against the limit, so that
// the total of one pass is the total of the project.
func TestRefreshCountsFilesItDoesNotRead(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.txt", strings.Repeat("a", 600), 0o644)
	write(t, dir, "b.txt", "b", 0o644)
	write(t, dir, "c.txt", "c", 0o644)
	opt := Options{MaxBytes: 1000}
	p, _ := mustPack(t, dir, opt)
	// Make a.txt look as if it was hashed long after its last change, so
	// that the cache is trusted for it and it is not read.
	for i := range p.Cache.nodes {
		if p.Cache.nodes[i].rel == "a.txt" {
			p.Cache.nodes[i].hashedAt = p.Cache.nodes[i].hashedAt.Add(time.Hour)
		}
	}
	// b.txt is read, and c.txt grows after the walk to a size that fits
	// beside b.txt but not beside a.txt as well.
	opt.afterOpen = growAfterOpening(dir, "b.txt", "c.txt", 500)
	var buf bytes.Buffer
	_, err := Refresh(context.Background(), dir, opt, p.Cache, &buf)
	var le *LimitError
	if !errors.As(err, &le) || le.Path != "c.txt" || le.Reached != 600+1+500 {
		t.Fatalf("got %v", err)
	}
}

// The spool is bounded in itself.
func TestSpoolRefusesMoreThanItsBound(t *testing.T) {
	sp := &spool{limit: 8, max: 20}
	defer sp.close()
	if _, err := sp.Write(make([]byte, 12)); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.Write(make([]byte, 8)); err != nil {
		t.Fatalf("a write that reaches the bound exactly: %v", err)
	}
	_, err := sp.Write([]byte{1})
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("got %v", err)
	}
}
