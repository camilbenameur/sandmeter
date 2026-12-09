package workspace

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/changeset"
	"github.com/camilbenameur/sandmeter/receipt"
)

// An error of the root side may be shown to the client of a session: it must
// not tell where the engine keeps its layers.
func TestRootSideErrorsDoNotCarryTheLayerPath(t *testing.T) {
	_, archive := mustPack(t, sample(t), Options{})
	opt := ImportOptions{noSync: true, IDBase: idBase}
	notThere := filepath.Join(t.TempDir(), "state", "session-0123456789", "layer")
	needle := "session-0123456789"
	check := func(t *testing.T, err error) {
		t.Helper()
		if err == nil {
			t.Fatal("no error")
		}
		if strings.Contains(err.Error(), needle) || strings.Contains(err.Error(), "state/") {
			t.Errorf("the error carries a host path: %v", err)
		}
	}

	t.Run("Import, layer missing", func(t *testing.T) {
		_, err := Import(context.Background(), bytes.NewReader(archive), notThere, opt)
		check(t, err)
		if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("errors.Is no longer sees through the error: %v", err)
		}
	})
	t.Run("Import, layer not empty", func(t *testing.T) {
		busy := filepath.Join(t.TempDir(), needle)
		write(t, busy, "something", "x", 0o644)
		_, err := Import(context.Background(), bytes.NewReader(archive), busy, opt)
		check(t, err)
	})
	t.Run("Import, failure inside the layer", func(t *testing.T) {
		layer := filepath.Join(t.TempDir(), needle)
		if err := os.MkdirAll(layer, 0o755); err != nil {
			t.Fatal(err)
		}
		// A stream that is not a tar archive.
		_, err := Import(context.Background(), strings.NewReader(strings.Repeat("not a tar archive ", 100)), layer, opt)
		check(t, err)
	})
	t.Run("ApplyDelta, layer missing", func(t *testing.T) {
		s := newSession(t, Options{})
		write(t, s.dir, "src/main.go", "package main // changed\n", 0o644)
		d := s.refresh()
		_, err := ApplyDelta(context.Background(), bytes.NewReader(d.raw), notThere, s.manifest, opt)
		check(t, err)
		if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("errors.Is no longer sees through the error: %v", err)
		}
	})
	t.Run("Supersede, layer missing", func(t *testing.T) {
		_, err := supersede(context.Background(), []Layer{{"upper", notThere}}, files("a"), nil, supersedeHooks{attrs: &fakeAttrs{}})
		check(t, err)
	})
	t.Run("Export, upper missing", func(t *testing.T) {
		_, err := Export(context.Background(), ExportInput{
			Session:  "s",
			Upper:    notThere,
			Diff:     receipt.DiffV2{Status: receipt.DiffComplete},
			Imported: changeset.Import{Format: changeset.ImportFormat, Entries: []changeset.ImportEntry{}},
		}, lazySink{})
		check(t, err)
	})
}

// A client that sends a header and then says nothing holds a read; the end of
// the session wakes it.
func TestAbortWakesAReadThatIsBlocked(t *testing.T) {
	s := newSession(t, Options{})
	write(t, s.dir, "src/main.go", "package main // changed\n", 0o644)
	d := s.refresh()
	if len(d.raw) < 100 {
		t.Fatalf("delta of %d bytes", len(d.raw))
	}

	for _, tc := range []struct {
		name string
		run  func(ctx context.Context, t *testing.T, c net.Conn) error
	}{
		{"Import", func(ctx context.Context, t *testing.T, c net.Conn) error {
			var buf bytes.Buffer
			tw := tar.NewWriter(&buf)
			tw.WriteHeader(&tar.Header{Name: "big.bin", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1 << 20, Format: tar.FormatPAX})
			go func() { c.Write(buf.Bytes()[:512]) }()
			_, err := Import(ctx, c, t.TempDir(), ImportOptions{noSync: true, IDBase: idBase})
			return err
		}},
		{"ApplyDelta", func(ctx context.Context, t *testing.T, c net.Conn) error {
			// The first half of a real delta, then silence.
			go func() { c.Write(d.raw[:len(d.raw)/2]) }()
			_, err := ApplyDelta(ctx, c, s.layer, s.manifest, ImportOptions{noSync: true, IDBase: idBase})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, client := net.Pipe()
			defer server.Close()
			defer client.Close()
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- tc.run(ctx, t, server) }()
			time.Sleep(100 * time.Millisecond)
			select {
			case err := <-done:
				t.Fatalf("returned before the abort: %v", err)
			default:
			}
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("got %v, want the cancellation", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the abort did not wake the blocked read")
			}
		})
	}
}
