package untar

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// headers is an archive of n entries made by entry, written as it is read,
// so that an archive of hundreds of thousands of entries never sits in
// memory.
type headers struct {
	n, i  int
	entry func(i int) tar.Header
	buf   bytes.Buffer
	tw    *tar.Writer
	err   error
}

func (h *headers) Read(p []byte) (int, error) {
	for h.buf.Len() == 0 {
		switch {
		case h.err != nil:
			return 0, h.err
		case h.i < h.n:
			hdr := h.entry(h.i)
			h.i++
			if err := h.tw.WriteHeader(&hdr); err != nil {
				h.err = err
			}
		default:
			h.err = h.tw.Close()
			if h.err == nil {
				h.err = io.EOF
			}
		}
	}
	return h.buf.Read(p)
}

func stream(t *testing.T, n int, entry func(i int) tar.Header) io.Reader {
	t.Helper()
	h := &headers{n: n, entry: entry}
	h.tw = tar.NewWriter(&h.buf)
	return h
}

func TestEntryCapCountsEveryHeader(t *testing.T) {
	dst, _ := sandboxDirs(t)
	const limit = 200_000
	// The same few names over and over: an entry that replaces an earlier
	// one creates no inode and still counts.
	r := stream(t, limit+1, func(i int) tar.Header {
		return tar.Header{Typeflag: tar.TypeReg, Name: fmt.Sprintf("f%d", i%8), Mode: 0o644}
	})
	stats, err := Extract(context.Background(), r, dst, Options{Whiteouts: WhiteoutRecord, MaxEntries: limit, MaxBytes: 1})
	if !errors.Is(err, ErrLimit) || !strings.Contains(err.Error(), "200000 entries") {
		t.Fatalf("err = %v, want the entry limit", err)
	}
	if stats.Entries != limit+1 || stats.Files != limit {
		t.Fatalf("stopped after %d headers and %d files, want %d and %d", stats.Entries, stats.Files, limit+1, limit)
	}
	if stats.Bytes != 0 {
		t.Fatalf("empty files counted %d bytes", stats.Bytes)
	}
}

func TestEntryCapCountsSkippedEntries(t *testing.T) {
	dst, _ := sandboxDirs(t)
	r := stream(t, 11, func(i int) tar.Header {
		return tar.Header{Typeflag: tar.TypeFifo, Name: fmt.Sprintf("fifo%d", i), Mode: 0o600}
	})
	_, err := Extract(context.Background(), r, dst, Options{Whiteouts: WhiteoutRecord, MaxEntries: 10})
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("err = %v: skipped entries must count against the cap", err)
	}
}

func TestSkippedNamesAreBoundedAndCountsExact(t *testing.T) {
	dst, _ := sandboxDirs(t)
	const n = 50_000
	r := stream(t, n, func(i int) tar.Header {
		return tar.Header{Typeflag: tar.TypeChar, Name: fmt.Sprintf("dev/c%d", i), Devmajor: 1, Devminor: int64(i), Mode: 0o600}
	})
	stats, err := Extract(context.Background(), r, dst, Options{Whiteouts: WhiteoutRecord})
	if err != nil {
		t.Fatal(err)
	}
	sk := stats.Skipped[SkipSpecial]
	if sk.Count != n || len(sk.Names) != MaxNames || stats.SkippedTotal() != n {
		t.Fatalf("skipped: count %d, %d names kept, total %d; want %d, %d, %d", sk.Count, len(sk.Names), stats.SkippedTotal(), n, MaxNames, n)
	}
	if sk.Names[0] != "dev/c0" || sk.Names[MaxNames-1] != fmt.Sprintf("dev/c%d", MaxNames-1) {
		t.Fatalf("the names kept are not the first ones: %q ... %q", sk.Names[0], sk.Names[MaxNames-1])
	}
}

func TestWhiteoutListsAreBounded(t *testing.T) {
	dst, _ := sandboxDirs(t)
	const n = 250
	r := stream(t, 2*n, func(i int) tar.Header {
		if i < n {
			return tar.Header{Typeflag: tar.TypeReg, Name: fmt.Sprintf("d/.wh.gone%d", i), Mode: 0o644}
		}
		return tar.Header{Typeflag: tar.TypeReg, Name: fmt.Sprintf("o%d/.wh..wh..opq", i), Mode: 0o644}
	})
	stats, err := Extract(context.Background(), r, dst, Options{Whiteouts: WhiteoutRecord})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Whiteouts != n || stats.Opaques != n || len(stats.WhiteoutPaths) != MaxNames || len(stats.OpaquePaths) != MaxNames {
		t.Fatalf("whiteouts %d (%d names), opaques %d (%d names)", stats.Whiteouts, len(stats.WhiteoutPaths), stats.Opaques, len(stats.OpaquePaths))
	}
}

func TestLongSkippedNameIsCut(t *testing.T) {
	dst, _ := sandboxDirs(t)
	long := "../" + strings.Repeat("x", 5000)
	stats, err := Extract(context.Background(), buildTar(t, fileE(long, "", 0o644)), dst, Options{Whiteouts: WhiteoutRecord})
	if err != nil {
		t.Fatal(err)
	}
	sk := stats.Skipped[SkipEscape]
	if sk.Count != 1 || len(sk.Names[0]) > 300 {
		t.Fatalf("skipped = %+v: a name from the archive is kept whole", sk.Count)
	}
}

func deepName(levels int) string {
	return strings.TrimSuffix(strings.Repeat("d/", levels), "/")
}

func TestDepthCap(t *testing.T) {
	dst, _ := sandboxDirs(t)
	_, err := Extract(context.Background(), buildTar(t, dirE(deepName(300), 0o755)), dst, Options{Whiteouts: WhiteoutRecord})
	if !errors.Is(err, ErrLimit) || !strings.Contains(err.Error(), "300 components") {
		t.Fatalf("err = %v, want the depth limit", err)
	}
	if _, err := os.Lstat(filepath.Join(dst, "d")); !os.IsNotExist(err) {
		t.Fatalf("a path over the depth limit was started: %v", err)
	}
	dst2, _ := sandboxDirs(t)
	if _, err := Extract(context.Background(), buildTar(t, dirE(deepName(DefaultMaxDepth), 0o755)), dst2, Options{Whiteouts: WhiteoutRecord}); err != nil {
		t.Fatalf("a path at the depth limit: %v", err)
	}
	dst3, _ := sandboxDirs(t)
	_, err = Extract(context.Background(), buildTar(t, dirE("a/b/c/d", 0o755)), dst3, Options{Whiteouts: WhiteoutRecord, MaxDepth: 3})
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("err = %v, want the depth limit of the options", err)
	}
}

// pathOf returns a path of exactly n bytes whose components are within the
// component limit.
func pathOf(n int) string {
	var b strings.Builder
	for b.Len() < n {
		left := n - b.Len()
		if b.Len() > 0 {
			b.WriteByte('/')
			left--
		}
		c := min(left, 200)
		// Never leave a lone slash at the end.
		if left-c == 1 {
			c--
		}
		b.WriteString(strings.Repeat("p", c))
	}
	return b.String()
}

func TestPathLengthCap(t *testing.T) {
	if got := len(pathOf(4097)); got != 4097 {
		t.Fatalf("pathOf(4097) is %d bytes", got)
	}
	dst, _ := sandboxDirs(t)
	_, err := Extract(context.Background(), buildTar(t, fileE(pathOf(4097), "", 0o644)), dst, Options{Whiteouts: WhiteoutRecord})
	if !errors.Is(err, ErrLimit) || !strings.Contains(err.Error(), "4097 bytes") {
		t.Fatalf("err = %v, want the path length limit", err)
	}
	assertEmpty(t, dst)
	dst2, _ := sandboxDirs(t)
	if _, err := Extract(context.Background(), buildTar(t, fileE(pathOf(4096), "x", 0o644)), dst2, Options{Whiteouts: WhiteoutRecord}); err != nil {
		t.Fatalf("a path at the limit: %v", err)
	}
}

func TestNameLengthCap(t *testing.T) {
	dst, _ := sandboxDirs(t)
	_, err := Extract(context.Background(), buildTar(t, fileE("ok/"+strings.Repeat("n", 256), "", 0o644)), dst, Options{Whiteouts: WhiteoutRecord})
	if !errors.Is(err, ErrLimit) || !strings.Contains(err.Error(), "256 bytes") {
		t.Fatalf("err = %v, want the component length limit", err)
	}
	assertEmpty(t, dst)
}

func TestRememberedNamesAreBounded(t *testing.T) {
	dst, _ := sandboxDirs(t)
	var ents []ent
	for i := 0; i < 50; i++ {
		ents = append(ents, dirE(fmt.Sprintf("dir-%040d", i), 0o755))
	}
	_, err := extract(context.Background(), buildTar(t, ents...), dst, Options{Whiteouts: WhiteoutRecord}, 1000)
	if !errors.Is(err, ErrLimit) || !strings.Contains(err.Error(), "names of the directories") {
		t.Fatalf("err = %v, want the bound on remembered names", err)
	}
	// Removals are remembered too, and are charged once per name.
	dst2, _ := sandboxDirs(t)
	ents = ents[:0]
	for i := 0; i < 200; i++ {
		ents = append(ents, dirE("flip", 0o755), fileE("flip", "", 0o644))
	}
	if _, err := extract(context.Background(), buildTar(t, ents...), dst2, Options{Whiteouts: WhiteoutRecord}, 100); err != nil {
		t.Fatalf("the same name over and over: %v", err)
	}
}

func TestCancelledContextStopsAtTheNextEntry(t *testing.T) {
	dst, _ := sandboxDirs(t)
	ctx, cancel := context.WithCancel(context.Background())
	r := stream(t, 1000, func(i int) tar.Header {
		if i == 10 {
			cancel()
		}
		return tar.Header{Typeflag: tar.TypeReg, Name: fmt.Sprintf("f%d", i), Mode: 0o644}
	})
	stats, err := Extract(ctx, r, dst, Options{Whiteouts: WhiteoutRecord})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want the context's", err)
	}
	if stats.Files < 5 || stats.Files > 20 {
		t.Fatalf("%d files written around a cancellation at the tenth header", stats.Files)
	}
}

// cancelAfter cancels a context once n bytes went through it.
type cancelAfter struct {
	r      io.Reader
	left   int
	cancel func()
}

func (c *cancelAfter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if c.left -= n; c.left <= 0 {
		c.cancel()
	}
	return n, err
}

func TestCancelledContextStopsInsideAFile(t *testing.T) {
	dst, _ := sandboxDirs(t)
	ctx, cancel := context.WithCancel(context.Background())
	const size = 8 << 20
	archive := buildTar(t, fileE("big", strings.Repeat("x", size), 0o644))
	stats, err := Extract(ctx, &cancelAfter{r: archive, left: 1 << 20, cancel: cancel}, dst, Options{Whiteouts: WhiteoutRecord})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want the context's", err)
	}
	if stats.Bytes >= size {
		t.Fatalf("the whole file was written (%d bytes) after the context was cancelled", stats.Bytes)
	}
}

// octal writes v into field as tar does: zero-padded octal, NUL-terminated.
func octal(field []byte, v int64) {
	copy(field, fmt.Sprintf("%0*o", len(field)-1, v))
}

// gnuSparse builds an archive with one entry in the old GNU sparse form,
// which archive/tar reads and does not write: a file of realSize bytes whose
// only data is at offset.
func gnuSparse(name string, realSize, offset int64, data string) []byte {
	var h [512]byte
	copy(h[0:100], name)
	octal(h[100:108], 0o644)
	octal(h[108:116], 0)
	octal(h[116:124], 0)
	octal(h[124:136], int64(len(data)))
	octal(h[136:148], 0)
	h[156] = tar.TypeGNUSparse
	copy(h[257:265], "ustar  \x00")
	octal(h[386:398], offset)
	octal(h[398:410], int64(len(data)))
	octal(h[483:495], realSize)
	copy(h[148:156], "        ")
	sum := 0
	for _, c := range h {
		sum += int(c)
	}
	copy(h[148:156], fmt.Sprintf("%06o\x00 ", sum))

	var buf bytes.Buffer
	buf.Write(h[:])
	buf.WriteString(data)
	buf.Write(make([]byte, (512-len(data)%512)%512))
	buf.Write(make([]byte, 1024))
	return buf.Bytes()
}

func TestSparseEntryIsARegularFileAtItsFullSize(t *testing.T) {
	dst, _ := sandboxDirs(t)
	archive := gnuSparse("holes", 4096, 1024, "hello")
	stats, err := Extract(context.Background(), bytes.NewReader(archive), dst, Options{Whiteouts: WhiteoutRecord})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Files != 1 || stats.Sparse != 1 || stats.Bytes != 4096 || stats.SkippedTotal() != 0 {
		t.Fatalf("stats = %+v", stats)
	}
	got, err := os.ReadFile(filepath.Join(dst, "holes"))
	if err != nil {
		t.Fatal(err)
	}
	want := make([]byte, 4096)
	copy(want[1024:], "hello")
	if !bytes.Equal(got, want) {
		t.Fatalf("content differs: %d bytes, %q at the data offset", len(got), got[1024:1029])
	}
	// The holes count: a small archive cannot write past the cap.
	dst2, _ := sandboxDirs(t)
	_, err = Extract(context.Background(), bytes.NewReader(gnuSparse("holes", 1<<30, 0, "x")), dst2, Options{Whiteouts: WhiteoutRecord, MaxBytes: 1 << 20})
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("err = %v: a sparse entry must count for its full size", err)
	}
}

func TestExtendedAttributesAreDroppedAndCounted(t *testing.T) {
	dst, _ := sandboxDirs(t)
	f := fileE("bin/ping", "x", 0o755)
	f.hdr.PAXRecords = map[string]string{
		"SCHILY.xattr.security.capability": "\x01\x00\x00\x02\x00\x20\x00\x00",
		"SCHILY.xattr.user.note":           "hi",
	}
	d := dirE("opq/", 0o755)
	d.hdr.PAXRecords = map[string]string{"SCHILY.xattr.trusted.overlay.opaque": "y"}
	stats, err := Extract(context.Background(), buildTar(t, f, d), dst, Options{Whiteouts: WhiteoutRecord})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Xattrs != 3 {
		t.Fatalf("Xattrs = %d, want 3", stats.Xattrs)
	}
	for _, p := range []string{"bin/ping", "opq"} {
		buf := make([]byte, 1024)
		n, err := unix.Listxattr(filepath.Join(dst, p), buf)
		if err != nil && !errors.Is(err, unix.ENOTSUP) {
			t.Fatal(err)
		}
		// A security module may label the file itself; nothing of the
		// archive may be there.
		for _, name := range strings.Split(strings.TrimRight(string(buf[:max(n, 0)]), "\x00"), "\x00") {
			if name == "security.capability" || strings.HasPrefix(name, "user.") || strings.HasPrefix(name, "trusted.") {
				t.Errorf("%s carries the attribute %s of the archive", p, name)
			}
		}
	}
}

func TestStaleDirectoryRecordIsNotApplied(t *testing.T) {
	dst, _ := sandboxDirs(t)
	// d and d/sub are directories with a mode, then d is a file: what the
	// archive asked for the two directories is gone with them. x is a
	// directory again after having been a file: its last mode holds.
	_, err := Extract(context.Background(), buildTar(t,
		dirE("d/", 0o500),
		dirE("d/sub/", 0o500),
		fileE("d", "file", 0o644),
		dirE("x/", 0o500),
		fileE("x", "file", 0o644),
		dirE("x/", 0o711),
	), dst, Options{Whiteouts: WhiteoutRecord})
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(filepath.Join(dst, "d"))
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o644 {
		t.Errorf("d: %v, %v: the mode of a directory that was removed was applied to the file that replaced it", fi, err)
	}
	fi, err = os.Lstat(filepath.Join(dst, "x"))
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o711 {
		t.Errorf("x: %v, %v, want a directory with mode 0711", fi, err)
	}
}
