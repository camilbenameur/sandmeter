package workspace

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/changeset"
	"github.com/camilbenameur/sandmeter/internal/untar"
)

// te is one entry of a hand-made archive.
type te struct {
	name     string
	typ      byte
	body     string
	link     string
	mode     int64
	uid, gid int
	xattr    map[string]string
}

func makeTar(t testing.TB, entries ...te) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Typeflag: typ, Name: e.name, Mode: e.mode, Uid: e.uid, Gid: e.gid, Linkname: e.link, ModTime: time.Unix(1700000000, 0), Format: tar.FormatPAX}
		if h.Mode == 0 && typ != tar.TypeSymlink {
			h.Mode = 0o644
			if typ == tar.TypeDir {
				h.Mode = 0o755
			}
		}
		if typ == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if len(e.xattr) > 0 {
			h.PAXRecords = map[string]string{}
			for k, v := range e.xattr {
				h.PAXRecords["SCHILY.xattr."+k] = v
			}
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// manifestSnapshot renders a manifest the way snapshot renders a tree.
func manifestSnapshot(m changeset.Import) map[string]string {
	out := map[string]string{}
	for _, e := range m.Entries {
		switch e.Type {
		case changeset.TypeFile:
			out[e.Path] = "file " + modeText(os.FileMode(e.Mode)) + " " + e.SHA256
		case changeset.TypeDir:
			out[e.Path] = "dir " + modeText(os.FileMode(e.Mode))
		case changeset.TypeSymlink:
			out[e.Path] = "link " + e.Target
		}
	}
	return out
}

func TestImportRoundTrip(t *testing.T) {
	dir := sample(t)
	// A mode above 0777 never gets out of the pack, and a name that looks
	// like a whiteout is a name.
	write(t, dir, ".wh.looks-deleted", "an ordinary file", 0o644)
	write(t, dir, "d/.wh..wh..opq", "an ordinary file too", 0o644)
	setuid := filepath.Join(dir, "bin/setuid")
	write(t, dir, "bin/setuid", "x", 0o755)
	if err := os.Chmod(setuid, 0o6755); err != nil {
		t.Fatal(err)
	}
	p, archive := mustPack(t, dir, Options{})

	var seen []untar.Entry
	layer := t.TempDir()
	imp, err := Import(context.Background(), bytes.NewReader(archive), layer, ImportOptions{noSync: true, IDBase: idBase, onEntry: func(e untar.Entry) { seen = append(seen, e) }})
	if err != nil {
		t.Fatal(err)
	}
	if imp.ManifestSHA256 != p.ManifestSHA256 {
		t.Errorf("the service's manifest hash %s differs from the client's %s", imp.ManifestSHA256, p.ManifestSHA256)
	}
	if imp.Entries != p.Stats.Entries || imp.Bytes != p.Stats.Bytes {
		t.Errorf("totals: %d/%d, client %d/%d", imp.Entries, imp.Bytes, p.Stats.Entries, p.Stats.Bytes)
	}

	want := snapshot(t, dir)
	got := layerTree(t, layer)
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: layer %q, source %q", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("the layer holds %d entries, the source %d", len(got), len(want))
	}
	walkMode(t, filepath.Join(layer, Dir))
	if got[".wh.looks-deleted"] != want[".wh.looks-deleted"] || !strings.HasPrefix(got[".wh.looks-deleted"], "file ") {
		t.Errorf("a .wh. name did not arrive as a file: %q", got[".wh.looks-deleted"])
	}
	if !strings.HasPrefix(got["d/.wh..wh..opq"], "file ") {
		t.Errorf("an opaque marker name did not arrive as a file: %q", got["d/.wh..wh..opq"])
	}
	equalTrees(t, manifestSnapshot(imp.Manifest), got)

	// Ownership, asserted through the extractor's report: everything is the
	// sandbox's root, and no mode goes above 0777.
	if len(seen) == 0 {
		t.Fatal("the extractor reported nothing")
	}
	for _, e := range seen {
		if e.UID != idBase || e.GID != idBase {
			t.Errorf("%s: owner %d:%d, want %d", e.Path, e.UID, e.GID, idBase)
		}
		if e.Mode&^0o777 != 0 {
			t.Errorf("%s: mode %#o", e.Path, e.Mode)
		}
	}
	// The layer holds nothing but workspace/.
	top, err := os.ReadDir(layer)
	if err != nil || len(top) != 1 || top[0].Name() != Dir {
		t.Errorf("layer directory holds %v (%v)", top, err)
	}
	fi, _ := os.Stat(filepath.Join(layer, Dir))
	if fi.Mode().Perm() != 0o755 {
		t.Errorf("workspace mode %v", fi.Mode().Perm())
	}
}

func TestImportRefusesHandMadeStreams(t *testing.T) {
	big := strings.Repeat("x", 1000)
	cases := []struct {
		name    string
		tar     []byte
		opt     ImportOptions
		wantErr error
		text    string
	}{
		{"hard link", makeTar(t, te{name: "a", body: "x"}, te{name: "b", typ: tar.TypeLink, link: "a"}), ImportOptions{}, ErrBadStream, "hard link"},
		{"device", makeTar(t, te{name: "dev", typ: tar.TypeChar}), ImportOptions{}, ErrBadStream, "device"},
		{"block device", makeTar(t, te{name: "dev", typ: tar.TypeBlock}), ImportOptions{}, ErrBadStream, "device"},
		{"fifo", makeTar(t, te{name: "p", typ: tar.TypeFifo}), ImportOptions{}, ErrBadStream, "FIFO"},
		{"dotdot name", makeTar(t, te{name: "../escape", body: "x"}), ImportOptions{}, ErrBadStream, "escape"},
		{"dotdot inside", makeTar(t, te{name: "a/../../escape", body: "x"}), ImportOptions{}, ErrBadStream, "refused"},
		{"absolute name", makeTar(t, te{name: "/etc/passwd", body: "x"}), ImportOptions{}, ErrBadStream, "absolute"},
		{"dot directory", makeTar(t, te{name: "./", typ: tar.TypeDir}), ImportOptions{}, ErrBadStream, "refused"},
		{"empty name", makeTar(t, te{name: "", body: "x"}), ImportOptions{}, ErrBadStream, "empty"},
		{"unclean name", makeTar(t, te{name: "a//b", body: "x"}), ImportOptions{}, ErrBadStream, "clean"},
		{"out of order", makeTar(t, te{name: "b", body: "x"}, te{name: "a", body: "x"}), ImportOptions{}, ErrBadStream, "order"},
		{"listed twice", makeTar(t, te{name: "a", body: "x"}, te{name: "a", body: "y"}), ImportOptions{}, ErrBadStream, "order"},
		{"below a link", makeTar(t, te{name: "l", typ: tar.TypeSymlink, link: "d"}, te{name: "l/x", body: "x"}), ImportOptions{}, ErrBadStream, "below the symbolic link"},
		{"empty link target", makeTar(t, te{name: "l", typ: tar.TypeSymlink}), ImportOptions{}, ErrBadStream, "target"},
		{"target that is not text", makeTar(t, te{name: "l", typ: tar.TypeSymlink, link: "a\xffb"}), ImportOptions{}, ErrBadStream, "target"},
		{"more entries than the budget", makeTar(t, te{name: "a", body: "x"}, te{name: "b", body: "x"}, te{name: "c", body: "x"}), ImportOptions{MaxEntries: 2}, untar.ErrLimit, "entries"},
		{"more bytes than the budget", makeTar(t, te{name: "a", body: big}, te{name: "b", body: big}), ImportOptions{MaxBytes: 1500}, untar.ErrLimit, "bytes"},
		{"file bigger than the budget", makeTar(t, te{name: "a", body: big}), ImportOptions{MaxBytes: 999}, untar.ErrLimit, "bytes"},
		{"not a tar", []byte(strings.Repeat("this is not a tar archive ", 100)), ImportOptions{}, nil, "archive"},
		{"truncated", makeTar(t, te{name: "a", body: big})[:700], ImportOptions{}, nil, ""},
		{"a directory deeper than the cap", makeTar(t, te{name: strings.Repeat("d/", 257) + "f", body: "x"}), ImportOptions{}, ErrBadStream, "components"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			layer := filepath.Join(parent, "layer")
			sibling := filepath.Join(parent, "sibling")
			for _, d := range []string{layer, sibling} {
				if err := os.Mkdir(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			tc.opt.IDBase = idBase
			imp, err := Import(context.Background(), bytes.NewReader(tc.tar), layer, tc.opt)
			if err == nil {
				t.Fatalf("Import accepted it: %+v", imp.Manifest)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("error %v does not wrap %v", err, tc.wantErr)
			}
			if tc.text != "" && !strings.Contains(err.Error(), tc.text) {
				t.Errorf("error %q does not mention %q", err, tc.text)
			}
			if ents, _ := os.ReadDir(layer); len(ents) != 0 {
				t.Errorf("the partial tree is still there: %v", ents)
			}
			if ents, _ := os.ReadDir(sibling); len(ents) != 0 {
				t.Errorf("something reached the sibling directory: %v", ents)
			}
			if ents, _ := os.ReadDir(parent); len(ents) != 2 {
				t.Errorf("something was written beside the layer: %v", ents)
			}
		})
	}
}

// withPAXRecords returns a tar archive of one regular file whose extended
// header holds the given records, which archive/tar's writer would refuse to
// write: the header block of an ordinary entry is copied, and an extended
// header made by hand is put before it.
func withPAXRecords(t testing.TB, name, body string, records map[string]string) []byte {
	t.Helper()
	var recs bytes.Buffer
	for k, v := range records {
		rec := " " + k + "=" + v + "\n"
		n := len(rec)
		for {
			text := strconv.Itoa(n) + rec
			if len(text) == n {
				recs.WriteString(text)
				break
			}
			n = len(text)
		}
	}
	block := func(name string, typ byte, size int) []byte {
		var b bytes.Buffer
		tw := tar.NewWriter(&b)
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Size: int64(size), Mode: 0o644, Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		hdr := b.Bytes()[:512]
		hdr[156] = typ
		for i := 148; i < 156; i++ {
			hdr[i] = ' '
		}
		sum := 0
		for _, c := range hdr {
			sum += int(c)
		}
		copy(hdr[148:], fmt.Sprintf("%06o\x00 ", sum))
		return append([]byte(nil), hdr...)
	}
	pad := func(b []byte) []byte {
		if r := len(b) % 512; r != 0 {
			b = append(b, make([]byte, 512-r)...)
		}
		return b
	}
	var out bytes.Buffer
	out.Write(block("PaxHeader/"+name, 'x', recs.Len()))
	out.Write(pad(recs.Bytes()))
	out.Write(block(name, '0', len(body)))
	out.Write(pad([]byte(body)))
	out.Write(make([]byte, 1024))
	return out.Bytes()
}

// gnuSparse builds an archive with one entry in the old GNU sparse form,
// which archive/tar reads and does not write: a file of realSize bytes whose
// only data is at offset.
func gnuSparse(name string, realSize, offset int64, data string) []byte {
	octal := func(field []byte, v int64) { copy(field, fmt.Sprintf("%0*o", len(field)-1, v)) }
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

func TestImportRefusesSparseEntries(t *testing.T) {
	_, err := Import(context.Background(), bytes.NewReader(gnuSparse("holes", 1<<40, 0, "x")), t.TempDir(), ImportOptions{noSync: true, IDBase: idBase})
	if !errors.Is(err, ErrBadStream) || !strings.Contains(err.Error(), "sparse") {
		t.Errorf("a GNU sparse entry: %v", err)
	}
	// The PAX form is refused too, by one reason or another: the reader or
	// this package turns it down.
	pax := withPAXRecords(t, "s", "abcd", map[string]string{"GNU.sparse.major": "1", "GNU.sparse.minor": "0", "GNU.sparse.name": "s", "GNU.sparse.realsize": "4"})
	if _, err := Import(context.Background(), bytes.NewReader(pax), t.TempDir(), ImportOptions{noSync: true, IDBase: idBase}); err == nil {
		t.Error("a PAX sparse entry was imported")
	}
	// The same helper with a harmless record is accepted: the archive is
	// well formed, so the refusals above are the sparse markers'.
	ok := withPAXRecords(t, "s", "abcd", map[string]string{"comment": "hello"})
	if _, err := Import(context.Background(), bytes.NewReader(ok), t.TempDir(), ImportOptions{noSync: true, IDBase: idBase}); err != nil {
		t.Errorf("the control archive was refused: %v", err)
	}
}

func TestImportDropsExtendedAttributesAndOwners(t *testing.T) {
	archive := makeTar(t,
		te{name: "f", body: "x", uid: 1000, gid: 1000, xattr: map[string]string{"security.capability": "\x01", "trusted.overlay.opaque": "y"}},
		te{name: "g", body: "y", uid: 70000, gid: 70000, mode: 0o4755},
	)
	var seen []untar.Entry
	layer := t.TempDir()
	imp, err := Import(context.Background(), bytes.NewReader(archive), layer, ImportOptions{noSync: true, IDBase: idBase, onEntry: func(e untar.Entry) { seen = append(seen, e) }})
	if err != nil {
		t.Fatal(err)
	}
	if imp.Stats.Xattrs != 0 {
		t.Errorf("the extractor saw %d extended attributes: they must not reach it", imp.Stats.Xattrs)
	}
	for _, e := range seen {
		if e.UID != idBase || e.GID != idBase {
			t.Errorf("%s: owner %d:%d", e.Path, e.UID, e.GID)
		}
	}
	if m := entryAt(t, imp.Manifest, "g").Mode; m != 0o755 {
		t.Errorf("setuid file has mode %#o", m)
	}
	if got := layerTree(t, layer)["g"]; !strings.Contains(got, "rwxr-xr-x") {
		t.Errorf("g: %s", got)
	}
}

func TestImportRefusesANonEmptyLayerAndAnIdBaseThatNamesTheHost(t *testing.T) {
	layer := t.TempDir()
	write(t, layer, "stray", "x", 0o644)
	_, err := Import(context.Background(), bytes.NewReader(makeTar(t)), layer, ImportOptions{noSync: true, IDBase: idBase})
	if err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Errorf("got %v", err)
	}
	if os.Geteuid() == 0 {
		_, err = Import(context.Background(), bytes.NewReader(makeTar(t)), t.TempDir(), ImportOptions{IDBase: 1000})
		if err == nil || !strings.Contains(err.Error(), "id base") {
			t.Errorf("got %v", err)
		}
	}
}

func TestImportEmptyProject(t *testing.T) {
	p, archive := mustPack(t, t.TempDir(), Options{})
	layer, imp := mustImport(t, archive)
	if imp.ManifestSHA256 != p.ManifestSHA256 || imp.Entries != 0 {
		t.Errorf("empty project: %+v", imp)
	}
	if got := layerTree(t, layer); len(got) != 0 {
		t.Errorf("layer holds %v", got)
	}
}

func TestImportDoesNotFollowALinkOfTheProject(t *testing.T) {
	// A project whose link points at a directory outside it, and whose later
	// entries are written "through" the link by name: the stream is refused,
	// and nothing is written outside the layer.
	parent := t.TempDir()
	outside := filepath.Join(parent, "outside")
	if err := os.Mkdir(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	layer := filepath.Join(parent, "layer")
	if err := os.Mkdir(layer, 0o755); err != nil {
		t.Fatal(err)
	}
	archive := makeTar(t,
		te{name: "link", typ: tar.TypeSymlink, link: outside},
		te{name: "link/pwned", body: "x"},
	)
	if _, err := Import(context.Background(), bytes.NewReader(archive), layer, ImportOptions{noSync: true, IDBase: idBase}); err == nil {
		t.Fatal("Import accepted a file below a link")
	}
	if ents, _ := os.ReadDir(outside); len(ents) != 0 {
		t.Fatalf("a file reached the directory the link names: %v", ents)
	}
	// A link that is merely there is stored as text.
	archive = makeTar(t, te{name: "link", typ: tar.TypeSymlink, link: outside})
	layer2 := filepath.Join(parent, "layer2")
	os.Mkdir(layer2, 0o755)
	imp, err := Import(context.Background(), bytes.NewReader(archive), layer2, ImportOptions{noSync: true, IDBase: idBase})
	if err != nil {
		t.Fatal(err)
	}
	if e := entryAt(t, imp.Manifest, "link"); e.Target != outside {
		t.Errorf("target %q", e.Target)
	}
	if got, _ := os.Readlink(filepath.Join(layer2, Dir, "link")); got != outside {
		t.Errorf("readlink %q", got)
	}
}

func FuzzImport(f *testing.F) {
	sampleDir := sample(f)
	_, archive := mustPack(f, sampleDir, Options{})
	f.Add(archive)
	f.Add(makeTar(f, te{name: "a", body: "x"}, te{name: "b", typ: tar.TypeLink, link: "a"}))
	f.Add(makeTar(f, te{name: "l", typ: tar.TypeSymlink, link: "../.."}, te{name: "l/x", body: "x"}))
	f.Add(makeTar(f, te{name: "d/", typ: tar.TypeDir, mode: 0o7777}, te{name: "d/f", body: "x", mode: 0o6777}))
	f.Add(makeTar(f, te{name: "../x", body: "x"}))
	f.Add(makeTar(f, te{name: "/x", body: "x"}))
	f.Add([]byte("not a tar"))
	f.Fuzz(func(t *testing.T, data []byte) {
		parent := t.TempDir()
		layer := filepath.Join(parent, "layer")
		sibling := filepath.Join(parent, "sibling")
		os.Mkdir(layer, 0o755)
		os.Mkdir(sibling, 0o755)
		// A project may hold a directory or a file with no permission bit
		// for its owner, and the import keeps it so. The harness reads the
		// tree as the same user, and the temporary directory is removed as
		// that user: both need the owner bits, and this puts them back.
		t.Cleanup(func() { makeWalkable(layer) })
		imp, err := Import(context.Background(), bytes.NewReader(data), layer, ImportOptions{noSync: true, IDBase: idBase, MaxEntries: 2000, MaxBytes: 1 << 20})
		if ents, _ := os.ReadDir(sibling); len(ents) != 0 {
			t.Fatalf("something reached the sibling directory: %v", ents)
		}
		if ents, _ := os.ReadDir(parent); len(ents) != 2 {
			t.Fatalf("something was written beside the layer: %v", ents)
		}
		if err != nil {
			if ents, _ := os.ReadDir(layer); len(ents) != 0 {
				t.Fatalf("a failed import left %v", ents)
			}
			return
		}
		makeWalkable(layer)
		walkMode(t, filepath.Join(layer, Dir))
		got := layerTree(t, layer)
		for p, v := range got {
			if strings.HasPrefix(v, "other ") {
				t.Fatalf("%s is neither a file, a directory nor a link: %s", p, v)
			}
		}
		equalTrees(t, manifestSnapshot(walkableManifest(imp.Manifest)), got)
		if h, herr := imp.Manifest.Hash(); herr != nil || h != imp.ManifestSHA256 {
			t.Fatalf("manifest hash %s %v", h, herr)
		}
	})
}

// makeWalkable gives the owner read access to every file below root and
// search access to every directory, and changes nothing else: a mode with no
// owner bit is something an import keeps and a test cannot read.
func makeWalkable(root string) {
	var st unix.Stat_t
	if unix.Lstat(root, &st) != nil {
		return
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		unix.Chmod(root, st.Mode&0o7777|0o700)
		ents, err := os.ReadDir(root)
		if err != nil {
			return
		}
		for _, e := range ents {
			makeWalkable(filepath.Join(root, e.Name()))
		}
	case unix.S_IFREG:
		unix.Chmod(root, st.Mode&0o7777|0o400)
	}
}

// walkableManifest returns m with the modes makeWalkable gives the tree.
func walkableManifest(m changeset.Import) changeset.Import {
	out := changeset.Import{Format: m.Format, Entries: append([]changeset.ImportEntry(nil), m.Entries...)}
	for i := range out.Entries {
		switch out.Entries[i].Type {
		case changeset.TypeDir:
			out.Entries[i].Mode |= 0o700
		case changeset.TypeFile:
			out.Entries[i].Mode |= 0o400
		}
	}
	return out
}

// walkMode fails when something below root has a mode above 0777 or is a
// hard-linked regular file.
func walkMode(t *testing.T, root string) {
	t.Helper()
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return nil
		}
		if fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			t.Fatalf("%s has the mode %v", p, fi.Mode())
		}
		if fi.Mode().IsRegular() && statOf(t, p).Nlink != 1 {
			t.Fatalf("%s is a hard link", p)
		}
		return nil
	})
}

// TestImportWithTheFinalSync runs one import as the engine does, with the
// syncfs at the end that the other tests leave out.
func TestImportWithTheFinalSync(t *testing.T) {
	_, archive := mustPack(t, sample(t), Options{})
	layer := t.TempDir()
	if _, err := Import(context.Background(), bytes.NewReader(archive), layer, ImportOptions{IDBase: idBase}); err != nil {
		t.Fatal(err)
	}
}
