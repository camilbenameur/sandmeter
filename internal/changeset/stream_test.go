package changeset

import (
	"archive/tar"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/receipt"
)

func sampleSpec(w *world) spec {
	return spec{
		imp: []ImportEntry{importFile("keep.txt", "old"), importFile("gone.txt", "bye"), {Path: "d", Type: TypeDir, Mode: 0o755}},
		entries: []ExportEntry{
			fileEntry("new.txt", "hello", OpAdd),
			func() ExportEntry {
				e := fileEntry("keep.txt", "new content", OpModify)
				e.BaseSHA256 = sum([]byte("old"))
				return e
			}(),
			{Path: "gone.txt", Op: OpDelete, Type: TypeFile, BaseSHA256: sum([]byte("bye"))},
			{Path: "dir2", Op: OpAdd, Type: TypeDir, Mode: 0o755},
			{Path: "ln", Op: OpAdd, Type: TypeSymlink, Mode: 0o777, Target: "new.txt"},
			{Path: "special", Op: OpAdd, Type: TypeOther, Skipped: SkippedSpecial},
		},
		bodies: map[string][]byte{"new.txt": []byte("hello"), "keep.txt": []byte("new content")},
	}
}

func TestStreamRoundTrip(t *testing.T) {
	w := newWorld(t)
	b := w.build(t, sampleSpec(w))
	sr, err := NewStreamReader(bytes.NewReader(b.stream), HashBytes(b.exp))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for {
		m, err := sr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		line := m.Entry.Path
		if m.Body != nil {
			body, _ := io.ReadAll(m.Body)
			line += "=" + string(body)
		}
		got = append(got, line)
	}
	want := "dir2 gone.txt keep.txt=new content ln new.txt=hello"
	if strings.Join(got, " ") != want {
		t.Errorf("members: %v, want %s", got, want)
	}
	// The archive alone reads as a layer: the deletion is a whiteout.
	tr := tar.NewReader(bytes.NewReader(b.stream[len(StreamMagic)+4+len(b.exp):]))
	var names []string
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		names = append(names, h.Name)
	}
	if strings.Join(names, " ") != "dir2/ .wh.gone.txt keep.txt ln new.txt" {
		t.Errorf("tar members: %v", names)
	}
}

// rawStream builds a stream from a manifest and an archive written by hand.
func rawStream(t *testing.T, m Export, fill func(*tar.Writer)) []byte {
	t.Helper()
	canon, err := m.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	buf.WriteString(StreamMagic)
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(canon)))
	buf.Write(l[:])
	buf.Write(canon)
	tw := tar.NewWriter(&buf)
	fill(tw)
	tw.Close()
	return buf.Bytes()
}

func put(tw *tar.Writer, name string, flag byte, body string) {
	tw.WriteHeader(&tar.Header{Name: name, Typeflag: flag, Size: int64(len(body)), Mode: 0o644, Format: tar.FormatPAX})
	tw.Write([]byte(body))
}

func manifestOf(entries ...ExportEntry) Export {
	return Export{Format: ExportFormat, Session: "00112233445566778899aabbccddeeff", WorkspaceManifestSHA256: hashA, Status: StatusComplete, Reasons: []string{}, Entries: entries}
}

func drain(sr *StreamReader) error {
	for {
		m, err := sr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if m.Body != nil {
			if _, err := io.Copy(io.Discard, m.Body); err != nil {
				return err
			}
		}
	}
}

func TestStreamRefusals(t *testing.T) {
	a := fileEntry("a", "aaa", OpAdd)
	b := fileEntry("b", "bbb", OpAdd)
	m := manifestOf(a, b)
	good := func(tw *tar.Writer) { put(tw, "a", tar.TypeReg, "aaa"); put(tw, "b", tar.TypeReg, "bbb") }
	if err := func() error {
		sr, err := newUncheckedStreamReader(bytes.NewReader(rawStream(t, m, good)))
		if err != nil {
			return err
		}
		return drain(sr)
	}(); err != nil {
		t.Fatalf("the good stream: %v", err)
	}
	hard := func(tw *tar.Writer) {
		put(tw, "a", tar.TypeReg, "aaa")
		tw.WriteHeader(&tar.Header{Name: "b", Typeflag: tar.TypeLink, Linkname: "a", Format: tar.FormatPAX})
	}
	for name, c := range map[string]struct {
		fill func(*tar.Writer)
		want string
	}{
		"unknown member": {func(tw *tar.Writer) {
			put(tw, "a", tar.TypeReg, "aaa")
			put(tw, "b", tar.TypeReg, "bbb")
			put(tw, "c", tar.TypeReg, "x")
		}, "does not announce"},
		"wrong order": {func(tw *tar.Writer) { put(tw, "b", tar.TypeReg, "bbb"); put(tw, "a", tar.TypeReg, "aaa") }, "is named"},
		"second body": {func(tw *tar.Writer) {
			put(tw, "a", tar.TypeReg, "aaa")
			put(tw, "a", tar.TypeReg, "aaa")
			put(tw, "b", tar.TypeReg, "bbb")
		}, "is named"},
		"wrong size":      {func(tw *tar.Writer) { put(tw, "a", tar.TypeReg, "aaaa"); put(tw, "b", tar.TypeReg, "bbb") }, "holds 4 bytes"},
		"missing member":  {func(tw *tar.Writer) { put(tw, "a", tar.TypeReg, "aaa") }, "ends before"},
		"hard link":       {hard, "has type"},
		"wrong type":      {func(tw *tar.Writer) { put(tw, "a", tar.TypeSymlink, ""); put(tw, "b", tar.TypeReg, "bbb") }, "has type"},
		"a whiteout name": {func(tw *tar.Writer) { put(tw, ".wh.a", tar.TypeReg, ""); put(tw, "b", tar.TypeReg, "bbb") }, "is named"},
	} {
		sr, err := newUncheckedStreamReader(bytes.NewReader(rawStream(t, m, c.fill)))
		if err == nil {
			err = drain(sr)
		}
		if !errors.Is(err, ErrStream) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

func TestStreamHeaderRefusals(t *testing.T) {
	m := manifestOf(fileEntry("a", "aaa", OpAdd))
	canon, _ := m.Canonical()
	prefix := func(length uint32, manifest []byte) []byte {
		var buf bytes.Buffer
		buf.WriteString(StreamMagic)
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], length)
		buf.Write(l[:])
		buf.Write(manifest)
		return buf.Bytes()
	}
	cases := map[string][]byte{
		"bad magic":           append([]byte("sandmeter-changeset/2\n"), prefix(0, nil)[len(StreamMagic):]...),
		"no magic":            nil,
		"oversized manifest":  prefix(MaxManifestBytes+1, nil),
		"zero length":         prefix(0, nil),
		"length lies":         prefix(uint32(len(canon))+50, canon),
		"not json":            prefix(5, []byte("hello")),
		"unknown field":       prefix(uint32(len(canon)+9), append(append([]byte(nil), canon[:len(canon)-1]...), []byte(`,"x":1}`)...)),
		"not canonical":       prefix(uint32(len(canon)+1), append(append([]byte(nil), canon...), ' ')),
		"wrong declared hash": prefix(uint32(len(canon)), canon),
	}
	for name, stream := range cases {
		var err error
		if name == "wrong declared hash" {
			_, err = NewStreamReader(bytes.NewReader(stream), hashB)
		} else {
			_, err = newUncheckedStreamReader(bytes.NewReader(stream))
		}
		if !errors.Is(err, ErrStream) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Data after the archive.
	good := rawStream(t, m, func(tw *tar.Writer) { put(tw, "a", tar.TypeReg, "aaa") })
	sr, _ := newUncheckedStreamReader(bytes.NewReader(append(append([]byte(nil), good...), 'x')))
	if err := drain(sr); !errors.Is(err, ErrStream) {
		t.Errorf("trailing data: %v", err)
	}
	sr, _ = newUncheckedStreamReader(bytes.NewReader(append(append([]byte(nil), good...), make([]byte, 1000)...)))
	if err := drain(sr); err != nil {
		t.Errorf("trailing zeros: %v", err)
	}
}

func TestWriterRefusals(t *testing.T) {
	m := manifestOf(fileEntry("a", "aaa", OpAdd), fileEntry("b", "bbb", OpAdd))
	begin := func() *Writer {
		w := NewWriter(io.Discard)
		if err := w.Begin(m); err != nil {
			t.Fatal(err)
		}
		return w
	}
	if err := NewWriter(io.Discard).Body("a", 3, strings.NewReader("aaa")); err == nil {
		t.Error("Body before Begin")
	}
	w := begin()
	if err := w.Body("b", 3, strings.NewReader("bbb")); err == nil {
		t.Error("a body out of order")
	}
	w = begin()
	if err := w.Body("a", 3, strings.NewReader("zzz")); err == nil || !strings.Contains(err.Error(), "changed after") {
		t.Errorf("a body that does not hash to the manifest: %v", err)
	}
	w = begin()
	if err := w.Body("a", 3, strings.NewReader("aa")); err == nil {
		t.Error("a short body")
	}
	w = begin()
	w.Body("a", 3, strings.NewReader("aaa"))
	if err := w.End(); err == nil {
		t.Error("End with a body missing")
	}
	bad := manifestOf(fileEntry("../x", "a", OpAdd))
	if err := NewWriter(io.Discard).Begin(bad); err == nil {
		t.Error("Begin accepted an invalid manifest")
	}
}

// TestEscapedNameRoundTrip: a name that is not valid UTF-8 is carried in the
// one quoted spelling of receipt.EscapeName, validates, comes back, and is
// never applied.
func TestEscapedNameRoundTrip(t *testing.T) {
	raw := "é\xff"
	text, escaped := receipt.EscapeName(raw)
	if !escaped {
		t.Fatal("EscapeName did not escape")
	}
	e := ExportEntry{Path: text, PathEscaped: true, Op: OpAdd, Type: TypeFile, Skipped: SkippedName, Size: 3}
	m := manifestOf(e)
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	back, err := receipt.UnescapeName(m.Entries[0].Path, m.Entries[0].PathEscaped)
	if err != nil || back != raw {
		t.Fatalf("UnescapeName = %q, %v", back, err)
	}
	// Another spelling of the same name is refused.
	other := e
	other.Path = `"\xc3\xa9\xFF"`
	if err := manifestOf(other).Validate(); err == nil {
		t.Error("a second spelling of one name was accepted")
	}
	w := newWorld(t)
	v := w.verified(t, spec{entries: []ExportEntry{e}})
	plan, res := w.apply(t, v, PlanOptions{})
	if it := plan.Items[0]; it.Action != ActionSkip || it.Reason != ReasonName {
		t.Errorf("the escaped name: %+v", it)
	}
	if len(res.Applied) != 0 {
		t.Errorf("applied: %+v", res.Applied)
	}
	if got := DisplayName(e); got != text {
		t.Errorf("DisplayName = %s, want %s", got, text)
	}
	w.checkSafe()
}

// TestAStreamIsNeverReadWithoutAManifestHash: an empty or malformed hash is
// an error, not a request to skip the check, in the reader and in everything
// that reads the stream of a verified set.
func TestAStreamIsNeverReadWithoutAManifestHash(t *testing.T) {
	w := newWorld(t)
	b := w.build(t, sampleSpec(w))
	for _, h := range []string{"", "abc", strings.ToUpper(HashBytes(b.exp)), HashBytes(b.exp) + "0"} {
		if _, err := NewStreamReader(bytes.NewReader(b.stream), h); !errors.Is(err, ErrStream) {
			t.Errorf("hash %q: %v", h, err)
		}
	}

	// A verified set whose record lost its hash is refused by everything that
	// reads the stream, not read unchecked.
	v := w.verified(t, spec{
		entries: []ExportEntry{fileEntry("a.txt", "x", OpAdd)},
		bodies:  map[string][]byte{"a.txt": []byte("x")},
	})
	plan, err := v.Plan(w.project, PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	rec := *v.Record.V2
	exp := *rec.Export
	exp.ManifestSHA256 = ""
	rec.Export = &exp
	bad := *v
	bad.Record.V2 = &rec
	if _, err := bad.ReadBody("a.txt", 0); !errors.Is(err, ErrSpoolChanged) {
		t.Errorf("ReadBody: %v", err)
	}
	if _, _, err := bad.Materialize(t.TempDir(), nil); !errors.Is(err, ErrSpoolChanged) {
		t.Errorf("Materialize: %v", err)
	}
	badPlan := *plan
	badPlan.Verified = &bad
	if _, err := Apply(t.Context(), &badPlan, ApplyOptions{geteuid: func() int { return 1000 }}); !errors.Is(err, ErrSpoolChanged) {
		t.Errorf("Apply: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(w.project, "a.txt")); !os.IsNotExist(err) {
		t.Errorf("a file was written from an unchecked stream: %v", err)
	}

	// Verify refuses a record that carries none.
	built := w.build(t, spec{
		entries:      []ExportEntry{fileEntry("a.txt", "x", OpAdd)},
		bodies:       map[string][]byte{"a.txt": []byte("x")},
		mutateRecord: func(r *receipt.RecordV2) { r.Export.ManifestSHA256 = "" },
	})
	_, pub := testKey()
	if _, err := Verify(built.set, pub, receipt.OriginPinned, VerifyOptions{}); !errors.Is(err, ErrVerify) {
		t.Errorf("Verify: %v", err)
	}
}
