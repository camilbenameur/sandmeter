package changeset

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/ids"
	"github.com/camilbenameur/sandmeter/receipt"
)

func TestVerifyAccepts(t *testing.T) {
	w := newWorld(t)
	b := w.build(t, sampleSpec(w))
	_, pub := testKey()
	v, err := Verify(b.set, pub, receipt.OriginPinned, VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if v.Digest == "" || v.Digest != v.Record.PayloadSHA256 || len(v.Export.Entries) != 6 {
		t.Errorf("verified: digest %q, %d entries", v.Digest, len(v.Export.Entries))
	}
	if v.Session != w.session || v.Seq != 1 {
		t.Errorf("session %s seq %d", v.Session, v.Seq)
	}
}

func TestVerifyRefusals(t *testing.T) {
	w := newWorld(t)
	_, pub := testKey()
	other, _ := ids.New()
	base := func() spec { return sampleSpec(w) }
	type c struct {
		name   string
		spec   func() spec
		key    []byte
		change func(*built)
		want   string
	}
	cases := []c{
		{name: "wrong key", spec: base, key: otherKey(), want: "signature"},
		{name: "record of another kind", spec: func() spec { s := base(); s.kind = receipt.KindStop; return s }, want: "not an export record"},
		{name: "manifest hash differs from the record", spec: func() spec {
			s := base()
			s.mutateRecord = func(r *receipt.RecordV2) { r.Export.ManifestSHA256 = hashA }
			return s
		}, want: "the export record signs"},
		{name: "base differs from the spooled import manifest", spec: base, change: func(b *built) {
			imp := Import{Format: ImportFormat, Entries: []ImportEntry{importFile("other", "x")}}
			c, _ := imp.Canonical()
			b.set.importBytes = c
		}, want: "not the project the changes were made against"},
		{name: "another session's record, this session's stream", spec: func() spec {
			s := base()
			s.mutateRecord = func(r *receipt.RecordV2) { r.Chain.Session = other.String() }
			return s
		}, want: "session"},
		{name: "set kept under another session", spec: base, change: func(b *built) { b.set.Session = other }, want: "another session"},
		{name: "set kept under another sequence number", spec: base, change: func(b *built) { b.set.Seq = 9 }, want: "number"},
		{name: "counts differ", spec: func() spec { s := base(); s.mutateRecord = func(r *receipt.RecordV2) { r.Export.Bytes++ }; return s }, want: "total"},
		{name: "status differs", spec: func() spec {
			s := base()
			s.mutateRecord = func(r *receipt.RecordV2) {
				r.Export.Status = receipt.ExportTruncated
				r.Export.Reasons = []string{receipt.DiffReasonEntries}
				r.Export.Omitted = 3
			}
			return s
		}, want: "record says"},
		{name: "body hash mismatch", spec: func() spec {
			s := base()
			s.rawTar = func(tw *tar.Writer, m Export) {
				for _, e := range m.Entries {
					switch {
					case e.Path == "new.txt":
						put(tw, "new.txt", tar.TypeReg, "HELLO")
					case e.HasBody():
						put(tw, e.Path, tar.TypeReg, string(s.bodies[e.Path]))
					case e.Op == OpDelete:
						put(tw, whiteoutName(e.Path), tar.TypeReg, "")
					case e.Type == TypeDir:
						tw.WriteHeader(&tar.Header{Name: e.Path + "/", Typeflag: tar.TypeDir, Format: tar.FormatPAX})
					case e.Type == TypeSymlink:
						tw.WriteHeader(&tar.Header{Name: e.Path, Typeflag: tar.TypeSymlink, Linkname: e.Target, Format: tar.FormatPAX})
					}
				}
			}
			return s
		}, want: "hashes to"},
		{name: "missing body", spec: func() spec {
			s := base()
			s.rawTar = func(tw *tar.Writer, m Export) {}
			return s
		}, want: "ends before"},
	}
	for _, c := range cases {
		b := w.build(t, c.spec())
		if c.change != nil {
			c.change(&b)
		}
		key := pub
		if c.key != nil {
			key = c.key
		}
		_, err := Verify(b.set, key, receipt.OriginPinned, VerifyOptions{})
		if err == nil || !errors.Is(err, ErrVerify) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

func TestVerifyUnpinnedKey(t *testing.T) {
	w := newWorld(t)
	b := w.build(t, sampleSpec(w))
	_, pub := testKey()
	for _, origin := range []receipt.KeyOrigin{receipt.OriginUnpinned, ""} {
		_, err := Verify(b.set, pub, origin, VerifyOptions{})
		if !errors.Is(err, receipt.ErrUnpinned) || !errors.Is(err, ErrVerify) {
			t.Errorf("origin %q: %v", origin, err)
		}
		if _, err := Verify(b.set, pub, origin, VerifyOptions{AllowUnpinned: true}); err != nil {
			t.Errorf("origin %q allowed: %v", origin, err)
		}
	}
	if _, err := Verify(b.set, pub, receipt.OriginExplicit, VerifyOptions{}); err != nil {
		t.Errorf("explicit key: %v", err)
	}
}

// TestVerifyReadsNothingBeforeTheSignature: a set whose record is signed by
// another key is refused before the stream is opened.
func TestVerifyReadsNothingBeforeTheSignature(t *testing.T) {
	w := newWorld(t)
	b := w.build(t, sampleSpec(w))
	opened := false
	b.set.open = func() (io.ReadCloser, error) { opened = true; return io.NopCloser(bytes.NewReader(b.stream)), nil }
	if _, err := Verify(b.set, otherKey(), receipt.OriginPinned, VerifyOptions{}); err == nil {
		t.Fatal("verified under the wrong key")
	}
	if opened {
		t.Error("the stream was opened before the signature was checked")
	}
}

func TestOneFileForm(t *testing.T) {
	w := newWorld(t)
	b := w.build(t, sampleSpec(w))
	_, pub := testKey()
	dest := filepath.Join(t.TempDir(), "x.changes")
	if err := SaveFile(dest, b.imp, b.env, bytes.NewReader(b.stream), int64(len(b.stream))); err != nil {
		t.Fatal(err)
	}
	set, err := OpenFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(set, pub, receipt.OriginPinned, VerifyOptions{}); err != nil {
		t.Fatalf("verify the file form: %v", err)
	}
	if !set.Session.IsZero() {
		t.Error("a file names no session")
	}

	// A file whose import manifest was swapped fails on the hash the record signs.
	other := Import{Format: ImportFormat, Entries: []ImportEntry{importFile("x", "y")}}
	oc, _ := other.Canonical()
	dest2 := filepath.Join(t.TempDir(), "swapped.changes")
	if err := SaveFile(dest2, oc, b.env, bytes.NewReader(b.stream), int64(len(b.stream))); err != nil {
		t.Fatal(err)
	}
	set2, err := OpenFile(dest2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(set2, pub, receipt.OriginPinned, VerifyOptions{}); err == nil || !strings.Contains(err.Error(), "import manifest") {
		t.Errorf("swapped import manifest: %v", err)
	}
}

func TestOneFileFormRefusals(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, members ...[2]string) string {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for _, m := range members {
			tw.WriteHeader(&tar.Header{Name: m[0], Typeflag: tar.TypeReg, Size: int64(len(m[1])), Mode: 0o600})
			tw.Write([]byte(m[1]))
		}
		tw.Close()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	i, r, c := [2]string{FileImportMember, "{}"}, [2]string{FileRecordMember, "{}"}, [2]string{FileStreamMember, "x"}
	for name, p := range map[string]string{
		"missing member": write("a", i, r),
		"extra member":   write("b", i, r, c, [2]string{"more", "x"}),
		"reordered":      write("c", r, i, c),
		"wrong name":     write("d", i, r, [2]string{"changes2", "x"}),
		"not a tar":      write("e"),
		"does not exist": filepath.Join(dir, "nope"),
	} {
		if _, err := OpenFile(p); err == nil {
			t.Errorf("%s: OpenFile accepted it", name)
		}
	}
	if _, err := OpenFile(write("ok", i, r, c)); err != nil {
		t.Errorf("the three members: %v", err)
	}
	// An oversized import manifest is refused at the cap.
	big := strings.Repeat("x", MaxManifestBytes+1)
	if _, err := OpenFile(write("big", [2]string{FileImportMember, big}, r, c)); err == nil {
		t.Error("an oversized import manifest was read")
	}
}
