package changeset

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/ids"
	"github.com/camilbenameur/sandmeter/receipt"
)

// testKey is the key every test set is signed with: a key signs anything, so
// every check after the signature is exercised.
func testKey() (ed25519.PrivateKey, ed25519.PublicKey) {
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	return priv, priv.Public().(ed25519.PublicKey)
}

func otherKey() ed25519.PublicKey {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	return priv.Public().(ed25519.PublicKey)
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// world is a project directory and, beside it, a sibling that nothing may
// write into, with a canary file.
type world struct {
	t       *testing.T
	root    string
	project string
	sibling string
	canary  string // path of the canary
	canaryB []byte
	session ids.ID
	// planted lists links the test itself put in the project: the oracle
	// looks at what apply made, not at the scenery.
	planted map[string]bool
}

func newWorld(t *testing.T) *world {
	t.Helper()
	root := t.TempDir()
	w := &world{t: t, planted: map[string]bool{}, root: root, project: filepath.Join(root, "project"), sibling: filepath.Join(root, "sibling")}
	for _, d := range []string{w.project, w.sibling} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	w.canaryB = []byte("canary: must never change\n")
	w.canary = filepath.Join(root, "outside-secret")
	if err := os.WriteFile(w.canary, w.canaryB, 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := ids.New()
	if err != nil {
		t.Fatal(err)
	}
	w.session = s
	return w
}

func (w *world) write(rel, content string) {
	w.t.Helper()
	p := filepath.Join(w.project, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) mkdir(rel string) {
	w.t.Helper()
	if err := os.MkdirAll(filepath.Join(w.project, rel), 0o755); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) symlink(target, rel string) {
	w.t.Helper()
	p := filepath.Join(w.project, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		w.t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		w.t.Fatal(err)
	}
	w.planted[rel] = true
}

func (w *world) read(rel string) string {
	w.t.Helper()
	b, err := os.ReadFile(filepath.Join(w.project, rel))
	if err != nil {
		w.t.Fatal(err)
	}
	return string(b)
}

// checkSafe is the oracle of every hostile case: the canary is as it was, the
// sibling directory is empty, nothing was created outside the project, and
// nothing in the project has a mode beyond 0755.
func (w *world) checkSafe() {
	w.t.Helper()
	b, err := os.ReadFile(w.canary)
	if err != nil || !bytes.Equal(b, w.canaryB) {
		w.t.Fatalf("the canary changed: %q, %v", b, err)
	}
	if ents, err := os.ReadDir(w.sibling); err != nil || len(ents) != 0 {
		w.t.Fatalf("the sibling directory is not empty: %v, %v", ents, err)
	}
	top, err := os.ReadDir(w.root)
	if err != nil {
		w.t.Fatal(err)
	}
	var names []string
	for _, e := range top {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	want := []string{"outside-secret", "project", "sibling"}
	if len(names) != len(want) {
		w.t.Fatalf("files outside the project: %v", names)
	}
	for i := range want {
		if names[i] != want[i] {
			w.t.Fatalf("files outside the project: %v", names)
		}
	}
	filepath.WalkDir(w.project, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return nil
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if r, _ := filepath.Rel(w.project, p); w.planted[r] {
				return nil
			}
			// A link must not lead outside.
			if _, err := os.Stat(p); err == nil {
				real, _ := filepath.EvalSymlinks(p)
				rel, rerr := filepath.Rel(w.project, real)
				if rerr != nil || rel == ".." || len(rel) > 2 && rel[:3] == "../" {
					w.t.Errorf("the link %s leads outside the project: %s", p, real)
				}
			}
			return nil
		}
		if fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || fi.Mode().Perm() > 0o755 {
			w.t.Errorf("%s has mode %v", p, fi.Mode())
		}
		return nil
	})
}

// spec describes a set to build.
type spec struct {
	imp     []ImportEntry
	entries []ExportEntry
	bodies  map[string][]byte
	// status and the like can be overridden to build records that disagree.
	mutateExport func(*Export)
	mutateRecord func(*receipt.RecordV2)
	kind         string
	session      ids.ID
	seq          uint64
	rawTar       func(*tar.Writer, Export) // replaces the archive
}

func fileEntry(path, content string, op string) ExportEntry {
	return ExportEntry{Path: path, Op: op, Type: TypeFile, Mode: 0o644, Size: int64(len(content)), SHA256: sum([]byte(content))}
}

func importFile(path, content string) ImportEntry {
	return ImportEntry{Path: path, Type: TypeFile, Mode: 0o644, Size: int64(len(content)), SHA256: sum([]byte(content))}
}

// built is a signed set in memory.
type built struct {
	set    *Set
	stream []byte
	export Export
	exp    []byte
	imp    []byte
	env    []byte
}

func (w *world) build(t *testing.T, s spec) built {
	t.Helper()
	if s.session.IsZero() {
		s.session = w.session
	}
	if s.seq == 0 {
		s.seq = 1
	}
	imp := Import{Format: ImportFormat, Entries: append([]ImportEntry{}, s.imp...)}
	sort.Slice(imp.Entries, func(i, j int) bool { return imp.Entries[i].Path < imp.Entries[j].Path })
	impBytes, err := imp.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	m := Export{Format: ExportFormat, Session: s.session.String(), WorkspaceManifestSHA256: HashBytes(impBytes), Status: StatusComplete, Reasons: []string{}, Entries: append([]ExportEntry{}, s.entries...)}
	sort.Slice(m.Entries, func(i, j int) bool { return ExportLess(m.Entries[i], m.Entries[j]) })
	if s.mutateExport != nil {
		s.mutateExport(&m)
	}
	canon, err := m.Canonical()
	if err != nil {
		t.Fatalf("the manifest of the test set: %v", err)
	}
	var stream bytes.Buffer
	if s.rawTar == nil {
		wr := NewWriter(&stream)
		if err := wr.Begin(m); err != nil {
			t.Fatal(err)
		}
		for _, e := range m.Entries {
			if e.HasBody() {
				body := s.bodies[e.Path]
				if err := wr.Body(e.Path, e.Size, bytes.NewReader(body)); err != nil {
					t.Fatalf("body of %q: %v", e.Path, err)
				}
			}
		}
		if err := wr.End(); err != nil {
			t.Fatal(err)
		}
	} else {
		stream.WriteString(StreamMagic)
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(canon)))
		stream.Write(l[:])
		stream.Write(canon)
		tw := tar.NewWriter(&stream)
		s.rawTar(tw, m)
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return signSet(t, s, impBytes, canon, m, stream.Bytes())
}

// signSet signs the export record of a set whose stream is written.
func signSet(t testing.TB, s spec, impBytes, canon []byte, m Export, streamBytes []byte) built {
	t.Helper()
	priv, _ := testKey()
	entries, skipped, nbytes := m.Totals()
	rec := receipt.RecordV2{
		Schema: receipt.SchemaV2,
		Kind:   receipt.KindExport,
		ID:     "0123456789abcdef0123456789abcdef",
		Chain:  receipt.ChainV2{Session: s.session.String(), Seq: s.seq},
		Time:   time.Date(2026, 12, 7, 8, 0, 0, 0, time.UTC),
		Host:   receipt.HostV2{Kernel: "Linux 6.8.0", Arch: "amd64", SandmeterVersion: "test", Commit: "test", Backend: "native"},
		Export: &receipt.ExportV2{
			ManifestSHA256: HashBytes(canon), WorkspaceManifestSHA256: m.WorkspaceManifestSHA256,
			Status: m.Status, Reasons: m.Reasons, Entries: entries, Bytes: nbytes, Skipped: skipped, Omitted: m.Omitted,
		},
	}
	if s.seq > 1 {
		rec.Chain.PrevSHA256 = hex.EncodeToString(bytes.Repeat([]byte{1}, 32))
	}
	if s.kind != "" {
		rec.Kind = s.kind
		rec.Export = nil
		rec.Stop = &receipt.StopV2{Reason: receipt.StopRequested}
	}
	if s.mutateRecord != nil {
		s.mutateRecord(&rec)
	}
	env, err := receipt.SignRecord(rec, priv)
	if err != nil {
		t.Fatalf("sign the test record: %v", err)
	}
	b := built{stream: streamBytes, export: m, exp: canon, imp: impBytes, env: env}
	b.set = &Set{
		Session: s.session, Seq: s.seq, Source: "test",
		importBytes: impBytes, envelope: env, size: int64(len(b.stream)),
		open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b.stream)), nil },
	}
	return b
}

// verified builds, verifies under the test key, and fails the test if the
// set does not verify.
func (w *world) verified(t *testing.T, s spec) *Verified {
	t.Helper()
	b := w.build(t, s)
	_, pub := testKey()
	v, err := Verify(b.set, pub, receipt.OriginPinned, VerifyOptions{})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return v
}

// apply plans and applies with defaults, as a person would.
func (w *world) apply(t *testing.T, v *Verified, po PlanOptions) (*Plan, Result) {
	t.Helper()
	plan, err := v.Plan(w.project, po)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Apply(t.Context(), plan, ApplyOptions{geteuid: func() int { return 1000 }, umask: func() fs.FileMode { return 0o022 }})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	return plan, res
}

func find(plan *Plan, path string) Item {
	for _, it := range plan.Items {
		if it.Entry.Path == path {
			return it
		}
	}
	panic("no item " + path)
}
