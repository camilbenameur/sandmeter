package changeset

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/ids"
	"github.com/camilbenameur/sandmeter/receipt"
)

// FuzzReadStream feeds the stream reader arbitrary bytes, and the bytes of
// real streams with a byte changed. It must never panic or run away, and a
// stream it accepts to the end must be one whose manifest it validated.
func FuzzReadStream(f *testing.F) {
	good := goodStreamForFuzz(f)
	f.Add(good)
	f.Add([]byte(StreamMagic))
	f.Add(append([]byte(StreamMagic), 0, 0, 0, 2, '{', '}'))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		sr, err := newUncheckedStreamReader(bytes.NewReader(data))
		if err != nil {
			return
		}
		if err := sr.Manifest.Validate(); err != nil {
			t.Fatalf("a manifest was accepted that does not validate: %v", err)
		}
		for {
			m, err := sr.Next()
			if err != nil {
				return
			}
			if m.Body != nil {
				if _, err := io.Copy(io.Discard, io.LimitReader(m.Body, 1<<20)); err != nil {
					return
				}
			}
		}
	})
}

func goodStreamForFuzz(tb testing.TB) []byte {
	m := manifestOf(fileEntry("a", "aaa", OpAdd), ExportEntry{Path: "d", Op: OpAdd, Type: TypeDir, Mode: 0o755}, ExportEntry{Path: "gone", Op: OpDelete, Type: TypeFile})
	var buf bytes.Buffer
	wr := NewWriter(&buf)
	if err := wr.Begin(m); err != nil {
		tb.Fatal(err)
	}
	if err := wr.Body("a", 3, bytes.NewReader([]byte("aaa"))); err != nil {
		tb.Fatal(err)
	}
	if err := wr.End(); err != nil {
		tb.Fatal(err)
	}
	return buf.Bytes()
}

// reader of the input: every choice is a byte, and an empty input yields zeros.
type picker struct{ b []byte }

func (p *picker) next() int {
	if len(p.b) == 0 {
		return 0
	}
	v := int(p.b[0])
	p.b = p.b[1:]
	return v
}

func (p *picker) pick(n int) int { return p.next() % n }

var (
	fuzzComponents = []string{"a", "b", "c", "sub", ".git", "hooks", "l", "..", "Makefile", "x y"}
	fuzzTargets    = []string{"..", "../outside-secret", "a", "sub/b/../../../outside-secret", "/etc/passwd", ".git/hooks", "l", "nowhere", "../../x", "sub/.."}
	fuzzContents   = []string{"", "x", "old", "new", "#!/bin/sh\n", "a\x00b"}
)

// FuzzApply derives a project, an import manifest, an export manifest and
// bodies from the input, signs the set with the test key and applies it.
// Whatever the input, the canary is unchanged, the sibling directory is empty,
// nothing is created beside the project, every created file is a regular file
// or a link that stays inside the project, and no mode is beyond 0755.
func FuzzApply(f *testing.F) {
	f.Add([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})
	f.Add([]byte{3, 7, 1, 1, 0, 2, 3, 1, 1, 5, 2, 1, 3, 4, 1, 1, 7, 2, 0, 4})
	f.Add(bytes.Repeat([]byte{4, 1, 2}, 20))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 400 {
			data = data[:400]
		}
		p := &picker{b: data}
		root, err := os.MkdirTemp("", "changeset-fuzz-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(root)
		w := &world{t: t, planted: map[string]bool{}, root: root, project: filepath.Join(root, "project"), sibling: filepath.Join(root, "sibling"), canary: filepath.Join(root, "outside-secret"), canaryB: []byte("canary\n")}
		os.Mkdir(w.project, 0o755)
		os.Mkdir(w.sibling, 0o755)
		os.WriteFile(w.canary, w.canaryB, 0o644)
		w.session = mustID()

		randPath := func() string {
			n := 1 + p.pick(3)
			parts := make([]string, n)
			for i := range parts {
				parts[i] = fuzzComponents[p.pick(len(fuzzComponents))]
			}
			return filepath.ToSlash(filepath.Join(parts...))
		}
		// The host project and the import manifest.
		var imp []ImportEntry
		seen := map[string]bool{}
		for i, n := 0, p.pick(6); i < n; i++ {
			rel := randPath()
			if CheckPath(rel) != nil || seen[rel] {
				continue
			}
			// Only create what can be created without crossing a link: the
			// scenery must not be the thing that writes outside the project.
			full := filepath.Join(w.project, rel)
			if !cleanSetupPath(w.project, rel) {
				continue
			}
			switch p.pick(3) {
			case 0:
				c := fuzzContents[p.pick(len(fuzzContents))]
				if os.MkdirAll(filepath.Dir(full), 0o755) == nil && os.WriteFile(full, []byte(c), 0o644) == nil {
					imp = append(imp, importFile(rel, c))
					seen[rel] = true
				}
			case 1:
				if os.MkdirAll(full, 0o755) == nil {
					imp = append(imp, ImportEntry{Path: rel, Type: TypeDir, Mode: 0o755})
					seen[rel] = true
				}
			case 2:
				tg := fuzzTargets[p.pick(len(fuzzTargets))]
				if os.MkdirAll(filepath.Dir(full), 0o755) == nil && os.Symlink(tg, full) == nil {
					imp = append(imp, ImportEntry{Path: rel, Type: TypeSymlink, Mode: 0o777, Target: tg})
					seen[rel] = true
					w.planted[rel] = true
				}
			}
		}
		// Keep the import manifest to what really is there and is a valid manifest.
		var kept []ImportEntry
		for _, e := range imp {
			if fi, err := os.Lstat(filepath.Join(w.project, e.Path)); err == nil {
				_ = fi
				kept = append(kept, e)
			}
		}
		impM := Import{Format: ImportFormat, Entries: kept}
		sort.Slice(impM.Entries, func(i, j int) bool { return impM.Entries[i].Path < impM.Entries[j].Path })
		if impM.Validate() != nil {
			return
		}

		// The export manifest.
		bodies := map[string][]byte{}
		var entries []ExportEntry
		used := map[string]bool{}
		for i, n := 0, p.pick(10); i < n; i++ {
			rel := randPath()
			if used[rel] {
				continue
			}
			used[rel] = true
			e := ExportEntry{Path: rel, Mode: uint32(p.next()) | uint32(p.next())<<8&0o777}
			e.Mode &= 0o777
			switch p.pick(3) {
			case 0:
				e.Op = OpAdd
			case 1:
				e.Op = OpModify
			case 2:
				e.Op = OpDelete
			}
			if base, ok := impM.Lookup(rel); ok && e.Op != OpAdd {
				e.BaseSHA256 = base.SHA256
				e.Type = base.Type
			}
			switch p.pick(5) {
			case 0, 1:
				e.Type = TypeFile
			case 2:
				e.Type = TypeDir
			case 3:
				e.Type = TypeSymlink
			case 4:
				e.Type = TypeOther
				e.Skipped = SkippedSpecial
			}
			if e.Op == OpDelete {
				if base, ok := impM.Lookup(rel); ok {
					e.Type = base.Type
					e.BaseSHA256 = base.SHA256
					e.Mode = 0
				}
				e.Skipped = ""
				if e.Type == TypeOther {
					e.Type = TypeFile
				}
			} else {
				switch e.Type {
				case TypeFile:
					c := []byte(fuzzContents[p.pick(len(fuzzContents))])
					e.Size, e.SHA256 = int64(len(c)), sum(c)
					bodies[rel] = c
				case TypeSymlink:
					e.Target = fuzzTargets[p.pick(len(fuzzTargets))]
				case TypeDir:
					e.Mode = 0o755
				}
			}
			if e.Op == OpAdd && e.Type == TypeFile {
				e.BaseSHA256 = ""
			}
			if e.Op == OpModify && e.BaseSHA256 != "" && impM.Entries != nil {
				if b, ok := impM.Lookup(rel); !ok || b.Type != TypeFile {
					e.BaseSHA256 = ""
				}
			}
			if CheckPath(rel) != nil {
				e.Skipped = SkippedName
				e.SHA256, e.Size = "", 0
				if e.Type == TypeFile {
					e.Size = 1
				}
			}
			entries = append(entries, e)
		}
		sort.Slice(entries, func(i, j int) bool { return ExportLess(entries[i], entries[j]) })
		m := Export{Format: ExportFormat, Session: w.session.String(), Status: StatusComplete, Reasons: []string{}, Entries: entries}
		impBytes, err := impM.Canonical()
		if err != nil {
			return
		}
		m.WorkspaceManifestSHA256 = HashBytes(impBytes)
		if m.Validate() != nil {
			return
		}
		b := buildFrom(t, w, impBytes, m, bodies)
		if b == nil {
			return
		}
		_, pub := testKey()
		v, err := Verify(b.set, pub, receipt.OriginPinned, VerifyOptions{})
		if err != nil {
			t.Fatalf("a well-formed set did not verify: %v", err)
		}
		plan, err := v.Plan(w.project, PlanOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Apply(t.Context(), plan, ApplyOptions{geteuid: func() int { return 1000 }, noSync: true}); err != nil {
			t.Fatalf("apply: %v", err)
		}
		w.checkSafe()
	})
}

func mustID() ids.ID {
	id, err := ids.New()
	if err != nil {
		panic(err)
	}
	return id
}

// buildFrom writes the stream of a manifest and signs the set; it returns nil
// when the writer refuses the manifest (a body that does not fit it).
func buildFrom(t *testing.T, w *world, impBytes []byte, m Export, bodies map[string][]byte) *built {
	var stream bytes.Buffer
	wr := NewWriter(&stream)
	canon, err := m.Canonical()
	if err != nil {
		return nil
	}
	if err := wr.Begin(m); err != nil {
		return nil
	}
	for _, e := range m.Entries {
		if e.HasBody() {
			if err := wr.Body(e.Path, e.Size, bytes.NewReader(bodies[e.Path])); err != nil {
				return nil
			}
		}
	}
	if err := wr.End(); err != nil {
		return nil
	}
	b := signSet(t, spec{session: w.session, seq: 1}, impBytes, canon, m, stream.Bytes())
	return &b
}

// cleanSetupPath reports whether rel names nothing yet in the project, and no
// directory above it is a link.
func cleanSetupPath(project, rel string) bool {
	parts := strings.Split(rel, "/")
	for i := range parts {
		fi, err := os.Lstat(filepath.Join(append([]string{project}, parts[:i+1]...)...))
		switch {
		case err != nil && i == len(parts)-1:
			return true
		case err != nil:
			continue
		case i == len(parts)-1:
			return false
		case !fi.IsDir():
			return false
		}
	}
	return false
}
