package changeset

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestTemporaryNameIsExclusive: the temporary name of a file is created with
// O_EXCL. An attacker who could guess it and plant a hard link to a file
// outside the project there would otherwise have the body written into that
// file's inode.
func TestTemporaryNameIsExclusive(t *testing.T) {
	w := newWorld(t)
	const tmp = ".sandmeter-apply-guessed.tmp"
	if err := os.Link(w.canary, filepath.Join(w.project, tmp)); err != nil {
		t.Fatal(err)
	}
	v := w.verified(t, spec{
		entries: []ExportEntry{fileEntry("f", "payload", OpAdd)},
		bodies:  map[string][]byte{"f": []byte("payload")},
	})
	plan, err := v.Plan(w.project, PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	res, err := Apply(t.Context(), plan, ApplyOptions{
		geteuid:  func() int { return 1000 },
		tempName: func(string) (string, error) { return tmp, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(w.canary); !bytes.Equal(got, w.canaryB) {
		t.Fatalf("the body was written into the inode that a planted name pointed to: canary now %q", got)
	}
	if len(res.Failed) != 1 || len(res.Applied) != 0 {
		t.Errorf("result: %+v", res)
	}
	if _, err := os.Lstat(filepath.Join(w.project, "f")); !os.IsNotExist(err) {
		t.Errorf("f exists: %v", err)
	}
}

// TestDirectorySwappedBetweenLookAndEntry: a directory that is replaced by a
// link to another place of the project between the look at it and its
// entering is not entered. OpenRoot alone would follow the link, since the
// target is inside the project, and the file would land in a directory that
// the plan never looked at (the project's own .git, say).
func TestDirectorySwappedBetweenLookAndEntry(t *testing.T) {
	w := newWorld(t)
	w.mkdir("d")
	w.mkdir("other")
	v := w.verified(t, spec{
		imp:     []ImportEntry{{Path: "d", Type: TypeDir, Mode: 0o755}, {Path: "other", Type: TypeDir, Mode: 0o755}},
		entries: []ExportEntry{fileEntry("d/f", "x", OpAdd)},
		bodies:  map[string][]byte{"d/f": []byte("x")},
	})
	plan, err := v.Plan(w.project, PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	wantItem(t, plan, "d/f", ActionWrite, "")
	swapped := false
	res, err := Apply(t.Context(), plan, ApplyOptions{
		geteuid: func() int { return 1000 },
		between: func(dir *os.Root, name string) {
			if name != "d" || swapped {
				return
			}
			swapped = true
			if err := dir.Remove("d"); err != nil {
				t.Error(err)
			}
			if err := dir.Symlink("other", "d"); err != nil {
				t.Error(err)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	w.planted["d"] = true
	if !swapped {
		t.Fatal("the swap did not happen: the test checks nothing")
	}
	if _, err := os.Lstat(filepath.Join(w.project, "other", "f")); !os.IsNotExist(err) {
		t.Errorf("the file was written through the swapped directory: %v", err)
	}
	if len(res.Skipped) != 1 || res.Skipped[0].Reason != ReasonParentLink || len(res.Applied) != 0 {
		t.Errorf("result: %+v", res)
	}
	w.checkSafe()
}

// TestPlanRefusesAnUncleanPathItself: the plan does not rely on the manifest
// having been validated by the code that read it. A path that is not clean
// reaches no filesystem call whichever way the entry got there.
func TestPlanRefusesAnUncleanPathItself(t *testing.T) {
	w := newWorld(t)
	var entries []ExportEntry
	for _, p := range []string{"../escape", "/etc/passwd", "a/../../b", "a//b", "a/./b", "a/", "", "a\x00b"} {
		e := fileEntry(p, "x", OpAdd)
		entries = append(entries, e)
	}
	v := &Verified{Export: Export{Format: ExportFormat, Entries: entries}, Import: Import{Format: ImportFormat}}
	plan, err := v.Plan(w.project, PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range plan.Items {
		if it.Action != ActionSkip || it.Reason != ReasonName {
			t.Errorf("%q: %s %q", it.Entry.Path, it.Action, it.Reason)
		}
	}
	if _, err := os.Lstat(filepath.Join(w.root, "escape")); !os.IsNotExist(err) {
		t.Errorf("escape: %v", err)
	}
}

// endless delivers the byte 'x' for ever and counts what was taken.
type endless struct{ n int64 }

func (e *endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	e.n += int64(len(p))
	return len(p), nil
}

// TestManifestLengthIsCapped: a length above the cap is refused before the
// manifest is read, so a stream cannot make the reader hold what it can
// deliver.
func TestManifestLengthIsCapped(t *testing.T) {
	for _, n := range []uint32{MaxManifestBytes + 1, 0xffffffff} {
		var head bytes.Buffer
		head.WriteString(StreamMagic)
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], n)
		head.Write(l[:])
		src := &endless{}
		_, err := newUncheckedStreamReader(io.MultiReader(&head, src))
		if !errors.Is(err, ErrStream) || !strings.Contains(err.Error(), "must be between") {
			t.Errorf("length %d: %v", n, err)
		}
		if src.n > 1<<16 {
			t.Errorf("length %d: %d bytes were read before the refusal", n, src.n)
		}
	}
}
