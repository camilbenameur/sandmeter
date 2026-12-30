package differ

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/receipt"
)

// The helpers below build layers by hand. A layer is a plain directory: a
// whiteout is a character device 0:0, which any user may create, and the
// opaque mark, which only root may write, is played by fakeXattrs.

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// mkdir creates a directory and its parents, and gives the last one mode.
func mkdir(t *testing.T, root, rel string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(root, rel)
	check(t, os.MkdirAll(p, 0o755))
	check(t, os.Chmod(p, mode))
	return p
}

// mkfile creates a file with the given content, and its parents.
func mkfile(t *testing.T, root, rel, content string) string {
	t.Helper()
	p := filepath.Join(root, rel)
	check(t, os.MkdirAll(filepath.Dir(p), 0o755))
	check(t, os.WriteFile(p, []byte(content), 0o644))
	return p
}

// mklink creates a symbolic link, and its parents.
func mklink(t *testing.T, root, rel, target string) {
	t.Helper()
	p := filepath.Join(root, rel)
	check(t, os.MkdirAll(filepath.Dir(p), 0o755))
	check(t, os.Symlink(target, p))
}

// mkwhiteout creates what overlayfs leaves in a layer for a deleted name.
func mkwhiteout(t *testing.T, root, rel string) {
	t.Helper()
	p := filepath.Join(root, rel)
	check(t, os.MkdirAll(filepath.Dir(p), 0o755))
	if err := unix.Mknod(p, unix.S_IFCHR, 0); err != nil {
		t.Fatalf("create a whiteout (a character device 0:0, which needs no privilege since Linux 5.8): %v", err)
	}
}

func sum(content string) string {
	h := sha256.Sum256([]byte(content))
	return hex.EncodeToString(h[:])
}

type inode struct{ dev, ino uint64 }

func inodeOf(t *testing.T, path string) inode {
	t.Helper()
	var st unix.Stat_t
	check(t, unix.Lstat(path, &st))
	return inode{uint64(st.Dev), uint64(st.Ino)}
}

// fakeXattrs answers for the kernel where a test cannot write the real
// attribute: it knows which directories carry trusted.overlay.opaque=y, and
// which carry the look-alike of the user namespace.
type fakeXattrs struct {
	mu         sync.Mutex
	opaque     map[inode]bool
	userOpaque map[inode]bool
	names      map[inode][]string
	// asked counts the attribute names Get was asked for.
	asked map[string]int
	// onList, when set, is called at every List.
	onList func()
}

func newFakeXattrs() *fakeXattrs {
	return &fakeXattrs{opaque: map[inode]bool{}, userOpaque: map[inode]bool{}, names: map[inode][]string{}, asked: map[string]int{}}
}

// markOpaque makes the directory at path read as trusted.overlay.opaque=y.
func (f *fakeXattrs) markOpaque(t *testing.T, path string) {
	t.Helper()
	f.opaque[inodeOf(t, path)] = true
}

func (f *fakeXattrs) Get(fd int, name string, buf []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked[name]++
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return 0, err
	}
	id := inode{uint64(st.Dev), uint64(st.Ino)}
	if (name == "trusted.overlay.opaque" && f.opaque[id]) || (name == "user.overlay.opaque" && f.userOpaque[id]) {
		if len(buf) < 1 {
			return 0, unix.ERANGE
		}
		buf[0] = 'y'
		return 1, nil
	}
	return 0, unix.ENODATA
}

func (f *fakeXattrs) List(fd int, buf []byte) (int, error) {
	f.mu.Lock()
	hook := f.onList
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return 0, err
	}
	id := inode{uint64(st.Dev), uint64(st.Ino)}
	names := append([]string(nil), f.names[id]...)
	// What root would see: overlayfs's own mark is in the list.
	if f.opaque[id] {
		names = append(names, "trusted.overlay.opaque")
	}
	if f.userOpaque[id] {
		names = append(names, "user.overlay.opaque")
	}
	var list []byte
	for _, n := range names {
		list = append(list, n...)
		list = append(list, 0)
	}
	if len(list) > len(buf) {
		return 0, unix.ERANGE
	}
	return copy(buf, list), nil
}

// walk runs Diff and fails the test on an error.
func walk(t *testing.T, in Input, b Budget) Result {
	t.Helper()
	res, err := Diff(context.Background(), in, b)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	wellFormed(t, res)
	return res
}

// wellFormed checks what holds for every result: lists that are never nil,
// one entry per name, in the order of the record format, counts that are at
// least what is listed, and a diff that a record can carry.
func wellFormed(t *testing.T, res Result) {
	t.Helper()
	d := res.Diff
	if d.Entries == nil || d.Reasons == nil {
		t.Fatalf("a list of the diff is nil: entries %#v, reasons %#v", d.Entries, d.Reasons)
	}
	var listed receipt.DiffCountsV2
	for i, e := range d.Entries {
		if e.Xattrs == nil {
			t.Errorf("%s: the list of attributes is nil", e.Path)
		}
		if i > 0 {
			p := d.Entries[i-1]
			if !receipt.NameLess(p.Path, p.PathEscaped, e.Path, e.PathEscaped) {
				t.Errorf("entries out of order or listed twice: %q (escaped %v) before %q (escaped %v)", p.Path, p.PathEscaped, e.Path, e.PathEscaped)
			}
		}
		switch e.Op {
		case receipt.OpAdd:
			listed.Added++
		case receipt.OpModify:
			listed.Modified++
		case receipt.OpDelete:
			listed.Deleted++
		case receipt.OpOpaque:
			listed.Opaque++
		default:
			t.Errorf("%s: operation %q", e.Path, e.Op)
		}
	}
	c := d.Counts
	if c.Added < listed.Added || c.Modified < listed.Modified || c.Deleted < listed.Deleted || c.Opaque < listed.Opaque {
		t.Errorf("counts %+v are under what is listed %+v", c, listed)
	}
	if d.Status == receipt.DiffComplete && (c.Added != listed.Added || c.Modified != listed.Modified || c.Deleted != listed.Deleted || c.Opaque != listed.Opaque || !c.Exact || len(d.Reasons) != 0) {
		t.Errorf("a complete diff with counts %+v, %d entries listed as %+v and reasons %v", c, len(d.Entries), listed, d.Reasons)
	}
	if (d.Status == receipt.DiffTruncated) != (len(d.Reasons) > 0) {
		t.Errorf("status %q with reasons %v", d.Status, d.Reasons)
	}
	inRecord(t, d)
}

// inRecord checks that a diff can be signed: the rules of the receipt package
// refuse none that the walk makes.
func inRecord(t *testing.T, d receipt.DiffV2) {
	t.Helper()
	d.Base.Kind = receipt.BaseImage
	id, policy, code := strings.Repeat("0", 32), []byte(`{}`), 0
	hash := sha256.Sum256(policy)
	_, err := receipt.EncodeV2(receipt.RecordV2{
		Schema: receipt.SchemaV2, Kind: receipt.KindCommand, ID: id,
		Chain: receipt.ChainV2{Session: id, Seq: 1},
		Command: &receipt.CommandV2{
			Policy: policy, PolicySHA256: hex.EncodeToString(hash[:]),
			Outcome:  receipt.OutcomeV2{Status: receipt.StatusExited, ExitCode: &code},
			Counters: receipt.CountersV2{Scope: receipt.ScopeWorkload},
			Diff:     d,
		},
	})
	if err != nil {
		t.Errorf("a record of this diff is refused: %v", err)
	}
}

// labels returns "operation type" for every entry, by path.
func labels(res Result) map[string]string {
	m := map[string]string{}
	for _, e := range res.Diff.Entries {
		label := e.Op + " " + e.Type
		if e.Skipped != "" {
			label += " " + e.Skipped
		}
		m[e.Path] = label
	}
	return m
}

// byPathV2 returns the entries by path.
func byPathV2(res Result) map[string]receipt.DiffEntryV2 {
	m := map[string]receipt.DiffEntryV2{}
	for _, e := range res.Diff.Entries {
		m[e.Path] = e
	}
	return m
}

func sameLabels(t *testing.T, got, want map[string]string) {
	t.Helper()
	for p, w := range want {
		if g, ok := got[p]; !ok {
			t.Errorf("%s: no entry, want %q", p, w)
		} else if g != w {
			t.Errorf("%s: %q, want %q", p, g, w)
		}
	}
	for p, g := range got {
		if _, ok := want[p]; !ok {
			t.Errorf("%s: %q, want no entry", p, g)
		}
	}
}

// userXattr sets an attribute of the user namespace and skips the test
// where the filesystem of the temporary directory has none.
func userXattr(t *testing.T, path, name, value string) {
	t.Helper()
	err := unix.Setxattr(path, name, []byte(value), 0)
	if errors.Is(err, unix.ENOTSUP) {
		t.Skipf("the filesystem of %s has no user attributes", filepath.Dir(path))
	}
	check(t, err)
}
