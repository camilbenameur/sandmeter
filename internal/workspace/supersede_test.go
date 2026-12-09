package workspace

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/changeset"
	"github.com/camilbenameur/sandmeter/receipt"
)

// fakeAttrs stands for the trusted attribute, which an unprivileged test
// cannot set: marks are kept by the path a descriptor names.
type fakeAttrs struct{ marks map[string]bool }

func (f *fakeAttrs) path(fd int) string {
	p, _ := os.Readlink("/proc/self/fd/" + itoa(fd))
	return p
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

func (f *fakeAttrs) Get(fd int, name string, buf []byte) (int, error) {
	if name != opaqueMark || !f.marks[f.path(fd)] {
		return 0, unix.ENODATA
	}
	buf[0] = 'y'
	return 1, nil
}

func (f *fakeAttrs) Remove(fd int, name string) error {
	p := f.path(fd)
	if name != opaqueMark || !f.marks[p] {
		return unix.ENODATA
	}
	delete(f.marks, p)
	return nil
}

// files lists paths the host now has as files.
func files(paths ...string) []Change {
	out := make([]Change, len(paths))
	for i, p := range paths {
		out[i] = Change{Path: p, Type: changeset.TypeFile}
	}
	return out
}

// supersedeOK drops the paths as files the host changed.
func supersedeOK(t *testing.T, layers []Layer, paths []string, hk supersedeHooks) *SupersedeResult {
	t.Helper()
	return supersedeBoth(t, layers, files(paths...), nil, hk)
}

func supersedeBoth(t *testing.T, layers []Layer, changed []Change, deleted []string, hk supersedeHooks) *SupersedeResult {
	t.Helper()
	if hk.attrs == nil {
		// The kernel's table needs CAP_SYS_ADMIN, which a unit test lacks.
		hk.attrs = &fakeAttrs{}
	}
	res, err := supersede(context.Background(), layers, changed, deleted, hk)
	if err != nil {
		t.Fatalf("Supersede: %v", err)
	}
	return res
}

func itemsOf(res *SupersedeResult) map[string]string {
	out := map[string]string{}
	for _, it := range res.Items {
		out[it.Path+"@"+it.Layer] = it.Type + " " + it.SHA256
	}
	return out
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// checkOrder requires the items strictly ascending, as a record does.
func checkOrder(t *testing.T, res *SupersedeResult) {
	t.Helper()
	for i := 1; i < len(res.Items); i++ {
		if !receipt.SupersededLess(res.Items[i-1], res.Items[i]) {
			t.Fatalf("items %d and %d are not strictly ascending: %+v %+v", i-1, i, res.Items[i-1], res.Items[i])
		}
	}
}

func populate(t *testing.T, root string) {
	t.Helper()
	ws := filepath.Join(root, Dir)
	write(t, ws, "file.txt", "sandbox copy", 0o644)
	symlink(t, ws, "link", "elsewhere")
	mknodWhiteout(t, filepath.Join(ws, "gone"))
	write(t, ws, "tree/a/b/c.txt", "deep", 0o644)
	write(t, ws, "tree/top.txt", "top", 0o644)
	write(t, ws, "keep/untouched.txt", "stays", 0o644)
	write(t, ws, "dir/sandbox-only.txt", "stays too", 0o644)
}

func TestSupersedeDropsWhatTheSandboxWrote(t *testing.T) {
	upper, snap := t.TempDir(), t.TempDir()
	populate(t, upper)
	populate(t, snap)
	write(t, filepath.Join(snap, Dir), "file.txt", "an older copy", 0o644)
	layers := []Layer{{"upper", upper}, {"snap1", snap}}
	paths := []string{"tree", "file.txt", "gone", "link", "never/there"}

	res := supersedeOK(t, layers, paths, supersedeHooks{})
	checkOrder(t, res)
	want := map[string]string{
		"file.txt@upper": "file " + hashOf("sandbox copy"),
		"file.txt@snap1": "file " + hashOf("an older copy"),
		"gone@upper":     "whiteout ",
		"gone@snap1":     "whiteout ",
		"link@upper":     "symlink ",
		"link@snap1":     "symlink ",
		"tree@upper":     "dir ",
		"tree@snap1":     "dir ",
	}
	got := itemsOf(res)
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q", k, got[k], v)
		}
	}
	if len(got) != len(want) || res.Total != int64(len(want)) || res.Truncated || res.Unhashed != 0 {
		t.Errorf("items %v total %d truncated %v unhashed %d", got, res.Total, res.Truncated, res.Unhashed)
	}
	for _, root := range []string{upper, snap} {
		for _, gone := range []string{"file.txt", "link", "gone", "tree"} {
			if exists(filepath.Join(root, Dir, gone)) {
				t.Errorf("%s/%s is still there", root, gone)
			}
		}
		for _, kept := range []string{"keep/untouched.txt", "dir/sandbox-only.txt"} {
			if !exists(filepath.Join(root, Dir, kept)) {
				t.Errorf("%s/%s was removed", root, kept)
			}
		}
	}
}

func TestSupersedeAncestorsThatHideTheHostsVersion(t *testing.T) {
	upper := t.TempDir()
	ws := filepath.Join(upper, Dir)
	mknodWhiteout(t, filepath.Join(ws, "wh"))
	write(t, ws, "notadir", "a file where the host has a directory", 0o644)
	write(t, ws, "opq/sub/mid.txt", "sandbox", 0o644)
	write(t, ws, "opq/sub/other.txt", "sandbox", 0o644)
	write(t, ws, "plain/x/y.txt", "sandbox", 0o644)
	fa := &fakeAttrs{marks: map[string]bool{}}
	// The mark is on a directory and on one of its descendants.
	fa.marks[filepath.Join(ws, "opq")] = true
	fa.marks[filepath.Join(ws, "opq/sub")] = true
	paths := []string{"wh/deep/file.go", "notadir/inner.txt", "opq/sub/mid.txt", "plain/x/y.txt"}

	res := supersedeOK(t, []Layer{{"upper", upper}}, paths, supersedeHooks{attrs: fa})
	checkOrder(t, res)
	got := itemsOf(res)
	want := map[string]string{
		"wh@upper":              "whiteout ",
		"notadir@upper":         "file " + hashOf("a file where the host has a directory"),
		"opq@upper":             "opaque ",
		"opq/sub@upper":         "opaque ",
		"opq/sub/mid.txt@upper": "file " + hashOf("sandbox"),
		"plain/x/y.txt@upper":   "file " + hashOf("sandbox"),
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q", k, got[k], v)
		}
	}
	if len(fa.marks) != 0 {
		t.Errorf("marks left: %v", fa.marks)
	}
	// The directories with a cleared mark stay with what they hold.
	if !exists(filepath.Join(ws, "opq/sub/other.txt")) || !exists(filepath.Join(ws, "plain/x")) {
		t.Error("a sibling of a dropped path was removed")
	}
	if exists(filepath.Join(ws, "wh")) || exists(filepath.Join(ws, "notadir")) {
		t.Error("an ancestor that hides the path is still there")
	}
}

func TestSupersedeProjectDirectoryThatHidesTheHost(t *testing.T) {
	upper := t.TempDir()
	mknodWhiteout(t, filepath.Join(upper, Dir))
	res := supersedeOK(t, []Layer{{"upper", upper}}, []string{"a/b"}, supersedeHooks{})
	if len(res.Items) != 1 || res.Items[0].Path != "." || res.Items[0].Type != receipt.TypeWhiteout {
		t.Fatalf("got %+v", res.Items)
	}
	if exists(filepath.Join(upper, Dir)) {
		t.Error("the whiteout of the project directory is still there")
	}
	// An opaque project directory is cleared, not removed.
	upper = t.TempDir()
	write(t, filepath.Join(upper, Dir), "a/b", "x", 0o644)
	fa := &fakeAttrs{marks: map[string]bool{filepath.Join(upper, Dir): true}}
	res = supersedeOK(t, []Layer{{"upper", upper}}, []string{"a/b"}, supersedeHooks{attrs: fa})
	if len(res.Items) != 2 || res.Items[0].Path != "." || res.Items[0].Type != receipt.TypeOpaque || res.Items[1].Path != "a/b" {
		t.Fatalf("got %+v", res.Items)
	}
}

func TestSupersedeOrderDiffersFromWalkOrder(t *testing.T) {
	roots := map[string]string{"upper": t.TempDir(), "s2": t.TempDir(), "s1": t.TempDir()}
	for _, r := range roots {
		for _, p := range []string{"z.txt", "a.txt", "a-b.txt", "a/b.txt", "m/n/o.txt"} {
			write(t, filepath.Join(r, Dir), p, "x", 0o644)
		}
	}
	// Layers and paths are given in an order that is not the order of the
	// result: a path comes before its layers, whatever the walk meets first.
	layers := []Layer{{"upper", roots["upper"]}, {"s2", roots["s2"]}, {"s1", roots["s1"]}}
	paths := []string{"z.txt", "m/n/o.txt", "a/b.txt", "a.txt", "a-b.txt", "a.txt"}
	res := supersedeOK(t, layers, paths, supersedeHooks{})
	checkOrder(t, res)
	var order []string
	for _, it := range res.Items {
		order = append(order, it.Path+"@"+it.Layer)
	}
	want := "a-b.txt@s1 a-b.txt@s2 a-b.txt@upper a.txt@s1 a.txt@s2 a.txt@upper a/b.txt@s1 a/b.txt@s2 a/b.txt@upper m/n/o.txt@s1 m/n/o.txt@s2 m/n/o.txt@upper z.txt@s1 z.txt@s2 z.txt@upper"
	if strings.Join(order, " ") != want {
		t.Errorf("order:\n got %s\nwant %s", strings.Join(order, " "), want)
	}
	if res.Total != 15 {
		t.Errorf("total %d", res.Total)
	}
}

func TestSupersedeTotalIsExactWhenTheListIsCut(t *testing.T) {
	upper := t.TempDir()
	var paths []string
	for i := 0; i < 50; i++ {
		p := "f" + string(rune('a'+i/10)) + string(rune('0'+i%10))
		write(t, filepath.Join(upper, Dir), p, "x", 0o644)
		paths = append(paths, p)
	}
	res := supersedeOK(t, []Layer{{"upper", upper}}, paths, supersedeHooks{keep: 7})
	if res.Total != 50 || len(res.Items) != 7 || !res.Truncated {
		t.Fatalf("total %d items %d truncated %v", res.Total, len(res.Items), res.Truncated)
	}
	checkOrder(t, res)
	// What is kept is the beginning of the whole order.
	if res.Items[0].Path != "fa0" || res.Items[6].Path != "fa6" {
		t.Errorf("kept %s .. %s", res.Items[0].Path, res.Items[6].Path)
	}
}

func TestSupersedeHashBudget(t *testing.T) {
	upper := t.TempDir()
	write(t, filepath.Join(upper, Dir), "small", "12345", 0o644)
	write(t, filepath.Join(upper, Dir), "big", strings.Repeat("x", 100), 0o644)
	res := supersedeOK(t, []Layer{{"upper", upper}}, []string{"small", "big"}, supersedeHooks{hashLimit: 50})
	got := itemsOf(res)
	if got["small@upper"] != "file "+hashOf("12345") || got["big@upper"] != "file " {
		t.Errorf("got %v", got)
	}
	if res.Unhashed != 1 {
		t.Errorf("unhashed %d", res.Unhashed)
	}
	if exists(filepath.Join(upper, Dir, "big")) {
		t.Error("a file that was not hashed must still be dropped")
	}
}

func TestSupersedeFollowsNoLink(t *testing.T) {
	outside := t.TempDir()
	write(t, outside, "canary/x.txt", "outside", 0o644)
	upper := t.TempDir()
	ws := filepath.Join(upper, Dir)
	symlink(t, ws, "viaLink", filepath.Join(outside, "canary"))
	symlink(t, ws, "dirlink", outside)
	res := supersedeOK(t, []Layer{{"upper", upper}}, []string{"viaLink/x.txt", "dirlink"}, supersedeHooks{})
	got := itemsOf(res)
	if got["viaLink@upper"] != "symlink " || got["dirlink@upper"] != "symlink " || len(got) != 2 {
		t.Errorf("got %v", got)
	}
	if !exists(filepath.Join(outside, "canary/x.txt")) {
		t.Error("a file behind a link of the project was removed")
	}
	if exists(filepath.Join(ws, "viaLink")) {
		t.Error("the link that hid the path is still there")
	}
}

func TestSupersedeRefusals(t *testing.T) {
	upper := t.TempDir()
	ctx := context.Background()
	for _, p := range []string{"", "/abs", "../x", "a/../b", "a//b", "a/"} {
		if _, err := unprivSupersede(ctx, []Layer{{"upper", upper}}, files(p), nil); err == nil {
			t.Errorf("accepted the path %q", p)
		}
	}
	if _, err := unprivSupersede(ctx, []Layer{{"u", upper}, {"u", upper}}, files("a"), nil); err == nil {
		t.Error("accepted a layer twice")
	}
	if _, err := unprivSupersede(ctx, []Layer{{"", upper}}, files("a"), nil); err == nil {
		t.Error("accepted a layer without a name")
	}
	if _, err := unprivSupersede(ctx, []Layer{{"u", filepath.Join(upper, "missing")}}, files("a"), nil); err == nil {
		t.Error("accepted a layer directory that does not exist")
	}
	// A layer without the project directory has nothing to drop.
	res, err := unprivSupersede(ctx, []Layer{{"u", upper}}, files("a"), nil)
	if err != nil || res.Total != 0 || res.Items == nil {
		t.Errorf("got %+v %v", res, err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	write(t, filepath.Join(upper, Dir), "a", "x", 0o644)
	if _, err := unprivSupersede(cctx, []Layer{{"u", upper}}, files("a"), nil); err == nil {
		t.Error("ignored a cancelled context")
	}
	if !exists(filepath.Join(upper, Dir, "a")) {
		t.Error("a cancelled call changed the layer")
	}
}

func openFiles(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("no /proc/self/fd: %v", err)
	}
	return len(ents)
}

func TestSupersedeDeepSubtreeWithFewDescriptors(t *testing.T) {
	upper := t.TempDir()
	// 300 levels, made from the inside out with relative names so that no
	// path is longer than the kernel accepts.
	top := filepath.Join(upper, Dir, "deep")
	if err := os.MkdirAll(top, 0o755); err != nil {
		t.Fatal(err)
	}
	cur, err := os.Open(top)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 300; i++ {
		if err := unix.Mkdirat(int(cur.Fd()), "d", 0o755); err != nil {
			t.Fatal(err)
		}
		next, err := os.OpenFile(filepath.Join("/proc/self/fd", itoa(int(cur.Fd())), "d"), os.O_RDONLY|syscall.O_DIRECTORY, 0)
		if err != nil {
			t.Fatal(err)
		}
		cur.Close()
		cur = next
	}
	if err := unix.Mkdirat(int(cur.Fd()), "leaf", 0o755); err != nil {
		t.Fatal(err)
	}
	cur.Close()

	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &old); err != nil {
		t.Fatal(err)
	}
	limit := uint64(64)
	if open := uint64(openFiles(t)); open+40 > limit {
		limit = open + 40
	}
	if limit >= 300 || limit > old.Max {
		t.Skipf("cannot lower the descriptor limit to %d", limit)
	}
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: limit, Max: old.Max}); err != nil {
		t.Fatal(err)
	}
	defer unix.Setrlimit(unix.RLIMIT_NOFILE, &old)

	res, err := unprivSupersede(context.Background(), []Layer{{"upper", upper}}, files("deep"), nil)
	if err != nil {
		t.Fatalf("with %d descriptors: %v", limit, err)
	}
	if len(res.Items) != 1 || res.Items[0].Type != receipt.TypeDir {
		t.Errorf("got %+v", res.Items)
	}
	if exists(filepath.Join(upper, Dir, "deep")) {
		t.Error("the subtree is still there")
	}
}
