//go:build linux

package layers

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// TestMountRefusesMountsThatAreSharedWithTheHost: a mount namespace of its
// own is not enough. A clone that kept the peer groups of the host's mounts
// copies every mount made here to the host, and the tree refuses to mount
// until the mounts are slaves.
func TestMountRefusesMountsThatAreSharedWithTheHost(t *testing.T) {
	tree, h := newTree(t)
	h.sharedRoot = true
	before := listTree(t, tree.dir)
	_, err := tree.Mount(t.Context())
	if !errors.Is(err, ErrSharedMounts) {
		t.Fatalf("Mount with shared mounts: %v, want ErrSharedMounts", err)
	}
	if !strings.Contains(err.Error(), "peer group 1") || !strings.Contains(err.Error(), "make-rslave") {
		t.Errorf("the error %q does not name the peer group and the remedy", err)
	}
	if h.calls["mount"] != 0 || len(h.mounts) != 0 {
		t.Error("mount was called")
	}
	if after := listTree(t, tree.dir); !slices.Equal(before, after) {
		t.Error("the refused Mount changed the tree")
	}

	// The memory-backed layer is a mount too.
	h2 := newFakeHost(t)
	h2.sharedRoot = true
	dir := filepath.Join(t.TempDir(), "session")
	_, err = create(h2, dir, Config{Image: imageLayers(t, 1), IDBase: idBase, Upper: Tmpfs{Bytes: sandbox.AtMost(1 << 20), Inodes: sandbox.AtMost(1024)}})
	if !errors.Is(err, ErrSharedMounts) || h2.calls["mount"] != 0 {
		t.Errorf("Create with a memory-backed layer and shared mounts: %v, %d mounts", err, h2.calls["mount"])
	}

	// Slaves: the next Mount goes through.
	h.sharedRoot = false
	m, err := tree.Mount(t.Context())
	if err != nil {
		t.Fatalf("Mount with slave mounts: %v", err)
	}
	if err := m.Unmount(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// TestMountHolding: the mount that holds a path is the one with the longest
// mount point above it, the last of several on the same point, and its
// peer groups are read from its optional fields.
func TestMountHolding(t *testing.T) {
	table := strings.Join([]string{
		"22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
		"30 22 8:2 / /var rw,relatime shared:7 shared:8 - ext4 /dev/sda2 rw",
		"31 30 8:3 / /var/lib rw,relatime master:3 - ext4 /dev/sda3 rw",
		"32 31 8:4 / /var/lib rw,relatime shared:9 - ext4 /dev/sda4 rw",
		"33 22 8:5 / /var/lib\\040x rw,relatime - ext4 /dev/sda5 rw",
		"34 22 0:6 / /varnish rw,relatime shared:5 - tmpfs tmpfs rw",
		"garbage",
	}, "\n")
	for path, want := range map[string]struct {
		point  string
		groups []string
	}{
		"/home/u":        {"/", []string{"1"}},
		"/var":           {"/var", []string{"7", "8"}},
		"/var/lib/s/x":   {"/var/lib", []string{"9"}},
		"/var/lib x/y":   {"/var/lib x", nil},
		"/var/libs":      {"/var", []string{"7", "8"}},
		"/varnish/inner": {"/varnish", []string{"5"}},
	} {
		point, groups, ok := sharedGroups(table, path)
		if !ok || point != want.point || !slices.Equal(groups, want.groups) {
			t.Errorf("sharedGroups(%q) = %q, %v, %v; want %q, %v", path, point, groups, ok, want.point, want.groups)
		}
	}
	if _, _, ok := sharedGroups("", "/x"); ok {
		t.Error("an empty table holds a path")
	}
	if got := allSharedGroups(table); !slices.Equal(got, []string{"1", "7", "8", "9", "5"}) {
		t.Errorf("allSharedGroups = %v", got)
	}
}

// FuzzMountAt: no line of a mount table, however damaged, makes the parsers
// panic, and a mount that is found has the point that was asked for.
func FuzzMountAt(f *testing.F) {
	for _, seed := range []string{
		"36 35 98:0 /root /mnt/x rw,nosuid shared:1 - overlay overlay rw,lowerdir=/a:/b\n",
		"22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n",
		"1 2 3:4 / /a\\040b rw - tmpfs tmpfs rw\n",
		"1 2 3:4 / /a\\4 rw - x\n",
		" - \n- - -\n",
		"",
	} {
		f.Add(seed, "/mnt/x")
	}
	f.Fuzz(func(t *testing.T, table, point string) {
		mountAt(table, point)
		sharedGroups(table, point)
		allSharedGroups(table)
		unescape(table)
	})
}

// TestADirectoryBehindALinkIsUsedByItsRealPath: the kernel prints a mount
// point with its links resolved, so the tree must live at the real path of
// its directory or it cannot find its own mount in the table.
func TestADirectoryBehindALinkIsUsedByItsRealPath(t *testing.T) {
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "var-lib")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	h := newFakeHost(t)
	tree, err := create(h, filepath.Join(link, "session"), Config{Image: imageLayers(t, 2), IDBase: idBase})
	if err != nil {
		t.Fatalf("Create behind a link: %v", err)
	}
	defer tree.Close(context.Background())
	want := filepath.Join(real, "session")
	if tree.dir != want {
		t.Errorf("the tree lives at %q, want the real path %q", tree.dir, want)
	}
	m, err := tree.Mount(t.Context())
	if err != nil {
		t.Fatalf("Mount of a tree behind a link: %v", err)
	}
	if m.Root() != filepath.Join(want, "root") {
		t.Errorf("Root() = %q, want it under the real path", m.Root())
	}
	if !strings.Contains(m.Options(), "nosuid") {
		t.Errorf("Options() = %q", m.Options())
	}
	for _, o := range strings.Split(h.mounts[m.Root()].data, ",") {
		if strings.Contains(o, link) {
			t.Errorf("the mount options still name the link: %s", o)
		}
	}
	if err := m.Unmount(t.Context()); err != nil {
		t.Fatal(err)
	}

	// The directory itself is a link to a directory that exists.
	h2 := newFakeHost(t)
	existing := t.TempDir()
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(existing, alias); err != nil {
		t.Fatal(err)
	}
	tree2, err := create(h2, alias, Config{Image: imageLayers(t, 1), IDBase: idBase})
	if err != nil {
		t.Fatalf("Create in a directory that is a link: %v", err)
	}
	defer tree2.Close(context.Background())
	if tree2.dir != existing {
		t.Errorf("the tree lives at %q, want %q", tree2.dir, existing)
	}

	// Behind a link to nothing, there is no directory to make.
	dangling := filepath.Join(t.TempDir(), "dangling")
	if err := os.Symlink(filepath.Join(t.TempDir(), "absent"), dangling); err != nil {
		t.Fatal(err)
	}
	if _, err := create(newFakeHost(t), filepath.Join(dangling, "session"), Config{Image: imageLayers(t, 1), IDBase: idBase}); err == nil {
		t.Error("a directory behind a dangling link was accepted")
	}
}

// TestTheIDBaseLeavesRoomForTheRange: the base is at least the size of the
// range, and the range ends before the largest id, which chown reads as
// "leave unchanged".
func TestTheIDBaseLeavesRoomForTheRange(t *testing.T) {
	const largest = 1<<32 - 1
	for _, tc := range []struct {
		base uint32
		ok   bool
	}{
		{0, false},
		{1000, false},
		{sandbox.IDCount - 1, false},
		{sandbox.IDCount, true},
		{idBase, true},
		{largest - sandbox.IDCount, true},      // the range ends at the largest id but one: the last that chown takes
		{largest - sandbox.IDCount + 1, false}, // one more and it ends at the largest id
		{largest - 1, false},
		{largest, false},
	} {
		tree, err := create(newFakeHost(t), filepath.Join(t.TempDir(), "session"), Config{Image: imageLayers(t, 1), IDBase: tc.base})
		if err == nil {
			tree.Close(context.Background())
		}
		if (err == nil) != tc.ok {
			t.Errorf("id base %d: accepted = %v (%v), want %v", tc.base, err == nil, err, tc.ok)
		}
	}
}

// TestARelativeLayerThatExistsIsRefused: a layer is named by an absolute
// path, whether or not the relative one happens to exist here.
func TestARelativeLayerThatExistsIsRefused(t *testing.T) {
	layers := imageLayers(t, 1)
	t.Chdir(filepath.Dir(layers[0]))
	h := newFakeHost(t)
	_, err := create(h, filepath.Join(t.TempDir(), "session"), Config{Image: []string{filepath.Base(layers[0])}, IDBase: idBase})
	if err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Errorf("a relative layer that exists: %v, want a refusal that says the path must be absolute", err)
	}
	if len(h.mkdirs) != 0 {
		t.Errorf("directories were created before the refusal: %v", h.mkdirs)
	}
}

// TestCapacityIsExactAtThePageBoundary: the largest number of layers is the
// one whose option string, with its terminating zero byte, fills the page
// exactly, and one byte less takes one layer away.
func TestCapacityIsExactAtThePageBoundary(t *testing.T) {
	tree, _ := newTree(t)
	for n := 1; n <= 60; n++ {
		length := len(tree.optionString(n))
		tree.page = length + 1
		if got := tree.capacity(); got != n {
			t.Errorf("page of %d bytes holds a string of %d bytes and a zero: capacity %d, want %d", tree.page, length, got, n)
		}
		tree.page = length
		if got := tree.capacity(); got != n-1 {
			t.Errorf("page of %d bytes is one short for %d layers: capacity %d, want %d", tree.page, n, got, n-1)
		}
		tree.page = length + 2
		if got := tree.capacity(); got < n {
			t.Errorf("page of %d bytes: capacity %d, want at least %d", tree.page, got, n)
		}
	}
}

// TestTheUnmountDelaysAreTheSpecified: the tests shorten the delays of the
// unmount; the ones a tree is made with are the product's.
func TestTheUnmountDelaysAreTheSpecified(t *testing.T) {
	if unmountPatience != 2*time.Second || unmountRetry != 20*time.Millisecond {
		t.Errorf("the unmount waits %v, trying every %v; the specified values are 2s and 20ms", unmountPatience, unmountRetry)
	}
	tree, err := create(newFakeHost(t), filepath.Join(t.TempDir(), "session"), Config{Image: imageLayers(t, 1), IDBase: idBase})
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close(context.Background())
	if tree.patience != unmountPatience || tree.retry != unmountRetry {
		t.Errorf("a new tree waits %v, trying every %v; want %v and %v", tree.patience, tree.retry, unmountPatience, unmountRetry)
	}
}

// TestUnmountTriesAgainWhenASignalInterruptsIt: EINTR is not a failure.
func TestUnmountTriesAgainWhenASignalInterruptsIt(t *testing.T) {
	tree, h := newTree(t)
	m, err := tree.Mount(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	h.interrupted = 3
	if err := m.Unmount(t.Context()); err != nil {
		t.Fatalf("Unmount interrupted three times: %v", err)
	}
	if len(h.unmounts) != 4 || len(h.mounts) != 0 {
		t.Errorf("unmount calls %v, mounts %v: want four calls and nothing mounted", h.unmounts, h.mounts)
	}
}

// TestUnmountClosesTheDescriptorsOfOpenRoot: a copy of the overlay that the
// caller forgot to close would keep the overlay's filesystem alive after the
// unmount, and with it the writable layer.
func TestUnmountClosesTheDescriptorsOfOpenRoot(t *testing.T) {
	tree, _ := newTree(t)
	m, err := tree.Mount(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	forgotten, err := m.OpenRoot()
	if err != nil {
		t.Fatal(err)
	}
	closed, err := m.OpenRoot()
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	if err := m.Unmount(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := forgotten.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("a descriptor from OpenRoot is still open after Unmount: %v", err)
	}
}

// settable reports whether the directory can carry the user.* attribute the
// tests use.
func settable(t *testing.T, dir string) {
	t.Helper()
	if err := unix.Lsetxattr(dir, "user.probe", []byte("x"), 0); err != nil {
		t.Skipf("the filesystem of the test does not take extended attributes on directories: %v", err)
	}
	unix.Lremovexattr(dir, "user.probe")
}

func xattrOf(t *testing.T, dir, name string) (string, error) {
	t.Helper()
	size, err := unix.Lgetxattr(dir, name, nil)
	if err != nil {
		return "", err
	}
	b := make([]byte, size)
	n, err := unix.Lgetxattr(dir, name, b)
	return string(b[:n]), err
}

// TestSnapshotKeepsTheExtendedAttributesOfTheRoot: an attribute on the
// writable layer's root directory (an ACL, a label) is on the new one after
// a snapshot, and after a restore it is that of the layer restored to; the
// overlay's own marks are never copied.
func TestSnapshotKeepsTheExtendedAttributesOfTheRoot(t *testing.T) {
	tree, _ := newTree(t)
	upper := tree.path("rw", "upper")
	settable(t, upper)
	if err := unix.Lsetxattr(upper, "user.label", []byte("one"), 0); err != nil {
		t.Fatal(err)
	}
	snap, err := tree.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := xattrOf(t, upper, "user.label"); err != nil || got != "one" {
		t.Fatalf("after a snapshot the new root has user.label = %q, %v; want it carried over", got, err)
	}

	if err := unix.Lsetxattr(upper, "user.label", []byte("two"), 0); err != nil {
		t.Fatal(err)
	}
	if err := tree.Restore(snapshotOf(snap)); err != nil {
		t.Fatal(err)
	}
	if got, err := xattrOf(t, upper, "user.label"); err != nil || got != "one" {
		t.Errorf("after a restore to the snapshot the root has user.label = %q, %v; want the snapshot's", got, err)
	}
	if err := tree.Restore(sandbox.ImageBase); err != nil {
		t.Fatal(err)
	}
	if got, err := xattrOf(t, upper, "user.label"); !errors.Is(err, unix.ENODATA) {
		t.Errorf("after a restore to the image the root has user.label = %q, %v; want none", got, err)
	}
}

// TestCopyXattrsLeavesTheOverlayMarksAlone checks the filter on names, which
// the filesystem of a test cannot: only root may write trusted.*.
func TestCopyXattrsLeavesTheOverlayMarksAlone(t *testing.T) {
	dir := t.TempDir()
	settable(t, dir)
	from, to := filepath.Join(dir, "from"), filepath.Join(dir, "to")
	for _, d := range []string{from, to} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, value := range map[string]string{"user.a": "1", "user.overlay.opaque": "y", "user.b": ""} {
		if err := unix.Lsetxattr(from, name, []byte(value), 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := copyXattrs(from, to); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"user.a": "1", "user.b": "", "user.overlay.opaque": "y"} {
		if got, err := xattrOf(t, to, name); err != nil || got != want {
			t.Errorf("%s on the copy = %q, %v; want %q (user.* is ordinary data to the overlay)", name, got, err, want)
		}
	}
	if err := copyXattrs("", to); err != nil {
		t.Errorf("copying from nowhere: %v", err)
	}
	if err := copyXattrs(filepath.Join(dir, "absent"), to); err == nil {
		t.Error("copying from a directory that does not exist succeeded")
	}
}
