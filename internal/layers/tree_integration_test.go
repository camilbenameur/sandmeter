//go:build integration

package layers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/internal/state"
	"github.com/camilbenameur/sandmeter/internal/testhost"
)

// The tests of this file mount real overlays, so they need root and a
// kernel with the overlay filesystem. They run in a mount namespace of
// their own (TestMain), as the code under test requires, and compare the
// host before and after each test.

const (
	// helperEnv turns the test binary into a helper process: its value
	// names the helper. helperDirEnv hands it a directory to work in.
	helperEnv    = "SANDMETER_LAYERS_TEST_HELPER"
	helperDirEnv = "SANDMETER_LAYERS_TEST_DIR"
	// marker is the file of an image layer that the root proof reads.
	marker = "marker"
)

func TestMain(m *testing.M) {
	if name := os.Getenv(helperEnv); name != "" {
		os.Exit(runHelper(name))
	}
	// The helper of the test of a very deep tree is this binary run with that
	// one test. It skips what follows: as root, testhost.Main waits for the
	// lock on the host, which the parent holds while it waits for the helper.
	if os.Getenv(deepTreeEnv) != "" {
		os.Exit(m.Run())
	}
	if err := state.EnterPrivateMountNS(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(testhost.Main(m))
}

func runHelper(name string) int {
	switch name {
	case "mount-in-host-namespace":
		return mountInHostNamespaceHelper(os.Getenv(helperDirEnv))
	case "attach-root":
		return attachRootHelper(os.Getenv(helperDirEnv))
	case "mount-in-unshared-clone":
		return mountInUnsharedCloneHelper(os.Getenv(helperDirEnv))
	}
	fmt.Fprintf(os.Stderr, "unknown helper %q\n", name)
	return 2
}

// rtRequire declares what the tests of this file need and starts the
// comparison of the host.
func rtRequire(t *testing.T) {
	t.Helper()
	testhost.Require(t, testhost.Root, testhost.Overlay)
	testhost.AssertClean(t)
}

func rtContext(t *testing.T, d time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

// rtLayers makes n image layers, each with a file of its own named after it
// and the file marker, which says which layer it is in.
func rtLayers(t *testing.T, n int) []string {
	t.Helper()
	base := t.TempDir()
	out := make([]string, n)
	for i := range out {
		out[i] = filepath.Join(base, fmt.Sprintf("layer%03d", i))
		if err := os.Mkdir(out[i], 0o755); err != nil {
			t.Fatal(err)
		}
		for name, content := range map[string]string{
			fmt.Sprintf("file%03d", i): fmt.Sprintf("layer %d\n", i),
			marker:                     fmt.Sprintf("marker of layer %d\n", i),
		} {
			if err := os.WriteFile(filepath.Join(out[i], name), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	return out
}

// rtTree creates a tree in a new directory and closes it when the test
// ends, before the comparison of the host.
func rtTree(t *testing.T, cfg Config) *Tree {
	t.Helper()
	if cfg.IDBase == 0 {
		cfg.IDBase = idBase
	}
	tree, err := Create(filepath.Join(t.TempDir(), "session"), cfg)
	if err != nil {
		t.Fatalf("create the tree: %v", err)
	}
	t.Cleanup(func() {
		if err := tree.Close(rtContext(t, time.Minute)); err != nil {
			t.Errorf("close the tree: %v", err)
		}
	})
	return tree
}

func rtMount(t *testing.T, tree *Tree) *Mounted {
	t.Helper()
	m, err := tree.Mount(rtContext(t, time.Minute))
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	t.Cleanup(func() {
		// Idempotent: the test may have unmounted already.
		if err := m.Unmount(rtContext(t, time.Minute)); err != nil {
			t.Errorf("unmount: %v", err)
		}
	})
	return m
}

func rtUnmount(t *testing.T, m *Mounted) {
	t.Helper()
	if err := m.Unmount(rtContext(t, time.Minute)); err != nil {
		t.Fatalf("unmount: %v", err)
	}
}

func rtRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// rtPublicCopyOfTheTestBinary copies this test binary to a place that any
// user can execute from: a helper that runs as a shifted uid cannot use the
// build directory, which only root can enter.
func rtPublicCopyOfTheTestBinary(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "sandmeter-layers-helper-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	path := filepath.Join(dir, "helper")
	dst, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755); err != nil { // not the umask's
		t.Fatal(err)
	}
	return path
}

// mountInHostNamespaceHelper runs in the mount namespace of the host, where
// the tree must refuse to mount. It prints "refused" when it does.
func mountInHostNamespaceHelper(dir string) int {
	image := filepath.Join(dir, "image")
	tree, err := Create(filepath.Join(dir, "session"), Config{Image: []string{image}, IDBase: idBase})
	if err != nil {
		fmt.Println("create:", err)
		return 1
	}
	ctx := context.Background()
	defer tree.Close(ctx)
	m, err := tree.Mount(ctx)
	switch {
	case errors.Is(err, ErrHostMountNamespace):
		fmt.Println("refused")
		return 0
	case err == nil:
		// It must not have worked, and nothing may stay mounted in the host.
		if uerr := m.Unmount(ctx); uerr != nil {
			fmt.Println("mounted in the host namespace, and unmounting failed:", uerr)
			return 1
		}
		fmt.Println("mounted in the host namespace")
		return 1
	default:
		fmt.Println("mount failed with another error:", err)
		return 1
	}
}

// mountInUnsharedCloneHelper runs in a mount namespace that was cloned from
// the host's without making its mounts slaves, which is what a service gets
// from CLONE_NEWNS alone. It says "refused" when Mount refuses with
// ErrSharedMounts, "mounted" when the mount that holds the directory shares
// no peer group with the host (a host whose mounts are private, where there
// is nothing to refuse), and fails otherwise.
func mountInUnsharedCloneHelper(dir string) int {
	own, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		fmt.Println("read the mount table:", err)
		return 1
	}
	host, err := os.ReadFile("/proc/1/mountinfo")
	if err != nil {
		fmt.Println("read the mount table of process 1:", err)
		return 1
	}
	shared := false
	hostGroups := map[string]bool{}
	for _, g := range allSharedGroups(string(host)) {
		hostGroups[g] = true
	}
	_, groups, _ := sharedGroups(string(own), dir)
	for _, g := range groups {
		shared = shared || hostGroups[g]
	}
	image := filepath.Join(dir, "image")
	tree, err := Create(filepath.Join(dir, "session"), Config{Image: []string{image}, IDBase: idBase})
	if err != nil {
		fmt.Println("create:", err)
		return 1
	}
	ctx := context.Background()
	defer tree.Close(ctx)
	m, err := tree.Mount(ctx)
	switch {
	case errors.Is(err, ErrSharedMounts) && shared:
		fmt.Println("refused")
		return 0
	case err == nil && !shared:
		if uerr := m.Unmount(ctx); uerr != nil {
			fmt.Println("unmount:", uerr)
			return 1
		}
		fmt.Println("mounted")
		return 0
	case err == nil:
		fmt.Println("mounted on a mount that shares a peer group with the host, which must not happen")
		m.Unmount(ctx)
		return 1
	default:
		fmt.Printf("Mount returned %v with shared=%v\n", err, shared)
		return 1
	}
}

// TestRootCloneThatKeptSharedMountsIsRefused: a namespace made by
// CLONE_NEWNS alone has its own mount table but still shares its mount
// events with the host. Mount must refuse there, and only there: on a host
// whose mounts are all private it has nothing to refuse and says so.
func TestRootCloneThatKeptSharedMountsIsRefused(t *testing.T) {
	rtRequire(t)
	nsenter, err := exec.LookPath("nsenter")
	if err != nil {
		t.Fatalf("this test needs nsenter (util-linux) to start a process in the mount namespace of the host: %v", err)
	}
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Fatalf("this test needs unshare (util-linux): %v", err)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "image"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(nsenter, "--mount=/proc/1/ns/mnt", "--", unshare, "--mount", "--propagation", "unchanged", "--",
		rtPublicCopyOfTheTestBinary(t), "-test.run=NONE")
	cmd.Env = append(os.Environ(), helperEnv+"=mount-in-unshared-clone", helperDirEnv+"="+dir)
	out, err := cmd.CombinedOutput()
	got := strings.TrimSpace(string(out))
	if err != nil || (got != "refused" && got != "mounted") {
		t.Fatalf("the helper in a clone of the host's mount namespace: %v, said %q; want \"refused\" (ErrSharedMounts), or \"mounted\" on a host without shared mounts", err, out)
	}
	t.Logf("a clone of the host's namespace with its propagation unchanged: %s", got)
}

// TestRootMountTableOfTheHost: a mount made by the tree never shows in the
// mount table of process 1, and a process that is in the mount namespace of
// the host cannot mount at all.
func TestRootMountTableOfTheHost(t *testing.T) {
	rtRequire(t)
	tree := rtTree(t, Config{Image: rtLayers(t, 2)})
	read := func(when string) []byte {
		t.Helper()
		b, err := os.ReadFile("/proc/1/mountinfo")
		if err != nil {
			t.Fatalf("read the mount table of process 1 %s: %v", when, err)
		}
		return b
	}
	// What counts is that no line of the table of process 1 names the
	// tree's directory, before, during or after the mount. Any other mount
	// or unmount that the runner makes in the meantime (a service, an agent)
	// is none of this test's business, so the tables are not compared whole.
	mentions := func(table []byte) []string {
		var out []string
		for _, l := range strings.Split(string(table), "\n") {
			if strings.Contains(l, tree.dir) {
				out = append(out, l)
			}
		}
		return out
	}
	if lines := mentions(read("before the mount")); len(lines) != 0 {
		t.Fatalf("the mount table of process 1 names the tree before it is mounted:\n%s", strings.Join(lines, "\n"))
	}
	m := rtMount(t, tree)
	if lines := mentions(read("during the mount")); len(lines) != 0 {
		t.Errorf("the mount table of process 1 names the tree while the overlay is mounted:\n%s", strings.Join(lines, "\n"))
	}
	// The mount is there, in this process's own table.
	if own := rtRead(t, "/proc/self/mountinfo"); !strings.Contains(own, tree.path("root")) {
		t.Errorf("this process's mount table does not show the overlay at %s", tree.path("root"))
	}
	rtUnmount(t, m)
	if lines := mentions(read("after the unmount")); len(lines) != 0 {
		t.Errorf("the mount table of process 1 names the tree after the unmount:\n%s", strings.Join(lines, "\n"))
	}

	t.Run("a process in the namespace of the host is refused", func(t *testing.T) {
		nsenter, err := exec.LookPath("nsenter")
		if err != nil {
			t.Fatalf("this test needs nsenter (util-linux) to start a process in the mount namespace of the host: %v", err)
		}
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "image"), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(nsenter, "--mount=/proc/1/ns/mnt", "--", rtPublicCopyOfTheTestBinary(t), "-test.run=NONE")
		cmd.Env = append(os.Environ(), helperEnv+"=mount-in-host-namespace", helperDirEnv+"="+dir)
		out, err := cmd.CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != "refused" {
			t.Fatalf("the helper in the mount namespace of the host: %v, said %q; want \"refused\" (ErrHostMountNamespace)", err, out)
		}
	})
}

// TestRootOverlayOptionsAreThePinnedOnes: what the kernel reports for the
// mount says nosuid and nodev and contradicts none of the pinned options,
// and the first of them does what it is pinned for: a file whose owner is
// changed through the overlay is copied up whole.
func TestRootOverlayOptionsAreThePinnedOnes(t *testing.T) {
	rtRequire(t)
	layers := rtLayers(t, 2)
	tree := rtTree(t, Config{Image: layers})
	m := rtMount(t, tree)

	// The kernel prints an option of the overlay only when it differs from
	// the kernel's own default: absent means "as asked", and a value that
	// is printed must be the pinned one.
	opts := m.Options()
	have := map[string]string{}
	for _, o := range strings.Split(opts, ",") {
		k, v, _ := strings.Cut(o, "=")
		have[k] = v
	}
	for _, flag := range []string{"nosuid", "nodev"} {
		if _, ok := have[flag]; !ok {
			t.Errorf("the kernel's account of the mount, %q, lacks %s", opts, flag)
		}
	}
	for k, want := range map[string]string{"index": "off", "metacopy": "off", "redirect_dir": "nofollow"} {
		if got, ok := have[k]; ok && got != want {
			t.Errorf("the kernel reports %s=%s for the mount (%q), pinned to %s", k, got, opts, want)
		}
	}
	// The same, from the mount table itself.
	table, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	flags, super, fstype, ok := mountAt(string(table), m.Root())
	if !ok || fstype != "overlay" {
		t.Fatalf("the mount table has no overlay at %s (found %v, %q)", m.Root(), ok, fstype)
	}
	if !strings.Contains(flags, "nosuid") || !strings.Contains(flags, "nodev") {
		t.Errorf("the flags of the mount are %q, want nosuid and nodev", flags)
	}
	t.Logf("flags %q, options %q", flags, super)

	// metacopy=off in effect: changing the owner copies the data up.
	name := "file000"
	data := rtRead(t, filepath.Join(layers[0], name))
	if err := os.Lchown(filepath.Join(m.Root(), name), 1234, 1234); err != nil {
		t.Fatalf("change the owner of a file of a lower layer: %v", err)
	}
	rtUnmount(t, m)
	up, err := os.Stat(filepath.Join(tree.path("rw", "upper"), name))
	if err != nil {
		t.Fatalf("the file is not in the writable layer after chown: %v", err)
	}
	if up.Size() != int64(len(data)) {
		t.Errorf("the copy in the writable layer has %d bytes, want %d: the overlay copied up the metadata only", up.Size(), len(data))
	}
}

// TestRootImageOfManyLayers: an image of 40 layers mounts and every layer
// is seen; the largest stack that fits in the options mounts too, and one
// layer more is refused with the count before anything is made.
func TestRootImageOfManyLayers(t *testing.T) {
	rtRequire(t)
	layers := rtLayers(t, 40)
	tree := rtTree(t, Config{Image: layers})
	m := rtMount(t, tree)
	for i := range layers {
		if got, want := rtRead(t, filepath.Join(m.Root(), fmt.Sprintf("file%03d", i))), fmt.Sprintf("layer %d\n", i); got != want {
			t.Errorf("file of layer %d reads %q, want %q", i, got, want)
		}
	}
	// The topmost layer wins for a name that several have.
	if got, want := rtRead(t, filepath.Join(m.Root(), marker)), "marker of layer 39\n"; got != want {
		t.Errorf("marker reads %q, want %q", got, want)
	}
	rtUnmount(t, m)

	// The most layers whose option string fits in a page for a directory
	// like the one below, the base layer of the tree included.
	dir := filepath.Join(t.TempDir(), "session")
	fit := (&Tree{dir: dir, page: os.Getpagesize()}).capacity()
	if fit < 41 {
		t.Fatalf("only %d lower layers fit in a page with a directory of %d bytes: the test tree cannot hold the image of 40 layers", fit, len(dir))
	}
	full := rtLayers(t, fit-1)
	big, err := Create(dir, Config{Image: full, IDBase: idBase})
	if err != nil {
		t.Fatalf("create a tree of %d lower layers, which fit: %v", fit, err)
	}
	t.Cleanup(func() { big.Close(rtContext(t, time.Minute)) })
	mm, err := big.Mount(rtContext(t, time.Minute))
	if err != nil {
		t.Fatalf("mount %d lower layers, the most that fit in the options: %v", fit, err)
	}
	if got := rtRead(t, filepath.Join(mm.Root(), "file000")); got != "layer 0\n" {
		t.Errorf("the bottom layer of the largest stack reads %q", got)
	}
	rtUnmount(t, mm)

	over := rtLayers(t, fit)
	_, err = Create(filepath.Join(t.TempDir(), "session"), Config{Image: over, IDBase: idBase})
	if !errors.Is(err, ErrTooManyLayers) {
		t.Fatalf("an image of %d layers, one too many: got %v, want ErrTooManyLayers", fit, err)
	}
	if !strings.Contains(err.Error(), fmt.Sprint(fit+1)) {
		t.Errorf("the refusal does not say how many lower layers the mount would have (%d): %v", fit+1, err)
	}
}

// TestRootSnapshotWriteRestore: a round trip through snapshot, write and
// restore on a real overlay.
func TestRootSnapshotWriteRestore(t *testing.T) {
	rtRequire(t)
	tree := rtTree(t, Config{Image: rtLayers(t, 2)})

	m := rtMount(t, tree)
	if err := os.WriteFile(filepath.Join(m.Root(), "first"), []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rtUnmount(t, m)

	snap, err := tree.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	m = rtMount(t, tree)
	if got := rtRead(t, filepath.Join(m.Root(), "first")); got != "1\n" {
		t.Errorf("after the snapshot the file reads %q, want it kept", got)
	}
	if err := os.WriteFile(filepath.Join(m.Root(), "second"), []byte("2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(m.Root(), "first")); err != nil {
		t.Fatal(err)
	}
	rtUnmount(t, m)

	if err := tree.Restore(sandbox.ImageBase); err != nil {
		t.Fatalf("restore the image: %v", err)
	}
	m = rtMount(t, tree)
	for _, gone := range []string{"first", "second"} {
		if _, err := os.Lstat(filepath.Join(m.Root(), gone)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("after restoring the image %s is %v, want it absent", gone, err)
		}
	}
	rtUnmount(t, m)

	if err := tree.Restore(snapshotOf(snap)); err != nil {
		t.Fatalf("restore the snapshot: %v", err)
	}
	m = rtMount(t, tree)
	if got := rtRead(t, filepath.Join(m.Root(), "first")); got != "1\n" {
		t.Errorf("after restoring the snapshot the file reads %q", got)
	}
	if _, err := os.Lstat(filepath.Join(m.Root(), "second")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a file written after the snapshot is %v after the restore, want it absent", err)
	}
	if got := tree.Lineage(); len(got) != 1 || got[0] != snap {
		t.Errorf("lineage %v, want just %s", got, snap)
	}
}

// TestRootLowerLayerChangedBetweenMounts: with the options the product
// pins (xino=auto among them), what changed in a lower layer while nothing
// was mounted is seen at the next mount: the project layer is refreshed in
// place.
func TestRootLowerLayerChangedBetweenMounts(t *testing.T) {
	rtRequire(t)
	ws := t.TempDir()
	for name, content := range map[string]string{"replaced": "old\n", "deleted": "x\n", "dir/lower": "l\n"} {
		p := filepath.Join(ws, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tree := rtTree(t, Config{Image: rtLayers(t, 1), Workspace: ws})

	m := rtMount(t, tree)
	if got := rtRead(t, filepath.Join(m.Root(), "replaced")); got != "old\n" {
		t.Fatalf("first mount: replaced reads %q", got)
	}
	// A file in a directory that also has content in the writable layer.
	if err := os.WriteFile(filepath.Join(m.Root(), "dir", "upper"), []byte("u\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rtUnmount(t, m)

	if err := os.WriteFile(filepath.Join(ws, "replaced.new"), []byte("new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(ws, "replaced.new"), filepath.Join(ws, "replaced")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(ws, "deleted")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(ws, "dir")); err != nil {
		t.Fatal(err)
	}

	m = rtMount(t, tree)
	if got := rtRead(t, filepath.Join(m.Root(), "replaced")); got != "new\n" {
		t.Errorf("a lower file replaced while unmounted reads %q, want \"new\\n\"", got)
	}
	if _, err := os.Lstat(filepath.Join(m.Root(), "deleted")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a lower file deleted while unmounted is %v, want it absent", err)
	}
	if _, err := os.Lstat(filepath.Join(m.Root(), "dir", "lower")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a lower directory deleted while unmounted still has its file: %v", err)
	}
	if got := rtRead(t, filepath.Join(m.Root(), "dir", "upper")); got != "u\n" {
		t.Errorf("what the sandbox wrote in that directory reads %q, want it kept", got)
	}
}

// attachRootHelper runs as uid 0 of a user namespace mapped to the id base
// of the tree, in a mount namespace of its own, and is handed the detached
// mount of the overlay as descriptor 3. It stands for the first process of
// a sandbox: it cannot reach the state directory by path, and attaches the
// descriptor, enters it and reads a file of the image.
func attachRootHelper(treeRoot string) int {
	fail := func(format string, args ...any) int {
		fmt.Printf(format+"\n", args...)
		return 1
	}
	// The state directory is root's: this process is not.
	if _, err := os.Stat(treeRoot); !errors.Is(err, os.ErrPermission) {
		return fail("the root of the tree, %s, can be reached by path from the user namespace: %v (want a permission error)", treeRoot, err)
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fail("make the mounts private: %v", err)
	}
	stage, err := os.MkdirTemp("/tmp", "sandmeter-attach-")
	if err != nil {
		return fail("make a directory to attach to: %v", err)
	}
	if err := unix.Mount("tmpfs", stage, "tmpfs", 0, "mode=0755"); err != nil {
		return fail("mount a tmpfs for the new root: %v", err)
	}
	newRoot := filepath.Join(stage, "root")
	if err := os.Mkdir(newRoot, 0o755); err != nil {
		return fail("make the mount point of the new root: %v", err)
	}
	if err := unix.MoveMount(3, "", unix.AT_FDCWD, newRoot, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		return fail("move_mount of the detached overlay: %v", err)
	}
	// The copy shares no mount events with the overlay it came from, or with
	// anything: no shared or master tag on its line of the table.
	if table, err := os.ReadFile("/proc/self/mountinfo"); err != nil {
		return fail("read the mount table: %v", err)
	} else if point, optional, ok := mountHolding(string(table), newRoot); !ok || point != newRoot || len(optional) != 0 {
		return fail("the attached copy of the overlay is at %q with propagation fields %v (found: %v), want it private", point, optional, ok)
	}
	if err := unix.Chdir(newRoot); err != nil {
		return fail("enter the new root: %v", err)
	}
	if err := unix.PivotRoot(".", "."); err != nil {
		return fail("pivot_root: %v", err)
	}
	if err := unix.Unmount(".", unix.MNT_DETACH); err != nil {
		return fail("drop the old root: %v", err)
	}
	if err := unix.Chdir("/"); err != nil {
		return fail("chdir: %v", err)
	}
	b, err := os.ReadFile("/" + marker)
	if err != nil {
		return fail("read a file of the image through the new root: %v", err)
	}
	fmt.Print(string(b))
	return 0
}

// TestRootDetachedRootIsHandedToAnotherNamespace is the proof that the
// native init rests on: the descriptor that OpenRoot returns is attached
// with move_mount by a process of another user and mount namespace, that
// cannot enter the state directory, and that process enters it and reads a
// file of the image.
func TestRootDetachedRootIsHandedToAnotherNamespace(t *testing.T) {
	rtRequire(t)
	layers := rtLayers(t, 2)
	tree := rtTree(t, Config{Image: layers})
	// The directory that holds the tree is the state directory of the test:
	// closed to everybody but root, as in the product. t.TempDir makes its
	// numbered subdirectories open.
	if err := os.Chmod(filepath.Dir(tree.dir), 0o700); err != nil {
		t.Fatal(err)
	}
	m := rtMount(t, tree)
	root, err := m.OpenRoot()
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer root.Close()

	helper := rtPublicCopyOfTheTestBinary(t)
	cmd := exec.Command(helper, "-test.run=NONE")
	cmd.Env = append(os.Environ(), helperEnv+"=attach-root", helperDirEnv+"="+m.Root())
	cmd.ExtraFiles = []*os.File{root}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: int(idBase), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: int(idBase), Size: 1}},
		// The parent is host root, which the maps leave out. Without a
		// setuid the helper would keep the kuid of the host's root, "nobody"
		// by name but the owner of the state directory all the same, and
		// the kernel would let it in. The native backend does the same to
		// become root of its namespace.
		Credential:                 &syscall.Credential{Uid: 0, Gid: 0, Groups: []uint32{}},
		GidMappingsEnableSetgroups: true,
	}
	out, err := cmd.CombinedOutput()
	root.Close() // the helper holds it now, or never will
	if err != nil {
		t.Fatalf("the helper, a process of new user and mount namespaces handed the descriptor from OpenRoot, failed: %v\n%s\n"+
			"The native init depends on this hand-over: if it fails on this kernel the design needs the fall-back.", err, out)
	}
	if want := "marker of layer 1\n"; string(out) != want {
		t.Errorf("the helper read %q from the root it was handed, want %q", out, want)
	}
	// The state directory is still root's alone.
	var st unix.Stat_t
	if err := unix.Stat(filepath.Dir(tree.dir), &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode&0o077 != 0 {
		t.Errorf("the directory above the tree has mode %04o: the proof must not depend on it being open", st.Mode&0o7777)
	}
}

// TestRootTmpfsWritableLayer: the memory-backed writable layer keeps whiteouts,
// refuses writes past its size with ENOSPC, refuses files past its inode
// count with ENOSPC, and its mount is gone when the tree is closed.
func TestRootTmpfsWritableLayer(t *testing.T) {
	rtRequire(t)
	layers := rtLayers(t, 1)

	t.Run("whiteout", func(t *testing.T) {
		tree := rtTree(t, Config{Image: layers, Upper: Tmpfs{Bytes: sandbox.AtMost(8 << 20), Inodes: sandbox.AtMost(4096)}})
		m := rtMount(t, tree)
		if err := os.Remove(filepath.Join(m.Root(), "file000")); err != nil {
			t.Fatalf("delete a file of the image: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(m.Root(), "file000")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the deleted file is still seen: %v", err)
		}
		var st unix.Stat_t
		if err := unix.Lstat(filepath.Join(tree.path("rw", "upper"), "file000"), &st); err != nil {
			t.Fatalf("no whiteout in the writable layer: %v", err)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFCHR || st.Rdev != 0 {
			t.Errorf("the whiteout has mode %o and device %d, want a character device 0", st.Mode, st.Rdev)
		}
	})

	t.Run("size", func(t *testing.T) {
		tree := rtTree(t, Config{Image: layers, Upper: Tmpfs{Bytes: sandbox.AtMost(1 << 20), Inodes: sandbox.AtMost(4096)}})
		m := rtMount(t, tree)
		err := os.WriteFile(filepath.Join(m.Root(), "big"), make([]byte, 4<<20), 0o644)
		if !errors.Is(err, unix.ENOSPC) {
			t.Errorf("writing 4 MiB into a layer of 1 MiB: got %v, want ENOSPC", err)
		}
	})

	t.Run("inodes", func(t *testing.T) {
		tree := rtTree(t, Config{Image: layers, Upper: Tmpfs{Bytes: sandbox.AtMost(8 << 20), Inodes: sandbox.AtMost(1024)}})
		m := rtMount(t, tree)
		var made int
		var err error
		for ; made < 4000 && err == nil; made++ {
			var f *os.File
			f, err = os.OpenFile(filepath.Join(m.Root(), fmt.Sprintf("f%d", made)), os.O_CREATE|os.O_WRONLY, 0o644)
			if err == nil {
				f.Close()
			}
		}
		if !errors.Is(err, unix.ENOSPC) {
			t.Errorf("creating files in a layer of 1024 inodes: got %v after %d, want ENOSPC", err, made)
		}
		if made < 100 || made > 1024 {
			t.Errorf("%d files were created before ENOSPC in a layer of 1024 inodes", made)
		}
	})

	t.Run("the mount lives as long as the tree", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "session")
		tree, err := Create(dir, Config{Image: layers, IDBase: idBase, Upper: Tmpfs{Bytes: sandbox.AtMost(1 << 20), Inodes: sandbox.AtMost(1024)}})
		if err != nil {
			t.Fatal(err)
		}
		inTable := func() bool {
			b, err := os.ReadFile("/proc/self/mountinfo")
			if err != nil {
				t.Fatal(err)
			}
			_, _, fstype, ok := mountAt(string(b), filepath.Join(dir, "rw"))
			return ok && fstype == "tmpfs"
		}
		if !inTable() {
			t.Error("the tmpfs of the writable layer is not in the mount table after Create")
		}
		if err := tree.Close(rtContext(t, time.Minute)); err != nil {
			t.Fatal(err)
		}
		if inTable() {
			t.Error("the tmpfs of the writable layer is still mounted after Close")
		}
	})
}
