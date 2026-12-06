//go:build linux

package layers

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/ids"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

func underUmask(t *testing.T, mask int) {
	t.Helper()
	old := unix.Umask(mask)
	t.Cleanup(func() { unix.Umask(old) })
}

func modeOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode()
}

func snapshotOf(id ids.ID) sandbox.Base {
	return sandbox.Base{Kind: sandbox.BaseSnapshot, Snapshot: id}
}

// write puts a file into the writable layer, as a command would through the
// overlay.
func write(t *testing.T, tree *Tree, name string) {
	t.Helper()
	if err := os.WriteFile(tree.path("rw", "upper", name), []byte(name), 0o644); err != nil {
		t.Fatal(err)
	}
}

// names lists the entries of a directory.
func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// TestCreateMakesTheTreeWhateverTheUmask: every directory and file has the
// mode it was meant to have, and the layers the sandbox sees as its own are
// asked for its root, under any umask.
func TestCreateMakesTheTreeWhateverTheUmask(t *testing.T) {
	for _, mask := range []int{0, 0o022, 0o077} {
		t.Run(fmt.Sprintf("umask %03o", mask), func(t *testing.T) {
			underUmask(t, mask)
			tree, h := newTree(t)
			for path, want := range map[string]os.FileMode{
				"":                     os.ModeDir | 0o700,
				"base":                 os.ModeDir | 0o755,
				"base/dev":             os.ModeDir | 0o755,
				"base/proc":            os.ModeDir | 0o755,
				"base/sys":             os.ModeDir | 0o755,
				"base/workspace":       os.ModeDir | 0o755,
				"base/etc":             os.ModeDir | 0o755,
				"base/tmp":             os.ModeDir | os.ModeSticky | 0o777,
				"base/etc/hosts":       0o644,
				"base/etc/hostname":    0o644,
				"base/etc/resolv.conf": 0o644,
				"rw":                   os.ModeDir | 0o700,
				"rw/upper":             os.ModeDir | 0o755,
				"rw/work":              os.ModeDir | 0o755,
				"rw/snap":              os.ModeDir | 0o700,
				"rw/trash":             os.ModeDir | 0o700,
				"l":                    os.ModeDir | 0o700,
				"root":                 os.ModeDir | 0o700,
			} {
				if got := modeOf(t, tree.path(path)); got != want {
					t.Errorf("%q has mode %v, want %v", path, got, want)
				}
			}
			// The sandbox's own: the base layer and the writable layer.
			for _, path := range []string{"base", "base/etc", "base/tmp", "rw/upper"} {
				if c := h.asked(tree.path(path)); c.uid != idBase || c.gid != idBase {
					t.Errorf("%q was asked for %d:%d, want the sandbox's root %d", path, c.uid, c.gid, idBase)
				}
			}
			for _, file := range []string{"base/etc/hosts", "base/etc/hostname", "base/etc/resolv.conf"} {
				if want := fmt.Sprintf("%s %d:%d", tree.path(file), idBase, idBase); !slices.Contains(h.chowns, want) {
					t.Errorf("%q was not given to the sandbox's root", file)
				}
			}
			// The service's own: never the sandbox's.
			for _, path := range []string{"", "rw", "rw/work", "rw/snap", "rw/trash", "l", "root"} {
				if c := h.asked(tree.path(path)); c.uid != -1 || c.gid != -1 {
					t.Errorf("%q was asked for %d:%d, want the caller's own ids", path, c.uid, c.gid)
				}
			}
			for file, want := range map[string]string{
				"base/etc/hosts":       "127.0.0.1 localhost\n::1 localhost\n127.0.1.1 box\n",
				"base/etc/hostname":    "box\n",
				"base/etc/resolv.conf": "",
			} {
				if b, err := os.ReadFile(tree.path(file)); err != nil || string(b) != want {
					t.Errorf("%s = %q, %v; want %q", file, b, err, want)
				}
			}
			if len(h.mounts) != 0 {
				t.Errorf("a tree at rest has mounts: %v", h.mounts)
			}
			if got := tree.Head(); got != sandbox.ImageBase {
				t.Errorf("Head() = %+v", got)
			}
		})
	}
}

func TestCreateRefusals(t *testing.T) {
	layers := imageLayers(t, 2)
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	good := Config{Image: layers, IDBase: idBase}
	for name, tc := range map[string]struct {
		dir string
		cfg func(Config) Config
	}{
		"a relative directory":          {dir: "relative/session"},
		"a directory that is not clean": {dir: t.TempDir() + "/a/../session"},
		"a comma in the directory":      {dir: t.TempDir() + "/a,b"},
		"a colon in the directory":      {dir: t.TempDir() + "/a:b"},
		"a backslash in the directory":  {dir: t.TempDir() + `/a\b`},
		"no image layer":                {cfg: func(c Config) Config { c.Image = nil; return c }},
		"a relative layer":              {cfg: func(c Config) Config { c.Image = []string{"layer"}; return c }},
		"a layer that does not exist":   {cfg: func(c Config) Config { c.Image = []string{layers[0] + "-missing"}; return c }},
		"a layer that is a file":        {cfg: func(c Config) Config { c.Image = []string{file}; return c }},
		"a workspace that is a file":    {cfg: func(c Config) Config { c.Workspace = file; return c }},
		"the host's root as id base":    {cfg: func(c Config) Config { c.IDBase = 0; return c }},
		"a host account as id base":     {cfg: func(c Config) Config { c.IDBase = 1000; return c }},
		"a host name with a space":      {cfg: func(c Config) Config { c.Hostname = "my box"; return c }},
		"a host name with a newline":    {cfg: func(c Config) Config { c.Hostname = "box\n10.0.0.1 evil"; return c }},
		"a host name that is too long":  {cfg: func(c Config) Config { c.Hostname = strings.Repeat("a", 65); return c }},
		"a quota left at zero":          {cfg: func(c Config) Config { c.Upper = Tmpfs{}; return c }},
		"bytes without inodes": {cfg: func(c Config) Config {
			c.Upper = Tmpfs{Bytes: sandbox.AtMost(1 << 20), Inodes: sandbox.NoLimit()}
			return c
		}},
	} {
		dir, cfg := tc.dir, good
		if dir == "" {
			dir = filepath.Join(t.TempDir(), "session")
		}
		if tc.cfg != nil {
			cfg = tc.cfg(good)
		}
		h := newFakeHost(t)
		if tree, err := create(h, dir, cfg); err == nil {
			tree.Close(context.Background())
			t.Errorf("%s was accepted", name)
		}
		if len(h.mkdirs) != 0 {
			t.Errorf("%s: directories were created before the refusal: %v", name, h.mkdirs)
		}
	}
}

// TestCreateInAnExistingDirectory: the directory of the session is somebody
// else's to own. It is used as it is, and a second tree is refused in it.
func TestCreateInAnExistingDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "session")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h := newFakeHost(t)
	cfg := Config{Image: imageLayers(t, 1), IDBase: idBase}
	tree, err := create(h, dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close(context.Background())
	if got := modeOf(t, dir); got != os.ModeDir|0o750 {
		t.Errorf("the mode of the session directory changed to %v", got)
	}
	for _, c := range h.mkdirs {
		if c.path == dir {
			t.Error("the existing session directory was created again")
		}
	}
	if b, err := os.ReadFile(tree.path("base/etc/hostname")); err != nil || string(b) != "sandbox\n" {
		t.Errorf("the default host name: %q, %v", b, err)
	}

	before := listTree(t, dir)
	if _, err := create(newFakeHost(t), dir, cfg); err == nil {
		t.Fatal("a second tree was created in the same directory")
	}
	if after := listTree(t, dir); !slices.Equal(before, after) {
		t.Errorf("the refused Create changed the directory:\nbefore %v\nafter  %v", before, after)
	}
}

// TestCreateRemovesWhatItMadeWhenItFails: whichever step fails, a directory
// that Create made is gone, and one that existed is as it was.
func TestCreateRemovesWhatItMadeWhenItFails(t *testing.T) {
	layers := imageLayers(t, 1)
	// Count the steps of a Create that works.
	probe := newFakeHost(t)
	tree, err := create(probe, filepath.Join(t.TempDir(), "session"), Config{Image: layers, IDBase: idBase, Upper: Tmpfs{Bytes: sandbox.NoLimit(), Inodes: sandbox.NoLimit()}})
	if err != nil {
		t.Fatal(err)
	}
	tree.Close(context.Background())
	steps := map[string]int{"mkdir": probe.calls["mkdir"], "chown": probe.calls["chown"], "mount": probe.calls["mount"]}
	if steps["mkdir"] < 10 || steps["chown"] != 3 || steps["mount"] != 1 {
		t.Fatalf("a Create took the steps %v", steps)
	}

	for op, n := range steps {
		for i := 1; i <= n; i++ {
			for _, existing := range []bool{false, true} {
				dir := filepath.Join(t.TempDir(), "session")
				if existing {
					if err := os.Mkdir(dir, 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, "owner"), []byte("x"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				before := listTree(t, dir)
				h := newFakeHost(t)
				h.fail(op, i)
				if existing && op == "mkdir" {
					h.fail(op, i-1) // one directory fewer to make
					if i == 1 {
						continue
					}
				}
				_, err := create(h, dir, Config{Image: layers, IDBase: idBase, Upper: Tmpfs{Bytes: sandbox.NoLimit(), Inodes: sandbox.NoLimit()}})
				if !errors.Is(err, errInjected) {
					t.Fatalf("%s %d failed and Create returned %v", op, i, err)
				}
				if after := listTree(t, dir); !slices.Equal(before, after) {
					t.Errorf("%s %d failed (existing directory: %v) and Create left:\n%v\nwant:\n%v", op, i, existing, after, before)
				}
				if len(h.mounts) != 0 {
					t.Errorf("%s %d failed and Create left mounted: %v", op, i, h.mounts)
				}
			}
		}
	}
}

// expectedLowers is the order the overlay resolves names in for the tree of
// newTree: the chain of snapshots, the workspace layer, the base layer, the
// image from its top layer down.
func expectedLowers(tree *Tree, chain ...ids.ID) []string {
	var out []string
	for _, id := range chain {
		out = append(out, tree.path("rw", "snap", id.String()))
	}
	out = append(out, tree.cfg.Workspace, tree.path("base"))
	for i := len(tree.cfg.Image) - 1; i >= 0; i-- {
		out = append(out, tree.cfg.Image[i])
	}
	return out
}

// linked reads the links the mount options name, in order.
func linked(t *testing.T, tree *Tree, data string) []string {
	t.Helper()
	var out []string
	for _, o := range strings.Split(data, ",") {
		if value, ok := strings.CutPrefix(o, "lowerdir="); ok {
			for _, link := range strings.Split(value, ":") {
				if filepath.Dir(link) != tree.path("l") {
					t.Errorf("the lower layer %q is not named by a link of the tree", link)
				}
				target, err := os.Readlink(link)
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, target)
			}
		}
	}
	return out
}

func TestMount(t *testing.T) {
	tree, h := newTree(t)
	m, err := tree.Mount(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	root := tree.path("root")
	got, ok := h.mounts[root]
	if !ok || len(h.mounts) != 1 {
		t.Fatalf("mounts: %v, want one at %s", h.mounts, root)
	}
	if got.fstype != "overlay" || got.flags != unix.MS_NODEV|unix.MS_NOSUID {
		t.Errorf("mounted a %q with flags %#x, want an overlay with nosuid and nodev", got.fstype, got.flags)
	}
	wantData := fmt.Sprintf("lowerdir=%[1]s/l/0:%[1]s/l/1:%[1]s/l/2:%[1]s/l/3,upperdir=%[1]s/rw/upper,workdir=%[1]s/rw/work,index=off,metacopy=off,redirect_dir=nofollow,xino=auto", tree.dir)
	if got.data != wantData {
		t.Errorf("mount options\n %s\nwant\n %s", got.data, wantData)
	}
	if lowers := linked(t, tree, got.data); !slices.Equal(lowers, expectedLowers(tree)) {
		t.Errorf("lower layers, top first: %v, want %v", lowers, expectedLowers(tree))
	}
	if m.Root() != root {
		t.Errorf("Root() = %q", m.Root())
	}
	// What the kernel said, not what was asked: the directories left out.
	if want := "rw,nosuid,nodev,relatime,redirect_dir=nofollow,uuid=on,nouserxattr"; m.Options() != want {
		t.Errorf("Options() = %q, want %q", m.Options(), want)
	}

	// Mounted: everything that needs the tree at rest is refused.
	if _, err := tree.Mount(t.Context()); !errors.Is(err, ErrMounted) {
		t.Errorf("a second Mount: %v", err)
	}
	if _, err := tree.Snapshot(); !errors.Is(err, ErrMounted) {
		t.Errorf("Snapshot while mounted: %v", err)
	}
	if err := tree.Restore(sandbox.ImageBase); !errors.Is(err, ErrMounted) {
		t.Errorf("Restore while mounted: %v", err)
	}
	if _, err := tree.Layers(); !errors.Is(err, ErrMounted) {
		t.Errorf("Layers while mounted: %v", err)
	}

	f, err := m.OpenRoot()
	if err != nil {
		t.Fatal(err)
	}
	f.Close()

	if err := m.Unmount(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(h.mounts) != 0 {
		t.Errorf("still mounted after Unmount: %v", h.mounts)
	}
	if err := m.Unmount(t.Context()); err != nil {
		t.Errorf("a second Unmount: %v", err)
	}
	if _, err := m.OpenRoot(); !errors.Is(err, ErrNotMounted) {
		t.Errorf("OpenRoot after Unmount: %v", err)
	}
	// At rest again: the next command mounts anew.
	m2, err := tree.Mount(t.Context())
	if err != nil {
		t.Fatalf("Mount after Unmount: %v", err)
	}
	if err := m2.Unmount(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// TestMountRefusesTheHostNamespace: in the mount namespace of the host, or
// when the process cannot tell, nothing is mounted and nothing is touched.
func TestMountRefusesTheHostNamespace(t *testing.T) {
	for name, set := range map[string]func(*fakeHost){
		"in the host's namespace": func(h *fakeHost) { h.inHost = true },
		"cannot tell":             func(h *fakeHost) { h.privateErr = errors.New("permission denied") },
	} {
		tree, h := newTree(t)
		set(h)
		before := listTree(t, tree.dir)
		_, err := tree.Mount(t.Context())
		if !errors.Is(err, ErrHostMountNamespace) {
			t.Errorf("%s: Mount returned %v, want ErrHostMountNamespace", name, err)
		}
		if err != nil && !strings.Contains(err.Error(), "EnterPrivateMountNS") {
			t.Errorf("%s: the error %q does not say what to do", name, err)
		}
		if len(h.mounts) != 0 || h.calls["mount"] != 0 {
			t.Errorf("%s: mount was called", name)
		}
		if after := listTree(t, tree.dir); !slices.Equal(before, after) {
			t.Errorf("%s: the refused Mount changed the tree", name)
		}
		// The memory-backed layer is a mount too.
		layers := imageLayers(t, 1)
		h2 := newFakeHost(t)
		set(h2)
		dir := filepath.Join(t.TempDir(), "session")
		_, err = create(h2, dir, Config{Image: layers, IDBase: idBase, Upper: Tmpfs{Bytes: sandbox.AtMost(1 << 20), Inodes: sandbox.AtMost(1024)}})
		if !errors.Is(err, ErrHostMountNamespace) {
			t.Errorf("%s: Create with a memory-backed layer returned %v, want ErrHostMountNamespace", name, err)
		}
		if h2.calls["mount"] != 0 || len(listTree(t, dir)) != 0 {
			t.Errorf("%s: the refused Create mounted or left something", name)
		}
	}
}

// TestMountFailsCleanlyAtEachStep: wherever a mount fails, nothing stays
// mounted, the tree is at rest and the next command can mount.
func TestMountFailsCleanlyAtEachStep(t *testing.T) {
	type kernel = func(flags uintptr, data string) (string, string)
	for name, tc := range map[string]struct {
		op     string
		n      int
		report kernel
		says   string
	}{
		"the first link cannot be made":                  {op: "symlink", n: 1},
		"a later link cannot be made":                    {op: "symlink", n: 3},
		"a link cannot be put in place":                  {op: "rename", n: 2},
		"the mount is refused":                           {op: "mount", n: 1},
		"the mount table cannot be read":                 {op: "mountinfo", n: 1},
		"the mount table cannot be read after the mount": {op: "mountinfo", n: 2},
		"the host's mount table cannot be read":          {op: "hostMountinfo", n: 1},
		"the kernel kept its own index":                  {report: func(uintptr, string) (string, string) { return "rw,nosuid,nodev", "rw,index=on" }, says: `index is "on"`},
		"the kernel kept metadata copies":                {report: func(uintptr, string) (string, string) { return "rw,nosuid,nodev", "rw,metacopy=on" }, says: "metacopy"},
		"the kernel follows redirects":                   {report: func(uintptr, string) (string, string) { return "rw,nosuid,nodev", "rw,redirect_dir=on" }, says: "redirect_dir"},
		"the mount came without nosuid":                  {report: func(uintptr, string) (string, string) { return "rw,nodev,relatime", "rw" }, says: "nosuid"},
		"the mount came without nodev":                   {report: func(uintptr, string) (string, string) { return "rw,nosuid", "rw" }, says: "nodev"},
	} {
		t.Run(name, func(t *testing.T) {
			tree, h := newTree(t)
			if tc.op != "" {
				h.fail(tc.op, tc.n)
			}
			h.report = tc.report
			_, err := tree.Mount(t.Context())
			if err == nil {
				t.Fatal("Mount succeeded")
			}
			if tc.op != "" && !errors.Is(err, errInjected) {
				t.Errorf("error %v, want the injected one", err)
			}
			if tc.says != "" && !strings.Contains(err.Error(), tc.says) {
				t.Errorf("the error %q does not say %q", err, tc.says)
			}
			if len(h.mounts) != 0 {
				t.Errorf("left mounted: %v", h.mounts)
			}
			// Not broken: with the fault gone, the next mount works.
			h.report = nil
			m, err := tree.Mount(t.Context())
			if err != nil {
				t.Fatalf("Mount after the fault was gone: %v", err)
			}
			if lowers := linked(t, tree, h.mounts[m.Root()].data); !slices.Equal(lowers, expectedLowers(tree)) {
				t.Errorf("lower layers after a failed attempt: %v", lowers)
			}
		})
	}

	// The overlay is mounted, not as asked, and cannot be unmounted: nothing
	// more is built on this tree.
	tree, h := newTree(t)
	h.report = func(uintptr, string) (string, string) { return "rw,nosuid,nodev", "rw,index=on" }
	h.stuck = true
	if _, err := tree.Mount(t.Context()); err == nil || !errors.Is(err, unix.EPERM) {
		t.Fatalf("error %v, want one that also carries the failed unmount", err)
	}
	h.report, h.stuck = nil, false
	if _, err := tree.Mount(t.Context()); err == nil || !strings.Contains(err.Error(), "could not be repaired") {
		t.Errorf("Mount on a tree with a stray overlay: %v", err)
	}
	if _, err := tree.Snapshot(); err == nil {
		t.Error("Snapshot on a tree with a stray overlay succeeded")
	}
}

// TestOptionsFitInAPageForAnyNumberOfLayers: for every image size the mount
// either gets an option string that fits in what the kernel takes, or is
// refused, with the number that fits, before anything is created.
func TestOptionsFitInAPageForAnyNumberOfLayers(t *testing.T) {
	layers := imageLayers(t, 300)
	base := t.TempDir()
	fits := 0
	for n := 1; n <= 300; n++ {
		h := newFakeHost(t)
		dir := filepath.Join(base, fmt.Sprintf("s%03d", n))
		tree, err := create(h, dir, Config{Image: layers[:n], IDBase: idBase})
		if err != nil {
			if !errors.Is(err, ErrTooManyLayers) {
				t.Fatalf("%d layers: %v", n, err)
			}
			if fits == 0 || n != fits+1 && n <= fits {
				t.Fatalf("%d layers were refused after %d fitted", n, fits)
			}
			for _, want := range []string{fmt.Sprintf("%d lower layers", n+1), fmt.Sprintf("at most %d fit", fits+1), fmt.Sprintf("room for %d image layers", fits)} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("%d layers: the error %q does not say %q", n, err, want)
				}
			}
			if len(h.mkdirs) != 0 || len(listTree(t, dir)) != 0 {
				t.Fatalf("%d layers: the refused Create made %v", n, h.mkdirs)
			}
			continue
		}
		if fits != n-1 {
			t.Fatalf("%d layers were accepted after %d were refused", n, fits+1)
		}
		fits = n
		m, err := tree.Mount(t.Context())
		if err != nil {
			t.Fatalf("%d layers: %v", n, err)
		}
		data := h.mounts[m.Root()].data
		if len(data)+1 > h.page {
			t.Fatalf("%d layers: an option string of %d bytes was given to a kernel that takes %d with the final zero", n, len(data), h.page)
		}
		if got := len(linked(t, tree, data)); got != n+1 {
			t.Fatalf("%d layers: %d lower layers were mounted", n, got)
		}
		if err := tree.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	// The audit's case: an image of 40 layers must start, with room left for
	// snapshots, in a directory as long as a real session's.
	if fits < 45 {
		t.Errorf("only %d image layers fit with a directory of %d bytes", fits, len(base)+5)
	}
	if fits == 300 {
		t.Error("300 layers fitted in one page: the limit was never reached")
	}
	real := &Tree{dir: "/var/lib/sandmeter/state/0123456789abcdef0123456789abcdef", page: 4096}
	if got := real.capacity(); got < 50 {
		t.Errorf("a session under the default state directory takes %d lower layers, want at least 50", got)
	}
	huge := &Tree{dir: "/s", page: 1 << 20}
	if got := huge.capacity(); got != overlayMaxLowers {
		t.Errorf("with room to spare the capacity is %d, want the kernel's own bound %d", got, overlayMaxLowers)
	}
}

// TestSnapshotIsRefusedBeforeAnythingMovesWhenItWouldNotFit: the layer that
// a snapshot adds is counted before the writable layer is renamed.
func TestSnapshotIsRefusedBeforeAnythingMovesWhenItWouldNotFit(t *testing.T) {
	h := newFakeHost(t)
	layers := imageLayers(t, 300)
	dir := filepath.Join(t.TempDir(), "session")
	probe := &Tree{dir: dir, page: h.page}
	room := 3 // snapshots that still fit
	n := probe.capacity() - 1 - room
	tree, err := create(h, dir, Config{Image: layers[:n], IDBase: idBase})
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close(context.Background())
	for i := 0; i < room; i++ {
		write(t, tree, fmt.Sprintf("file%d", i))
		if _, err := tree.Snapshot(); err != nil {
			t.Fatalf("snapshot %d of %d that fit: %v", i+1, room, err)
		}
	}
	write(t, tree, "in-progress")
	before := listTree(t, tree.dir)
	head := tree.Head()
	_, err = tree.Snapshot()
	if !errors.Is(err, ErrTooManyLayers) {
		t.Fatalf("the snapshot that does not fit: %v", err)
	}
	if after := listTree(t, tree.dir); !slices.Equal(before, after) {
		t.Errorf("the refused snapshot changed the tree:\nbefore %v\nafter  %v", before, after)
	}
	if tree.Head() != head {
		t.Error("the refused snapshot moved the head")
	}
	// The session goes on: the command still mounts, with its file.
	m, err := tree.Mount(t.Context())
	if err != nil {
		t.Fatalf("Mount after the refused snapshot: %v", err)
	}
	if _, err := os.Stat(tree.path("rw", "upper", "in-progress")); err != nil {
		t.Errorf("the file the sandbox was writing: %v", err)
	}
	if err := m.Unmount(t.Context()); err != nil {
		t.Fatal(err)
	}
	// A branch from an earlier snapshot is shorter, and fits again.
	if err := tree.Restore(sandbox.ImageBase); err != nil {
		t.Fatal(err)
	}
	if _, err := tree.Snapshot(); err != nil {
		t.Errorf("a snapshot on a shorter branch: %v", err)
	}
}

// TestDuplicateLayersAreMountedOnce: an image that lists a layer twice, or a
// workspace that is also an image layer, still mounts: the kernel refuses a
// lower layer that is named twice.
func TestDuplicateLayersAreMountedOnce(t *testing.T) {
	l := imageLayers(t, 3)
	h := newFakeHost(t)
	tree, err := create(h, filepath.Join(t.TempDir(), "session"), Config{
		Image: []string{l[0], l[1], l[0], l[2], l[1]}, Workspace: l[2], IDBase: idBase,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close(context.Background())
	m, err := tree.Mount(t.Context())
	if err != nil {
		t.Fatalf("Mount with duplicate layers: %v", err)
	}
	// Top first: the workspace (which is also the image's layer 2), the base
	// layer, then the image from the top with each directory at its topmost
	// place: 1, 2 (already listed), 0, 1 (already listed), 0 (already
	// listed).
	want := []string{l[2], tree.path("base"), l[1], l[0]}
	if got := linked(t, tree, h.mounts[m.Root()].data); !slices.Equal(got, want) {
		t.Errorf("lower layers %v, want %v", got, want)
	}
	if err := m.Unmount(t.Context()); err != nil {
		t.Fatal(err)
	}
	view, err := tree.Layers()
	if err != nil {
		t.Fatal(err)
	}
	var dirs []string
	for _, lower := range view.Lowers {
		dirs = append(dirs, lower.Dir)
	}
	if !slices.Equal(dirs, want) {
		t.Errorf("Layers() lists %v, want %v", dirs, want)
	}
}

func TestLayersView(t *testing.T) {
	tree, _ := newTree(t)
	s1, err := tree.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	s2, err := tree.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	view, err := tree.Layers()
	if err != nil {
		t.Fatal(err)
	}
	if view.Upper != tree.path("rw", "upper") || view.Base != snapshotOf(s2) {
		t.Errorf("Upper %q, Base %+v", view.Upper, view.Base)
	}
	if view.XattrPrefix != "trusted.overlay." || XattrNamespace != "trusted" {
		t.Errorf("XattrPrefix %q: the overlay is mounted without userxattr, its marks are in the trusted namespace", view.XattrPrefix)
	}
	want := []sandbox.Layer{
		{Dir: tree.path("rw", "snap", s2.String()), Kind: sandbox.LayerSnapshot, Snapshot: s2},
		{Dir: tree.path("rw", "snap", s1.String()), Kind: sandbox.LayerSnapshot, Snapshot: s1},
		{Dir: tree.cfg.Workspace, Kind: sandbox.LayerWorkspace},
		{Dir: tree.path("base"), Kind: sandbox.LayerImage},
		{Dir: tree.cfg.Image[1], Kind: sandbox.LayerImage},
		{Dir: tree.cfg.Image[0], Kind: sandbox.LayerImage},
	}
	if !slices.Equal(view.Lowers, want) {
		t.Errorf("Lowers\n %+v\nwant\n %+v", view.Lowers, want)
	}
	for _, l := range view.Lowers {
		if fi, err := os.Lstat(l.Dir); err != nil || !fi.IsDir() {
			t.Errorf("the layer %s is not a real directory: %v", l.Dir, err)
		}
	}
}

// TestSnapshotAndRestore follows a session that snapshots, branches and
// restores: what each layer holds, what the writable layer sits on, and the
// chain under it.
func TestSnapshotAndRestore(t *testing.T) {
	tree, h := newTree(t)
	lineage := func(want ...ids.ID) {
		t.Helper()
		if got := tree.Lineage(); !slices.Equal(got, want) {
			t.Errorf("Lineage() = %v, want %v", got, want)
		}
		wantHead := sandbox.ImageBase
		if len(want) > 0 {
			wantHead = snapshotOf(want[0])
		}
		if got := tree.Head(); got != wantHead {
			t.Errorf("Head() = %+v, want %+v", got, wantHead)
		}
		m, err := tree.Mount(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if got := linked(t, tree, h.mounts[m.Root()].data); !slices.Equal(got, expectedLowers(tree, want...)) {
			t.Errorf("mounted lower layers %v, want %v", got, expectedLowers(tree, want...))
		}
		if err := m.Unmount(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	upperHolds := func(want ...string) {
		t.Helper()
		if got := names(t, tree.path("rw", "upper")); !slices.Equal(got, want) {
			t.Errorf("the writable layer holds %v, want %v", got, want)
		}
		if got := names(t, tree.path("rw", "work")); len(got) != 0 {
			t.Errorf("the work directory holds %v, want nothing", got)
		}
	}
	lineage()

	write(t, tree, "one")
	if err := os.WriteFile(tree.path("rw", "work", "leftover"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s1, err := tree.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if s1.IsZero() {
		t.Fatal("the snapshot has the zero identifier")
	}
	upperHolds()
	lineage(s1)
	if got := names(t, tree.path("rw", "snap", s1.String())); !slices.Equal(got, []string{"one"}) {
		t.Errorf("snapshot 1 holds %v", got)
	}

	write(t, tree, "two")
	s2, err := tree.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	lineage(s2, s1)

	// Back to the first snapshot: what was written since is discarded, the
	// second snapshot is kept.
	write(t, tree, "three")
	if err := tree.Restore(snapshotOf(s1)); err != nil {
		t.Fatal(err)
	}
	upperHolds()
	lineage(s1)
	if got := names(t, tree.path("rw", "snap", s2.String())); !slices.Equal(got, []string{"two"}) {
		t.Errorf("snapshot 2 holds %v after a restore to snapshot 1", got)
	}

	// A branch from the first snapshot.
	write(t, tree, "four")
	s3, err := tree.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	lineage(s3, s1)

	// The image, then the other branch.
	if err := tree.Restore(sandbox.ImageBase); err != nil {
		t.Fatal(err)
	}
	upperHolds()
	lineage()
	if err := tree.Restore(snapshotOf(s2)); err != nil {
		t.Fatal(err)
	}
	lineage(s2, s1)

	// What is not a snapshot of this session.
	other, err := ids.New()
	if err != nil {
		t.Fatal(err)
	}
	for name, to := range map[string]sandbox.Base{
		"an unknown snapshot":              snapshotOf(other),
		"a snapshot with no identifier":    {Kind: sandbox.BaseSnapshot},
		"the zero base":                    {},
		"the image and a snapshot at once": {Kind: sandbox.BaseImage, Snapshot: s1},
	} {
		before := listTree(t, tree.dir)
		if err := tree.Restore(to); err == nil {
			t.Errorf("Restore to %s succeeded", name)
		} else if to.Kind == sandbox.BaseSnapshot && !errors.Is(err, sandbox.ErrUnknownSnapshot) {
			t.Errorf("Restore to %s: %v, want ErrUnknownSnapshot", name, err)
		}
		if after := listTree(t, tree.dir); !slices.Equal(before, after) {
			t.Errorf("the refused Restore to %s changed the tree", name)
		}
	}
	lineage(s2, s1)

	if err := tree.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := names(t, tree.path("rw", "trash")); len(got) != 0 {
		t.Errorf("the trash holds %v after Close", got)
	}
}

// TestRootAttributesSurviveASnapshot: the root directory of the sandbox
// takes its owner and mode from the writable layer. A snapshot must not
// reset them, and a restore gives back those of the layer restored to.
func TestRootAttributesSurviveASnapshot(t *testing.T) {
	underUmask(t, 0o077)
	tree, h := newTree(t)
	upper := tree.path("rw", "upper")
	// The sandbox ran "chmod 1770 /". Its chown cannot be played here
	// without root: the directory keeps the ids of the test, which are not
	// the id base, and that is what must be asked for again.
	if err := os.Chmod(upper, os.ModeSticky|0o770); err != nil {
		t.Fatal(err)
	}
	s1, err := tree.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if got := modeOf(t, upper); got != os.ModeDir|os.ModeSticky|0o770 {
		t.Errorf("after the snapshot the writable layer has mode %v, want the one the sandbox gave its root", got)
	}
	if c := h.asked(upper); c.uid != os.Getuid() || c.gid != os.Getgid() {
		t.Errorf("after the snapshot the writable layer was asked for %d:%d, want the owner of the layer it replaces, %d:%d", c.uid, c.gid, os.Getuid(), os.Getgid())
	}
	if got := modeOf(t, tree.path("rw", "work")); got != os.ModeDir|0o755 {
		t.Errorf("the new work directory has mode %v under umask 077", got)
	}

	// Changed again, then back to the snapshot: its attributes return.
	if err := os.Chmod(upper, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := tree.Restore(snapshotOf(s1)); err != nil {
		t.Fatal(err)
	}
	if got := modeOf(t, upper); got != os.ModeDir|os.ModeSticky|0o770 {
		t.Errorf("after the restore to the snapshot the writable layer has mode %v", got)
	}
	// Back to the image: the root as an image has it.
	if err := tree.Restore(sandbox.ImageBase); err != nil {
		t.Fatal(err)
	}
	if got := modeOf(t, upper); got != os.ModeDir|0o755 {
		t.Errorf("after the restore to the image the writable layer has mode %v", got)
	}
	if c := h.asked(upper); c.uid != idBase || c.gid != idBase {
		t.Errorf("after the restore to the image the writable layer was asked for %d:%d, want the sandbox's root", c.uid, c.gid)
	}
}

// TestSnapshotAndRestoreUndoAFailedStep: whichever step fails, the tree is
// as it was before the call, and the session goes on.
func TestSnapshotAndRestoreUndoAFailedStep(t *testing.T) {
	ops := map[string]func(*Tree) error{
		"Snapshot": func(tree *Tree) error { _, err := tree.Snapshot(); return err },
		"Restore":  func(tree *Tree) error { return tree.Restore(sandbox.ImageBase) },
	}
	for name, op := range ops {
		for _, fault := range []struct {
			what string
			op   string
			n    int
		}{
			{"moving the writable layer", "rename", 1},
			{"creating the new writable layer", "mkdir", 1},
			{"moving the work directory", "rename", 2},
			{"creating the new work directory", "mkdir", 2},
		} {
			t.Run(name+"/"+fault.what, func(t *testing.T) {
				tree, h := newTree(t)
				write(t, tree, "before")
				if _, err := tree.Snapshot(); err != nil {
					t.Fatal(err)
				}
				write(t, tree, "in-progress")
				before, head, lineage := listTree(t, tree.dir), tree.Head(), tree.Lineage()

				h.fail(fault.op, fault.n)
				err := op(tree)
				if !errors.Is(err, errInjected) {
					t.Fatalf("error %v, want the injected one", err)
				}
				if after := listTree(t, tree.dir); !slices.Equal(before, after) {
					t.Errorf("the tree was not put back:\nbefore %v\nafter  %v", before, after)
				}
				if tree.Head() != head || !slices.Equal(tree.Lineage(), lineage) {
					t.Errorf("head %+v and lineage %v changed", tree.Head(), tree.Lineage())
				}
				// The session goes on.
				m, err := tree.Mount(t.Context())
				if err != nil {
					t.Fatalf("Mount after the failed %s: %v", name, err)
				}
				if err := m.Unmount(t.Context()); err != nil {
					t.Fatal(err)
				}
				if err := op(tree); err != nil {
					t.Errorf("%s once the fault was gone: %v", name, err)
				}
			})
		}
	}
}

// TestATreeThatCouldNotBePutBackIsBroken: when undoing fails too, the
// directories are in a state nobody chose. Every later call returns the
// first error and nothing is mounted from them.
func TestATreeThatCouldNotBePutBackIsBroken(t *testing.T) {
	tree, h := newTree(t)
	write(t, tree, "in-progress")
	// The new writable layer cannot be created, and the old one cannot be
	// moved back.
	h.fail("mkdir", 1)
	h.fail("rename", 2)
	_, err := tree.Snapshot()
	if !errors.Is(err, errInjected) || !strings.Contains(err.Error(), "half changed") {
		t.Fatalf("error %v, want one that says the layers are left half changed", err)
	}
	for name, call := range map[string]func() error{
		"Mount":    func() error { _, err := tree.Mount(t.Context()); return err },
		"Snapshot": func() error { _, err := tree.Snapshot(); return err },
		"Restore":  func() error { return tree.Restore(sandbox.ImageBase) },
		"Layers":   func() error { _, err := tree.Layers(); return err },
	} {
		err := call()
		if !errors.Is(err, errInjected) || !strings.Contains(err.Error(), "could not be repaired") || !strings.Contains(err.Error(), "create an empty writable layer") {
			t.Errorf("%s on a broken tree: %v, want the first error", name, err)
		}
	}
	if len(h.mounts) != 0 {
		t.Errorf("mounted from a broken tree: %v", h.mounts)
	}
	if err := tree.Close(t.Context()); err != nil {
		t.Errorf("Close of a broken tree: %v", err)
	}
}

// TestSnapshotLimits: the chain under the writable layer is bounded, not
// the number of snapshots a session ever took; that one has a bound of its
// own, far higher.
func TestSnapshotLimits(t *testing.T) {
	h := newFakeHost(t)
	h.page = 1 << 20 // room in the options for more than the chain allows
	tree, err := create(h, filepath.Join(t.TempDir(), "session"), Config{Image: imageLayers(t, 2), IDBase: idBase})
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close(context.Background())
	var first ids.ID
	for i := 0; i < MaxDepth; i++ {
		id, err := tree.Snapshot()
		if err != nil {
			t.Fatalf("snapshot %d: %v", i+1, err)
		}
		if i == 0 {
			first = id
		}
	}
	before := listTree(t, tree.dir)
	if _, err := tree.Snapshot(); !errors.Is(err, ErrTooManyLayers) || !strings.Contains(err.Error(), "chain of 64") {
		t.Fatalf("snapshot %d: %v, want ErrTooManyLayers for the chain", MaxDepth+1, err)
	}
	if after := listTree(t, tree.dir); !slices.Equal(before, after) {
		t.Error("the refused snapshot changed the tree")
	}
	// The full chain still mounts.
	m, err := tree.Mount(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := len(linked(t, tree, h.mounts[m.Root()].data)); got != MaxDepth+3 {
		t.Errorf("%d lower layers mounted, want %d snapshots, the base layer and 2 image layers", got, MaxDepth)
	}
	if err := m.Unmount(t.Context()); err != nil {
		t.Fatal(err)
	}

	// A session that checkpoints and rolls back at every step never grows
	// its chain: it is stopped by the number of snapshots kept, much later.
	for stored := MaxDepth; stored < MaxStored; stored++ {
		if err := tree.Restore(snapshotOf(first)); err != nil {
			t.Fatal(err)
		}
		if _, err := tree.Snapshot(); err != nil {
			t.Fatalf("snapshot %d, on a chain of two: %v", stored+1, err)
		}
	}
	if err := tree.Restore(snapshotOf(first)); err != nil {
		t.Fatal(err)
	}
	if _, err := tree.Snapshot(); !errors.Is(err, ErrTooManyLayers) || !strings.Contains(err.Error(), "1024") {
		t.Errorf("snapshot %d: %v, want ErrTooManyLayers for the number kept", MaxStored+1, err)
	}
	if got := len(names(t, tree.path("rw", "snap"))); got != MaxStored {
		t.Errorf("%d snapshots on disk, want %d", got, MaxStored)
	}
}

// deepChain creates nested directories under dir, deeper than a process has
// descriptors for.
func deepChain(t *testing.T, dir string, depth int) {
	t.Helper()
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { unix.Close(fd) }()
	for i := 0; i < depth; i++ {
		if err := unix.Mkdirat(fd, "d", 0o755); err != nil {
			t.Fatal(err)
		}
		next, err := unix.Openat(fd, "d", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		unix.Close(fd)
		fd = next
	}
}

// TestRestoreRemovesTheDiscardedLayerInTheBackground: the switch does not
// wait for the removal, the removal copes with a tree that a sandbox
// shaped, and Close waits for it.
func TestRestoreRemovesTheDiscardedLayerInTheBackground(t *testing.T) {
	tree, _ := newTree(t)
	upper := tree.path("rw", "upper")
	for i := 0; i < 2000; i++ {
		if err := os.WriteFile(filepath.Join(upper, fmt.Sprintf("f%d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	deepChain(t, upper, 1500)
	outside := filepath.Join(t.TempDir(), "precious")
	if err := os.WriteFile(outside, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(upper, "link")); err != nil {
		t.Fatal(err)
	}

	if err := tree.Restore(sandbox.ImageBase); err != nil {
		t.Fatal(err)
	}
	// The tree is usable at once, with an empty writable layer.
	if got := names(t, upper); len(got) != 0 {
		t.Errorf("the writable layer holds %d entries right after the restore", len(got))
	}
	m, err := tree.Mount(t.Context())
	if err != nil {
		t.Fatalf("Mount while the discarded layer is being removed: %v", err)
	}
	if err := m.Unmount(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := tree.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if got := names(t, tree.path("rw", "trash")); len(got) != 0 {
		t.Errorf("the trash holds %v after Close", got)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Errorf("the removal followed a link out of the layer: %v", err)
	}
}

// TestCloseStopsARemovalItCannotWaitFor: when the time given to Close is
// over, the removal stops where it is and Close says what is left.
func TestCloseStopsARemovalItCannotWaitFor(t *testing.T) {
	tree, _ := newTree(t)
	deepChain(t, tree.path("rw", "upper"), 3000)
	if err := tree.Restore(sandbox.ImageBase); err != nil {
		t.Fatal(err)
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	err := tree.Close(ended)
	// The removal either finished before it looked at the context, or it
	// was stopped and reported.
	if left := names(t, tree.path("rw", "trash")); len(left) != 0 && !errors.Is(err, context.Canceled) {
		t.Errorf("Close returned %v with %v left in the trash", err, left)
	}
	if err := tree.Close(context.Background()); err != nil {
		t.Errorf("a second Close: %v", err)
	}
}

func TestUnmountOfABusyOverlay(t *testing.T) {
	tree, h := newTree(t)
	tree.patience, tree.retry = 200*time.Millisecond, time.Millisecond

	// Busy for a moment: the unmount is tried again and succeeds.
	m, err := tree.Mount(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	h.busy = 3
	if err := m.Unmount(t.Context()); err != nil {
		t.Fatalf("Unmount of an overlay that was busy three times: %v", err)
	}
	if want := []string{"root 0", "root 0", "root 0", "root 0"}; !slices.Equal(h.unmounts, want) {
		t.Errorf("unmount calls %v, want %v", h.unmounts, want)
	}

	// Busy for good: detached, and said.
	m, err = tree.Mount(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	h.busy, h.unmounts = 1<<30, nil
	start := time.Now()
	err = m.Unmount(t.Context())
	if err == nil || !strings.Contains(err.Error(), "detached") || !strings.Contains(err.Error(), tree.path("root")) {
		t.Fatalf("Unmount of an overlay that stays busy: %v, want an error that says it was detached", err)
	}
	if waited := time.Since(start); waited < tree.patience {
		t.Errorf("gave up after %v, before the %v it is meant to wait", waited, tree.patience)
	}
	if last := h.unmounts[len(h.unmounts)-1]; last != fmt.Sprintf("root %d", unix.MNT_DETACH) {
		t.Errorf("the last unmount call was %q, want one with MNT_DETACH", last)
	}
	if len(h.mounts) != 0 {
		t.Errorf("still mounted: %v", h.mounts)
	}
	// Detached is gone from this namespace but may still be in use, with the
	// layers under it: nothing may be renamed or mounted again.
	h.busy = 0
	if _, err := tree.Snapshot(); err == nil || !strings.Contains(err.Error(), "detached") {
		t.Errorf("Snapshot after a detached unmount: %v, want a refusal that says why", err)
	}
	if err := tree.Restore(sandbox.ImageBase); err == nil || !strings.Contains(err.Error(), "detached") {
		t.Errorf("Restore after a detached unmount: %v, want a refusal that says why", err)
	}
	if _, err := tree.Mount(t.Context()); err == nil || !strings.Contains(err.Error(), "detached") {
		t.Errorf("Mount after a detached unmount: %v, want a refusal that says why", err)
	}
	if err := tree.Close(t.Context()); err != nil {
		t.Errorf("Close of a tree whose overlay was detached: %v", err)
	}

	// A fresh tree for the rest.
	tree, h = newTree(t)
	tree.patience, tree.retry = 200*time.Millisecond, time.Millisecond

	// A context that ends cuts the wait short.
	m, err = tree.Mount(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	tree.patience = time.Hour
	h.busy = 1 << 30
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := m.Unmount(ctx); err == nil || !strings.Contains(err.Error(), "detached") {
		t.Errorf("Unmount with a context that ends: %v", err)
	}
	h.busy = 0

	// An unmount that fails outright leaves the overlay mounted: the tree
	// cannot be used, since nothing may be renamed under a live overlay.
	tree, h = newTree(t)
	m, err = tree.Mount(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	h.stuck = true
	if err := m.Unmount(t.Context()); !errors.Is(err, unix.EPERM) {
		t.Fatalf("Unmount that the kernel refuses: %v", err)
	}
	h.stuck = false
	if _, err := tree.Snapshot(); err == nil || !strings.Contains(err.Error(), "could not be repaired") {
		t.Errorf("Snapshot under an overlay that could not be unmounted: %v", err)
	}
}

// TestUnmountOfWhatIsNotMounted: an overlay that is gone already, as after
// the death of the namespace or a detach, is unmounted.
func TestUnmountOfWhatIsNotMounted(t *testing.T) {
	tree, h := newTree(t)
	m, err := tree.Mount(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	delete(h.mounts, m.Root())
	if err := m.Unmount(t.Context()); err != nil {
		t.Errorf("Unmount of an overlay that is not mounted any more: %v", err)
	}
	if _, err := tree.Snapshot(); err != nil {
		t.Errorf("Snapshot afterwards: %v", err)
	}
}

func TestOpenRootFailure(t *testing.T) {
	tree, h := newTree(t)
	m, err := tree.Mount(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	h.fail("openTree", 1)
	if _, err := m.OpenRoot(); !errors.Is(err, errInjected) || !strings.Contains(err.Error(), m.Root()) {
		t.Errorf("OpenRoot: %v, want the injected error with the mount point", err)
	}
	if err := m.Unmount(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// TestMemoryBackedLayer: the tmpfs is mounted on rw before anything is
// created in it, with the quota, and goes with the Tree.
func TestMemoryBackedLayer(t *testing.T) {
	for name, tc := range map[string]struct {
		upper Tmpfs
		data  string
	}{
		"with a quota":    {Tmpfs{Bytes: sandbox.AtMost(64 << 20), Inodes: sandbox.AtMost(4096)}, "size=67108864,nr_inodes=4096,mode=0700"},
		"without a quota": {Tmpfs{Bytes: sandbox.NoLimit(), Inodes: sandbox.NoLimit()}, "size=0,nr_inodes=0,mode=0700"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newFakeHost(t)
			tree, err := create(h, filepath.Join(t.TempDir(), "session"), Config{Image: imageLayers(t, 1), IDBase: idBase, Upper: tc.upper})
			if err != nil {
				t.Fatal(err)
			}
			rw := tree.path("rw")
			got, ok := h.mounts[rw]
			if !ok || got.fstype != "tmpfs" || got.flags != unix.MS_NODEV|unix.MS_NOSUID || got.data != tc.data {
				t.Fatalf("mount on rw: %+v (mounted: %v), want a tmpfs with nosuid, nodev and %q", got, ok, tc.data)
			}
			// The same tree as on disk, inside it.
			for _, d := range []string{"rw/upper", "rw/work", "rw/snap", "rw/trash"} {
				if _, err := os.Stat(tree.path(d)); err != nil {
					t.Error(err)
				}
			}
			m, err := tree.Mount(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tree.Snapshot(); !errors.Is(err, ErrMounted) {
				t.Errorf("Snapshot while mounted: %v", err)
			}
			if err := m.Unmount(t.Context()); err != nil {
				t.Fatal(err)
			}
			if _, ok := h.mounts[rw]; !ok {
				t.Error("unmounting the overlay unmounted the memory-backed layer: it lives as long as the Tree")
			}
			if _, err := tree.Snapshot(); err != nil {
				t.Errorf("Snapshot on a memory-backed layer: %v", err)
			}
			if err := tree.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			if len(h.mounts) != 0 {
				t.Errorf("still mounted after Close: %v", h.mounts)
			}
		})
	}
}

func TestClose(t *testing.T) {
	tree, h := newTree(t)
	if _, err := tree.Mount(t.Context()); err != nil {
		t.Fatal(err)
	}
	// A command was still mounted: Close takes the overlay down.
	if err := tree.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(h.mounts) != 0 {
		t.Errorf("still mounted after Close: %v", h.mounts)
	}
	// The directories are the session owner's to remove.
	if _, err := os.Stat(tree.path("rw", "upper")); err != nil {
		t.Errorf("Close removed the layers: %v", err)
	}
	for name, call := range map[string]func() error{
		"Mount":    func() error { _, err := tree.Mount(t.Context()); return err },
		"Snapshot": func() error { _, err := tree.Snapshot(); return err },
		"Restore":  func() error { return tree.Restore(sandbox.ImageBase) },
		"Layers":   func() error { _, err := tree.Layers(); return err },
	} {
		if err := call(); !errors.Is(err, ErrClosed) {
			t.Errorf("%s after Close: %v, want ErrClosed", name, err)
		}
	}
	if err := tree.Close(t.Context()); err != nil {
		t.Errorf("a second Close: %v", err)
	}
}

func TestMountTable(t *testing.T) {
	const table = `22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
36 22 0:31 / /var/lib/sandmeter/state/aa/root rw,nosuid,nodev,relatime - overlay overlay rw,lowerdir=/x/l/0:/x/l/1,upperdir=/x/rw/upper,workdir=/x/rw/work,redirect_dir=nofollow,uuid=on,nouserxattr
37 22 0:32 / /mnt/with\040space rw,nosuid shared:5 master:2 - tmpfs tmpfs rw,size=1024k
38 22 0:33 / /stacked ro - ext4 /dev/sdb1 ro
39 22 0:34 / /stacked rw,nodev - tmpfs tmpfs rw
garbage line without the separator
40 22 0:35 / /bare rw - proc
`
	for _, tc := range []struct {
		point, flags, super, fstype string
		ok                          bool
	}{
		{"/var/lib/sandmeter/state/aa/root", "rw,nosuid,nodev,relatime", "rw,lowerdir=/x/l/0:/x/l/1,upperdir=/x/rw/upper,workdir=/x/rw/work,redirect_dir=nofollow,uuid=on,nouserxattr", "overlay", true},
		{"/mnt/with space", "rw,nosuid", "rw,size=1024k", "tmpfs", true},
		{"/stacked", "rw,nodev", "rw", "tmpfs", true}, // the last one is on top
		{"/bare", "rw", "", "proc", true},
		{"/var/lib/sandmeter/state/aa", "", "", "", false},
		{"/nowhere", "", "", "", false},
	} {
		flags, super, fstype, ok := mountAt(table, tc.point)
		if flags != tc.flags || super != tc.super || fstype != tc.fstype || ok != tc.ok {
			t.Errorf("mountAt(%q) = %q, %q, %q, %v", tc.point, flags, super, fstype, ok)
		}
	}
	for reported, wrong := range map[string]string{
		"rw,nosuid,nodev,relatime,redirect_dir=nofollow,uuid=on,nouserxattr": "",
		"rw,nosuid,nodev,relatime": "", // every option at the kernel's default
		"rw,nosuid,nodev,index=off,metacopy=off,redirect_dir=nofollow,xino=off": "",
		"rw,nosuid,nodev,index=on":                 "index",
		"rw,nosuid,nodev,metacopy=on":              "metacopy",
		"rw,nosuid,nodev,redirect_dir=on":          "redirect_dir",
		"rw,nosuid,nodev,redirect_dir=follow":      "redirect_dir",
		"rw,nodev,relatime,redirect_dir=nofollow":  "nosuid",
		"rw,nosuid,relatime,redirect_dir=nofollow": "nodev",
		"": "nosuid",
	} {
		err := checkReported(reported)
		if (err != nil) != (wrong != "") || (err != nil && !strings.Contains(err.Error(), wrong)) {
			t.Errorf("checkReported(%q) = %v, want a complaint about %q", reported, err, wrong)
		}
	}
}
