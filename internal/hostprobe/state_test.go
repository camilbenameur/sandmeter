package hostprobe

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/policy"
)

const stateDir = "/var/lib/sandmeter/state"

func TestStateSpace(t *testing.T) {
	const floorBytes, floorInodes = 1 << 30, 10000
	for _, tc := range []struct {
		name    string
		st      FSStat
		outcome Outcome
		says    []string
	}{
		{"both above the floor", FSStat{Type: unix.EXT4_SUPER_MAGIC, FreeBytes: 20 << 30, Inodes: 1 << 20, FreeInodes: 500000},
			Yes, []string{"ext4", "20.0 GiB", "500000 inodes free", "floor 1.0 GiB and 10000 inodes"}},
		{"exactly at the floor", FSStat{Type: unix.XFS_SUPER_MAGIC, FreeBytes: floorBytes, Inodes: 1 << 20, FreeInodes: floorInodes},
			Yes, []string{"xfs"}},
		{"bytes under the floor", FSStat{Type: unix.EXT4_SUPER_MAGIC, FreeBytes: 512 << 20, Inodes: 1 << 20, FreeInodes: 500000},
			No, []string{"512.0 MiB free", "under the floor of 1.0 GiB"}},
		{"one byte under the floor", FSStat{Type: unix.EXT4_SUPER_MAGIC, FreeBytes: floorBytes - 1, Inodes: 1 << 20, FreeInodes: 500000},
			No, []string{"under the floor"}},
		{"inodes under the floor", FSStat{Type: unix.EXT4_SUPER_MAGIC, FreeBytes: 20 << 30, Inodes: 1 << 20, FreeInodes: 9999},
			No, []string{"9999 inodes free", "under the floor of 10000"}},
		{"a filesystem that does not count inodes", FSStat{Type: unix.BTRFS_SUPER_MAGIC, FreeBytes: 20 << 30},
			Yes, []string{"btrfs", "does not count inodes"}},
		{"a filesystem the probe has no name for", FSStat{Type: 0x1234, FreeBytes: 20 << 30, Inodes: 10, FreeInodes: 5},
			No, []string{"a filesystem of type 0x1234", "5 inodes free"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			f.statfs[stateDir] = tc.st
			r := f.run(t)
			c := want(t, r, CheckStateSpace, tc.outcome, tc.says...)
			if tc.outcome == No {
				if c.Fix == "" {
					t.Error("no fix line")
				}
				if ctl := r.Control(policy.ControlDiskFloor, policy.BackendNative); ctl.Enforced {
					t.Error("storage.floor is enforced under the floor")
				}
				if len(r.Problems(policy.BackendNative)) == 0 {
					t.Error("a host under the floor can run the backend")
				}
			}
		})
	}
}

func TestStateSpaceOfADirectoryNotCreatedYet(t *testing.T) {
	// The filesystem is the one of the nearest directory that exists.
	f := newFake()
	delete(f.statfs, stateDir)
	f.statfs["/var/lib"] = FSStat{Type: unix.EXT4_SUPER_MAGIC, FreeBytes: 100 << 20, Inodes: 1000, FreeInodes: 900}
	want(t, f.run(t), CheckStateSpace, No, "100.0 MiB free")

	f = newFake()
	delete(f.statfs, stateDir)
	want(t, f.run(t), CheckStateSpace, Unknown, "could not be examined")

	f = newFake()
	o := f.options()
	o.host.Statfs = func(path string) (FSStat, error) {
		return FSStat{}, &fs.PathError{Op: "statfs", Path: path, Err: unix.EACCES}
	}
	want(t, runOptions(t, o), CheckStateSpace, Unknown, "permission denied")
}

func TestStateSpaceWithoutAFloor(t *testing.T) {
	// A caller that forgot the floor must not get a pass for it.
	for _, floor := range [][2]int64{{0, 0}, {1 << 30, 0}, {0, 10000}, {-1, 10000}} {
		f := newFake()
		o := f.options()
		o.MinFreeBytes, o.MinFreeInodes = floor[0], floor[1]
		want(t, runOptions(t, o), CheckStateSpace, Unknown, "no free-space floor")
	}
}

// TestMountsAreGated is the rule that keeps the probe from creating
// anything on a host: the functions that mount are called only for root in
// a mount namespace that is not the host's. The trials of the backends are
// not behind that gate (they run in children of their own), and a gate that
// is shut leaves them as they are.
func TestMountsAreGated(t *testing.T) {
	trials := []CheckID{CheckOverlay, CheckTmpfsUpper}
	for _, tc := range []struct {
		name   string
		change func(f *fake, o *Options)
		says   string
		runs   bool
	}{
		{"not root", func(f *fake, o *Options) { f.euid = 1000 }, "needs the root service: the probe ran as uid 1000", false},
		{"root in the mount namespace of the host", func(f *fake, o *Options) {
			f.links["/proc/self/ns/mnt"] = f.links["/proc/1/ns/mnt"]
		}, "needs the root service: the probe ran in the mount namespace of the host", false},
		{"the namespace of the host cannot be read", func(f *fake, o *Options) {
			delete(f.links, "/proc/1/ns/mnt")
		}, "needs the root service: the mount namespace of the host could not be read", false},
		{"the namespace of the host cannot be read and the service was not told", func(f *fake, o *Options) {
			delete(f.links, "/proc/1/ns/mnt")
		}, "this run was not told", false},
		{"the namespace of the host cannot be read and the caller says it made its own", func(f *fake, o *Options) {
			delete(f.links, "/proc/1/ns/mnt")
			o.PrivateMountNamespace = true
		}, "", true},
		{"the caller says it made its own and the namespaces are the same", func(f *fake, o *Options) {
			f.links["/proc/self/ns/mnt"] = f.links["/proc/1/ns/mnt"]
			o.PrivateMountNamespace = true
		}, "needs the root service: the probe ran in the mount namespace of the host", false},
		{"the caller says it made its own and is not root", func(f *fake, o *Options) {
			f.euid = 1000
			delete(f.links, "/proc/1/ns/mnt")
			o.PrivateMountNamespace = true
		}, "needs the root service: the probe ran as uid 1000", false},
		{"the caller says it made its own and cannot read its own namespace", func(f *fake, o *Options) {
			delete(f.links, "/proc/1/ns/mnt")
			delete(f.links, "/proc/self/ns/mnt")
			o.PrivateMountNamespace = true
		}, "the mount namespace of the probe could not be read", false},
		{"the namespace of the probe cannot be read", func(f *fake, o *Options) {
			delete(f.links, "/proc/self/ns/mnt")
		}, "needs the root service: the mount namespace of the probe could not be read", false},
		{"told to create nothing", func(f *fake, o *Options) { o.Mounts = MountsNever }, "told to create nothing", false},
		{"not root, forced", func(f *fake, o *Options) {
			f.euid = 1000
			o.Mounts = mountsForced
		}, "needs the root service", false},
		{"root in a namespace of its own", func(f *fake, o *Options) {}, "", true},
		{"root in the namespace of the host, forced", func(f *fake, o *Options) {
			f.links["/proc/self/ns/mnt"] = f.links["/proc/1/ns/mnt"]
			o.Mounts = mountsForced
		}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			o := f.options()
			tc.change(f, &o)
			r := runOptions(t, o)
			calls := [2]int32{f.overlayCalls.Load(), f.tmpfsCalls.Load()}
			if tc.runs {
				for _, id := range trials {
					want(t, r, id, Yes)
				}
				if calls != [2]int32{1, 1} {
					t.Errorf("the mounts were made %v times, want once each", calls)
				}
				return
			}
			for _, id := range trials {
				want(t, r, id, Unknown, tc.says)
			}
			if calls != [2]int32{} {
				t.Errorf("the mounts were made %v times where nothing may be created", calls)
			}
			if got := f.trialCalls.Load(); got != 2 {
				t.Errorf("the trials of the backends ran %d times, want 2: the mount gate does not hold them", got)
			}
			// What was not tried is not enforced, and the backend that
			// needs it does not run.
			if c := r.Control(policy.ControlReadOnlyRoot, policy.BackendNative); c.Enforced || !strings.HasPrefix(c.Reason, "could not be verified") {
				t.Errorf("filesystem.read_only_root without the overlay trial: %+v", c)
			}
			if len(r.Problems(policy.BackendNative)) == 0 {
				t.Error("the native backend has no problem without its trials")
			}
		})
	}
}

// TestNoMountBelowASharedMount: a mount namespace of its own is not enough
// when the mount that holds the state directory still passes mounts on to
// the host.
func TestNoMountBelowASharedMount(t *testing.T) {
	for _, tc := range []struct {
		name  string
		table string
		runs  bool
		says  string
	}{
		{"a private root", "25 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n", true, ""},
		{"a root that only receives", "25 1 8:1 / / rw,relatime master:1 - ext4 /dev/sda1 rw\n", true, ""},
		{"a shared root", "25 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n", false, "the mount at /, which holds the state directory, is shared"},
		{"a shared mount of its own for the state directory",
			"25 1 8:1 / / rw,relatime master:1 - ext4 /dev/sda1 rw\n40 25 8:17 / /var/lib/sandmeter rw shared:7 master:3 - xfs /dev/sdb1 rw\n",
			false, "the mount at /var/lib/sandmeter, which holds the state directory, is shared"},
		{"a shared mount beside it",
			"25 1 8:1 / / rw,relatime master:1 - ext4 /dev/sda1 rw\n41 25 8:18 / /var/lib/sandmeter-other rw shared:9 - xfs /dev/sdc1 rw\n",
			true, ""},
		{"a private mount on top of a shared one",
			"25 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n40 25 8:17 / /var/lib/sandmeter/state rw - xfs /dev/sdb1 rw\n",
			true, ""},
		{"no mount table", "", false, "no mount of the mount table holds the state directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			f.files["proc/self/mountinfo"] = file(tc.table)
			r := f.run(t)
			mounted := f.overlayCalls.Load() + f.tmpfsCalls.Load()
			if tc.runs {
				want(t, r, CheckOverlay, Yes)
				want(t, r, CheckTmpfsUpper, Yes)
				if mounted != 2 {
					t.Errorf("%d trials mounted, want 2", mounted)
				}
				return
			}
			want(t, r, CheckOverlay, Unknown, tc.says)
			want(t, r, CheckTmpfsUpper, Unknown, tc.says)
			if mounted != 0 {
				t.Errorf("%d trials mounted below a shared mount", mounted)
			}
			// The trials of the backends run in children of their own,
			// whatever the state directory is on.
			want(t, r, CheckUsernsLimit, Yes)
		})
	}

	f := newFake().without("proc/self/mountinfo")
	want(t, f.run(t), CheckOverlay, Unknown, "the mount table could not be read")
	if f.overlayCalls.Load() != 0 {
		t.Error("mounted without having read the mount table")
	}
}

func TestMountinfo(t *testing.T) {
	table := parseMountinfo(strings.Join([]string{
		`25 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw,errors=remount-ro`,
		`36 25 0:31 / /mnt/with\040space rw,nosuid,nodev master:2 - tmpfs tmpfs rw,size=1024k`,
		`37 25 0:32 / /srv/state rw,nosuid,nodev,relatime - overlay overlay rw,lowerdir=/a:/b,upperdir=/u,workdir=/w,redirect_dir=nofollow`,
		`38 25 0:33 / /srv/state rw - tmpfs none rw`,
		`not a line of the table`,
		``,
	}, "\n"))
	if len(table) != 4 {
		t.Fatalf("%d mounts read, want 4: %+v", len(table), table)
	}
	if m := table[1]; m.point != "/mnt/with space" || m.propagation != "master:2" || m.fstype != "tmpfs" || m.super != "rw,size=1024k" {
		t.Errorf("the escaped line reads %+v", m)
	}
	if m := table[0]; m.propagation != "shared:1" || m.options != "rw,relatime" {
		t.Errorf("the first line reads %+v", m)
	}
	// Of two mounts at one point, the later one is on top.
	if m, ok := mountAt(table, "/srv/state"); !ok || m.fstype != "tmpfs" {
		t.Errorf("mountAt: %+v, %v", m, ok)
	}
	if _, ok := mountAt(table, "/srv"); ok {
		t.Error("mountAt found a mount where there is none")
	}
	for path, point := range map[string]string{
		"/srv/state/x/y":       "/srv/state",
		"/srv/state":           "/srv/state",
		"/srv/statement":       "/",
		"/mnt/with space/deep": "/mnt/with space",
		"/":                    "/",
	} {
		if m, ok := mountHolding(table, path); !ok || m.point != point {
			t.Errorf("mountHolding(%s) = %s, %v; want %s", path, m.point, ok, point)
		}
	}
	if m, _ := mountHolding(table, "/srv/state/x"); m.fstype != "tmpfs" {
		t.Errorf("of two mounts at the point that holds a path, the lower one was returned: %+v", m)
	}
}

func TestOverlayReadBack(t *testing.T) {
	// What the kernels of continuous integration report: the one option
	// that differs from the default of their overlay module.
	ubuntu := map[string]string{"index": "N", "metacopy": "N", "redirect_dir": "N", "redirect_always_follow": "Y", "xino_auto": "Y"}
	const base = "rw,lowerdir=/s/l1:/s/l2,upperdir=/s/u,workdir=/s/w"
	for _, tc := range []struct {
		name     string
		rb       MountReadBack
		outcome  Outcome
		says     []string
		saysNot  string
		noFixFor bool
	}{
		{"the defaults of the runners", MountReadBack{"rw,nosuid,nodev,relatime", base + ",redirect_dir=nofollow,uuid=on,nouserxattr", ubuntu},
			Yes, []string{"the kernel reports redirect_dir=nofollow", "index=off, metacopy=off, xino=auto in force as the default"}, "", false},
		{"every option listed", MountReadBack{"rw,nosuid,nodev,relatime", base + ",index=off,metacopy=off,redirect_dir=nofollow,xino=auto", nil},
			Yes, []string{"the kernel reports index=off, metacopy=off, redirect_dir=nofollow, xino=auto"}, "default", false},
		{"a kernel whose defaults are the opposite and that lists them all",
			MountReadBack{"rw,nosuid,nodev", base + ",index=off,metacopy=off,xino=auto", map[string]string{"index": "Y", "metacopy": "Y", "redirect_dir": "N", "redirect_always_follow": "N", "xino_auto": "N"}},
			Yes, []string{"redirect_dir=nofollow in force as the default"}, "", false},
		{"the kernel reports another value", MountReadBack{"rw,nosuid,nodev", base + ",index=on,redirect_dir=nofollow", ubuntu},
			No, []string{"mounted with index=off and the kernel reports index=on"}, "", false},
		{"redirect_dir is followed", MountReadBack{"rw,nosuid,nodev", base + ",redirect_dir=follow", ubuntu},
			No, []string{"redirect_dir=follow"}, "", false},
		{"an option is not listed and the default is the wrong one", MountReadBack{"rw,nosuid,nodev", base, ubuntu},
			No, []string{"mounted with redirect_dir=nofollow", "the default is redirect_dir=follow"}, "", false},
		{"metacopy on by default and not listed", MountReadBack{"rw,nosuid,nodev", base + ",redirect_dir=nofollow", map[string]string{"index": "N", "metacopy": "Y", "redirect_dir": "N", "redirect_always_follow": "Y", "xino_auto": "Y"}},
			No, []string{"the default is metacopy=on"}, "", false},
		{"the mount lost nosuid", MountReadBack{"rw,nodev,relatime", base + ",redirect_dir=nofollow", ubuntu},
			No, []string{"nosuid"}, "", false},
		{"the mount lost nodev", MountReadBack{"rw,nosuid,relatime", base + ",redirect_dir=nofollow", ubuntu},
			No, []string{"nodev"}, "", false},
		{"the defaults could not be read", MountReadBack{"rw,nosuid,nodev", base + ",redirect_dir=nofollow", nil},
			Unknown, []string{"no value for index, metacopy and", "/sys/module/overlay/parameters"}, "", true},
		{"one default could not be read", MountReadBack{"rw,nosuid,nodev", base + ",redirect_dir=nofollow", map[string]string{"index": "N", "xino_auto": "Y"}},
			Unknown, []string{"no value for metacopy and"}, "", true},
		// xino is left to the kernel: the options of the layers of a session
		// are read the same way, and a yes here must not be a no there.
		{"xino listed as off", MountReadBack{"rw,nosuid,nodev", base + ",redirect_dir=nofollow,xino=off", ubuntu},
			Yes, []string{"the kernel uses xino=off"}, "", false},
		{"xino unlisted and off by default", MountReadBack{"rw,nosuid,nodev", base + ",redirect_dir=nofollow", map[string]string{"index": "N", "metacopy": "N", "redirect_dir": "N", "redirect_always_follow": "Y", "xino_auto": "N"}},
			Yes, []string{"the kernel uses xino=off"}, "", false},
		{"xino unlisted and its default unreadable", MountReadBack{"rw,nosuid,nodev", base + ",redirect_dir=nofollow", map[string]string{"index": "N", "metacopy": "N", "redirect_dir": "N", "redirect_always_follow": "Y"}},
			Yes, []string{"xino=auto was asked for and the kernel decides"}, "", false},
		{"a default that is not a flag", MountReadBack{"rw,nosuid,nodev", base + ",redirect_dir=nofollow", map[string]string{"index": "maybe", "metacopy": "N", "xino_auto": "Y"}},
			Unknown, []string{"no value for index"}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := JudgeOverlay(tc.rb)
			if c.Outcome != tc.outcome {
				t.Errorf("%s: %s", c.Outcome, c.Detail)
			}
			for _, s := range tc.says {
				if !strings.Contains(c.Detail, s) {
					t.Errorf("the detail %q does not say %q", c.Detail, s)
				}
			}
			if tc.saysNot != "" && strings.Contains(c.Detail, tc.saysNot) {
				t.Errorf("the detail %q says %q", c.Detail, tc.saysNot)
			}
			if tc.outcome == No && c.Fix == "" {
				t.Error("no fix line")
			}
		})
	}

	// Through the probe: the detail of the check is what was read back.
	f := newFake()
	want(t, f.run(t), CheckOverlay, Yes, "redirect_dir=nofollow", "nosuid and nodev")
	f.readBack.SuperOptions = base + ",metacopy=on,redirect_dir=nofollow"
	r := f.run(t)
	want(t, r, CheckOverlay, No, "metacopy=on")
	for _, id := range []policy.ControlID{policy.ControlReadOnlyRoot, policy.ControlWorkspace, policy.ControlSnapshot} {
		if c := r.Control(id, policy.BackendNative); c.Enforced {
			t.Errorf("%s is enforced on an overlay that is not the one asked for", id)
		}
	}
}

func TestMountTrialsThatFail(t *testing.T) {
	f := newFake()
	o := f.options()
	o.host.MountOverlay = func(context.Context, string) (MountReadBack, error) {
		return MountReadBack{}, errors.New("mount overlay: EINVAL (invalid argument)")
	}
	o.host.MountTmpfsUpper = func(_ context.Context, dir string) error {
		if dir != stateDir {
			t.Errorf("the trial was sent to %s", dir)
		}
		return errors.New("mount tmpfs: EINVAL (invalid argument)")
	}
	r := runOptions(t, o)
	c := want(t, r, CheckOverlay, No, "EINVAL", OverlayOptions)
	if c.Fix == "" {
		t.Error("no fix line for a state filesystem that carries no overlay")
	}
	want(t, r, CheckTmpfsUpper, No, "EINVAL", "size-capped tmpfs")
	if c := r.Control(policy.ControlTmpfsUpper, policy.BackendNative); c.Enforced {
		t.Error("storage.tmpfs is enforced after a failed trial")
	}
	// The tmpfs layer is one control; the overlay is the backend.
	ps := r.Problems(policy.BackendNative)
	if len(ps) != 1 || ps[0].ID != string(CheckOverlay) {
		t.Errorf("problems: %+v", ps)
	}

	// A store that is not set up yet, and a trial that ran out of time, are
	// not facts about the host.
	o = f.options()
	o.host.MountOverlay = func(context.Context, string) (MountReadBack, error) {
		return MountReadBack{}, errNotReady
	}
	o.host.MountTmpfsUpper = func(ctx context.Context, _ string) error {
		<-ctx.Done()
		return ctx.Err()
	}
	o.timeout = 50 * time.Millisecond
	r = runOptions(t, o)
	want(t, r, CheckOverlay, Unknown, "not set up yet")
	want(t, r, CheckTmpfsUpper, Unknown, "did not finish in time")
}

// TestScratchWithoutPrivilege runs the real trials as far as an
// unprivileged process gets: the mount is refused, and what matters here is
// what is left afterwards, which must be nothing.
func TestScratchWithoutPrivilege(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root the trial would mount: see the integration tests")
	}
	state := filepath.Join(t.TempDir(), "state")

	// A directory that is not marked as the state store is left alone.
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := realMountOverlay(context.Background(), state); !errors.Is(err, errNotReady) {
		t.Errorf("a directory that is not a store yet: %v, want errNotReady", err)
	}
	if err := realMountTmpfsUpper(context.Background(), filepath.Join(state, "missing")); !errors.Is(err, errNotReady) {
		t.Errorf("a directory that does not exist: %v, want errNotReady", err)
	}
	if entries, _ := os.ReadDir(state); len(entries) != 0 {
		t.Fatalf("the probe wrote into a directory that is not a store: %v", entries)
	}

	if err := layout.Ensure(state, layout.StoreState, nil); err != nil {
		t.Fatal(err)
	}
	_, err := realMountOverlay(context.Background(), state)
	if err == nil || !strings.Contains(err.Error(), "mount overlay: EPERM") {
		t.Errorf("an unprivileged overlay mount: %v, want EPERM", err)
	}
	err = realMountTmpfsUpper(context.Background(), state)
	if err == nil || !strings.Contains(err.Error(), "mount tmpfs: EPERM") {
		t.Errorf("an unprivileged tmpfs mount: %v, want EPERM", err)
	}
	entries, err := os.ReadDir(state)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != layout.FormatFile {
			t.Errorf("the trial left %s in the state directory", e.Name())
		}
	}
	// The store is still one, as the layout package reads it.
	if v, err := layout.ReadFormat(state, layout.StoreState); err != nil || v != layout.CurrentFormat(layout.StoreState) {
		t.Errorf("the state store after the trials: format %d, %v", v, err)
	}

	// A context that is already over stops the trial before it mounts.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := realMountOverlay(ctx, state); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled trial: %v", err)
	}
	if entries, _ := os.ReadDir(state); len(entries) != 1 {
		t.Errorf("a cancelled trial left something: %v", entries)
	}
}

func TestSweepStale(t *testing.T) {
	state := t.TempDir()
	now := time.Now()
	old := now.Add(-2 * staleAfter)
	mk := func(name string, at time.Time, children ...string) string {
		dir := filepath.Join(state, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, c := range children {
			path := filepath.Join(dir, c)
			if strings.HasSuffix(c, "seed") || strings.HasSuffix(c, ".txt") {
				if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.MkdirAll(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chtimes(dir, at, at); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	// What a killed overlay trial and a killed tmpfs trial leave behind.
	killed1 := mk(scratchPrefix+"111", old, "lower1", "lower2", "upper", "work/work", "merged")
	killed2 := mk(scratchPrefix+"222", old, "lower", "lower/seed", "tmp", "merged")
	// A trial that is running now.
	live := mk(scratchPrefix+"333", now, "lower1", "merged")
	// An old directory under the probe's name that holds something the
	// probe never writes: it is not the probe's to remove.
	foreign := mk(scratchPrefix+"444", old, "lower1", "notes.txt")
	// A session directory, old as it may be.
	session := mk("0123456789abcdef0123456789abcdef", old, "upper")
	// A file under the probe's prefix.
	stray := filepath.Join(state, scratchPrefix+"file")
	if err := os.WriteFile(stray, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(stray, old, old); err != nil {
		t.Fatal(err)
	}

	sweepStale(state, now)

	for _, gone := range []string{killed1, killed2} {
		if _, err := os.Lstat(gone); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s is still there: %v", filepath.Base(gone), err)
		}
	}
	for _, kept := range []string{live, filepath.Join(live, "merged"), foreign, filepath.Join(foreign, "notes.txt"), session, filepath.Join(session, "upper"), stray} {
		if _, err := os.Lstat(kept); err != nil {
			t.Errorf("%s was removed: %v", strings.TrimPrefix(kept, state), err)
		}
	}
	// A state directory that does not exist is nothing to sweep.
	sweepStale(filepath.Join(state, "missing"), now)
}

// TestLeftoverIsNotTheFilesystemsFault: a trial that worked and could not
// clean up after itself is reported as what it is, with the fix that
// belongs to it, and what the trial found is not thrown away.
func TestLeftoverIsNotTheFilesystemsFault(t *testing.T) {
	const dir = "/var/lib/sandmeter/state/.hostprobe-1"
	still := &leftoverError{what: dir + "/merged is still mounted (EBUSY)", dir: dir}
	for _, tc := range []struct {
		name    string
		overlay error
		tmpfs   error
		slow    bool
		says    []string
		saysNot []string
	}{
		{"the trial worked, the cleanup did not", still, still, false,
			[]string{"the probe left something behind", "is still mounted (EBUSY)", "what the trial itself found: an overlay"},
			[]string{"does not work"}},
		{"the trial failed and the cleanup too", &leftoverError{trial: errors.New("mount overlay: EINVAL (invalid argument)"), what: dir + "/merged is still mounted (EBUSY)", dir: dir},
			&leftoverError{trial: errors.New("mount tmpfs: EINVAL (invalid argument)"), what: dir + "/tmp is still mounted (EBUSY)", dir: dir}, false,
			[]string{"the probe left something behind", "EINVAL"}, nil},
		{"the deadline passed as well", &leftoverError{trial: context.DeadlineExceeded, what: dir + "/merged is still mounted (EBUSY)", dir: dir},
			&leftoverError{trial: context.DeadlineExceeded, what: dir + "/tmp is still mounted (EBUSY)", dir: dir}, true,
			[]string{"the probe left something behind", "is still mounted"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			o := f.options()
			if tc.slow {
				o.timeout = 50 * time.Millisecond
			}
			o.host.MountOverlay = func(ctx context.Context, _ string) (MountReadBack, error) {
				if tc.slow {
					<-ctx.Done()
				}
				return f.readBack, tc.overlay
			}
			o.host.MountTmpfsUpper = func(ctx context.Context, _ string) error {
				if tc.slow {
					<-ctx.Done()
				}
				return tc.tmpfs
			}
			r := runOptions(t, o)
			for _, id := range []CheckID{CheckOverlay, CheckTmpfsUpper} {
				c := want(t, r, id, No, tc.says...)
				for _, s := range tc.saysNot {
					if strings.Contains(c.Detail, s) {
						t.Errorf("%s: the detail %q says %q", id, c.Detail, s)
					}
				}
				if !strings.Contains(c.Fix, "unmount") || !strings.Contains(c.Fix, dir) {
					t.Errorf("%s: the fix %q does not say to unmount and remove %s", id, c.Fix, dir)
				}
				if strings.Contains(c.Fix, "ext4") {
					t.Errorf("%s: the fix %q blames the filesystem", id, c.Fix)
				}
			}
		})
	}
}

// TestCloseReportsWhatIsLeft: a scratch directory that cannot be removed is
// reported as a leftover, with the directory named, and not as a failure of
// the trial.
func TestCloseReportsWhatIsLeft(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes what a directory mode forbids")
	}
	state := t.TempDir()
	s := &scratch{dir: filepath.Join(state, scratchPrefix+"x")}
	hold := filepath.Join(s.dir, "held")
	if err := os.MkdirAll(filepath.Join(hold, "inner"), 0o700); err != nil {
		t.Fatal(err)
	}
	// A directory that cannot be written to cannot lose its entries.
	if err := os.Chmod(hold, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(hold, 0o700) })

	left := s.close()
	if left == nil {
		t.Fatal("close reported nothing for a directory it could not remove")
	}
	if left.dir != s.dir || !strings.Contains(left.what, "could not be removed") {
		t.Errorf("close reported %+v", left)
	}
	if err := s.undo(nil); !errors.As(err, new(*leftoverError)) {
		t.Errorf("undo returned %v, want the leftover", err)
	}
	trialErr := errors.New("mount overlay: EINVAL (invalid argument)")
	err := s.undo(trialErr)
	if !errors.Is(err, trialErr) {
		t.Errorf("the error of the trial is lost: %v", err)
	}
	var lo *leftoverError
	if !errors.As(err, &lo) || !errors.Is(lo.trial, trialErr) {
		t.Errorf("undo with an error returned %v", err)
	}
}

// TestOverlayDefinitionIsPinned holds the overlay definition of the probe to
// the literal the sessions mount with, and to the one the kernel-fact tests
// assert, so that an edit to one place alone fails here. The package that
// mounts the sessions' overlays has to hold the same literal in its own
// tests, and its reader of the kernel's report to the verdicts of
// JudgeOverlay.
func TestOverlayDefinitionIsPinned(t *testing.T) {
	if OverlayOptions != "index=off,metacopy=off,redirect_dir=nofollow,xino=auto" {
		t.Errorf("OverlayOptions = %q: change it together with the options the sessions' overlays are mounted with, and with the kernel-fact tests", OverlayOptions)
	}
	if OverlayFlags != unix.MS_NOSUID|unix.MS_NODEV {
		t.Errorf("OverlayFlags = %#x, want nosuid and nodev", uintptr(OverlayFlags))
	}

	src, err := os.ReadFile("../kernelfacts/overlay_test.go")
	if err != nil {
		t.Skipf("the kernel-fact tests are not beside this package: %v", err)
	}
	m := regexp.MustCompile(`const overlayOpts = "([^"]*)"`).FindSubmatch(src)
	if m == nil {
		t.Fatal("internal/kernelfacts/overlay_test.go no longer declares overlayOpts: point this test at where the kernel facts keep the overlay options")
	}
	if string(m[1]) != OverlayOptions {
		t.Errorf("the kernel facts were measured with %q and the probe mounts with %q", m[1], OverlayOptions)
	}
}
