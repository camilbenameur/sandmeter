//go:build linux

package native

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// TestMaskListsAreTheReviewedOnes is a golden test: the three lists of what
// the init hides are written out a second time, so that changing one takes
// two edits and shows in a review.
func TestMaskListsAreTheReviewedOnes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		got, want []string
	}{
		{"covered by /dev/null", maskedWithNull, []string{
			"/proc/kcore", "/proc/keys", "/proc/timer_list", "/proc/timer_stats", "/proc/sched_debug",
			"/proc/latency_stats", "/proc/interrupts", "/proc/kallsyms", "/proc/sysrq-trigger",
		}},
		{"covered by an empty tmpfs", maskedWithTmpfs, []string{
			"/proc/acpi", "/proc/asound", "/proc/scsi", "/sys/firmware", "/sys/devices/virtual/powercap",
		}},
		{"read-only", readOnlyPaths, []string{"/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys"}},
	} {
		if !reflect.DeepEqual(tc.got, tc.want) {
			t.Errorf("%s:\n got %v\nwant %v", tc.name, tc.got, tc.want)
		}
		for _, p := range tc.got {
			if !strings.HasPrefix(p, "/proc/") && !strings.HasPrefix(p, "/sys/") || filepath.Clean(p) != p {
				t.Errorf("%s: %q is not a clean path of /proc or /sys", tc.name, p)
			}
		}
	}
}

func TestDevicesAreTheSixOfTheContainerRuntimes(t *testing.T) {
	want := map[string][2]uint32{"null": {1, 3}, "zero": {1, 5}, "full": {1, 7}, "random": {1, 8}, "urandom": {1, 9}, "tty": {5, 0}}
	if len(devices) != len(want) {
		t.Fatalf("%d devices, want %d", len(devices), len(want))
	}
	for _, d := range devices {
		if w, ok := want[d.name]; !ok || w != [2]uint32{d.major, d.minor} {
			t.Errorf("%s is %d:%d", d.name, d.major, d.minor)
		}
	}
}

func TestCheckDevice(t *testing.T) {
	null := device{"null", 1, 3}
	chr := func(major, minor uint32) *unix.Stat_t {
		return &unix.Stat_t{Mode: unix.S_IFCHR | 0o666, Rdev: unix.Mkdev(major, minor)}
	}
	if err := checkDevice(chr(1, 3), null); err != nil {
		t.Error(err)
	}
	if err := checkDevice(chr(1, 5), null); err == nil || !strings.Contains(err.Error(), "1:5") {
		t.Errorf("zero for null: %v", err)
	}
	if err := checkDevice(&unix.Stat_t{Mode: unix.S_IFREG | 0o666}, null); err == nil {
		t.Error("a regular file passed for /dev/null")
	}
	if err := checkDevice(&unix.Stat_t{Mode: unix.S_IFBLK | 0o666, Rdev: unix.Mkdev(1, 3)}, null); err == nil {
		t.Error("a block device with the numbers of /dev/null passed")
	}
}

func TestNofileLimit(t *testing.T) {
	var nofile processLimit
	for _, l := range limitTable() {
		if l.Resource == unix.RLIMIT_NOFILE {
			nofile = l
		}
	}
	for _, tc := range []struct{ hard, want uint64 }{
		{1 << 20, 4096}, {4096, 4096}, {4097, 4096}, {1024, 1024}, {64, 64}, {0, 0}, {unlimited, 4096},
	} {
		soft, hard := limitFor(nofile, tc.hard)
		if soft != tc.want || hard != tc.want {
			t.Errorf("inherited hard limit %d: %d and %d, want %d for both", tc.hard, soft, hard, tc.want)
		}
	}
}

// statOf is a statFunc over a map of modes.
func statOf(files map[string]fs.FileMode) statFunc {
	return func(path string) (fs.FileInfo, error) {
		mode, ok := files[path]
		if !ok {
			return nil, &fs.PathError{Op: "stat", Path: path, Err: syscall.ENOENT}
		}
		return fakeInfo{name: filepath.Base(path), mode: mode}, nil
	}
}

type fakeInfo struct {
	name string
	mode fs.FileMode
}

func (f fakeInfo) Name() string       { return f.name }
func (f fakeInfo) Size() int64        { return 0 }
func (f fakeInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeInfo) Sys() any           { return nil }

func TestFindProgram(t *testing.T) {
	files := map[string]fs.FileMode{
		"/usr/local/bin/tool": 0o755,
		"/usr/bin/tool":       0o755,
		"/bin/sh":             0o755,
		"/usr/bin/plain":      0o644,
		"/bin/plain":          0o755,
		"/usr/bin/adir":       fs.ModeDir | 0o755,
		"/work/script":        0o755,
		"/work/data":          0o644,
		"/opt/x/y":            0o755,
	}
	stat := statOf(files)
	for _, tc := range []struct {
		name, cmd, path string
		want            string
		errno           syscall.Errno
	}{
		{"first on the path wins", "tool", defaultPath, "/usr/local/bin/tool", 0},
		{"later directory", "sh", defaultPath, "/bin/sh", 0},
		{"not found", "nope", defaultPath, "", syscall.ENOENT},
		{"not executable is not found further along either", "plain", "/usr/bin", "", syscall.EACCES},
		{"a non-executable does not hide an executable", "plain", "/usr/bin:/bin", "/bin/plain", 0},
		{"a directory is not a program", "adir", defaultPath, "", syscall.EACCES},
		{"absolute", "/opt/x/y", defaultPath, "/opt/x/y", 0},
		{"absolute but missing", "/opt/x/z", defaultPath, "", syscall.ENOENT},
		{"relative with a slash", "./script", "/usr/bin", "./script", 0},
		{"empty path entry is the working directory", "script", "/nope::/usr/bin", "./script", 0},
		{"empty path finds nothing", "sh", "", "", syscall.ENOENT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := stat
			if strings.HasPrefix(tc.cmd, "./") || tc.name == "empty path entry is the working directory" {
				// Relative names are looked up in the working directory: stand
				// in for it by mapping "./x" to "/work/x".
				s = func(p string) (fs.FileInfo, error) { return stat(strings.Replace(p, "./", "/work/", 1)) }
			}
			got, err := findProgram(tc.cmd, tc.path, s)
			if tc.errno != 0 {
				if err != tc.errno {
					t.Fatalf("error %v, want %v", err, tc.errno)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Errorf("%q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestPathOf(t *testing.T) {
	if got := pathOf(nil); got != defaultPath {
		t.Errorf("default: %q", got)
	}
	if got := pathOf([]string{"A=b", "PATH=/x:/y", "PATH=/z"}); got != "/z" {
		t.Errorf("last wins: %q", got)
	}
	if got := pathOf([]string{"PATH=" + defaultPath, "MYPATH=/x"}); got != defaultPath {
		t.Errorf("a name that ends in PATH: %q", got)
	}
}

func TestCheckProcfsRefusesAnythingElse(t *testing.T) {
	// A directory of the temporary file system holds files of the same names
	// as a procfs could, and is not one.
	dir := t.TempDir()
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := checkProcfs(fd); !errors.Is(err, errNotProcfs) {
		t.Errorf("a plain directory: %v", err)
	}
	if _, err := writeSettings(fd, settingsFor(&bootConfig{MaxInotifyInstances: 8, MaxInotifyWatches: 8})); !errors.Is(err, errNotProcfs) {
		t.Errorf("settings written through a plain directory: %v", err)
	}
	// Nothing was written there.
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("%d entries appeared in the directory", len(entries))
	}

	proc, err := unix.Open("/proc", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skip("no /proc")
	}
	defer unix.Close(proc)
	if err := checkProcfs(proc); err != nil {
		t.Errorf("/proc: %v", err)
	}
}

func TestSettings(t *testing.T) {
	if got := settingFile("user.max_user_namespaces"); got != "sys/user/max_user_namespaces" {
		t.Errorf("file of a setting: %q", got)
	}
	want := settingsFor(&bootConfig{MaxInotifyInstances: 128, MaxInotifyWatches: 9000})
	var names []string
	byName := map[string]string{}
	for _, w := range want {
		names = append(names, w.Name)
		byName[w.Name] = w.Value
	}
	if !sortedStrings(names) {
		t.Errorf("the settings are not sorted by name: %v", names)
	}
	for name, value := range map[string]string{
		sandbox.SettingMaxUserNamespaces:   "0",
		sandbox.SettingMaxInotifyInstances: "128",
		sandbox.SettingMaxInotifyWatches:   "9000",
		settingMaxFanotifyGroups:           "0",
		settingMaxFanotifyMarks:            "0",
	} {
		if byName[name] != value {
			t.Errorf("%s: %q, want %q", name, byName[name], value)
		}
	}
}

func sortedStrings(s []string) bool {
	for i := 1; i < len(s); i++ {
		if s[i-1] >= s[i] {
			return false
		}
	}
	return true
}

func TestInotifyShare(t *testing.T) {
	for _, tc := range []struct {
		host   int64
		budget int
		want   int64
	}{
		{256, 16, 8}, {8192, 16, 256}, {1 << 20, 16, 32768}, {100, 1, 50}, {1000, 0, 500}, {1000, -3, 500}, {16, 1, 8},
	} {
		got, err := inotifyShare("fs.inotify.max_user_instances", tc.host, tc.budget)
		if err != nil || got != tc.want {
			t.Errorf("host %d budget %d: %d, %v, want %d", tc.host, tc.budget, got, err, tc.want)
		}
	}
}

// A host whose limit cannot be shared is refused with the value to set: the
// sandboxes of the budget would otherwise use all of it, and the host's own
// root processes would get EMFILE. The stock limit of Debian and Ubuntu is
// 128.
func TestInotifyShareRefusesAHostThatIsTooLow(t *testing.T) {
	for _, tc := range []struct {
		host   int64
		budget int
		raise  string
	}{
		{128, 16, "256"}, {255, 16, "256"}, {0, 16, "256"}, {15, 1, "16"},
	} {
		got, err := inotifyShare("fs.inotify.max_user_instances", tc.host, tc.budget)
		if err == nil || !errors.Is(err, errInotifyHostLimit) {
			t.Errorf("host %d budget %d: %d, %v, want a refusal", tc.host, tc.budget, got, err)
			continue
		}
		for _, want := range []string{"fs.inotify.max_user_instances", tc.raise} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("host %d budget %d: the error %q does not say %q", tc.host, tc.budget, err, want)
			}
		}
	}
	// The guarantee itself: the shares of the whole budget stay under half.
	for _, host := range []int64{256, 1000, 1280, 8192} {
		for _, budget := range []int{1, 4, 16} {
			share, err := inotifyShare("x", host, budget)
			if err != nil {
				continue
			}
			if share*int64(budget)*2 > host {
				t.Errorf("host %d budget %d: %d each is more than half of the host in all", host, budget, share)
			}
		}
	}
}

func TestCheckSettings(t *testing.T) {
	want := settingsFor(&bootConfig{MaxInotifyInstances: 128, MaxInotifyWatches: 9000})
	all := []sandbox.Setting{
		{Name: settingMaxFanotifyGroups, Value: "0"}, {Name: settingMaxFanotifyMarks, Value: "0"},
		{Name: sandbox.SettingMaxInotifyInstances, Value: "128"}, {Name: sandbox.SettingMaxInotifyWatches, Value: "9000"},
		{Name: sandbox.SettingMaxUserNamespaces, Value: "0"},
	}
	if err := checkSettings(all, want); err != nil {
		t.Error(err)
	}
	if err := checkSettings(all[2:], want); err != nil {
		t.Errorf("a kernel without fanotify limits: %v", err)
	}
	for _, tc := range []struct {
		name    string
		got     []sandbox.Setting
		mention string
	}{
		{"user namespaces left open", append(append([]sandbox.Setting{}, all[:4]...), sandbox.Setting{Name: sandbox.SettingMaxUserNamespaces, Value: "15"}), "max_user_namespaces"},
		{"user namespaces not reported", all[:4], "did not report user.max_user_namespaces"},
		{"inotify not lowered", append([]sandbox.Setting{{Name: sandbox.SettingMaxInotifyWatches, Value: "65536"}}, all[:3]...), "max_inotify_watches"},
		{"twice", append(append([]sandbox.Setting{}, all...), all[4]), "twice"},
		{"unasked", append(append([]sandbox.Setting{}, all...), sandbox.Setting{Name: "kernel.x", Value: "1"}), "not asked for"},
	} {
		if err := checkSettings(tc.got, want); err == nil || !strings.Contains(err.Error(), tc.mention) {
			t.Errorf("%s: error %v, want one that holds %q", tc.name, err, tc.mention)
		}
	}
}

func TestFloorGuard(t *testing.T) {
	free := func(bavail, bsize, files, ffree uint64) func(string, *unix.Statfs_t) error {
		return func(_ string, st *unix.Statfs_t) error {
			st.Bavail, st.Bsize, st.Frsize, st.Files, st.Ffree = bavail, int64(bsize), int64(bsize), files, ffree
			return nil
		}
	}
	g := newFloorGuard("/d", 1<<20, 100)
	for _, tc := range []struct {
		name    string
		statfs  func(string, *unix.Statfs_t) error
		mention string
	}{
		{"above", free(1024, 4096, 1000, 500), ""},
		{"exactly at the floor", free(256, 4096, 1000, 100), ""},
		{"bytes under", free(255, 4096, 1000, 500), "floor is 1048576 bytes"},
		{"inodes under", free(1024, 4096, 1000, 99), "inodes free"},
		{"no inode total means no inode floor", free(1024, 4096, 0, 0), ""},
		{"unreadable", func(string, *unix.Statfs_t) error { return unix.EIO }, "free-space floor"},
	} {
		g.statfs = tc.statfs
		err := g.check()
		if tc.mention == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.mention) {
			t.Errorf("%s: error %v, want one that holds %q", tc.name, err, tc.mention)
		}
	}
	if err := newFloorGuard("/d", 0, 1).check(); err == nil {
		t.Error("a floor of zero bytes was accepted")
	}
}
