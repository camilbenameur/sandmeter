//go:build linux

package native

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// The kernel settings of the sandbox's user namespace are written through a
// descriptor of the procfs the init mounted for itself, never through a path:
// a path is looked up again at every use, and the tree it walks was shaped by
// the image. The descriptor is checked to be the root of a procfs (fstatfs),
// each value is written through it and read back through it, and the value
// that is read is the one the receipt records.

// Names of the settings besides those of package sandbox.
const (
	settingMaxFanotifyGroups = "user.max_fanotify_groups"
	settingMaxFanotifyMarks  = "user.max_fanotify_marks"
)

// errNotProcfs is returned for a descriptor that is not the root of a procfs.
var errNotProcfs = errors.New("not a procfs")

// checkProcfs returns nil when fd is a directory of a procfs. The Linux
// filesystem type is the only thing a mount cannot fake from inside a user
// namespace: another filesystem mounted on /proc would hold files of the
// same names.
func checkProcfs(fd int) error {
	var st unix.Statfs_t
	if err := unix.Fstatfs(fd, &st); err != nil {
		return fmt.Errorf("examine the descriptor: %w", err)
	}
	if st.Type != unix.PROC_SUPER_MAGIC {
		return fmt.Errorf("%w: filesystem type %#x", errNotProcfs, st.Type)
	}
	return nil
}

// settingFile returns the file of a setting below the root of a procfs:
// "user.max_user_namespaces" is "sys/user/max_user_namespaces".
func settingFile(name string) string {
	return "sys/" + strings.ReplaceAll(name, ".", "/")
}

// settingWant is one setting to write.
type settingWant struct {
	Name  string
	Value string
	// Optional says that a kernel without the file has nothing to lower: the
	// resource does not exist there, so no sandbox can use it up.
	Optional bool
}

// settingsFor returns the settings of a sandbox, sorted by name, which is the
// order of Enforcement.Settings.
func settingsFor(cfg *bootConfig) []settingWant {
	return []settingWant{
		{Name: settingMaxFanotifyGroups, Value: "0", Optional: true},
		{Name: settingMaxFanotifyMarks, Value: "0", Optional: true},
		{Name: sandbox.SettingMaxInotifyInstances, Value: strconv.FormatInt(cfg.MaxInotifyInstances, 10)},
		{Name: sandbox.SettingMaxInotifyWatches, Value: strconv.FormatInt(cfg.MaxInotifyWatches, 10)},
		{Name: sandbox.SettingMaxUserNamespaces, Value: "0"},
	}
}

// minInotifyShare is the smallest value of an inotify limit that a sandbox is
// given: a command that watches a directory tree needs a handful of
// instances and a few watches, and less than this is not a sandbox that works.
const minInotifyShare = 8

// errInotifyHostLimit is returned when the host's inotify limit is too low
// for the budget to be shared.
var errInotifyHostLimit = errors.New("the host's inotify limit is too low to be shared by the sandboxes of the budget")

// inotifyShare returns the value a sandbox gets of one of the host's inotify
// limits: an equal share of what the host allows to half of its sandboxes.
// budget is the number of sandboxes the host is meant to hold at once. name is
// the sysctl, for the message.
//
// Invariant: all the sandboxes of the budget together stay under half of the
// host's limit, which keeps them from using up what the host's own processes
// need to create. A host whose limit is too low for that, below
// minInotifyShare for each of the budget's sandboxes, is refused with the
// value to set, and never given the smallest share silently: eight each for
// sixteen sandboxes is 128, the whole of a stock host's
// fs.inotify.max_user_instances.
func inotifyShare(name string, host int64, budget int) (int64, error) {
	if budget < 1 {
		budget = 1
	}
	share := host / (2 * int64(budget))
	if share < minInotifyShare {
		return 0, fmt.Errorf("%w: %s is %d, and %d sandboxes with at least %d each would use more than half of it; raise it to at least %d (sysctl -w %s=%d, and in /etc/sysctl.d to keep it) or lower the sandbox budget",
			errInotifyHostLimit, name, host, budget, minInotifyShare, 2*int64(budget)*minInotifyShare, name, 2*int64(budget)*minInotifyShare)
	}
	return share, nil
}

// writeSettings writes each setting through the procfs descriptor and returns
// the values read back, in the order given. It stops at the first setting
// that cannot be written or read back.
func writeSettings(proc int, want []settingWant) ([]sandbox.Setting, error) {
	if err := checkProcfs(proc); err != nil {
		return nil, fmt.Errorf("the procfs of the sandbox: %w", err)
	}
	var out []sandbox.Setting
	for _, w := range want {
		file := settingFile(w.Name)
		wfd, err := unix.Openat(proc, file, unix.O_WRONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			if w.Optional && errors.Is(err, unix.ENOENT) {
				continue
			}
			return nil, fmt.Errorf("open %s for writing: %w", w.Name, err)
		}
		_, err = unix.Write(wfd, []byte(w.Value))
		unix.Close(wfd)
		if err != nil {
			return nil, fmt.Errorf("write %s: %w", w.Name, err)
		}
		rfd, err := unix.Openat(proc, file, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, fmt.Errorf("open %s to read it back: %w", w.Name, err)
		}
		buf := make([]byte, 64)
		n, err := unix.Read(rfd, buf)
		unix.Close(rfd)
		if err != nil {
			return nil, fmt.Errorf("read %s back: %w", w.Name, err)
		}
		got := strings.TrimSpace(string(buf[:n]))
		if got != w.Value {
			return nil, fmt.Errorf("%s reads %q after %q was written to it", w.Name, got, w.Value)
		}
		out = append(out, sandbox.Setting{Name: w.Name, Value: got})
	}
	return out, nil
}
