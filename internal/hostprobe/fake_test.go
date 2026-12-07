package hostprobe

import (
	"context"
	"encoding/json"
	"io/fs"
	"maps"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/testhost"
	"github.com/camilbenameur/sandmeter/policy"
)

// trialArg turns the test binary into the child of the user-namespace
// trial: see TestMain and reexec.
const trialArg = "__hostprobe_trial_child"

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == trialArg {
		os.Exit(UsernsTrialMain(os.Stdout))
	}
	os.Exit(testhost.Main(m))
}

// fake is a host that passes every check, for a test to break in one place.
// The functions of the machine it builds read the maps at the time of the
// call, so a test changes a map and runs.
type fake struct {
	files    fstest.MapFS
	stats    map[string]FileStat
	links    map[string]string
	resolved map[string]string // what a path resolves to, where a link is in it
	statfs   map[string]FSStat
	uname    string
	euid     int
	exe      string
	runscOut string
	readBack MountReadBack
	trial    TrialResult

	overlayCalls, tmpfsCalls, trialCalls, commandCalls atomic.Int32
}

var (
	rootDir  = FileStat{Mode: fs.ModeDir | 0o755}
	rootFile = FileStat{Mode: 0o755}
	closed   = FileStat{Mode: fs.ModeDir | 0o700}
)

func file(content string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(content)} }

const goodRunsc = "/usr/local/bin/runsc"

func newFake() *fake {
	f := &fake{
		uname:    "6.8.0-1070-azure",
		exe:      "/usr/bin/sandmeterd",
		runscOut: "runsc version release-20261019.0\nspec: 1.1.0-rc.1\n",
		readBack: MountReadBack{
			MountOptions: "rw,nosuid,nodev,relatime",
			SuperOptions: "rw,lowerdir=/s/l1:/s/l2,upperdir=/s/u,workdir=/s/w,redirect_dir=nofollow,uuid=on,nouserxattr",
			Defaults:     map[string]string{"index": "N", "metacopy": "N", "redirect_dir": "N", "redirect_always_follow": "Y", "xino_auto": "Y"},
		},
		trial: TrialResult{Before: "2147483647", Write: "ok", After: "0", Create: "ENOSPC", Raise: "EACCES", AfterRaise: "0", CreateBare: "ENOSPC"},
	}
	f.files = fstest.MapFS{
		"proc/self/uid_map": file("         0          0 4294967295\n"),
		"proc/self/status":  file("Name:\tsandmeterd\nCapPrm:\t000001ffffffffff\nCapEff:\t000001ffffffffff\n"),
		"proc/self/cgroup":  file("0::/system.slice/sandmeterd.service\n"),
		"proc/self/mountinfo": file("25 1 8:1 / / rw,relatime master:1 - ext4 /dev/sda1 rw\n" +
			"30 25 0:26 / /sys/fs/cgroup rw,nosuid master:5 - cgroup2 cgroup2 rw\n"),
		"proc/swaps":                                    file("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/swapfile file 8388604 0 -2\n"),
		"proc/sys/kernel/core_pattern":                  file("core\n"),
		"proc/sys/kernel/unprivileged_userns_clone":     file("1\n"),
		"sys/kernel/security/lsm":                       file("lockdown,capability,landlock,yama,apparmor"),
		"sys/module/apparmor/parameters/enabled":        file("Y\n"),
		"sys/fs/cgroup/cgroup.controllers":              file("cpuset cpu io memory hugetlb pids rdma misc\n"),
		"sys/fs/cgroup/system.slice/cgroup.controllers": file("cpuset cpu io memory pids\n"),
		"sys/fs/cgroup/system.slice/cgroup.type":        file("domain\n"),
		"sys/fs/cgroup/system.slice/cgroup.kill":        file(""),
		"etc/subuid":                                    file("alice:100000:65536\n"),
		"etc/subgid":                                    file("alice:100000:65536\n"),
		"etc/passwd":                                    file("root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice,,,:/home/alice:/bin/bash\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n"),
		"etc/group":                                     file("root:x:0:\nalice:x:1000:\nsandmeter:x:997:alice\n"),
	}
	f.group("system.slice/sandmeterd.service", "cpu memory pids")
	for _, kind := range sandboxNamespaces {
		f.files["proc/sys/user/max_"+kind+"_namespaces"] = file("63852\n")
	}
	f.stats = map[string]FileStat{
		"/":                        rootDir,
		"/usr":                     rootDir,
		"/usr/bin":                 rootDir,
		"/usr/bin/sandmeterd":      rootFile,
		"/usr/local":               rootDir,
		"/usr/local/bin":           rootDir,
		goodRunsc:                  rootFile,
		"/var":                     rootDir,
		"/var/lib":                 rootDir,
		"/var/lib/sandmeter":       closed,
		"/var/lib/sandmeter/state": closed,
	}
	f.links = map[string]string{
		"/proc/self/ns/mnt": "mnt:[4026532999]",
		"/proc/1/ns/mnt":    "mnt:[4026531841]",
	}
	f.statfs = map[string]FSStat{
		"/var/lib/sandmeter/state": {Type: unix.EXT4_SUPER_MAGIC, FreeBytes: 20 << 30, Inodes: 1 << 20, FreeInodes: 500000},
		"/sys/fs/cgroup":           {Type: unix.CGROUP2_SUPER_MAGIC},
	}
	return f
}

// group adds a cgroup with the files of the controllers given.
func (f *fake) group(rel, controllers string) {
	dir := "sys/fs/cgroup/" + rel + "/"
	f.files[dir+"cgroup.controllers"] = file(controllers + "\n")
	f.files[dir+"cgroup.type"] = file("domain\n")
	f.files[dir+"cgroup.kill"] = file("")
	f.files[dir+"memory.swap.max"] = file("max\n")
	f.files[dir+"memory.peak"] = file("0\n")
	f.files[dir+"pids.peak"] = file("0\n")
}

func notExist(op, path string) error {
	return &fs.PathError{Op: op, Path: path, Err: fs.ErrNotExist}
}

// machine builds the machine of the fake.
func (f *fake) machine() machine {
	return machine{
		FS:         f.files,
		Uname:      func() (string, error) { return f.uname, nil },
		Geteuid:    func() int { return f.euid },
		Executable: func() (string, error) { return f.exe, nil },
		Lstat: func(path string) (FileStat, error) {
			if st, ok := f.stats[path]; ok {
				return st, nil
			}
			return FileStat{}, notExist("lstat", path)
		},
		Readlink: func(path string) (string, error) {
			if target, ok := f.links[path]; ok {
				return target, nil
			}
			return "", notExist("readlink", path)
		},
		EvalSymlinks: func(path string) (string, error) {
			if target, ok := f.resolved[path]; ok {
				return target, nil
			}
			return path, nil
		},
		Statfs: func(path string) (FSStat, error) {
			if st, ok := f.statfs[path]; ok {
				return st, nil
			}
			return FSStat{}, notExist("statfs", path)
		},
		Command: func(context.Context, string, ...string) ([]byte, error) {
			f.commandCalls.Add(1)
			return []byte(f.runscOut), nil
		},
		SeccompAction: func(uint32) error { return nil },
		SeccompFlag:   func(uintptr) error { return nil },
		MountOverlay: func(context.Context, string) (MountReadBack, error) {
			f.overlayCalls.Add(1)
			return f.readBack, nil
		},
		MountTmpfsUpper: func(context.Context, string) error {
			f.tmpfsCalls.Add(1)
			return nil
		},
	}
}

// usernsTrial is the trial runner of the fake: it answers with f.trial and
// counts its calls.
func (f *fake) usernsTrial(context.Context, *syscall.SysProcAttr) ([]byte, error) {
	f.trialCalls.Add(1)
	b, err := json.Marshal(f.trial)
	return append(b, '\n'), err
}

// options returns the options of an installation with both backends on.
func (f *fake) options() Options {
	return Options{
		Backends:      []string{policy.BackendNative, policy.BackendGVisor},
		RunscPath:     goodRunsc,
		RunscMinimum:  "release-20261019.0",
		MinFreeBytes:  1 << 30,
		MinFreeInodes: 10000,
		UsernsTrial:   f.usernsTrial,
		host:          f.machine(),
		// Long enough that a loaded machine never cuts a check that does
		// not block; the tests about the deadline set their own.
		timeout: 5 * time.Second,
	}
}

// run probes the fake.
func (f *fake) run(t *testing.T) Report {
	t.Helper()
	return runOptions(t, f.options())
}

func runOptions(t *testing.T, o Options) Report {
	t.Helper()
	r := Run(context.Background(), o)
	if err := r.Validate(); err != nil {
		t.Fatalf("the report is not well formed: %v", err)
	}
	return r
}

// without removes files of the fake.
func (f *fake) without(names ...string) *fake {
	f.files = maps.Clone(f.files)
	for _, name := range names {
		delete(f.files, name)
	}
	return f
}

// want fails the test unless a check has the outcome given and its detail
// holds every fragment.
func want(t *testing.T, r Report, id CheckID, outcome Outcome, fragments ...string) Check {
	t.Helper()
	c := r.Lookup(id)
	if c.Outcome != outcome {
		t.Errorf("%s is %s (%s), want %s", id, c.Outcome, c.Detail, outcome)
	}
	for _, fragment := range fragments {
		if !strings.Contains(c.Detail, fragment) {
			t.Errorf("%s: the detail %q does not say %q", id, c.Detail, fragment)
		}
	}
	return c
}
