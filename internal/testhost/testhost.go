// Package testhost is for the tests that need a real host: root, cgroups,
// mounts, a runtime. It answers three questions that such tests otherwise
// answer badly.
//
// Did the test run at all? A test that needs root skips on a developer's
// machine, and that is right. The same skip on the CI runner that exists to
// run it turns a broken job green. Require skips when a prerequisite is
// missing, and fails instead when the environment variable SANDMETER_REQUIRE
// lists that prerequisite: the job says what its runner must have, and a
// runner that lacks it is a failure.
//
// Did any test run? A test binary whose filter matches nothing, or whose
// every test skipped, exits with success. Main, called from TestMain, fails
// the binary when SANDMETER_REQUIRE lists root and no test got past Require.
//
// Did the test leave the host as it found it? A sandbox that leaks a mount,
// a cgroup or a process passes every assertion about its own result.
// AssertClean compares the host before and after a test: mounts, cgroups,
// network links and namespaces, loop devices, processes, state directories,
// what lies under /run, listening sockets and the sandboxes of the runtime.
// Main does the same around a whole test binary that runs as root, and the
// command in cmd/hoststate around the steps of a shell script: one
// definition of "clean" for all three.
//
// The package reads the host and changes nothing on it, with one exception:
// a comparison keeps an empty lock file in the temporary directory, so that
// two test binaries never compare the host at the same time. Where the
// gVisor runtime is installed a snapshot runs "runsc list", which only
// reads.
package testhost

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// EnvRequire names the environment variable that lists, separated by
// commas, the prerequisites that must be present: a test that needs one of
// them fails instead of skipping when it is missing. The word "all" stands
// for every prerequisite this package knows except Package, which only the
// jobs that install the package ask for.
const EnvRequire = "SANDMETER_REQUIRE"

// EnvThrowaway names the environment variable that marks a machine as one
// that is thrown away after the run: it holds the machine's own host name.
// A name, not a flag, so that a value copied from a job definition into a
// shell on another machine marks nothing.
const EnvThrowaway = "SANDMETER_THROWAWAY_HOST"

// EnvBin names the environment variable that holds the directory of the
// built commands (see Commands).
const EnvBin = "SANDMETER_BIN"

// The prerequisites.
const (
	// Root: the test process is root.
	Root = "root"
	// Cgroup2: the unified cgroup hierarchy is mounted at /sys/fs/cgroup.
	Cgroup2 = "cgroup2"
	// Overlay: the kernel has the overlay filesystem.
	Overlay = "overlay"
	// Runsc: the gVisor runtime is installed.
	Runsc = "runsc"
	// IP: the ip tool of iproute2 is installed.
	IP = "ip"
	// Systemd: systemd is the service manager of this host.
	Systemd = "systemd"
	// Internet: a container registry answers. It is probed, and only where
	// SANDMETER_REQUIRE lists it: a test never dials out from a machine that
	// did not ask for it, and where the job did ask, a runner without
	// outbound network is a failure that says so instead of a dial error in
	// the middle of a test.
	Internet = "internet"
	// Corpus: every tool of CorpusTools is installed.
	Corpus = "corpus"
	// Throwaway: the test may change a setting of the whole host, because
	// SANDMETER_THROWAWAY_HOST holds this machine's host name. It is the one
	// rule for code that does so; nothing else unlocks it.
	Throwaway = "throwaway"
	// Binaries: SANDMETER_BIN names a directory that holds every command of
	// Commands, built.
	Binaries = "binaries"
	// Package: the release package is installed: /usr/bin/sandmeterd and the
	// socket unit of systemd.
	Package = "package"
	// Probes: the checks of the host that a package runs from its own tests
	// (the syscall-filter trials, for one) must not skip. It is a demand and
	// not a property of the host: Require finds it present everywhere, and
	// the word in SANDMETER_REQUIRE (or "all") is read by the package's own
	// tests through Required, to turn a check that cannot run into a failure.
	Probes = "probes"
)

// Prerequisites is the closed list of prerequisites.
var Prerequisites = []string{Root, Cgroup2, Overlay, Runsc, IP, Systemd, Internet, Corpus, Throwaway, Binaries, Package, Probes}

// CorpusTools lists the programs that the tests of the syscall filter run
// under it: what a coding agent runs most. The prerequisite Corpus holds
// when each of them is found in PATH.
var CorpusTools = []string{"sh", "python3", "git", "go", "gcc", "node", "curl", "tar", "ssh", "gpg", "getent", "gzip"}

// Commands lists the commands of the module, by the names their built files
// have in the directory of SANDMETER_BIN.
var Commands = []string{"sandmeter", "sandmeterd", "sandmeter-probe", "sandmeter-lab"}

// Binary returns the path of a built command in the directory that
// SANDMETER_BIN names. A test calls it after Require(t, Binaries).
func Binary(name string) string {
	return filepath.Join(os.Getenv(EnvBin), name)
}

// socketUnits are the places where a package or an administrator installs
// the socket unit.
var socketUnits = []string{
	"/usr/lib/systemd/system/sandmeter.socket",
	"/lib/systemd/system/sandmeter.socket",
	"/etc/systemd/system/sandmeter.socket",
}

// TB is the part of testing.TB this package uses.
type TB interface {
	Helper()
	Skipf(format string, args ...any)
	Fatalf(format string, args ...any)
	Errorf(format string, args ...any)
	Cleanup(func())
}

// host is what Require asks the machine. The tests of this package replace
// it.
type host struct {
	getenv   func(string) string
	geteuid  func() int
	readFile func(string) ([]byte, error)
	exists   func(string) bool
	lookPath func(string) (string, error)
	// isExec reports whether a path is a regular file that can be executed.
	isExec   func(string) bool
	hostname func() (string, error)
	// registry returns nil when a container registry answers over HTTPS.
	registry func() error
}

var realHost = host{
	getenv:   os.Getenv,
	geteuid:  os.Geteuid,
	readFile: os.ReadFile,
	exists:   func(path string) bool { _, err := os.Stat(path); return err == nil },
	lookPath: exec.LookPath,
	isExec: func(path string) bool {
		fi, err := os.Stat(path)
		return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
	},
	hostname: os.Hostname,
	registry: reachRegistry,
}

// registryURL is the address that the prerequisite Internet asks: the
// version endpoint of the registry that holds the default image. Any answer
// shows the registry is reachable, even the refusal that an anonymous
// request to it gets.
var registryURL = "https://registry-1.docker.io/v2/"

// registryTimeout bounds the probe: a runner whose network drops packets
// must fail quickly and clearly.
const registryTimeout = 10 * time.Second

// registryAnswers remembers what each address answered, so that a runner
// without network waits for the probe once and not once per test.
var registryAnswers struct {
	sync.Mutex
	byURL map[string]error
}

// reachRegistry asks registryURL, once per process.
func reachRegistry() error {
	registryAnswers.Lock()
	defer registryAnswers.Unlock()
	if err, ok := registryAnswers.byURL[registryURL]; ok {
		return err
	}
	err := askRegistry(registryURL)
	if registryAnswers.byURL == nil {
		registryAnswers.byURL = map[string]error{}
	}
	registryAnswers.byURL[registryURL] = err
	return err
}

func askRegistry(url string) error {
	client := &http.Client{
		Timeout: registryTimeout,
		// An answer is enough; nothing is followed.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// passed counts the calls of Require that found every prerequisite.
var passed atomic.Int64

// Require declares what a test needs from the host. When everything is
// there it returns. When a prerequisite is missing it skips the test, unless
// SANDMETER_REQUIRE lists that prerequisite (or says "all"): then the test
// fails, with a message that names what the runner lacks.
//
// A name that is not in Prerequisites fails the test, in a call and in the
// variable alike: a typing error must not turn into a skip.
//
// A test that calls Require should not also skip for a reason of its own:
// where the job requires everything, it counts a skipped test as a failure.
func Require(t TB, prerequisites ...string) {
	t.Helper()
	require(t, realHost, prerequisites)
}

func require(t TB, h host, prerequisites []string) {
	t.Helper()
	required, err := parseRequired(h.getenv(EnvRequire))
	if err != nil {
		t.Fatalf("%v", err)
		return
	}
	for _, p := range prerequisites {
		if !known(p) {
			t.Fatalf("testhost.Require: %q is not a prerequisite (have %s)", p, strings.Join(Prerequisites, ", "))
			return
		}
	}
	for _, p := range prerequisites {
		ok, why := h.has(p, required)
		switch {
		case ok:
			continue
		case required[p]:
			t.Fatalf("this host lacks the prerequisite %q (%s), which %s requires: the test must run here, so this is a failure and not a skip", p, why, EnvRequire)
			return
		default:
			t.Skipf("needs %s: %s (set %s=%s to make this a failure)", p, why, EnvRequire, p)
			return
		}
	}
	passed.Add(1)
}

// Required reports whether SANDMETER_REQUIRE lists the named prerequisite,
// or says "all" (which stands for every prerequisite but Package). It is for
// the tests that need to know the job's demand beyond what Require checks,
// such as a package that may skip one of its own checks only where nothing
// asks for it. A variable that cannot be read (an unknown name in it) and a
// name that is not a prerequisite are both false here; Require, which every
// such test also calls, fails on the first of these.
func Required(name string) bool {
	required, err := parseRequired(os.Getenv(EnvRequire))
	return err == nil && required[name]
}

// parseRequired reads the value of SANDMETER_REQUIRE.
func parseRequired(v string) (map[string]bool, error) {
	required := map[string]bool{}
	for _, name := range strings.Split(v, ",") {
		name = strings.TrimSpace(name)
		switch {
		case name == "":
		case name == "all":
			for _, p := range Prerequisites {
				if p != Package {
					required[p] = true
				}
			}
		case known(name):
			required[name] = true
		default:
			return nil, fmt.Errorf("%s names %q, which is not a prerequisite (have %s, or all)", EnvRequire, name, strings.Join(Prerequisites, ", "))
		}
	}
	return required, nil
}

func known(name string) bool {
	for _, p := range Prerequisites {
		if p == name {
			return true
		}
	}
	return false
}

// has reports whether the host has a prerequisite, and why not.
func (h host) has(p string, required map[string]bool) (ok bool, why string) {
	switch p {
	case Root:
		if h.geteuid() == 0 {
			return true, ""
		}
		return false, "the test process is not root"
	case Cgroup2:
		if h.exists("/sys/fs/cgroup/cgroup.controllers") {
			return true, ""
		}
		return false, "no cgroup v2 hierarchy at /sys/fs/cgroup"
	case Overlay:
		if b, err := h.readFile("/proc/filesystems"); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				if f := strings.Fields(line); len(f) > 0 && f[len(f)-1] == "overlay" {
					return true, ""
				}
			}
		}
		return false, "the kernel does not list the overlay filesystem"
	case Runsc:
		if findRunsc(h) != "" {
			return true, ""
		}
		return false, "runsc is not installed"
	case IP:
		if _, err := h.lookPath("ip"); err == nil {
			return true, ""
		}
		return false, "the ip tool (iproute2) is not installed"
	case Systemd:
		// The test that systemd documents for "this host was booted with
		// systemd".
		if h.exists("/run/systemd/system") {
			return true, ""
		}
		return false, "systemd does not run this host (no /run/systemd/system)"
	case Internet:
		if !required[Internet] {
			return false, "reaching the internet is allowed only where " + EnvRequire + " lists it"
		}
		if err := h.registry(); err != nil {
			return false, "no container registry answers at " + registryURL + ": " + err.Error()
		}
		return true, ""
	case Corpus:
		var missing []string
		for _, tool := range CorpusTools {
			if _, err := h.lookPath(tool); err != nil {
				missing = append(missing, tool)
			}
		}
		if len(missing) == 0 {
			return true, ""
		}
		return false, "not installed: " + strings.Join(missing, ", ")
	case Throwaway:
		// The invariant of every test that changes host-wide state: the
		// variable must name this very machine. An empty value, a flag such
		// as "1" and the name of another machine unlock nothing.
		mark := h.getenv(EnvThrowaway)
		name, err := h.hostname()
		switch {
		case err != nil || name == "":
			return false, "the host name of this machine cannot be read, so nothing can mark it as a throwaway host"
		case mark == "":
			return false, EnvThrowaway + " is not set: set it to this machine's host name, and only on a machine that is thrown away after the run"
		case mark != name:
			return false, fmt.Sprintf("%s is %q and this machine is %q: the variable must hold the host name of the machine it was set for", EnvThrowaway, mark, name)
		}
		return true, ""
	case Binaries:
		dir := h.getenv(EnvBin)
		if dir == "" {
			return false, EnvBin + " is not set: build the commands into a directory and name it there"
		}
		var missing []string
		for _, name := range Commands {
			if !h.isExec(filepath.Join(dir, name)) {
				missing = append(missing, name)
			}
		}
		if len(missing) == 0 {
			return true, ""
		}
		return false, fmt.Sprintf("%s=%s holds no executable %s", EnvBin, dir, strings.Join(missing, ", "))
	case Probes:
		// A demand, not a property of the host: see Probes.
		return true, ""
	case Package:
		if !h.isExec("/usr/bin/sandmeterd") {
			return false, "the package is not installed: no /usr/bin/sandmeterd"
		}
		for _, unit := range socketUnits {
			if h.exists(unit) {
				return true, ""
			}
		}
		return false, "the package is not installed: no sandmeter.socket unit"
	}
	return false, "not a prerequisite"
}

// Main is for TestMain: os.Exit(testhost.Main(m)) in place of
// os.Exit(m.Run()). It runs the tests and returns their exit status, with
// two additions.
//
// When SANDMETER_REQUIRE lists root (or says "all") and no test got past
// Require, the status is a failure. That is the case of a filter that
// matches nothing and of a package whose every test skipped, in the job
// that exists to run the tests that need root: a run that verified nothing
// is not a success there. A job that requires something else, such as the
// tools of the corpus for the unit tests, runs every package of the module,
// and most of them rightly ask for nothing: the rule does not apply to it.
//
// When the test process is root, the host is read before the first test and
// compared after the last, as AssertClean does around one test, and a
// difference is a failure even when every test passed. Root is the case in
// which a test can leave a mount, a cgroup or a link behind; a run without
// root is not compared, because the tests of other packages run beside it
// and their processes would be taken for its leftovers. The scope is the
// default one, extended by the scopes given. The binary holds the lock on
// the host for the whole run, so root test binaries take turns.
//
// A TestMain that hands control to a hidden entry point does so before it
// calls Main, and removes nothing of its own after Main returned: what it
// would remove then was a difference.
//
// Main first marks close-on-exec every descriptor above the standard streams
// that the test binary inherited (see closeInheritedOnExec), so that a child
// a test starts gets only the descriptors the test hands it.
func Main(m *testing.M, more ...Scope) int {
	closeInheritedOnExec()
	return mainRun{
		run:        m.Run,
		requireEnv: realHost.getenv(EnvRequire),
		passed:     passed.Load,
		compare:    realHost.geteuid() == 0,
		scope:      merge(more),
		stderr:     os.Stderr,
	}.do()
}

// mainRun is one call of Main, with everything it asks the machine. The
// tests of this package replace it.
type mainRun struct {
	run        func() int
	requireEnv string
	passed     func() int64
	// compare says whether the host is compared around the run.
	compare bool
	scope   Scope
	stderr  io.Writer
}

func (r mainRun) do() int {
	var before Snapshot
	if r.compare {
		unlock, err := holdHost()
		if err != nil {
			fmt.Fprintf(r.stderr, "testhost: the host cannot be compared alone: %v\n", err)
			return 1
		}
		defer unlock()
		before = Take(r.scope)
		// Root reads everything; where it could not, the comparison below
		// is blind, and the log of the run says where.
		for _, line := range before.Unreadable() {
			fmt.Fprintf(r.stderr, "testhost: not read, so not compared: %s\n", line)
		}
	}
	code := finish(r.run(), r.requireEnv, r.passed(), r.stderr)
	if !r.compare {
		return code
	}
	// The invariant of every root test run: the status is a success only if
	// the host is as the run found it. It is enforced here, after the last
	// test and its clean-ups, where no test can forget it.
	if diff := before.settled(r.scope, patience); len(diff) > 0 {
		fmt.Fprintf(r.stderr, "testhost: the tests did not leave the host as they found it:\n%s\n", strings.Join(diff, "\n"))
		if code == 0 {
			code = 1
		}
	}
	return code
}

func finish(code int, requireEnv string, passed int64, stderr io.Writer) int {
	if code != 0 {
		return code
	}
	required, err := parseRequired(requireEnv)
	if err != nil {
		fmt.Fprintf(stderr, "testhost: %v\n", err)
		return 1
	}
	if required[Root] && passed == 0 {
		fmt.Fprintf(stderr, "testhost: %s=%s and no test got past its prerequisites: nothing was verified, which is a failure here\n", EnvRequire, requireEnv)
		return 1
	}
	return code
}

// Scope says where a snapshot looks. The zero value of a field means its
// default; the tests of this package point the roots at fixtures.
type Scope struct {
	// Proc and Sys are the roots of procfs and sysfs: "/proc" and "/sys".
	Proc string `json:"proc"`
	Sys  string `json:"sys"`
	// Run is the runtime directory: "/run".
	Run string `json:"run"`
	// NetnsDir is where named network namespaces are bound: "/run/netns".
	NetnsDir string `json:"netns_dir"`
	// CgroupParents lists the cgroups, as paths below the cgroup root, whose
	// descendants a snapshot lists. Default: "sandmeter", the parent the
	// backends create, and "sandmeter.slice", where systemd puts the service.
	CgroupParents []string `json:"cgroup_parents"`
	// StateRoots lists directories whose entries a snapshot lists: the state
	// directory a test gave to what it tests. No default.
	StateRoots []string `json:"state_roots"`
	// Binaries lists the paths of executables, besides the test's own, whose
	// processes a snapshot lists: the sandmeterd a test installed and
	// started, the runsc it was given. No default.
	Binaries []string `json:"binaries"`
	// Runsc is the path of the gVisor runtime that is asked for its
	// sandboxes. Default: where the prerequisite Runsc finds it. A path that
	// does not exist asks nothing.
	Runsc string `json:"runsc"`
	// RunscRoots lists the directories, besides the runtime's default one,
	// in which the runtime was told to keep its sandboxes (its --root
	// option). No default.
	RunscRoots []string `json:"runsc_roots"`
	// Self is the pid of the process the snapshot is taken for; it and its
	// ancestors are not listed among the processes. Default: this process.
	Self int `json:"-"`
}

// defaultCgroupParents are the cgroups whose descendants every snapshot
// lists.
var defaultCgroupParents = []string{"sandmeter", "sandmeter.slice"}

func (s Scope) withDefaults() Scope {
	if s.Proc == "" {
		s.Proc = "/proc"
	}
	if s.Sys == "" {
		s.Sys = "/sys"
	}
	if s.Run == "" {
		s.Run = "/run"
	}
	if s.NetnsDir == "" {
		s.NetnsDir = "/run/netns"
	}
	if s.CgroupParents == nil {
		s.CgroupParents = append([]string(nil), defaultCgroupParents...)
	}
	if s.Runsc == "" {
		s.Runsc = findRunsc(realHost)
	}
	if s.Self == 0 {
		s.Self = os.Getpid()
	}
	return s
}

// merge returns the default scope extended by the scopes given: a root that
// is set replaces the default, a list is appended to it.
func merge(more []Scope) Scope {
	scope := Scope{}.withDefaults()
	for _, m := range more {
		if m.Proc != "" {
			scope.Proc = m.Proc
		}
		if m.Sys != "" {
			scope.Sys = m.Sys
		}
		if m.Run != "" {
			scope.Run = m.Run
		}
		if m.NetnsDir != "" {
			scope.NetnsDir = m.NetnsDir
		}
		if m.Runsc != "" {
			scope.Runsc = m.Runsc
		}
		if m.Self != 0 {
			scope.Self = m.Self
		}
		scope.CgroupParents = append(scope.CgroupParents, m.CgroupParents...)
		scope.StateRoots = append(scope.StateRoots, m.StateRoots...)
		scope.Binaries = append(scope.Binaries, m.Binaries...)
		scope.RunscRoots = append(scope.RunscRoots, m.RunscRoots...)
	}
	return scope
}

// Snapshot is the state of the host that a sandbox can leave something in.
// Each field is a sorted list of lines; a kind of state that could not be
// read holds one line that starts with "!" and says why, so that an error
// that is the same before and after is not a difference and one that
// appears is.
type Snapshot struct {
	// Mounts holds one line per mount of this process's mount namespace:
	// mount point, filesystem type and source. HostMounts holds the same for
	// the mount namespace of process 1.
	Mounts     []string `json:"mounts"`
	HostMounts []string `json:"host_mounts"`
	// Cgroups holds the descendants of the cgroup parents of the scope.
	Cgroups []string `json:"cgroups"`
	// Links holds the network interfaces of this process's network
	// namespace, and Netns the named network namespaces.
	Links []string `json:"links"`
	Netns []string `json:"netns"`
	// Loops holds the loop devices that have a backing file, with it.
	Loops []string `json:"loops"`
	// Processes holds the processes, other than this one and its ancestors,
	// that a test may have started and should have reaped. A process is
	// listed when it executes the same file as this process, or one of the
	// scope's binaries; when this process is one of its ancestors; or when
	// its name, or the name it was started under, begins with "sandmeter" or
	// "runsc". Each line says which.
	//
	// The first rule is the one that finds what the root side leaves behind.
	// Every helper it starts (the first process of a sandbox, a worker, the
	// egress proxy, the image fetcher) is a re-execution of /proc/self/exe,
	// and the kernel names such a process "exe" whatever the binary is
	// called: no rule on names can see it, and once its parent is gone no
	// rule on parents can either.
	Processes []string `json:"processes"`
	// State holds the entries of the state roots of the scope.
	State []string `json:"state"`
	// Runtime holds the entries of the runtime directory whose name begins
	// with "sandmeter", and what each of them holds: the socket directory
	// is the only thing an installation keeps there.
	Runtime []string `json:"runtime"`
	// Sockets holds the Unix sockets that listen on a path under the
	// "sandmeter" entries of the runtime directory. A socket whose file was
	// unlinked while a process still listens on it shows here and not in
	// Runtime.
	Sockets []string `json:"sockets"`
	// Sandboxes holds what "runsc list" prints, for the default directory of
	// the runtime and for each of the scope's: the sandboxes gVisor still
	// knows, running or not.
	Sandboxes []string `json:"sandboxes"`
}

// Take reads the host. It never fails: what cannot be read is recorded in
// the snapshot.
func Take(scope Scope) Snapshot {
	scope = scope.withDefaults()
	return Snapshot{
		Mounts:     mounts(scope.Proc + "/self/mountinfo"),
		HostMounts: mounts(scope.Proc + "/1/mountinfo"),
		Cgroups:    cgroups(scope),
		Links:      links(scope.Sys + "/class/net"),
		Netns:      names(scope.NetnsDir, "netns"),
		Loops:      loops(scope.Sys + "/block"),
		Processes:  processes(scope),
		State:      state(scope.StateRoots),
		Runtime:    runtimeEntries(scope.Run),
		Sockets:    sockets(scope),
		Sandboxes:  sandboxes(scope),
	}
}

func unreadable(what string, err error) []string {
	return []string{"! " + what + ": " + err.Error()}
}

// mounts parses a mountinfo file into "mount-point type source" lines.
func mounts(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return unreadable(path, err)
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" {
			continue
		}
		// "36 35 98:0 /root /mount/point options [tags...] - type source super"
		before, after, found := strings.Cut(line, " - ")
		left, right := strings.Fields(before), strings.Fields(after)
		if !found || len(left) < 5 || len(right) < 2 {
			out = append(out, "! unparsed mountinfo line: "+line)
			continue
		}
		out = append(out, left[4]+" "+right[0]+" "+right[1])
	}
	sort.Strings(out)
	return out
}

// cgroups lists every directory below each parent.
func cgroups(scope Scope) []string {
	var out []string
	for _, parent := range scope.CgroupParents {
		root := scope.Sys + "/fs/cgroup/" + parent
		var walk func(rel string)
		walk = func(rel string) {
			entries, err := os.ReadDir(root + rel)
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) || rel != "" {
					out = append(out, "! "+parent+rel+": "+err.Error())
				}
				return
			}
			for _, e := range entries {
				if e.IsDir() {
					out = append(out, parent+rel+"/"+e.Name())
					walk(rel + "/" + e.Name())
				}
			}
		}
		walk("")
	}
	sort.Strings(out)
	return out
}

// names lists the entries of a directory. A directory that does not exist
// has no entries.
// links lists the network interfaces that a test could have made: the ones
// without hardware behind them. A runner may gain a physical interface while
// the tests run (the virtual function of an accelerated network card shows
// up some time after the machine started), and that is the machine's doing,
// not a leftover. An interface with hardware has a "device" entry in sysfs.
func links(dir string) []string {
	all := names(dir, "links")
	var out []string
	for _, name := range all {
		if _, err := os.Lstat(filepath.Join(dir, name, "device")); err == nil {
			continue
		}
		out = append(out, name)
	}
	return out
}

func names(dir, what string) []string {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return unreadable(what, err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

// loops lists the loop devices that are attached to a file.
func loops(block string) []string {
	entries, err := os.ReadDir(block)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return unreadable("loop devices", err)
	}
	var out []string
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "loop") {
			continue
		}
		b, err := os.ReadFile(block + "/" + e.Name() + "/loop/backing_file")
		if err != nil {
			continue // not attached
		}
		out = append(out, e.Name()+" "+strings.TrimSpace(string(b)))
	}
	sort.Strings(out)
	return out
}

// leftoverName reports whether a process name is one of sandmeter's or of
// the runtime it wraps.
func leftoverName(name string) bool {
	name = filepath.Base(name)
	return strings.HasPrefix(name, "sandmeter") || strings.HasPrefix(name, "runsc")
}

// processes lists the processes a test may have left behind.
func processes(scope Scope) []string {
	entries, err := os.ReadDir(scope.Proc)
	if err != nil {
		return unreadable("processes", err)
	}
	type proc struct {
		comm string
		ppid int
	}
	all := map[int]proc{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(scope.Proc + "/" + e.Name() + "/stat")
		if err != nil {
			continue // gone already
		}
		// "pid (comm) state ppid ...": the name may hold spaces and
		// parentheses, so it ends at the last ")".
		s := string(b)
		open, end := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
		if open < 0 || end < open {
			continue
		}
		rest := strings.Fields(s[end+1:])
		if len(rest) < 2 {
			continue
		}
		ppid, _ := strconv.Atoi(rest[1])
		all[pid] = proc{comm: s[open+1 : end], ppid: ppid}
	}
	skip := map[int]bool{}
	for pid := scope.Self; pid > 0 && !skip[pid]; pid = all[pid].ppid {
		skip[pid] = true
	}
	// A process is known by the file it executes. The link /proc/<pid>/exe
	// leads to that file even when it was renamed or removed since; two
	// processes execute the same file when the links lead to the same inode
	// of the same device.
	exe := func(pid int) os.FileInfo {
		fi, err := os.Stat(scope.Proc + "/" + strconv.Itoa(pid) + "/exe")
		if err != nil {
			return nil // a kernel thread, a process that is gone or not ours to see
		}
		return fi
	}
	type binary struct {
		what string
		file os.FileInfo
	}
	var known []binary
	if fi := exe(scope.Self); fi != nil {
		known = append(known, binary{"runs the executable of this test", fi})
	}
	for _, path := range scope.Binaries {
		if fi, err := os.Stat(path); err == nil {
			known = append(known, binary{"runs " + path, fi})
		}
	}
	descends := func(pid int) bool {
		for steps := 0; pid > 0 && steps <= len(all); steps++ {
			if pid = all[pid].ppid; pid == scope.Self {
				return true
			}
		}
		return false
	}
	var out []string
	for pid, p := range all {
		if skip[pid] {
			continue
		}
		why := ""
		if fi := exe(pid); fi != nil {
			for _, b := range known {
				if os.SameFile(fi, b.file) {
					why = b.what
					break
				}
			}
		}
		if why == "" && descends(pid) {
			why = "started by this test"
		}
		if why == "" && leftoverName(p.comm) {
			why = "named sandmeter* or runsc*"
		}
		if why == "" {
			// The name a process was started under: a runtime that
			// re-executes itself keeps its name only there.
			if b, err := os.ReadFile(scope.Proc + "/" + strconv.Itoa(pid) + "/cmdline"); err == nil {
				if argv0, _, _ := strings.Cut(string(b), "\x00"); argv0 != "" && leftoverName(argv0) {
					why = "started as " + filepath.Base(argv0)
				}
			}
		}
		if why != "" {
			out = append(out, fmt.Sprintf("%s (pid %d, %s)", p.comm, pid, why))
		}
	}
	sort.Strings(out)
	return out
}

// state lists the entries of each state root.
func state(roots []string) []string {
	var out []string
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			out = append(out, "! "+root+": "+err.Error())
			continue
		}
		for _, e := range entries {
			out = append(out, root+"/"+e.Name())
		}
	}
	sort.Strings(out)
	return out
}

// runtimeEntries lists the entries of the runtime directory that are
// sandmeter's by their name, each with what it holds.
func runtimeEntries(dir string) []string {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return unreadable(dir, err)
	}
	var out []string
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "sandmeter") {
			continue
		}
		path := dir + "/" + e.Name()
		out = append(out, path)
		if !e.IsDir() {
			continue
		}
		inside, err := os.ReadDir(path)
		if err != nil {
			out = append(out, "! "+path+": "+err.Error())
			continue
		}
		for _, i := range inside {
			out = append(out, path+"/"+i.Name())
		}
	}
	sort.Strings(out)
	return out
}

// acceptConn is the flag the kernel sets on a socket that listens
// (__SO_ACCEPTCON), as /proc/net/unix prints it.
const acceptConn = 0x10000

// sockets lists the listening Unix sockets bound under the sandmeter
// entries of the runtime directory.
func sockets(scope Scope) []string {
	b, err := os.ReadFile(scope.Proc + "/net/unix")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return unreadable("unix sockets", err)
	}
	prefixes := []string{scope.Run + "/sandmeter"}
	if scope.Run == "/run" {
		// The same directory under its older name.
		prefixes = append(prefixes, "/var/run/sandmeter")
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		// "Num RefCount Protocol Flags Type St Inode Path": a socket that is
		// not bound has no path, and a path may hold spaces, so it is
		// whatever follows the seventh field.
		f := strings.Fields(line)
		if len(f) < 8 {
			continue
		}
		flags, err := strconv.ParseUint(f[3], 16, 32)
		if err != nil || flags&acceptConn == 0 {
			continue
		}
		rest := line
		for _, field := range f[:7] {
			rest = strings.TrimLeft(rest, " ")[len(field):]
		}
		path := strings.TrimPrefix(rest, " ")
		for _, p := range prefixes {
			if strings.HasPrefix(path, p) {
				out = append(out, path)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// findRunsc returns the path of the gVisor runtime, "" when it is not
// installed.
func findRunsc(h host) string {
	for _, path := range []string{"/usr/local/bin/runsc", "/usr/bin/runsc"} {
		if h.exists(path) {
			return path
		}
	}
	if path, err := h.lookPath("runsc"); err == nil {
		return path
	}
	return ""
}

// runscListTimeout bounds one "runsc list": it reads a directory, so a
// runtime that has not answered by then is recorded as unreadable.
const runscListTimeout = 20 * time.Second

// sandboxes asks the gVisor runtime, where there is one, for the sandboxes
// it knows.
func sandboxes(scope Scope) []string {
	if scope.Runsc == "" {
		return nil
	}
	if _, err := os.Stat(scope.Runsc); err != nil {
		return nil
	}
	var out []string
	for _, root := range append([]string{""}, scope.RunscRoots...) {
		args, where := []string{"list", "-quiet"}, "default directory"
		if root != "" {
			if _, err := os.Stat(root); errors.Is(err, os.ErrNotExist) {
				continue // nothing is kept there
			}
			args, where = append([]string{"--root", root}, args...), root
		}
		ctx, cancel := context.WithTimeout(context.Background(), runscListTimeout)
		b, err := exec.CommandContext(ctx, scope.Runsc, args...).Output()
		cancel()
		if err != nil {
			// Without root the runtime cannot read its directory: the same
			// line before and after, so not a difference.
			out = append(out, "! runsc list ("+where+"): "+err.Error())
			continue
		}
		for _, id := range strings.Fields(string(b)) {
			out = append(out, id+" ("+where+")")
		}
	}
	sort.Strings(out)
	return out
}

// kind is one kind of state of a snapshot, under the name the differences
// are reported with.
type kind struct {
	kind  string
	lines []string
}

// kinds lists every kind of state of the snapshot, in the order in which
// differences are reported.
func (s Snapshot) kinds() []kind {
	return []kind{
		{"mount", s.Mounts},
		{"host mount", s.HostMounts},
		{"cgroup", s.Cgroups},
		{"network link", s.Links},
		{"network namespace", s.Netns},
		{"loop device", s.Loops},
		{"process", s.Processes},
		{"state entry", s.State},
		{"runtime entry", s.Runtime},
		{"listening socket", s.Sockets},
		{"runsc sandbox", s.Sandboxes},
	}
}

// Unreadable returns what the snapshot could not read of the host, one
// "kind: reason" line each. Such a kind of state is compared all the same,
// as the same error before and after, which finds nothing: whoever takes a
// snapshot for a comparison that must mean something reads this list.
func (s Snapshot) Unreadable() []string {
	var out []string
	for _, k := range s.kinds() {
		for _, line := range k.lines {
			if reason, ok := strings.CutPrefix(line, "! "); ok {
				out = append(out, k.kind+": "+reason)
			}
		}
	}
	return out
}

// Diff returns what differs between a snapshot taken before and one taken
// after, one line per difference: "+ kind: line" for something that is
// there now and was not, "- kind: line" for something that is gone. An
// empty result means the host is as it was.
func (before Snapshot) Diff(after Snapshot) []string {
	var out []string
	now := after.kinds()
	for i, k := range before.kinds() {
		// The lists are compared as multisets: the same mount point can be
		// mounted twice.
		count := map[string]int{}
		for _, line := range k.lines {
			count[line]--
		}
		for _, line := range now[i].lines {
			count[line]++
		}
		var lines []string
		for line := range count {
			lines = append(lines, line)
		}
		sort.Strings(lines)
		for _, line := range lines {
			for n := count[line]; n > 0; n-- {
				out = append(out, "+ "+k.kind+": "+line)
			}
			for n := count[line]; n < 0; n++ {
				out = append(out, "- "+k.kind+": "+line)
			}
		}
	}
	return out
}

// patience is how long a comparison waits for a difference to go away by
// itself. The kernel finishes some of what a test ended after the test
// returned: a killed process leaves the process table, an emptied cgroup is
// removed, a lazy unmount completes. Something that is gone within this
// time was a teardown still running; something that stays is a leak.
var patience = 2 * time.Second

// settled compares the host with the snapshot until they agree or the time
// is up, and returns the last difference.
func (before Snapshot) settled(scope Scope, wait time.Duration) []string {
	deadline := time.Now().Add(wait)
	for {
		diff := before.Diff(Take(scope))
		if len(diff) == 0 || !time.Now().Before(deadline) {
			return diff
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// AssertClean takes a snapshot of the host now and another when the test
// and everything it registered for clean-up is done, and fails the test,
// listing every difference, if the two differ. Call it first in a test that
// creates anything on the host, before the clean-ups it is meant to judge
// are registered.
//
// The scope is the default one, extended by the scopes given: a test names
// the state directory, the cgroup parent, the binaries and the runsc
// directory it handed to what it tests.
//
// The second snapshot is taken up to two seconds late: a difference that
// goes away by itself in that time was a teardown the kernel had not
// finished, not something the test left.
//
// The whole host is compared, not the part one test touches. Two things
// follow.
//
// Tests that call AssertClean take turns, across test binaries: a test
// binary holds a lock on the host from this call until the comparison is
// done, and the next binary waits. Inside one binary the lock is shared, so
// that a test and its subtests may both call AssertClean; that is also why
// a test that calls it must not call t.Parallel, which would let two tests
// of the same binary change the host at once.
//
// Whatever else creates mounts, cgroups, links or processes of sandmeter on
// the host during the test shows up as a difference, and the lock cannot
// keep away what does not take it: a test of another package that starts a
// sandbox without calling AssertClean, a service left running. A job that
// runs root tests therefore runs its packages one at a time (go test -p 1),
// and on a host that runs nothing else of sandmeter.
func AssertClean(t TB, more ...Scope) {
	t.Helper()
	scope := merge(more)
	unlock, err := holdHost()
	if err != nil {
		t.Fatalf("testhost: the host cannot be compared alone: %v", err)
		return
	}
	// Registered first, so that it runs last: after the comparison below.
	t.Cleanup(unlock)
	before := Take(scope)
	t.Cleanup(func() {
		t.Helper()
		if diff := before.settled(scope, patience); len(diff) > 0 {
			t.Errorf("the test did not leave the host as it found it:\n%s", strings.Join(diff, "\n"))
		}
	})
}

// held is this process's hold on the host lock: taken by the first test
// that asks, shared by those that ask while it is held, given back when the
// last of them is done.
var held struct {
	sync.Mutex
	holders int
	release func()
}

// holdHost takes the host lock for this process, or joins the hold the
// process already has, and returns the function that lets go.
func holdHost() (letGo func(), err error) {
	held.Lock()
	defer held.Unlock()
	if held.holders == 0 {
		release, err := lockHost(lockPath())
		if err != nil {
			return nil, err
		}
		held.release = release
	}
	held.holders++
	var once sync.Once
	return func() {
		once.Do(func() {
			held.Lock()
			defer held.Unlock()
			if held.holders--; held.holders == 0 {
				held.release()
				held.release = nil
			}
		})
	}, nil
}

// lockPath says where the lock file of AssertClean is. The tests of this
// package replace it: they must not wait for, nor hold up, the real tests
// that run on the same host.
var lockPath = hostLockPath

// hostLockPath is the lock file of AssertClean: one per user, in the
// temporary directory, so that every test binary of that user finds the
// same one. Root tests, which are the ones that change the host, all run as
// one user. Test binaries that are given different temporary directories do
// not exclude one another: a job that does that runs them one at a time.
func hostLockPath() string {
	return filepath.Join(os.TempDir(), "sandmeter-testhost-"+strconv.Itoa(os.Getuid())+".lock")
}

// lockHost takes the lock, waiting for whoever holds it, and returns the
// function that gives it back. The lock is an advisory lock on an open file:
// the kernel releases it when the test binary dies, so a test that crashes
// blocks nobody.
func lockHost(path string) (unlock func(), err error) {
	// O_NOFOLLOW: the name is predictable and lives in a directory everybody
	// writes to. A link planted there is refused, not followed.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return func() { f.Close() }, nil
}

// closeInheritedOnExec marks every open descriptor above the standard
// streams close-on-exec. The descriptors Go opens carry the mark already;
// those the test binary inherited may not: a GitHub runner leaves a pipe
// open as descriptor 142 in every step, and a shell or an editor can leave
// others. Without the mark every child a test starts inherits them, and the
// programs that refuse a descriptor their parent did not give them (the
// egress proxy, the init of a sandbox) fail for a reason that is the
// harness's, not theirs. The product's own parents give a child only what
// they list; this makes the test process one of them. A descriptor that is
// gone by the time it is marked (the one that read the directory) is
// skipped.
func closeInheritedOnExec() {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return
	}
	for _, e := range entries {
		fd, err := strconv.Atoi(e.Name())
		if err != nil || fd <= 2 {
			continue
		}
		syscall.CloseOnExec(fd)
	}
}
