//go:build integration && linux

package gvisor_test

import (
	"bytes"
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/backend/gvisor"
	"github.com/camilbenameur/sandmeter/internal/hidden"
	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/internal/state"
	"github.com/camilbenameur/sandmeter/internal/testhost"
	"github.com/camilbenameur/sandmeter/policy"
)

// These tests start real sandboxes under runsc and need root, the unified
// cgroup hierarchy and runsc. The binary of the tests is the program that runs
// inside the sandbox, which is why it must be static: build it with
// CGO_ENABLED=0.

// insideArg is the first argument of the test binary when it is the program
// inside a sandbox.
const insideArg = "__gvisor-inside"

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == insideArg {
		os.Exit(inside(os.Args[2:]))
	}
	hidden.Dispatch(os.Args)
	if err := state.EnterPrivateMountNS(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(testhost.Main(m))
}

// inside is what the program in the sandbox does. Its output is the test's
// evidence: it never says "ok" on its own account.
func inside(args []string) int {
	if len(args) == 0 {
		return 2
	}
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	switch args[0] {
	case "exit":
		n, _ := strconv.Atoi(arg(1))
		return n
	case "write":
		if err := os.WriteFile(arg(1), []byte(arg(2)), 0o644); err != nil {
			fmt.Println("write:", errnoName(err))
			return 1
		}
		fmt.Println("write: ok")
	case "cat":
		b, err := os.ReadFile(arg(1))
		if err != nil {
			fmt.Println("cat:", errnoName(err))
			return 1
		}
		fmt.Print(string(b))
	case "owner":
		var st unix.Stat_t
		if err := unix.Stat(arg(1), &st); err != nil {
			fmt.Println("owner:", errnoName(err))
			return 1
		}
		fmt.Printf("%d:%d\n", st.Uid, st.Gid)
	case "id":
		fmt.Printf("%d:%d\n", os.Getuid(), os.Getgid())
	case "uidmap":
		b, _ := os.ReadFile("/proc/self/uid_map")
		fmt.Println(strings.Join(strings.Fields(string(b)), " "))
	case "ls":
		entries, err := os.ReadDir(arg(1))
		if err != nil {
			fmt.Println("ls:", errnoName(err))
			return 1
		}
		for _, e := range entries {
			fmt.Println(e.Name())
		}
	case "hold":
		n, _ := strconv.Atoi(arg(1))
		time.Sleep(time.Duration(n) * time.Second)
	case "hog":
		mb, _ := strconv.Atoi(arg(1))
		buf := make([]byte, mb<<20)
		for i := 0; i < len(buf); i += 4096 {
			buf[i] = 1
		}
		time.Sleep(time.Minute)
	case "userns":
		// A new user namespace through clone, which is what a program that
		// wants one asks for; unshare cannot be tried from a process of
		// several threads, which a Go program always is.
		cmd := exec.Command("/bin/probe", insideArg, "exit", "0")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER}
		fmt.Println("clone(CLONE_NEWUSER):", errnoName(cmd.Run()))
	case "alg":
		_, err := unix.Socket(unix.AF_ALG, unix.SOCK_SEQPACKET, 0)
		fmt.Println("socket(AF_ALG):", errnoName(err))
	case "connect":
		c, err := net.DialTimeout("tcp", arg(1), 3*time.Second)
		if err == nil {
			c.Close()
			fmt.Println("connect: connected")
			return 0
		}
		fmt.Println("connect:", err)
	default:
		return 2
	}
	return 0
}

func errnoName(err error) string {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno.Error()
	}
	if err == nil {
		return "ok"
	}
	return err.Error()
}

// requireHost declares what the tests need and returns the path of runsc.
func requireHost(t *testing.T) string {
	t.Helper()
	testhost.Require(t, testhost.Root, testhost.Cgroup2, testhost.Overlay, testhost.Runsc)
	// The leak check is registered first, so that it runs last.
	testhost.AssertClean(t)
	runsc, err := exec.LookPath("runsc")
	if err != nil {
		t.Fatalf("runsc was declared present and is not on PATH: %v", err)
	}
	if !filepath.IsAbs(runsc) {
		t.Fatalf("runsc is at %s, not an absolute path", runsc)
	}
	f, err := elf.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			t.Fatal("the test binary is dynamically linked and cannot be the program inside the sandbox: build it with CGO_ENABLED=0")
		}
	}
	return runsc
}

// scratch returns a directory that anybody can search, under which the
// tests make their state directory.
func scratch(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "gvisor-it-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

// chownTree gives a directory and what it holds to the id base.
func chownTree(t *testing.T, dir string, id int) {
	t.Helper()
	err := filepath.WalkDir(dir, func(p string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(p, id, id)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// makeImage makes one image layer: the program inside the sandbox as
// /bin/probe, a program that is not one as /bin/garbage, and the
// directories a command needs. Everything belongs to the id base, as an
// image's files do.
func makeImage(t *testing.T, idBase int) string {
	t.Helper()
	layer := filepath.Join(scratch(t), "image")
	for _, d := range []string{"bin", "etc", "tmp"} {
		if err := os.MkdirAll(filepath.Join(layer, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer self.Close()
	out, err := os.OpenFile(filepath.Join(layer, "bin", "probe"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, self); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(layer, "bin", "garbage"), []byte("this is not a program\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	chownTree(t, layer, idBase)
	return layer
}

// makeWorkspace makes the workspace layer of a project: a directory named
// workspace with one file in it, owned by the id base.
func makeWorkspace(t *testing.T, idBase int) string {
	t.Helper()
	layer := filepath.Join(scratch(t), "project")
	if err := os.MkdirAll(filepath.Join(layer, "workspace"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(layer, "workspace", "hello.txt"), []byte("hello from the project\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	chownTree(t, layer, idBase)
	return layer
}

// world is a state directory, a session in it and a backend.
type world struct {
	backend sandbox.Backend
	spec    sandbox.Spec
	root    string
	idBase  uint32
}

// newWorld makes a state directory and one session in it. With open, the
// state directory is made searchable by the group of the id base, as the
// design asks of an installation that wants the mapping, and the session
// directory is created for that group. Without it the state directory is
// closed to everybody but root, as the packaged layout has it.
func newWorld(t *testing.T, runsc string, open bool, mutate func(*sandbox.Spec)) *world {
	t.Helper()
	idBase := layout.DefaultIDBase
	root := filepath.Join(scratch(t), "state")
	reg, err := state.Open(root, state.Options{})
	if err != nil {
		t.Fatal(err)
	}
	opts := state.CreateOptions{}
	if open {
		gid := idBase
		opts.TraverseGID = &gid
	}
	sess, err := reg.Create(opts)
	if err != nil {
		t.Fatal(err)
	}
	if open {
		// The state directory is opened for the group after the registry is
		// done with it: opening a registry closes the directory again.
		if err := os.Chmod(root, 0o710); err != nil {
			t.Fatal(err)
		}
		if err := os.Lchown(root, 0, int(idBase)); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := sess.Remove(ctx); err != nil {
			t.Errorf("remove the session: %v", err)
		}
		_ = reg.Close()
	})

	b, err := gvisor.NewBackend(gvisor.Config{Runsc: runsc, StateDir: root, IDBase: idBase})
	if err != nil {
		t.Fatal(err)
	}
	spec := sandbox.Spec{
		ID:  sess.ID(),
		Dir: sess.Dir(),
		Limits: sandbox.Limits{
			CPUMillis:   sandbox.AtMost(1000),
			MemoryBytes: sandbox.AtMost(512 << 20),
			PIDs:        sandbox.NoLimit(),
			Wall:        sandbox.AtMost(int64(time.Minute)),
			DiskBytes:   sandbox.NoLimit(),
			DiskInodes:  sandbox.NoLimit(),
		},
		Layers:         []string{makeImage(t, int(idBase))},
		Storage:        sandbox.StorageDisk,
		Floor:          sandbox.Floor{MinFreeBytes: 64 << 20, MinFreeInodes: 1000},
		Network:        sandbox.Network{Mode: sandbox.NetworkNone},
		SyscallProfile: policy.ProfileDefault,
		Env:            []string{"PATH=/bin"},
		Workdir:        "/",
		IDBase:         idBase,
	}
	if mutate != nil {
		mutate(&spec)
	}
	return &world{backend: b, spec: spec, root: root, idBase: idBase}
}

// start starts the session and stops it when the test ends.
func (w *world) start(t *testing.T) sandbox.Sandbox {
	t.Helper()
	sb, err := w.backend.Start(context.Background(), w.spec)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := sb.Stop(ctx); err != nil {
			t.Errorf("Stop: %v", err)
		}
	})
	return sb
}

// run runs the program inside the sandbox with args and returns the result
// and what it printed.
func run(t *testing.T, sb sandbox.Sandbox, args ...string) (sandbox.Result, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var out syncBuffer
	res, err := sb.Exec(ctx, append([]string{"probe", insideArg}, args...), sandbox.ExecOptions{Stdout: &out, Stderr: &out})
	if err != nil {
		t.Fatalf("Exec %v: %v", args, err)
	}
	if res.CleanupErr != nil {
		t.Errorf("Exec %v: cleanup: %v", args, res.CleanupErr)
	}
	return res, out.String()
}

// syncBuffer is a buffer that two streams may write at once: the backend
// copies the standard output and the standard error of runsc on goroutines of
// their own, and the caller is the one who must make a shared writer safe.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func owner(t *testing.T, path string) (uid, gid uint32) {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return st.Uid, st.Gid
}

// A file the workload writes belongs to the id base on the host, the image's
// files show the id 0 inside, and the Sentry and the gofer run under the id
// base. The state directory is searchable by the group of the id base, so the
// mapping is used.
func TestMappedSessionOwnsItsFilesUnderTheIDBase(t *testing.T) {
	runsc := requireHost(t)
	w := newWorld(t, runsc, true, nil)
	sb := w.start(t)

	m, ok := gvisor.MappingOf(sb)
	if !ok || !m.Used {
		t.Fatalf("mapping %+v: the way is searchable and the mapping is not used", m)
	}
	res, out := run(t, sb, "write", "/written", "from inside")
	if res.Status != sandbox.StatusExited || res.ExitCode != 0 || !strings.Contains(out, "write: ok") {
		t.Fatalf("status %s code %d error %q output %q", res.Status, res.ExitCode, res.Error, out)
	}
	view, err := sb.Layers()
	if err != nil {
		t.Fatal(err)
	}
	if uid, gid := owner(t, filepath.Join(view.Upper, "written")); uid != w.idBase || gid != w.idBase {
		t.Errorf("the file in the upper directory belongs to %d:%d, want %d:%d", uid, gid, w.idBase, w.idBase)
	}
	if res, out := run(t, sb, "owner", "/bin/probe"); strings.TrimSpace(out) != "0:0" {
		t.Errorf("an image file shows %q inside (%s), want 0:0", out, res.Status)
	}
	if _, out := run(t, sb, "uidmap"); !strings.Contains(out, fmt.Sprintf("0 %d %d", w.idBase, sandbox.IDCount)) {
		t.Logf("the uid map inside: %q (gVisor shows its own)", strings.TrimSpace(out))
	}

	// The Sentry and the gofer are read from the host while a command runs.
	res, _ = run(t, sb, "hold", "2")
	roles := map[string]sandbox.RuntimeProcess{}
	for _, p := range res.Enforcement.Runtime {
		roles[p.Role] = p
	}
	for _, role := range []string{"sentry", "gofer"} {
		p, ok := roles[role]
		if !ok {
			t.Errorf("the %s was not seen among %+v", role, res.Enforcement.Runtime)
			continue
		}
		t.Logf("%s runs as %d:%d on the host", role, p.UID, p.GID)
		if p.UID != w.idBase || p.GID != w.idBase {
			t.Errorf("the %s runs as %d:%d, want the id base %d", role, p.UID, p.GID, w.idBase)
		}
	}
	if res.Counters.Scope != sandbox.ScopeRuntimeAndWorkload || res.Enforcement.SeccompSHA256 != "" {
		t.Errorf("counters scope %q, digest %q", res.Counters.Scope, res.Enforcement.SeccompSHA256)
	}
}

// A project under a read-only root: /workspace lists the layer's files, a
// write lands in the upper directory under the id base, and /etc refuses
// writes.
func TestProjectUnderTheMapping(t *testing.T) {
	runsc := requireHost(t)
	w := newWorld(t, runsc, true, func(s *sandbox.Spec) {
		s.ReadOnlyRoot = true
		s.Workspace = makeWorkspace(t, int(layout.DefaultIDBase))
		s.Workdir = sandbox.WorkspaceDir
	})
	sb := w.start(t)

	if _, out := run(t, sb, "ls", "/workspace"); !strings.Contains(out, "hello.txt") {
		t.Errorf("/workspace lists %q, want the project's file", out)
	}
	if _, out := run(t, sb, "cat", "/workspace/hello.txt"); out != "hello from the project\n" {
		t.Errorf("the project's file reads %q", out)
	}
	if res, out := run(t, sb, "write", "/workspace/new.txt", "x"); res.ExitCode != 0 || !strings.Contains(out, "ok") {
		t.Errorf("a write under /workspace: %s %d %q", res.Status, res.ExitCode, out)
	}
	view, err := sb.Layers()
	if err != nil {
		t.Fatal(err)
	}
	if uid, gid := owner(t, filepath.Join(view.Upper, "workspace", "new.txt")); uid != w.idBase || gid != w.idBase {
		t.Errorf("the new file belongs to %d:%d, want %d:%d", uid, gid, w.idBase, w.idBase)
	}
	if res, out := run(t, sb, "write", "/etc/refused", "x"); res.ExitCode == 0 || strings.Contains(out, "ok") {
		t.Errorf("a write under /etc: %s %d %q, want it refused", res.Status, res.ExitCode, out)
	}
}

// The packaged layout keeps the state directory closed to everybody but root:
// the session starts without the mapping and says which directory blocks it,
// and a project is refused.
func TestPackagedLayoutRunsWithoutTheMappingAndCarriesNoProject(t *testing.T) {
	runsc := requireHost(t)
	w := newWorld(t, runsc, false, nil)
	sb := w.start(t)

	m, ok := gvisor.MappingOf(sb)
	if !ok || m.Used || !strings.Contains(m.Reason, w.root) || !strings.Contains(m.Reason, "0700") {
		t.Fatalf("mapping %+v: want the downgrade with %s and its mode named", m, w.root)
	}
	res, out := run(t, sb, "write", "/written", "x")
	if res.Status != sandbox.StatusExited || res.ExitCode != 0 {
		t.Fatalf("status %s code %d error %q output %q", res.Status, res.ExitCode, res.Error, out)
	}
	res, _ = run(t, sb, "hold", "2")
	for _, p := range res.Enforcement.Runtime {
		t.Logf("without the mapping the %s runs as %d:%d on the host", p.Role, p.UID, p.GID)
		if p.UID != 0 {
			t.Errorf("the %s runs as %d: without the mapping the processes are the host's root, and what is recorded is what was read", p.Role, p.UID)
		}
	}

	w2 := newWorld(t, runsc, false, func(s *sandbox.Spec) { s.Workspace = makeWorkspace(t, int(layout.DefaultIDBase)) })
	_, err := w2.backend.Start(context.Background(), w2.spec)
	if !errors.Is(err, sandbox.ErrUnsupported) || !strings.Contains(err.Error(), "no project") {
		t.Errorf("a project without the mapping: %v", err)
	}
}

// One experiment that is recorded and gates nothing: the mapped configuration
// forced under a state directory that only root can search. Whether runsc
// starts, and as which host ids its processes run, decides whether the
// packaged layout must change for this backend.
func TestRecordedExperimentMappedUnderAClosedStateDirectory(t *testing.T) {
	runsc := requireHost(t)
	w := newWorld(t, runsc, false, nil)
	// The session directory is made for the group, as the mapped branch
	// asks, but the state directory above it stays 0700 root.
	if err := os.Chmod(w.spec.Dir, 0o710); err != nil {
		t.Fatal(err)
	}
	if err := os.Lchown(w.spec.Dir, 0, int(w.idBase)); err != nil {
		t.Fatal(err)
	}
	gvisor.ForceMapping(w.backend)
	sb := w.start(t)
	res, out := run(t, sb, "hold", "2")
	t.Logf("EXPERIMENT mapped configuration under a state directory of mode 0700 root: status %s, exit %d, error %q, output %q", res.Status, res.ExitCode, res.Error, strings.TrimSpace(out))
	for _, p := range res.Enforcement.Runtime {
		t.Logf("EXPERIMENT the %s runs as %d:%d on the host", p.Role, p.UID, p.GID)
	}
}

func TestACommandThatIsNotThereAndOneRunscRejects(t *testing.T) {
	runsc := requireHost(t)
	w := newWorld(t, runsc, true, nil)
	sb := w.start(t)

	res, err := sb.Exec(context.Background(), []string{"nothing-here"}, sandbox.ExecOptions{})
	if err != nil || res.Status != sandbox.StatusExecFailed || res.ExitCode != sandbox.ExitNotFound {
		t.Errorf("unknown command: %+v, %v", res, err)
	}
	// A file that is executable and is not a program: runsc cannot run it,
	// and that is a failure of the set-up, not an exit code.
	res, err = sb.Exec(context.Background(), []string{"garbage"}, sandbox.ExecOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("a file that is not a program: status %s, exit %d, error %q", res.Status, res.ExitCode, res.Error)
	switch {
	case res.Status == sandbox.StatusSetupFailed && res.Error != "":
	case res.Status == sandbox.StatusExecFailed:
	default:
		t.Errorf("a file that is not a program ended %s with the exit code %d (%q): a runsc failure must not read as the command's exit status", res.Status, res.ExitCode, res.Error)
	}
}

func TestStopping(t *testing.T) {
	runsc := requireHost(t)

	t.Run("a context cancelled before the container exists", func(t *testing.T) {
		w := newWorld(t, runsc, true, nil)
		sb := w.start(t)
		ctx, cancel := context.WithCancel(context.Background())
		go func() { time.Sleep(20 * time.Millisecond); cancel() }()
		started := time.Now()
		res, err := sb.Exec(ctx, []string{"probe", insideArg, "hold", "1000"}, sandbox.ExecOptions{})
		if err != nil || res.Status != sandbox.StatusKilled || res.KillReason != sandbox.KillCancelled {
			t.Fatalf("%+v, %v", res, err)
		}
		if d := time.Since(started); d > 5*time.Second {
			t.Errorf("Exec returned after %v, want under 5 s", d)
		}
	})
	t.Run("Stop during a long command", func(t *testing.T) {
		w := newWorld(t, runsc, true, nil)
		sb := w.start(t)
		done := make(chan sandbox.Result, 1)
		go func() {
			res, _ := sb.Exec(context.Background(), []string{"probe", insideArg, "hold", "1000"}, sandbox.ExecOptions{})
			done <- res
		}()
		time.Sleep(3 * time.Second)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		started := time.Now()
		if err := sb.Stop(ctx); err != nil {
			t.Fatalf("Stop: %v", err)
		}
		res := <-done
		if res.Status != sandbox.StatusKilled || res.KillReason != sandbox.KillStopped {
			t.Errorf("%+v", res)
		}
		t.Logf("Stop took %v", time.Since(started))
	})
	t.Run("the wall limit", func(t *testing.T) {
		w := newWorld(t, runsc, true, func(s *sandbox.Spec) { s.Limits.Wall = sandbox.AtMost(int64(time.Second)) })
		sb := w.start(t)
		res, _ := run(t, sb, "hold", "1000")
		if res.Status != sandbox.StatusKilled || res.KillReason != sandbox.KillWallTimeout {
			t.Errorf("%+v", res)
		}
	})
	t.Run("a memory hog", func(t *testing.T) {
		w := newWorld(t, runsc, true, func(s *sandbox.Spec) { s.Limits.MemoryBytes = sandbox.AtMost(256 << 20) })
		sb := w.start(t)
		res, out := run(t, sb, "hog", "2048")
		if res.Status != sandbox.StatusKilled || res.KillReason != sandbox.KillOOM {
			t.Errorf("%+v, output %q", res, out)
		}
		if res.Counters.OOMKills == nil || *res.Counters.OOMKills == 0 {
			t.Errorf("counters %+v: want the kill counted", res.Counters)
		}
	})
}

func TestInsideTheSandbox(t *testing.T) {
	runsc := requireHost(t)
	w := newWorld(t, runsc, true, nil)
	sb := w.start(t)
	if _, out := run(t, sb, "alg"); strings.Contains(out, "socket(AF_ALG): ok") {
		t.Errorf("socket(AF_ALG) was not refused: %q", out)
	}
	if _, out := run(t, sb, "connect", "1.1.1.1:80"); strings.Contains(out, "connected") {
		t.Errorf("a direct connection went out: %q", out)
	}
}

// A syscall profile is installed by runsc from the configuration, not by this
// package, and nothing else shows that it is in force: so a call that the
// profile refuses is made inside, and it must fail, where under the profile
// off it is not refused by the profile. The Sentry emulates user namespaces,
// and this backend refuses them only through the profile: the second half
// records what the profile off does, and gates nothing.
func TestTheSyscallProfileIsInForceInsideAndNestedUserNamespacesAreTheProfilesToRefuse(t *testing.T) {
	runsc := requireHost(t)
	w := newWorld(t, runsc, true, nil)
	sb := w.start(t)
	res, out := run(t, sb, "userns")
	t.Logf("under the profile default: status %s, %q", res.Status, strings.TrimSpace(out))
	if strings.Contains(out, "CLONE_NEWUSER): ok") {
		t.Errorf("a user namespace was created under the profile default: %q", out)
	}
	if !strings.Contains(out, "operation not permitted") && !strings.Contains(out, "function not implemented") {
		t.Errorf("the call was not refused with EPERM or ENOSYS: %q (status %s, error %q)", out, res.Status, res.Error)
	}

	w = newWorld(t, runsc, true, func(s *sandbox.Spec) { s.SyscallProfile = policy.ProfileOff })
	sb = w.start(t)
	res, out = run(t, sb, "userns")
	t.Logf("EXPERIMENT under the profile off: status %s, %q (the backend withdraws userns.nested for this reason)", res.Status, strings.TrimSpace(out))
}

// The smallest memory limit is enough to boot a command that does nothing,
// and a task limit is not offered.
func TestMinimumMemoryAndNoTaskLimit(t *testing.T) {
	runsc := requireHost(t)
	w := newWorld(t, runsc, true, func(s *sandbox.Spec) { s.Limits.MemoryBytes = sandbox.AtMost(gvisor.MinMemoryBytes) })
	sb := w.start(t)
	if res, out := run(t, sb, "exit", "0"); res.Status != sandbox.StatusExited || res.ExitCode != 0 {
		t.Errorf("at the minimum memory: %+v, output %q", res, out)
	}

	w2 := newWorld(t, runsc, true, func(s *sandbox.Spec) { s.Limits.PIDs = sandbox.AtMost(100) })
	if _, err := w2.backend.Start(context.Background(), w2.spec); !errors.Is(err, sandbox.ErrUnsupported) {
		t.Errorf("a task limit: %v, want ErrUnsupported", err)
	}
}
