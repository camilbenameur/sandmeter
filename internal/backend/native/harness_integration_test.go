//go:build integration && linux

package native_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/backend/native"
	"github.com/camilbenameur/sandmeter/internal/cgroup"
	"github.com/camilbenameur/sandmeter/internal/hidden"
	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/internal/sandbox/sandboxtest"
	"github.com/camilbenameur/sandmeter/internal/state"
	"github.com/camilbenameur/sandmeter/internal/testhost"
)

// These tests build real sandboxes: they need root, the unified cgroup
// hierarchy and the overlay file system, and they were written to run on the
// root job of the CI, where they are run. They were not run where they were
// written.
//
// The test binary is its own image: it is copied into a layer as /helper and
// run inside the sandbox, where it reports what it finds. The binary must be
// built without cgo (CGO_ENABLED=0): the backend refuses to run otherwise,
// and so the tests fail early with a message that says so.
//
// Descriptor 3 of the test process is left alone: a CI runner may hand one
// down, and nothing here assumes it is closed.

// helperName is argv[0] of the helper inside the sandbox.
const helperName = "/helper"

// Environment variables that turn the test binary into another program.
const (
	// supervisorEnv makes the binary a supervisor that starts a sandbox, says
	// where its cgroup is, and then waits to be killed.
	supervisorEnv = "SANDMETER_NATIVE_TEST_SUPERVISOR"
	// hostNSEnv makes the binary try to start a sandbox without a private
	// mount namespace.
	hostNSEnv = "SANDMETER_NATIVE_TEST_HOSTNS"
	// parentEnv names the cgroup parent of a binary that runs as another
	// program of the test: the parent a supervisor puts its sessions under
	// is its own, not the one of the test that started it.
	parentEnv = "SANDMETER_NATIVE_TEST_PARENT"
)

func TestMain(m *testing.M) {
	// First: the hidden entry points, as every program that starts a sandbox
	// does.
	hidden.Dispatch(os.Args)
	if len(os.Args) > 1 && os.Args[0] == helperName {
		os.Exit(runHelper(os.Args[1]))
	}
	if cgoBuild {
		fmt.Fprintln(os.Stderr, "the native backend's tests must be built with CGO_ENABLED=0: Go cannot drop privileges on every thread of a program built with cgo")
		os.Exit(1)
	}
	if v := os.Getenv(hostNSEnv); v != "" {
		os.Exit(startInHostNamespace(v))
	}
	if err := state.EnterPrivateMountNS(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if v := os.Getenv(supervisorEnv); v != "" {
		os.Exit(runSupervisor(v))
	}
	os.Exit(testhost.Main(m))
}

// parentName is the cgroup parent of the tests of this process, below the
// cgroup root. A test binary that runs as another program (the supervisor
// that the test kills) is given its parent by the environment: its own pid
// would name a group that the test that started it never looks at.
func parentName() string {
	if v := os.Getenv(parentEnv); v != "" {
		return v
	}
	return fmt.Sprintf("sandmeter-native-test-%d", os.Getpid())
}

// rig is what one test runs in.
type rig struct {
	t       *testing.T
	backend sandbox.Backend
	layer   string
}

// newRig declares what the test needs, starts the comparison of the host and
// makes a backend and an image layer that holds the helper.
func newRig(t *testing.T) *rig {
	t.Helper()
	testhost.Require(t, testhost.Root, testhost.Cgroup2, testhost.Overlay)
	testhost.AssertClean(t, testhost.Scope{CgroupParents: []string{parentName()}})
	b, err := native.NewBackend(native.Config{CgroupParent: filepath.Join(cgroup.Root, parentName())})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if p, err := cgroup.OpenParent(filepath.Join(cgroup.Root, parentName())); err == nil {
			if err := p.Destroy(ctx); err != nil {
				t.Errorf("destroy the parent cgroup: %v", err)
			}
		}
	})
	return &rig{t: t, backend: b, layer: makeLayer(t)}
}

// makeLayer makes an image layer that holds the helper and a file that is not
// executable.
func makeLayer(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "layer")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer self.Close()
	dst, err := os.OpenFile(filepath.Join(dir, "helper"), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, self); err != nil {
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "data"), []byte("not a program\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// The mount points of the pseudo file systems, and the two directories
	// that stay writable under a read-only root.
	for _, d := range []string{"proc", "sys", "dev", "tmp", "workspace"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(dir, "tmp"), 0o1777); err != nil {
		t.Fatal(err)
	}
	// The files of a layer belong to the ids the sandbox maps to its root.
	base := int(layout.DefaultIDBase)
	err = filepath.WalkDir(dir, func(path string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(path, base, base)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// spec returns a Spec for a sandbox of the rig, with the limits of the test
// changed by mutate.
func (r *rig) spec(mutate func(*sandbox.Spec)) sandbox.Spec {
	s := sandboxtest.NewSpec(r.t)
	s.Layers = []string{r.layer}
	s.Hostname = "native-test"
	if mutate != nil {
		mutate(&s)
	}
	return s
}

// start starts a sandbox and stops it when the test ends.
func (r *rig) start(mutate func(*sandbox.Spec)) sandbox.Sandbox {
	r.t.Helper()
	sb, err := r.backend.Start(context.Background(), r.spec(mutate))
	if err != nil {
		r.t.Fatalf("start a sandbox: %v", err)
	}
	r.t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := sb.Stop(ctx); err != nil {
			r.t.Errorf("stop the sandbox: %v", err)
		}
	})
	return sb
}

// overProc shows the supervisor, which is this test process, a file of
// /proc/sys with the content given, for the rest of the test. The file is
// mounted over it in this process's private mount namespace: nothing of the
// host's setting changes, no other process sees it, and the sandboxes, which
// mount a procfs of their own, do not either. The backend reads these files
// by their path to know what the host allows, so this is how a test gives it
// a host it does not have: one that pipes crashes to a handler, or whose
// inotify limit is the stock one.
func overProc(t *testing.T, target, content string) {
	t.Helper()
	src := filepath.Join(t.TempDir(), "value")
	if err := os.WriteFile(src, []byte(content+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount(src, target, "", unix.MS_BIND, ""); err != nil {
		t.Fatalf("show %q as the content of %s: %v", content, target, err)
	}
	// Cleanups run last in, first out: the mount is gone before the
	// directory of its source is removed, and before the comparison of the
	// host that newRig registered first.
	t.Cleanup(func() {
		if err := unix.Unmount(target, 0); err != nil {
			t.Errorf("unmount %s: %v", target, err)
		}
	})
}

// corePatternFile is the setting of the host that the profile off depends on.
const corePatternFile = "/proc/sys/kernel/core_pattern"

// bufs collects the output of a command.
type bufs struct{ out, err strings.Builder }

func (b *bufs) opts(o sandbox.ExecOptions) sandbox.ExecOptions {
	o.Stdout, o.Stderr = &b.out, &b.err
	return o
}

// exec runs a command of the helper and returns its result and output.
func exec1(t *testing.T, sb sandbox.Sandbox, opts sandbox.ExecOptions, argv ...string) (sandbox.Result, *bufs) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b := &bufs{}
	res, err := sb.Exec(ctx, argv, b.opts(opts))
	if err != nil {
		t.Fatalf("Exec %v: %v", argv, err)
	}
	if res.CleanupErr != nil {
		t.Errorf("the teardown of %v failed: %v", argv, res.CleanupErr)
	}
	return res, b
}

// helper runs one mode of the helper.
func helper(t *testing.T, sb sandbox.Sandbox, opts sandbox.ExecOptions, mode string, args ...string) (sandbox.Result, *bufs) {
	t.Helper()
	return exec1(t, sb, opts, append([]string{helperName, mode}, args...)...)
}

// wantExited fails the test unless the command exited with the status.
func wantExited(t *testing.T, res sandbox.Result, code int) {
	t.Helper()
	if res.Status != sandbox.StatusExited || res.ExitCode != code {
		t.Fatalf("result %s exit %d signal %d kill %q error %q, want exited with %d", res.Status, res.ExitCode, res.Signal, res.KillReason, res.Error, code)
	}
}

// readReport decodes the report of the helper's report mode.
func readReport(t *testing.T, b *bufs) report {
	t.Helper()
	var r report
	if err := json.Unmarshal([]byte(b.out.String()), &r); err != nil {
		t.Fatalf("the report of the helper is not JSON: %v\nstdout: %q\nstderr: %q", err, b.out.String(), b.err.String())
	}
	return r
}

// runSupervisor is the body of the supervisor that the test kills: it starts
// a sandbox that sleeps, prints the path of its cgroup session and waits.
func runSupervisor(dir string) int {
	fail := func(err error) int {
		fmt.Fprintln(os.Stdout, "error:", err)
		return 1
	}
	b, err := native.NewBackend(native.Config{CgroupParent: filepath.Join(cgroup.Root, parentName())})
	if err != nil {
		return fail(err)
	}
	spec := sandboxtest.NewSpec(&plainTB{dir: dir})
	spec.Layers = []string{filepath.Join(dir, "layer")}
	spec.Dir = filepath.Join(dir, "session")
	if err := os.Mkdir(spec.Dir, 0o700); err != nil {
		return fail(err)
	}
	sb, err := b.Start(context.Background(), spec)
	if err != nil {
		return fail(err)
	}
	fmt.Fprintln(os.Stdout, "started")
	_, err = sb.Exec(context.Background(), []string{helperName, "sleep"}, sandbox.ExecOptions{})
	return fail(fmt.Errorf("the command ended: %v", err))
}

// startInHostNamespace is the body of a process that did not make itself a
// private mount namespace and tries to start a sandbox.
func startInHostNamespace(dir string) int {
	b, err := native.NewBackend(native.Config{CgroupParent: filepath.Join(cgroup.Root, parentName())})
	if err != nil {
		fmt.Println("error:", err)
		return 1
	}
	spec := sandboxtest.NewSpec(&plainTB{dir: dir})
	spec.Dir = filepath.Join(dir, "session")
	if err := os.Mkdir(spec.Dir, 0o700); err != nil {
		fmt.Println("error:", err)
		return 1
	}
	if _, err := b.Start(context.Background(), spec); err != nil {
		fmt.Println("refused:", err)
		return 0
	}
	fmt.Println("started")
	return 1
}

// plainTB is the minimum of testing.TB that sandboxtest.NewSpec uses, for the
// programs that run outside a test.
type plainTB struct {
	testing.TB
	dir string
}

func (p *plainTB) Helper()         {}
func (p *plainTB) TempDir() string { return p.dir }
func (p *plainTB) Fatalf(f string, a ...any) {
	fmt.Fprintf(os.Stderr, f+"\n", a...)
	os.Exit(1)
}

// rerun starts this test binary as another program with the environment
// variable set, and returns the command, not yet started. More variables, as
// NAME=value, may follow.
func rerun(name, value string, more ...string) *exec.Cmd {
	cmd := exec.Command("/proc/self/exe")
	cmd.Env = append(append(os.Environ(), name+"="+value), more...)
	return cmd
}

// syncBuf is a writer that the supervisor writes to and a test reads from
// another goroutine. Its first channel closes at the first byte: a helper
// mode that prints a line when it is ready is thereby a signal the test can
// wait for, in place of a sleep.
type syncBuf struct {
	mu    sync.Mutex
	b     strings.Builder
	once  sync.Once
	first chan struct{}
}

func newSyncBuf() *syncBuf { return &syncBuf{first: make(chan struct{})} }

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	s.b.Write(p)
	s.mu.Unlock()
	s.once.Do(func() { close(s.first) })
	return len(p), nil
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// running is a command that was started from a goroutine of its own.
type running struct {
	out  *syncBuf
	done chan runResult
}

// runResult is what Exec returned.
type runResult struct {
	res sandbox.Result
	err error
}

// startCmd starts argv in the sandbox in the background. Its output is
// collected in out, whatever opts say of Stdout.
func startCmd(ctx context.Context, sb sandbox.Sandbox, opts sandbox.ExecOptions, argv ...string) *running {
	r := &running{out: newSyncBuf(), done: make(chan runResult, 1)}
	opts.Stdout = r.out
	go func() {
		res, err := sb.Exec(ctx, argv, opts)
		r.done <- runResult{res, err}
	}()
	return r
}

// waitReady returns when the command has written its first byte, which the
// helper modes that stay alive do once they are in their final state: after
// that, a test may stop, cancel or wait for the clock.
func (r *running) waitReady(t *testing.T) {
	t.Helper()
	select {
	case <-r.out.first:
	case rr := <-r.done:
		t.Fatalf("the command ended before it was ready: status %s kill %q error %q (%v)", rr.res.Status, rr.res.KillReason, rr.res.Error, rr.err)
	case <-time.After(time.Minute):
		t.Fatal("the command was not ready within a minute")
	}
}

// wait returns the result of the command, or fails the test after d.
func (r *running) wait(t *testing.T, d time.Duration) sandbox.Result {
	t.Helper()
	select {
	case rr := <-r.done:
		if rr.err != nil {
			t.Fatalf("Exec: %v", rr.err)
		}
		if rr.res.CleanupErr != nil {
			t.Errorf("the teardown failed: %v", rr.res.CleanupErr)
		}
		return rr.res
	case <-time.After(d):
		t.Fatalf("the command did not end within %v", d)
	}
	return sandbox.Result{}
}
