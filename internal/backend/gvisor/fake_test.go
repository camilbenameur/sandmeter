//go:build linux

package gvisor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/cgroup"
	"github.com/camilbenameur/sandmeter/internal/ids"
	"github.com/camilbenameur/sandmeter/internal/layers"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/internal/sandbox/sandboxtest"
)

// The doubles of the host. The logic around the host is tested against them,
// and against a runsc that is a shell script.

// scriptBodies are the bodies of the sub-commands of a fake runsc, in shell.
// The variable $log is the file runsc was told to log to, and $dbg the debug
// log. A run ends, as the real runsc does when it ends with the status of the
// sandbox, with a line in the debug log, unless noWitness is set or the body
// replaces the shell (exec) or the process is killed.
type scriptBodies struct {
	run, kill, del string
	noWitness      bool
}

// fakeRunsc writes a runsc that answers --version and runs the bodies, and
// returns its path.
func fakeRunsc(t *testing.T, version string, b scriptBodies) string {
	t.Helper()
	if b.run == "" {
		b.run = "exit 0"
	}
	if b.kill == "" {
		b.kill = "exit 0"
	}
	if b.del == "" {
		b.del = "exit 0"
	}
	witness := `trap 'echo "I1208 10:00:00.000000 1 cli.go:1] Exiting with status: $?" >> "$dbg"' EXIT`
	if b.noWitness {
		witness = ":"
	}
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then
  %s
  exit 0
fi
sub=""; log=""; dbg=""
for a in "$@"; do
  case "$a" in
    --log=*) log="${a#--log=}" ;;
    --debug-log=*) dbg="${a#--debug-log=}" ;;
    -*) ;;
    *) if [ -z "$sub" ]; then sub="$a"; fi ;;
  esac
done
case "$sub" in
  run) %s
    %s ;;
  kill) %s ;;
  delete) %s ;;
esac
`, version, witness, b.run, b.kill, b.del)
	path := filepath.Join(t.TempDir(), "runsc")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// versionLine is the line a runsc of the release prints.
func versionLine(release string) string {
	return fmt.Sprintf("echo 'runsc version %s'", release)
}

// trustedFS is a file system in which every file belongs to root and nobody
// else can write it, except the paths in the maps.
type trustedFS struct {
	regular map[string]bool
	meta    map[string]fileMeta
	links   map[string]string
	// dirs lists the names in the directories that have a listing.
	dirs map[string][]string
}

func (f trustedFS) ReadDir(path string, limit int) ([]string, error) {
	names := f.dirs[path]
	if len(names) > limit {
		names = names[:limit]
	}
	return names, nil
}

func (f trustedFS) Lstat(path string) (fileMeta, error) {
	if m, ok := f.meta[path]; ok {
		return m, nil
	}
	// A directory of helper programs exists only where a test says so.
	if filepath.Base(path) == sidecarDir {
		if _, ok := f.dirs[path]; !ok {
			return fileMeta{}, &fs.PathError{Op: "lstat", Path: path, Err: fs.ErrNotExist}
		}
	}
	if f.regular[path] {
		return fileMeta{Mode: 0o755}, nil
	}
	return fileMeta{Mode: os.ModeDir | 0o755}, nil
}

func (f trustedFS) EvalSymlinks(path string) (string, error) {
	if to, ok := f.links[path]; ok {
		return to, nil
	}
	return path, nil
}

// fakeLeaf is a group that holds no process.
type fakeLeaf struct {
	mu      sync.Mutex
	kills   int
	removed int
	killErr error
	// removeErrs are the answers of the first calls of Remove, in order: a
	// call after the list is used up succeeds.
	removeErrs []error
	removeTry  int
	// ctxErr is the state of the context of the last Kill and Remove: a
	// release that was given a context that had ended shows here.
	killCtxErr, removeCtxErr error
	counters                 sandbox.Counters
	procs                    []int
}

func (l *fakeLeaf) Open() (*os.File, error) { return nil, nil }
func (l *fakeLeaf) Kill(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.kills++
	l.killCtxErr = ctx.Err()
	return l.killErr
}
func (l *fakeLeaf) Remove(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.removeTry++
	l.removeCtxErr = ctx.Err()
	if l.removeTry <= len(l.removeErrs) {
		if err := l.removeErrs[l.removeTry-1]; err != nil {
			return err
		}
	}
	l.removed++
	return nil
}
func (l *fakeLeaf) Counters() (sandbox.Counters, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.counters, nil
}
func (l *fakeLeaf) Procs() ([]int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]int(nil), l.procs...), nil
}
func (l *fakeLeaf) killCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.kills
}

// fakeGroup is a session group.
type fakeGroup struct {
	mu      sync.Mutex
	limits  sandbox.Limits
	leaves  []*fakeLeaf
	next    func() *fakeLeaf
	removed int
	rmErr   error
	applied *cgroup.Applied
}

func (g *fakeGroup) NewLeaf(name string) (cgLeaf, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	l := &fakeLeaf{}
	if g.next != nil {
		l = g.next()
	}
	g.leaves = append(g.leaves, l)
	return l, nil
}

func (g *fakeGroup) ReadBack() (cgroup.Applied, error) {
	if g.applied != nil {
		return *g.applied, nil
	}
	a := cgroup.Applied{CPUMax: "max 100000", MemoryMax: "max", MemorySwapMax: "0", PIDsMax: "max"}
	if v, limited := g.limits.MemoryBytes.Get(); limited {
		a.MemoryMax = fmt.Sprint(v)
	}
	if _, limited := g.limits.CPUMillis.Get(); limited {
		a.CPUMax = "100000 100000"
	}
	if v, limited := g.limits.PIDs.Get(); limited {
		a.PIDsMax = fmt.Sprint(v)
	}
	return a, nil
}

func (g *fakeGroup) Remove(context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.removed++
	err := g.rmErr
	g.rmErr = nil
	return err
}

type fakeParent struct{ group *fakeGroup }

func (p fakeParent) NewSession(_ ids.ID, limits sandbox.Limits, _ int64) (cgSession, error) {
	p.group.limits = limits
	return p.group, nil
}

// fakeMounted is a mounted root: a directory of the test.
type fakeMounted struct {
	root       string
	unmounts   int
	unmountErr error
	// ctxErr is the state of the context of the last Unmount.
	ctxErr error
}

func (m *fakeMounted) Root() string    { return m.root }
func (m *fakeMounted) Options() string { return "rw,nosuid,nodev" }
func (m *fakeMounted) Unmount(ctx context.Context) error {
	m.unmounts++
	m.ctxErr = ctx.Err()
	return m.unmountErr
}

// fakeTree is the layers of a session.
type fakeTree struct {
	// mountDelay is how long a mount takes.
	mountDelay time.Duration
	mu         sync.Mutex
	root       string
	mounted    *fakeMounted
	mounts     int
	closeErr   []error
	closes     int
	snaps      int
}

func (t *fakeTree) Mount(context.Context) (mountedRoot, error) {
	time.Sleep(t.mountDelay)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.mounts++
	t.mounted = &fakeMounted{root: t.root}
	return t.mounted, nil
}
func (t *fakeTree) Snapshot() (ids.ID, error) {
	t.snaps++
	return ids.New()
}
func (t *fakeTree) Restore(sandbox.Base) error { return nil }
func (t *fakeTree) Layers() (sandbox.LayerView, error) {
	return sandbox.LayerView{Upper: filepath.Join(t.root, "upper")}, nil
}
func (t *fakeTree) Close(context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closes++
	if len(t.closeErr) > 0 {
		err := t.closeErr[0]
		t.closeErr = t.closeErr[1:]
		return err
	}
	return nil
}

// fakeFloor is a free-space guard that can be made to fail.
type fakeFloor struct {
	mu      sync.Mutex
	err     error
	cross   chan struct{}
	closed  int
	closeFn func() error
}

func (f *fakeFloor) Check() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.err
}

func (f *fakeFloor) Watch(ctx context.Context, _ time.Duration, onCross func(error)) {
	select {
	case <-ctx.Done():
	case <-f.cross:
		onCross(errors.New("the floor was crossed"))
	}
}

func (f *fakeFloor) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed++
	if f.closeFn != nil {
		return f.closeFn()
	}
	return nil
}

// rig is a backend on doubles and what it was built from.
type rig struct {
	t      *testing.T
	b      *backend
	sys    system
	group  *fakeGroup
	tree   *fakeTree
	floor  *fakeFloor
	runsc  string
	blk    *blocker
	chowns []string
	// leaf, when set, is the leaf of every command.
	leaf *fakeLeaf
}

// newRig builds a backend whose runsc is the script made from bodies, on the
// default settings of the doubles: the id base can search the session
// directory, the process is in a private mount namespace.
func newRig(t *testing.T, bodies scriptBodies) *rig {
	t.Helper()
	r := &rig{t: t, group: &fakeGroup{}, tree: &fakeTree{root: t.TempDir()}, floor: &fakeFloor{cross: make(chan struct{})}}
	r.leaf = &fakeLeaf{}
	r.group.next = func() *fakeLeaf { return r.leaf }
	r.runsc = fakeRunsc(t, versionLine("release-20261019.0"), bodies)
	for _, d := range []string{"bin", "tmp", "workspace", "etc"} {
		if err := os.MkdirAll(filepath.Join(r.tree.root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(r.tree.root, "bin", "true"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.sys = system{
		fs:               trustedFS{regular: map[string]bool{r.runsc: true}},
		run:              runHelper,
		inPrivateMountNS: func() bool { return true },
		openParent:       func(string) (cgParent, error) { return fakeParent{r.group}, nil },
		createTree:       func(string, layers.Config) (layerTree, error) { return r.tree, nil },
		openFloor:        func(string, int64, int64) (floorGuard, error) { return r.floor, nil },
		runtimeProcs:     func([]int) []sandbox.RuntimeProcess { return nil },
		unsearchable:     func(string, uint32, uint32) (*blocker, error) { return r.blk, nil },
		chown: func(p string, uid, gid int) error {
			r.chowns = append(r.chowns, fmt.Sprintf("%s %d:%d", filepath.Base(p), uid, gid))
			return nil
		},
		killInterval:  20 * time.Millisecond,
		floorInterval: 10 * time.Millisecond,
	}
	return r
}

// build makes the backend from the rig's doubles.
func (r *rig) build(cfg Config) *backend {
	r.t.Helper()
	if cfg.Runsc == "" {
		cfg.Runsc = r.runsc
	}
	b, err := newBackend(cfg, r.sys)
	if err != nil {
		r.t.Fatal(err)
	}
	r.b = b
	return b
}

// spec returns a Spec that the doubles accept.
func (r *rig) spec() sandbox.Spec {
	s := sandboxtest.NewSpec(r.t)
	s.Limits.PIDs = sandbox.NoLimit()
	s.Env = []string{"PATH=/bin:/usr/bin"}
	return s
}

// start makes the backend and starts a session on spec.
func (r *rig) start(spec sandbox.Spec) *session {
	r.t.Helper()
	if r.b == nil {
		r.build(Config{})
	}
	sb, err := r.b.Start(context.Background(), spec)
	if err != nil {
		r.t.Fatalf("Start: %v", err)
	}
	s := sb.(*session)
	r.t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = s.Stop(ctx)
	})
	return s
}

// within fails the test if f does not return in d.
func within(t *testing.T, d time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s did not return within %v", what, d)
	}
}
