//go:build linux

// Package native is the backend written directly on Linux primitives:
// user, PID, mount, UTS, IPC, network and cgroup namespaces, pivot_root,
// overlayfs, cgroups v2, a seccomp filter, a reduced capability set, and a
// veth pair with nftables egress rules. It does not use runc or any
// container runtime.
//
// Each Exec starts a fresh set of namespaces whose PID 1 is the command
// itself; when it exits, the kernel kills everything left in the sandbox.
// What persists between Execs is the filesystem (the overlay's upper layer).
package native

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/cgroup"
	"github.com/camilbenameur/sandmeter/internal/claim"
	"github.com/camilbenameur/sandmeter/internal/iox"
	"github.com/camilbenameur/sandmeter/internal/layers"
	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/internal/netpolicy"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
	"github.com/camilbenameur/sandmeter/internal/vnet"
)

// Options configure the backend. Zero values select the defaults.
type Options struct {
	// StateDir holds per-sandbox runtime state. Default /run/sandmeter.
	StateDir string
	// CgroupParent is the cgroup under which every command gets its own group.
	CgroupParent string
	// IDShift is the host uid/gid that root inside the sandbox maps to; 65536
	// ids starting there are mapped. It must match the ownership of the image
	// layers. Default layout.DefaultIDBase.
	IDShift uint32
	// OutputLimit caps captured stdout and stderr, each. Default 1 MiB.
	OutputLimit int
}

func (o *Options) defaults() {
	if o.StateDir == "" {
		o.StateDir = "/run/sandmeter"
	}
	if o.CgroupParent == "" {
		o.CgroupParent = cgroup.DefaultParent
	}
	if o.IDShift == 0 {
		o.IDShift = layout.DefaultIDBase
	}
	if o.OutputLimit == 0 {
		o.OutputLimit = 1 << 20
	}
}

// IDRange is the number of uids and gids mapped into the sandbox.
const IDRange = 65536

// Backend is the native backend. Create it with New.
type Backend struct {
	opts Options
	host Host
}

// New probes the host and returns a backend.
func New(opts Options) *Backend {
	opts.defaults()
	return &Backend{opts: opts, host: ProbeHost()}
}

// Name is the backend name used in policies, receipts and the CLI.
func (b *Backend) Name() string { return "native" }

// Capabilities reports what this backend enforces on this host.
func (b *Backend) Capabilities() sandbox.Capabilities {
	c := sandbox.Capabilities{
		Backend:      "native",
		Isolation:    "linux-namespaces",
		CPULimit:     true,
		MemoryLimit:  true,
		PIDsLimit:    true,
		WallTimeout:  true,
		Networks:     []sandbox.NetworkMode{sandbox.NetworkNone, sandbox.NetworkAllowlist},
		ReadOnlyRoot: true,
		Seccomp:      true,
		DropCaps:     true,
		Snapshot:     true,
		NeedsRoot:    true,
	}
	if !b.host.Root {
		c.Notes = append(c.Notes, "not running as root: the native backend cannot start")
	}
	if !b.host.Cgroup2 {
		c.Notes = append(c.Notes, "cgroup v2 is not mounted at /sys/fs/cgroup")
	}
	if n := cgroup.SwapCaveat("/sys/fs/cgroup"); n != "" {
		c.Notes = append(c.Notes, n)
	}
	if b.host.AppArmorRestrictsUserns {
		c.Notes = append(c.Notes, "kernel.apparmor_restrict_unprivileged_userns=1: rootless mode is unavailable on this host")
	}
	return c
}

// Start mounts the sandbox filesystem. Commands run with Exec.
func (b *Backend) Start(ctx context.Context, spec sandbox.Spec) (sandbox.Sandbox, error) {
	if !b.host.Root {
		return nil, errors.New("native: must run as root")
	}
	if len(spec.Layers) == 0 {
		return nil, errors.New("native: spec has no image layers")
	}
	// The init runs as the sandbox uid and reaches the overlay through this
	// path, so every directory on it must be traversable (x for others). 0711
	// allows traversal without listing.
	if err := os.MkdirAll(b.opts.StateDir, 0o711); err != nil {
		return nil, fmt.Errorf("native: %w", err)
	}
	if err := os.Chmod(b.opts.StateDir, 0o711); err != nil {
		return nil, fmt.Errorf("native: %w", err)
	}
	if err := checkTraversable(b.opts.StateDir); err != nil {
		return nil, fmt.Errorf("native: %w", err)
	}
	if err := cgroup.EnsureParent(b.opts.CgroupParent); err != nil {
		return nil, fmt.Errorf("native: %w", err)
	}
	id, err := newID()
	if err != nil {
		return nil, err
	}
	s := &Sandbox{b: b, id: id, spec: spec, dir: filepath.Join(b.opts.StateDir, id)}
	if spec.Network == sandbox.NetworkAllowlist {
		if err := netpolicy.CheckForwarding(); err != nil {
			return nil, fmt.Errorf("native: %w", err)
		}
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		netpolicy.WarnForwardBlocked(rctx, os.Stderr)
		s.dests, s.hosts, err = netpolicy.Resolve(rctx, spec.Allow, nil)
		if err != nil {
			return nil, fmt.Errorf("native: resolve allowlist: %w", err)
		}
	}
	var hosts []byte
	for _, h := range s.hosts {
		hosts = append(hosts, fmt.Sprintf("%s %s\n", h.IP, h.Name)...)
	}
	// Before the first thing on the host that a killed process would leave.
	s.claim, err = claim.Take(s.dir + ".lock")
	if err != nil {
		return nil, fmt.Errorf("native: %w", err)
	}
	s.stack, err = newStack(s.dir, spec.Layers, b.opts.IDShift, hosts)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("native: %w", err), s.claim.Release())
	}
	return s, nil
}

// checkTraversable fails if a directory on the path to dir does not let
// other users through, with a message that says which one.
func checkTraversable(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	for p := abs; ; p = filepath.Dir(p) {
		st, err := os.Stat(p)
		if err != nil {
			return err
		}
		if st.Mode().Perm()&0o001 == 0 {
			return fmt.Errorf("%s is mode %o: the sandbox user cannot traverse it to reach its root filesystem (needs o+x, e.g. 0711)", p, st.Mode().Perm())
		}
		if p == "/" {
			return nil
		}
	}
}

func newID() (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("native: id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// filesystem is what a sandbox needs of its layers.Stack.
type filesystem interface {
	Layers() (string, []string)
	Merged() string
	DiffBase() string
	Snapshot() (string, error)
	Restore(id string) error
	Close() error
}

// Sandbox is one native sandbox.
type Sandbox struct {
	b     *Backend
	id    string
	spec  sandbox.Spec
	dir   string
	claim *claim.Claim // held for as long as the sandbox has anything on the host
	stack filesystem
	dests []netpolicy.Dest
	hosts []netpolicy.HostEntry

	mu      sync.Mutex // serialises Exec, Snapshot, Restore, Stop
	execs   int
	closing bool // Stop was called: nothing runs on the filesystem again
	closed  bool // the filesystem was released
	// left: a command could not remove something it made on the host. The
	// claim then stays, for "sandmeterd gc".
	left bool
}

// removed takes note of the outcome of one removal. The caller holds s.mu.
func (s *Sandbox) removed(err error) {
	if err != nil {
		s.left = true
	}
}

// newCgroup is cgroup.New and newStack is layers.New. The tests replace them.
var (
	newCgroup = cgroup.New
	newStack  = layers.New
)

// ID returns the sandbox ID.
func (s *Sandbox) ID() string { return s.id }

// Layers returns the overlay layers for the receipt diff.
func (s *Sandbox) Layers() (string, []string) { return s.stack.Layers() }

// Merged is the mounted root filesystem on the host.
func (s *Sandbox) Merged() string { return s.stack.Merged() }

// DiffBase names the layer the diff is relative to.
func (s *Sandbox) DiffBase() string { return s.stack.DiffBase() }

// Snapshot freezes the writable layer.
func (s *Sandbox) Snapshot(ctx context.Context) (sandbox.SnapshotID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return "", errors.New("native: sandbox stopped")
	}
	id, err := s.stack.Snapshot()
	return sandbox.SnapshotID(id), err
}

// Restore resets the writable layer to a snapshot, or to the image with "image".
func (s *Sandbox) Restore(ctx context.Context, id sandbox.SnapshotID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return errors.New("native: sandbox stopped")
	}
	return s.stack.Restore(string(id))
}

// Stop releases the filesystem. Nothing runs between Execs, so there is no
// process to kill. A call that failed can be made again.
func (s *Sandbox) Stop(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closing = true
	if err := s.stack.Close(); err != nil {
		return err
	}
	s.closed = true
	if s.left {
		return s.claim.Close()
	}
	return s.claim.Release()
}

// Exec runs argv in fresh namespaces on top of the sandbox filesystem.
func (s *Sandbox) Exec(ctx context.Context, argv []string) (sandbox.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return sandbox.Result{}, errors.New("native: sandbox stopped")
	}
	if len(argv) == 0 {
		return sandbox.Result{}, errors.New("native: empty argv")
	}
	// A call cancelled while it waited for its turn starts nothing.
	if err := ctx.Err(); err != nil {
		return sandbox.Result{}, fmt.Errorf("native: not started: %w", err)
	}
	s.execs++
	r := &run{s: s, name: fmt.Sprintf("%s-%d", s.id, s.execs)}
	// exec sets r.cleanup; read it when the deferred call runs, not now.
	defer func() {
		if r.cleanup != nil {
			r.cleanup()
		}
	}()
	return r.exec(ctx, argv)
}

// run holds the host resources of one Exec.
type run struct {
	s       *Sandbox
	name    string
	cg      *cgroup.Group
	net     *vnet.Pair
	cleanup func()
}

func (r *run) exec(ctx context.Context, argv []string) (sandbox.Result, error) {
	var res sandbox.Result
	var cleanups []func()
	r.cleanup = func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}
	spec := r.s.spec
	opts := r.s.b.opts

	cg, err := newCgroup(opts.CgroupParent, r.name, spec.Limits)
	if err != nil {
		return res, fmt.Errorf("native: %w", err)
	}
	r.cg = cg
	cleanups = append(cleanups, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		r.s.removed(cg.Remove(ctx))
	})
	cgDir, err := cg.Open()
	if err != nil {
		return res, fmt.Errorf("native: %w", err)
	}
	defer cgDir.Close()

	cfgR, cfgW, err := os.Pipe()
	if err != nil {
		return res, fmt.Errorf("native: %w", err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		cfgR.Close()
		cfgW.Close()
		return res, fmt.Errorf("native: %w", err)
	}
	defer cfgW.Close()
	defer errR.Close()

	// Re-exec through the /proc magic link: the child already runs as the
	// shifted uid, which may not be allowed to traverse the directories that
	// hold the binary (a 0700 build directory, a 0750 home directory).
	const self = "/proc/self/exe"
	stdout := &iox.LimitedBuffer{Limit: opts.OutputLimit}
	stderr := &iox.LimitedBuffer{Limit: opts.OutputLimit}
	cmd := &exec.Cmd{
		Path:       self,
		Args:       []string{self, InitArg},
		Env:        []string{},
		Stdout:     stdout,
		Stderr:     stderr,
		ExtraFiles: []*os.File{cfgR, errW},
		SysProcAttr: &syscall.SysProcAttr{
			Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNS | unix.CLONE_NEWPID |
				unix.CLONE_NEWUTS | unix.CLONE_NEWIPC | unix.CLONE_NEWNET | unix.CLONE_NEWCGROUP,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: int(opts.IDShift), Size: IDRange}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: int(opts.IDShift), Size: IDRange}},
			// The parent is host root (kuid 0), which the map above leaves out:
			// without a setuid the child would be "nobody" in its namespace and
			// lose every capability at execve. Become uid/gid 0 of the namespace
			// (the id base on the host) and drop the supplementary groups inherited from the
			// host, which would otherwise include host gid 0.
			Credential:                 &syscall.Credential{Uid: 0, Gid: 0, Groups: []uint32{}},
			GidMappingsEnableSetgroups: true,
			UseCgroupFD:                true,
			CgroupFD:                   int(cgDir.Fd()),
			Pdeathsig:                  syscall.SIGKILL,
			Setsid:                     true,
		},
	}
	start := time.Now()
	if err := startInit(cmd); err != nil {
		cfgR.Close()
		errW.Close()
		return res, fmt.Errorf("native: start init: %w", err)
	}
	cfgR.Close()
	errW.Close()
	waited := false
	cleanups = append(cleanups, func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})

	// The timeout covers sandbox setup too, so a stuck init cannot hang the host side.
	var timedOut atomic.Bool
	killAll := func() {
		kctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = cg.Kill(kctx)
	}
	var timer *time.Timer
	if spec.Limits.Wall > 0 {
		timer = time.AfterFunc(spec.Limits.Wall, func() {
			timedOut.Store(true)
			killAll()
		})
	}
	stopCtx := context.AfterFunc(ctx, killAll)
	defer stopCtx()

	// A limit or a cancel can end the init while the parent is still busy with
	// it. The parent then fails on an init that is gone: that is not the cause.
	abandon := func(err error) error {
		stats, _ := cg.Stats()
		return abandoned(ctx, timedOut.Load(), spec.Limits, stats, err)
	}

	if spec.Network == sandbox.NetworkAllowlist {
		ns, err := netns.GetFromPid(cmd.Process.Pid)
		if err != nil {
			return res, abandon(fmt.Errorf("native: open sandbox netns: %w", err))
		}
		vp, err := vnet.Setup(ctx, r.s.b.opts.StateDir, ns, r.s.dests)
		ns.Close()
		if err != nil {
			return res, abandon(fmt.Errorf("native: network: %w", err))
		}
		r.net = vp
		cleanups = append(cleanups, vp.Close)
	}

	workdir := spec.Workdir
	if workdir == "" {
		workdir = "/"
	}
	cfg := initConfig{
		Root:         r.s.stack.Merged(),
		ReadOnlyRoot: spec.ReadOnlyRoot,
		Hostname:     hostnameOr(spec.Hostname),
		Argv:         argv,
		Env:          envOr(spec.Env),
		Workdir:      workdir,
		Seccomp:      spec.Seccomp,
	}
	if err := sendConfig(cfgW, cfg); err != nil {
		return res, abandon(fmt.Errorf("native: send config: %w", err))
	}
	cfgW.Close()

	// The error pipe closes when the init executes the command or dies, and
	// says which.
	report, _ := io.ReadAll(io.LimitReader(errR, 4096))
	started, setupErr := readStart(report)

	waitErr := cmd.Wait()
	waited = true
	if timer != nil {
		timer.Stop()
	}
	res.Duration = time.Since(start)
	if setupErr != "" {
		return res, fmt.Errorf("native: sandbox setup failed: %s", setupErr)
	}
	if !started {
		stats, _ := cg.Stats()
		return res, notStarted(ctx, timedOut.Load(), spec.Limits, stats, exitCode(waitErr, cmd), stderr.Bytes())
	}

	// Kill anything that escaped the PID 1 lifetime rule (should be nothing).
	kctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = cg.Kill(kctx)
	cancel()

	res.Stdout, res.StdoutTruncated = stdout.Bytes(), stdout.Truncated()
	res.Stderr, res.StderrTruncated = stderr.Bytes(), stderr.Truncated()
	res.ExitCode = exitCode(waitErr, cmd)
	if st, err := cg.Stats(); err == nil {
		res.Stats = st
	}
	switch {
	case timedOut.Load():
		res.Killed = "wall-timeout"
	case res.Stats.OOMKills > 0:
		res.Killed = "oom"
	case ctx.Err() != nil:
		res.Killed = "cancelled"
	}
	if r.net != nil {
		conns, err := netpolicy.Attempts(context.Background(), r.net.Table)
		if err != nil {
			return res, fmt.Errorf("native: read connection log: %w", err)
		}
		res.Connections = conns
	}
	return res, nil
}

// startInit starts the init without the descriptors that whoever started
// sandmeter left open without close-on-exec. The init resolves paths that an
// earlier command of the session controls, and /proc/self/fd would lead it
// from such a descriptor to the files of the host. The pipes of ExtraFiles
// still reach it: the child gets them as duplicates, without the mark.
func startInit(cmd *exec.Cmd) error {
	if err := closeOnExecFrom(configFD); err != nil {
		return fmt.Errorf("close inherited descriptors: %w", err)
	}
	return cmd.Start()
}

// sendConfig writes the configuration of the init on w. A broken pipe is not
// an error here: the init is gone already, and what it wrote on errorFD, its
// status and the counters of its cgroup say why.
func sendConfig(w io.Writer, cfg initConfig) error {
	err := json.NewEncoder(w).Encode(cfg)
	if errors.Is(err, syscall.EPIPE) {
		return nil
	}
	return err
}

// readStart reads what the init wrote on errorFD: whether it reached the
// command, or the error that stopped it. Neither means that it died.
func readStart(report []byte) (started bool, setupErr string) {
	setupErr, marked := strings.CutPrefix(string(report), startMark)
	return marked && setupErr == "", setupErr
}

// endedBy names the limit of the policy, or the cancel, that ended the
// preparation of the sandbox, or returns nil when none did. The causes are in
// the order of Result.Killed.
func endedBy(ctx context.Context, timedOut bool, limits sandbox.Limits, stats sandbox.CgroupStats) error {
	switch {
	case timedOut:
		return fmt.Errorf("native: not started: limits.wall (%v) passed while the sandbox was being prepared", limits.Wall)
	case stats.OOMKills > 0:
		return fmt.Errorf("native: not started: limits.memory (%d bytes) is too low to prepare the sandbox", limits.MemoryBytes)
	case ctx.Err() != nil:
		return fmt.Errorf("native: not started: %w", ctx.Err())
	case stats.PIDsMaxHits > 0:
		return fmt.Errorf("native: not started: limits.pids (%d) is too low to prepare the sandbox", limits.PIDs)
	}
	return nil
}

// abandoned is the error of a preparation that the parent gave up on because
// of err: the limit or the cancel behind it when there is one, else err.
func abandoned(ctx context.Context, timedOut bool, limits sandbox.Limits, stats sandbox.CgroupStats, err error) error {
	if cause := endedBy(ctx, timedOut, limits, stats); cause != nil {
		return cause
	}
	return err
}

// notStarted says why the init died before it executed the command, with the
// limit to raise when it is one. The command has not run: status and stderr
// are those of the init.
func notStarted(ctx context.Context, timedOut bool, limits sandbox.Limits, stats sandbox.CgroupStats, status int, stderr []byte) error {
	line, _, _ := strings.Cut(string(stderr), "\n")
	return abandoned(ctx, timedOut, limits, stats,
		fmt.Errorf("native: not started: the init of the sandbox ended with status %d, stderr %q", status, line))
}

func exitCode(err error, cmd *exec.Cmd) int {
	if err == nil {
		return 0
	}
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return cmd.ProcessState.ExitCode()
}

func hostnameOr(h string) string {
	if h == "" {
		return "sandbox"
	}
	return h
}

func envOr(env []string) []string {
	if len(env) == 0 {
		return []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root"}
	}
	return env
}
