//go:build linux

package gvisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/iox"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/policy"
)

const (
	// leafKillTimeout bounds one cgroup.kill of the kill loop.
	leafKillTimeout = 5 * time.Second
	// runscKillGrace is how long the end of a command waits for the "runsc
	// kill" it started, once the command is gone.
	runscKillGrace = 2 * time.Second
	// observePause is the pause between two readings of the group's
	// processes, made to find the Sentry and the gofer.
	observePause = 20 * time.Millisecond
	// outputTail is how much of runsc's error output a set-up failure carries.
	outputTail = 2048
)

// killCause is the context cause of a command the sandbox ended: the first
// cause that is set stays.
type killCause sandbox.KillReason

func (k killCause) Error() string { return "the sandbox ended the command: " + string(k) }

// causeOf returns the reason the sandbox ended the command, if it did.
func causeOf(ctx context.Context) (sandbox.KillReason, bool) {
	var k killCause
	if errors.As(context.Cause(ctx), &k) {
		return sandbox.KillReason(k), true
	}
	return "", false
}

// Exec implements sandbox.Sandbox.
func (s *session) Exec(ctx context.Context, argv []string, opts sandbox.ExecOptions) (sandbox.Result, error) {
	wall, limited := s.spec.Limits.Wall.Get()
	if err := checkExec(argv, opts, wall, limited); err != nil {
		return sandbox.Result{}, err
	}
	if opts.Timeout > 0 {
		wall, limited = int64(opts.Timeout), true
	}

	// The command runs under a context of its own, which only the sandbox
	// ends, with a cause. The caller's context is one of the causes.
	runCtx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	kill := func(r sandbox.KillReason) { cancel(killCause(r)) }
	if err := s.begin(kill); err != nil {
		return sandbox.Result{}, err
	}
	defer s.end()
	// From here on the command is under way: whatever happens is a Result.

	stopWatch := context.AfterFunc(ctx, func() { kill(sandbox.KillCancelled) })
	res := s.run(ctx, runCtx, kill, argv, opts, wallLimit{limited: limited, d: time.Duration(wall)})
	stopWatch()
	return res, nil
}

// wallLimit is the longest one command may run, when there is one. It counts
// from the moment runsc is started: the time the sandbox takes to set up (the
// group, the mount, the bundle) is not the command's, and is bounded by the
// context and by Stop.
type wallLimit struct {
	limited bool
	d       time.Duration
}

// globalFlags are the flags every call to runsc of the session carries. The
// state of runsc is the session's own (one --root per session, never shared),
// there is no network, writes go to the overlay and not to a second layer
// that runsc would keep in memory, and runsc leaves alone the cgroup it was
// started in.
func (s *session) globalFlags() []string {
	f := []string{
		"--root=" + filepath.Join(s.work, "state"),
		"--platform=" + s.b.cfg.Platform,
		"--network=none",
		"--overlay2=none",
		"--ignore-cgroups",
	}
	if s.spec.SyscallProfile != policy.ProfileOff {
		f = append(f, "--oci-seccomp")
	}
	return f
}

// helper runs one of runsc's commands that is not the workload.
func (s *session) helper(ctx context.Context, args ...string) ([]byte, error) {
	return s.b.sys.run(ctx, helperTimeout, s.b.cfg.Runsc, append(s.globalFlags(), args...)...)
}

// run is the life of one command: the set-up, the run, the teardown. It
// always returns a Result.
func (s *session) run(ctx, runCtx context.Context, kill func(sandbox.KillReason), argv []string, opts sandbox.ExecOptions, wall wallLimit) (res sandbox.Result) {
	sys := s.b.sys
	// The enforcement block names only what was installed: the syscall
	// profile is set once runsc has been started with it, and a command
	// that never got that far has none.
	res = sandbox.Result{
		Started:  time.Now(),
		Counters: sandbox.Counters{Scope: sandbox.ScopeRuntimeAndWorkload},
		Storage:  sandbox.StorageFacts{Upper: s.spec.Storage},
	}
	if s.spec.Storage == sandbox.StorageTmpfs {
		if v, limited := s.spec.Limits.DiskBytes.Get(); limited {
			res.Storage.QuotaBytes = &v
		}
		if v, limited := s.spec.Limits.DiskInodes.Get(); limited {
			res.Storage.QuotaInodes = &v
		}
	}

	var (
		cleanup  []error
		leaf     cgLeaf
		mounted  mountedRoot
		bundle   string
		cid      string
		started  bool // runsc was started: its container may need deleting
		killing  bool // the sandbox ended the command: the kill loop ran
		wait     waitOutcome
		runtimeP func() []sandbox.RuntimeProcess
		timer    *time.Timer
		tail     = iox.NewHeadTail(0, outputTail)
	)
	note := func(what string, err error) {
		slog.Error("gvisor: tear down a command", "session", s.spec.ID.String(), "step", what, "err", err)
		cleanup = append(cleanup, fmt.Errorf("%s: %w", what, err))
	}
	setupFailed := func(format string, args ...any) sandbox.Result {
		res.Status, res.Error = sandbox.StatusSetupFailed, text(fmt.Sprintf(format, args...))
		return res
	}
	killedEarly := func() bool {
		r, ok := causeOf(runCtx)
		if ok {
			res.Status, res.KillReason, res.Signal = sandbox.StatusKilled, r, int(syscall.SIGKILL)
		}
		return ok
	}

	// Teardown: everything that was built is taken down, in the order the
	// layers need, and then the result is finished from what was measured.
	defer func() {
		if timer != nil {
			timer.Stop()
		}
		// The window of the release starts now, not when the command did: a
		// command that ran as long as the window would otherwise be taken
		// down with a context that has already ended, and every step would
		// give up at once.
		cctx, ccancel := s.b.releaseContext(ctx)
		defer ccancel()
		// What goes into a result is read by whoever drives the command, not
		// by the operator: the host directories of the session are named
		// for what they are and not by their path.
		rootPath := ""
		if mounted != nil {
			rootPath = mounted.Root()
		}
		redact := redactor(rootPath, s.spec.Dir, s.b.cfg.StateDir)
		leafBusy := false
		if started {
			if _, err := s.helper(cctx, "delete", "--force", cid); err != nil {
				// The container may never have been registered: nothing
				// to delete. The processes are ended through the group
				// below, which is what does not depend on runsc.
				slog.Warn("gvisor: runsc delete", "session", s.spec.ID.String(), "err", err)
			}
		}
		if leaf != nil {
			if err := leaf.Kill(cctx); err != nil {
				leafBusy = true
				note("end the processes of the command's group", err)
			}
			c, err := leaf.Counters()
			c.Scope = sandbox.ScopeRuntimeAndWorkload
			if err != nil {
				slog.Warn("gvisor: read the counters", "session", s.spec.ID.String(), "err", err)
			}
			res.Counters = c
		}
		if started {
			facts := endFacts{Wait: wait, OOMKills: res.Counters.OOMKills, Redact: redact}
			if killing {
				facts.Cause, _ = causeOf(runCtx)
			}
			if lines, err := readLog(filepath.Join(bundle, "runsc.log")); err == nil {
				facts.Log = lines
			} else if !errors.Is(err, os.ErrNotExist) {
				note("read runsc's log", err)
			}
			if ok, err := readWitness(filepath.Join(bundle, "debug.log")); err == nil {
				facts.Witness = ok
			} else if !errors.Is(err, os.ErrNotExist) {
				note("read runsc's debug log", err)
			}
			if k := tail.Kept(); k.Total > 0 {
				facts.Stderr = string(k.Head) + string(k.Tail)
			}
			if facts.Stderr != "" && facts.Cause == "" {
				slog.Info("gvisor: the end of runsc's output", "session", s.spec.ID.String(), "output", facts.Stderr)
			}
			v := classify(facts)
			res.Status, res.ExitCode, res.Signal, res.KillReason, res.Error = v.Status, v.ExitCode, v.Signal, v.Reason, v.Error
		}
		if runtimeP != nil {
			res.Enforcement.Runtime = runtimeP()
		}
		var leftMount mountedRoot
		switch {
		case mounted != nil && leafBusy:
			// Something may still use the overlay: it is not unmounted from
			// under it. The next command or Stop tries again.
			leftMount = mounted
		case mounted != nil:
			if err := mounted.Unmount(cctx); err != nil {
				note("unmount the root filesystem", err)
				leftMount = mounted
			}
		}
		if bundle != "" {
			if err := os.RemoveAll(bundle); err != nil {
				note("remove the bundle", err)
			}
		}
		var leftLeaf cgLeaf
		if leaf != nil {
			if leafBusy {
				leftLeaf = leaf
			} else if err := leaf.Remove(cctx); err != nil {
				note("remove the command's group", err)
				leftLeaf = leaf
			}
		}
		s.leave(leftLeaf, leftMount)
		res.Error = redact(res.Error)
		s.storageUsed(&res)
		res.CleanupErr = errors.Join(cleanup...)
	}()

	if killedEarly() {
		return res
	}
	if err := s.floor.Check(); err != nil {
		return setupFailed("%v", err)
	}
	// What an earlier command could not release is released first, and the
	// command is not started on top of it: its group would be forgotten, and
	// the layers do not mount a second time.
	rctx, rcancel := s.b.releaseContext(ctx)
	err := s.clearLeft(rctx)
	rcancel()
	if err != nil {
		return setupFailed("an earlier command could not be taken down, and this one is not started on top of it: %v", err)
	}
	seq := s.nextSeq()
	if leaf, err = s.group.NewLeaf("c" + strconv.Itoa(seq)); err != nil {
		return setupFailed("make the command's cgroup: %v", err)
	}
	// What the kernel holds is read back before the command starts, and a
	// value other than the Spec's stops it.
	applied, err := s.group.ReadBack()
	res.Enforcement.CPUMax, res.Enforcement.MemoryMax = applied.CPUMax, applied.MemoryMax
	res.Enforcement.MemorySwapMax, res.Enforcement.PIDsMax = applied.MemorySwapMax, applied.PIDsMax
	if err != nil {
		return setupFailed("read back the limits: %v", err)
	}
	if err := verifyApplied(s.hostLimits, applied, int64(os.Getpagesize())); err != nil {
		return setupFailed("%v", err)
	}
	if mounted, err = s.tree.Mount(runCtx); err != nil {
		if killedEarly() {
			return res
		}
		return setupFailed("mount the root filesystem: %v", err)
	}
	res.Enforcement.MountOptions = mounted.Options()

	env := mergeEnv(s.spec.Env, opts.Env)
	workdir := s.spec.Workdir
	if opts.Workdir != "" {
		workdir = opts.Workdir
	}
	// The program is looked up before any runsc runs: a program that is not
	// there is the command's failure, an answer and a record, and not a
	// failure of the sandbox.
	fail, err := resolveCommand(mounted.Root(), argv[0], workdir, env)
	if err != nil {
		return setupFailed("look up the command: %v", err)
	}
	if fail != nil {
		res.Status, res.ExitCode, res.Error = sandbox.StatusExecFailed, fail.Code, text(fail.Msg)
		return res
	}
	if killedEarly() {
		return res
	}

	var gid uint32
	if s.mapping.Used {
		gid = s.spec.IDBase
	}
	bundle = filepath.Join(s.work, "b"+strconv.Itoa(seq))
	if err := s.makeDir(bundle, gid); err != nil {
		bundle = ""
		return setupFailed("make the bundle: %v", err)
	}
	cfg, err := buildConfig(ociInput{
		Args: argv, Env: env, Cwd: workdir, Hostname: s.spec.Hostname,
		RootPath: mounted.Root(), ReadOnlyRoot: s.spec.ReadOnlyRoot, Seccomp: s.seccomp,
		Mapped: s.mapping.Used, IDBase: s.spec.IDBase,
	})
	if err != nil {
		return setupFailed("write the bundle: %v", err)
	}
	// The configuration holds the whole command line and environment, which
	// may carry values the client passed on. Only root reads it, mapping or
	// not: runsc's own process, which is root's, reads the file and hands the
	// Sentry and the gofer the open file, so they never open it by path, and
	// the shifted id that every sandbox shares must not be able to read the
	// file of another session.
	if err := os.WriteFile(filepath.Join(bundle, "config.json"), cfg, 0o600); err != nil {
		return setupFailed("write the bundle: %v", err)
	}
	// The logs are made here, for root alone: runsc opens them for appending
	// and leaves the mode of a file that exists.
	logPath, debugPath := filepath.Join(bundle, "runsc.log"), filepath.Join(bundle, "debug.log")
	for _, p := range []string{logPath, debugPath} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			return setupFailed("write the bundle: %v", err)
		}
	}

	cid = "sm-" + s.spec.ID.String() + "-" + strconv.Itoa(seq)
	// --debug-command=run keeps the debug log to the one process whose end
	// is read: the Sentry and the gofer write none.
	args := append(s.globalFlags(), "--log="+logPath, "--debug-log="+debugPath, "--debug-command=run", "run", "--bundle="+bundle, cid)
	cmd := exec.Command(s.b.cfg.Runsc, args...)
	cmd.Env = helperEnv
	cmd.Dir = bundle
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = &guardWriter{w: opts.Stdout}
	cmd.Stderr = io.MultiWriter(&guardWriter{w: opts.Stderr}, tail)
	cmd.WaitDelay = helperWaitDelay
	leafFile, err := leaf.Open()
	if err != nil {
		return setupFailed("%v", err)
	}
	if leafFile != nil {
		cmd.SysProcAttr.UseCgroupFD, cmd.SysProcAttr.CgroupFD = true, int(leafFile.Fd())
	}

	// The free space is watched from here on, and the guard ends with the
	// command.
	watchCtx, stopGuard := context.WithCancel(runCtx)
	var guard sync.WaitGroup
	guard.Add(1)
	go func() {
		defer guard.Done()
		s.floor.Watch(watchCtx, sys.floorInterval, func(error) { kill(sandbox.KillDiskFloor) })
	}()
	defer func() { stopGuard(); guard.Wait() }()

	// The wall limit runs from here, and a Stop or a cancellation that comes
	// first has already ended the context.
	if wall.limited {
		timer = time.AfterFunc(wall.d, func() { kill(sandbox.KillWallTimeout) })
	}
	t0 := time.Now()
	err = cmd.Start()
	if leafFile != nil {
		leafFile.Close()
	}
	if err != nil {
		return setupFailed("start runsc: %v", err)
	}
	started = true
	res.Enforcement.SyscallProfile = s.spec.SyscallProfile
	waited := make(chan struct{})
	go func() {
		werr := cmd.Wait()
		wait = outcomeOf(werr, cmd.ProcessState)
		close(waited)
	}()
	obs := s.observe(leaf, waited)
	runtimeP = obs.result

	killing = awaitEnd(runCtx, waited, func() { s.killLoop(cid, leaf, cmd.Process, waited) })
	res.Duration = time.Since(t0)
	obs.stop()
	return res
}

// awaitEnd waits for runsc to end by itself or for the sandbox to end the
// command, and runs kill in the second case; it reports whether it did.
// Both may be ready at once: a limit or a context can fire just as runsc
// ends, and select picks at random between two ready channels. A command
// that ended on its own is not killed, whatever fired after it.
func awaitEnd(runCtx context.Context, waited <-chan struct{}, kill func()) (killed bool) {
	select {
	case <-waited:
		return false
	case <-runCtx.Done():
	}
	select {
	case <-waited:
		return false
	default:
	}
	kill()
	return true
}

// killLoop ends a command whatever runsc says: "runsc kill --all KILL" is
// asked first and its answer is logged and not trusted; then, every
// killInterval until the process that runs the container has been reaped,
// the cgroup of the command is killed (the Sentry and the gofer are in it)
// and so is the process itself.
func (s *session) killLoop(cid string, leaf cgLeaf, p *os.Process, waited <-chan struct{}) {
	asked := make(chan struct{})
	go func() {
		defer close(asked)
		if out, err := s.helper(context.Background(), "kill", "--all", cid, "KILL"); err != nil {
			slog.Warn("gvisor: runsc kill", "session", s.spec.ID.String(), "err", err, "output", string(out))
		}
	}()
	t := time.NewTicker(s.b.sys.killInterval)
	defer t.Stop()
	for {
		select {
		case <-waited:
			select {
			case <-asked:
			case <-time.After(runscKillGrace):
			}
			return
		case <-t.C:
		}
		kctx, cancel := context.WithTimeout(context.Background(), leafKillTimeout)
		if err := leaf.Kill(kctx); err != nil {
			slog.Warn("gvisor: end the command's group", "session", s.spec.ID.String(), "err", err)
		}
		cancel()
		if err := p.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			slog.Warn("gvisor: kill runsc", "session", s.spec.ID.String(), "err", err)
		}
	}
}

// observer reads, while a command runs, which host processes are the Sentry
// and the gofer and as which ids they run.
type observer struct {
	mu    sync.Mutex
	seen  map[string]sandbox.RuntimeProcess
	quit  chan struct{}
	ended chan struct{}
	once  sync.Once
}

// observe starts reading the processes of leaf until both the Sentry and the
// gofer were seen, or the command ended.
func (s *session) observe(leaf cgLeaf, waited <-chan struct{}) *observer {
	o := &observer{seen: map[string]sandbox.RuntimeProcess{}, quit: make(chan struct{}), ended: make(chan struct{})}
	go func() {
		defer close(o.ended)
		for {
			if pids, err := leaf.Procs(); err == nil {
				for _, p := range s.b.sys.runtimeProcs(pids) {
					o.mu.Lock()
					o.seen[p.Role] = p
					o.mu.Unlock()
				}
			}
			o.mu.Lock()
			both := len(o.seen) == 2
			o.mu.Unlock()
			if both {
				return
			}
			select {
			case <-waited:
				return
			case <-o.quit:
				return
			case <-time.After(observePause):
			}
		}
	}()
	return o
}

// stop ends the reading and waits for it.
func (o *observer) stop() {
	o.once.Do(func() { close(o.quit) })
	<-o.ended
}

// result returns what was seen, the Sentry first. A process that was not seen
// is not listed.
func (o *observer) result() []sandbox.RuntimeProcess {
	o.stop()
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []sandbox.RuntimeProcess
	for _, role := range []string{"sentry", "gofer"} {
		if p, ok := o.seen[role]; ok {
			out = append(out, p)
		}
	}
	return out
}

// storageUsed fills what the writable layer holds, when it is a memory-backed
// layer whose use the filesystem reports. A layer on the state filesystem has
// no figure of its own: it is not measured.
func (s *session) storageUsed(res *sandbox.Result) {
	if s.spec.Storage != sandbox.StorageTmpfs {
		return
	}
	view, err := s.tree.Layers()
	if err != nil {
		return
	}
	var st unix.Statfs_t
	if err := unix.Statfs(view.Upper, &st); err != nil {
		return
	}
	bytes := int64(st.Blocks-st.Bfree) * int64(st.Bsize)
	inodes := int64(st.Files - st.Ffree)
	res.Storage.UsedBytes, res.Storage.UsedInodes = &bytes, &inodes
}
