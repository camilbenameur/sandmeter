//go:build linux

package native

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/caps"
	"github.com/camilbenameur/sandmeter/internal/cgroup"
	"github.com/camilbenameur/sandmeter/internal/hidden/entry"
	"github.com/camilbenameur/sandmeter/internal/layers"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/internal/seccomp"
	"github.com/camilbenameur/sandmeter/policy"
)

// Timings of one run.
const (
	// setupPatience is how long the init has to say that it is ready and
	// that the command is armed.
	setupPatience = 30 * time.Second
	// stopGrace is the time between SIGTERM and SIGKILL that the init gives a
	// command that is being stopped. The supervisor's own kill of the whole
	// cgroup comes one second after that.
	stopGrace = 2 * time.Second
	// teardownPatience bounds the release of what one command built.
	teardownPatience = 30 * time.Second
	// pumpPatience bounds the wait for the last bytes of output once every
	// process of the sandbox is gone.
	pumpPatience = 5 * time.Second
)

// Exec runs argv in the sandbox and waits for it to end.
//
// Everything after the checks at the top is a Result with a nil error: a
// sandbox that could not be built, a command that could not be started and a
// command that was killed are all results, so that there is something to
// record.
func (s *session) Exec(ctx context.Context, argv []string, opts sandbox.ExecOptions) (sandbox.Result, error) {
	rc, err := s.beginRun()
	if err != nil {
		return sandbox.Result{}, err
	}
	defer s.endRun(rc)
	if err := checkExec(argv, opts, s.spec.Limits.Wall); err != nil {
		return sandbox.Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return sandbox.Result{}, err
	}
	release, err := s.backend.admit()
	if err != nil {
		return sandbox.Result{}, err
	}
	defer release()
	// The sandbox's init asks the kernel to end it when the thread that
	// started it ends (Pdeathsig): the thread is kept for the whole run.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	r := &runner{s: s, ctx: ctx, argv: argv, opts: opts, rc: rc}
	return r.run(), nil
}

// beginRun takes the session for a command.
func (s *session) beginRun() (*runControl, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.stopped:
		return nil, sandbox.ErrStopped
	case s.busy:
		return nil, sandbox.ErrBusy
	case s.broken != nil:
		return nil, fmt.Errorf("the layers of this session are no longer usable, remove the session: %w", s.broken)
	}
	s.busy = true
	s.seq++
	rc := newRunControl()
	s.run = rc
	return rc, nil
}

func (s *session) endRun(rc *runControl) {
	s.mu.Lock()
	s.run = nil
	s.busy = false
	s.mu.Unlock()
	close(rc.done)
}

// runner is one command's run.
type runner struct {
	s    *session
	ctx  context.Context
	argv []string
	opts sandbox.ExecOptions
	rc   *runControl

	res    sandbox.Result
	facts  facts
	causes causes

	leaf    *cgroup.Leaf
	mounted *layers.Mounted
	cmd     *exec.Cmd
	control *os.File
	pumps   sync.WaitGroup
	wall    time.Duration
	goAt    time.Time
	endAt   time.Time
	goSent  bool

	boot bootConfig
	// configSent carries the result of writing the configuration to the init.
	configSent <-chan error
	enforce    sandbox.Enforcement
	// setupErr is why the sandbox was not built, when it was not.
	setupErr error
	cleanup  []error
}

// Reasons of a set-up failure that a program can act on. Result.Error of a
// failure that has one starts with the reason, a colon and a space.
const (
	// ReasonDiskFloor: the state filesystem was under the free-space floor
	// when the command was to start, so nothing was built.
	ReasonDiskFloor = "disk-floor"
	// ReasonHostLimit: a limit of the host is too low for the sandbox budget
	// to be shared out; the error says which and what to set.
	ReasonHostLimit = "host-limit"
)

// setupError is a failure to build the sandbox that has a reason a program
// can read; its text starts with the reason.
type setupError struct {
	Reason string
	Err    error
}

func (e *setupError) Error() string { return e.Reason + ": " + e.Err.Error() }
func (e *setupError) Unwrap() error { return e.Err }

// release records an error of the teardown: it is logged, and it ends up in
// Result.CleanupErr.
func (r *runner) release(what string, err error) {
	if err == nil {
		return
	}
	slog.Error("release of a sandbox failed", "session", r.s.spec.ID.String(), "step", what, "err", err)
	r.cleanup = append(r.cleanup, fmt.Errorf("%s: %w", what, err))
}

func (r *runner) run() sandbox.Result {
	r.res.Started = time.Now()
	r.res.Counters.Scope = sandbox.ScopeInitAndWorkload
	r.res.Storage = r.storageFacts()
	r.wall = effectiveWall(r.s.spec.Limits.Wall, r.opts.Timeout)

	if err := r.build(); err != nil {
		r.setupErr = err
	} else {
		r.supervise()
	}
	r.teardown()
	return r.conclude()
}

// build makes everything the command needs and starts the init.
func (r *runner) build() error {
	s := r.s
	if err := s.floor.check(); err != nil {
		return &setupError{Reason: ReasonDiskFloor, Err: fmt.Errorf("the command is not started: %w", err)}
	}
	// Read again for each command: the host's limits may have changed since
	// Start looked at them.
	instanceShare, watchShare, err := inotifyShares(s.backend.limitReader(), s.backend.budget())
	if err != nil {
		if errors.Is(err, errInotifyHostLimit) {
			return &setupError{Reason: ReasonHostLimit, Err: fmt.Errorf("the command is not started: %w", err)}
		}
		return err
	}

	s.mu.Lock()
	name := fmt.Sprintf("c%d", s.seq)
	s.mu.Unlock()
	if r.leaf, err = s.cg.NewLeaf(name); err != nil {
		return fmt.Errorf("create the cgroup of the command: %w", err)
	}
	if r.mounted, err = s.tree.Mount(r.ctx); err != nil {
		return mountError(err)
	}
	root, err := r.mounted.OpenRoot()
	if err != nil {
		return fmt.Errorf("open the root file system for the init: %w", err)
	}
	// Closed once, after the start: the kernel's copy is the init's.
	defer root.Close()
	leafDir, err := r.leaf.Open()
	if err != nil {
		return fmt.Errorf("open the cgroup of the command: %w", err)
	}
	defer leafDir.Close()

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("make the control channel: %w", err)
	}
	r.control = os.NewFile(uintptr(fds[0]), "control")
	childEnd := os.NewFile(uintptr(fds[1]), "control-init")
	defer childEnd.Close()
	if err := entry.Offer(r.control, entry.Init); err != nil {
		return err
	}
	r.boot = bootConfig{
		Hostname:            hostnameOf(s.spec),
		ReadOnlyRoot:        s.spec.ReadOnlyRoot,
		MaxInotifyInstances: instanceShare,
		MaxInotifyWatches:   watchShare,
		WallMS:              (r.wall + time.Millisecond - 1).Milliseconds(),
		Exec: execConfig{
			Argv:    r.argv,
			Env:     mergeEnv(s.spec.Env, r.opts.Env),
			Workdir: firstNonEmpty(r.opts.Workdir, s.spec.Workdir),
			Profile: s.spec.SyscallProfile,
		},
	}
	// A frame the init would refuse is refused here, before anything runs.
	configFrame, err := encodeFrame(&message{Type: msgConfig, Config: &r.boot}, maxConfigFrame)
	if err != nil {
		return err
	}

	outR, outW, err := os.Pipe()
	if err != nil {
		return err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		outR.Close()
		outW.Close()
		return err
	}
	cmd := exec.Command("/proc/self/exe", entry.Init)
	cmd.Env = append(entry.Environ(os.Environ()), "GOMAXPROCS=1")
	cmd.Stdout, cmd.Stderr = outW, errW
	cmd.ExtraFiles = []*os.File{childEnd, root}
	ids := []syscall.SysProcIDMap{{ContainerID: 0, HostID: int(s.spec.IDBase), Size: sandbox.IDCount}}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID |
			syscall.CLONE_NEWUTS | syscall.CLONE_NEWIPC | syscall.CLONE_NEWNET,
		UidMappings: ids,
		GidMappings: ids,
		// The map leaves the id of the parent out: without these the child
		// would be nobody in its namespace and lose every capability when it
		// executes.
		GidMappingsEnableSetgroups: true,
		Credential:                 &syscall.Credential{Uid: 0, Gid: 0, Groups: []uint32{}},
		// In the leaf from its first instruction: it never runs outside its
		// limits.
		UseCgroupFD: true,
		CgroupFD:    int(leafDir.Fd()),
		Setsid:      true,
		// Second line, after the control channel: the sandbox does not
		// outlive the thread that started it.
		Pdeathsig: syscall.SIGKILL,
	}
	err = cmd.Start()
	outW.Close()
	errW.Close()
	if err != nil {
		outR.Close()
		errR.Close()
		return fmt.Errorf("start the init: %w", err)
	}
	r.cmd = cmd
	// Written once the init exists and from a goroutine of its own: the
	// socket holds a few hundred kilobytes, the configuration may be larger,
	// and a write that waits for a reader that is not started yet never ends.
	r.configSent = writeAsync(r.control, configFrame)
	r.pumps.Add(2)
	go pump(&r.pumps, outR, r.opts.Stdout)
	go pump(&r.pumps, errR, r.opts.Stderr)
	return nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// mountError explains a mount that the layers refused.
func mountError(err error) error {
	switch {
	case errors.Is(err, layers.ErrHostMountNamespace), errors.Is(err, layers.ErrSharedMounts):
		return fmt.Errorf("mount the root file system: %w (the program that runs sandboxes must call state.EnterPrivateMountNS first thing, or be started from the service unit)", err)
	}
	return fmt.Errorf("mount the root file system: %w", err)
}

// pump copies what a stream of the sandbox holds to its writer. A writer that
// fails gets no more data and the rest of the stream is read and dropped, so
// that the command never blocks on a reader that went away.
func pump(wg *sync.WaitGroup, from *os.File, to io.Writer) {
	defer wg.Done()
	defer from.Close()
	buf := make([]byte, 32<<10)
	for {
		n, err := from.Read(buf)
		if n > 0 && to != nil {
			if _, werr := to.Write(buf[:n]); werr != nil {
				to = nil
			}
		}
		if err != nil {
			return
		}
	}
}

// event is a frame of the control channel, or its end.
type event struct {
	msg *message
	err error
}

// supervise follows the init from the configuration to its end.
func (r *runner) supervise() {
	events := make(chan event)
	quit := make(chan struct{})
	defer close(quit)
	go func() {
		defer close(events)
		for {
			m, err := readFrame(r.control, maxFrame)
			select {
			case events <- event{m, err}:
			case <-quit:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	waited := make(chan struct{})
	go func() {
		_ = r.cmd.Wait()
		close(waited)
	}()

	setup := time.NewTimer(setupPatience)
	floorT := time.NewTicker(floorInterval)
	defer setup.Stop()
	defer floorT.Stop()
	initPID := r.cmd.Process.Pid

	r.loop(loopIO{
		events:     events,
		waited:     waited,
		sent:       r.configSent,
		setup:      setup.C,
		floorTick:  floorT.C,
		after:      time.After,
		floorCheck: func() error { return r.s.floor.check() },
		verifyArmed: func(a *armedInfo, settings []sandbox.Setting) error {
			return r.verifyArmed(initPID, a, settings)
		},
		send:     func(m *message) error { return writeFrame(r.control, m, maxFrame) },
		killLeaf: r.killLeaf,
	})

	if st, ok := r.cmd.ProcessState.Sys().(syscall.WaitStatus); ok {
		r.facts.InitStatus, r.facts.InitReaped = st, true
	}
	if !r.goAt.IsZero() && !r.endAt.IsZero() {
		r.res.Duration = r.endAt.Sub(r.goAt)
	}
}

// loopIO is what the run loop touches of the world outside it, so that a test
// drives the loop with scripted messages and timers.
type loopIO struct {
	// events are the frames read from the init, then its end.
	events <-chan event
	// waited is closed when the init process was waited for.
	waited <-chan struct{}
	// sent carries the result of writing the configuration.
	sent <-chan error
	// setup fires when the init has not said that it is armed in time;
	// floorTick when the free-space floor is to be read again.
	setup, floorTick <-chan time.Time
	// after returns a channel that fires once after d: the wall clock, the
	// grace before the kill and the wait for the last words of the init.
	after func(d time.Duration) <-chan time.Time

	floorCheck  func() error
	verifyArmed func(a *armedInfo, settings []sandbox.Setting) error
	// send writes a message to the init.
	send func(m *message) error
	// killLeaf ends every process of the command's cgroup.
	killLeaf func()
}

// loop is the state machine of one run: it takes what the init says, the
// timers and the caller's wishes, and decides what is sent to the init and
// when the leaf is killed. It ends when the init has ended and what it said
// was read, or the wait for that ran out.
//
// Invariant: a cause is recorded only before the init reports the end of the
// command. Once it has, a timer that fires lost the race and the command
// ended by itself.
func (r *runner) loop(env loopIO) {
	var (
		phase                int // 0: waiting for ready, 1: for armed, 2: running
		stopping             bool
		wallC, killC, drainC <-chan time.Time
		eventsC              = env.events
		waitedC              = env.waited
		ctxDone              = r.ctx.Done()
		stopC                = r.rc.stop
		sentC                = env.sent
		setupC               = env.setup
		haveSettings         []sandbox.Setting
	)
	wantSettings := settingsFor(&r.boot)

	fail := func(stage string, err error) {
		if r.facts.Fail == nil {
			r.facts.Fail = &failInfo{Stage: stage, Text: err.Error()}
		}
		env.killLeaf()
	}
	trigger := func(reason sandbox.KillReason) {
		if r.causes.finished || stopping {
			return
		}
		stopping = true
		r.causes.record(reason)
		if !r.goSent {
			env.killLeaf()
			return
		}
		if err := env.send(&message{Type: msgStop, StopGraceMS: stopGrace.Milliseconds()}); err != nil {
			env.killLeaf()
			return
		}
		killC = env.after(stopGrace + time.Second)
	}

	for eventsC != nil || waitedC != nil {
		select {
		case ev, ok := <-eventsC:
			if !ok {
				eventsC = nil
				break
			}
			if ev.err != nil {
				if errors.Is(ev.err, errBadFrame) || errors.Is(ev.err, errFrameTooLarge) {
					fail("protocol", ev.err)
				}
				break
			}
			m := ev.msg
			switch {
			case m.Type == msgReady && phase == 0:
				haveSettings = m.Ready.Settings
				if err := checkSettings(haveSettings, wantSettings); err != nil {
					fail("settings", err)
					break
				}
				phase = 1
			case m.Type == msgArmed && phase == 1:
				if err := env.verifyArmed(m.Armed, haveSettings); err != nil {
					fail("posture", err)
					break
				}
				if stopping {
					break
				}
				if err := env.send(&message{Type: msgGo}); err != nil {
					fail("control", err)
					break
				}
				r.goSent, r.goAt, phase = true, time.Now(), 2
				setupC = nil
				if r.wall > 0 {
					wallC = env.after(r.wall)
				}
			case m.Type == msgExecError && phase >= 1:
				r.facts.ExecError = m.ExecError
			case m.Type == msgFail:
				if r.facts.Fail == nil {
					r.facts.Fail = m.Fail
				}
			case m.Type == msgChild && phase == 2:
				r.facts.Child = m.Child
				r.causes.finish()
				r.endAt = time.Now()
			default:
				fail("protocol", fmt.Errorf("a %q message in phase %d", m.Type, phase))
			}
		case <-waitedC:
			waitedC = nil
			if r.endAt.IsZero() {
				r.endAt = time.Now()
			}
			// What the init wrote before it ended is in the socket: read it,
			// within reason.
			drainC = env.after(pumpPatience)
		case err := <-sentC:
			sentC = nil
			if err != nil && !stopping {
				fail("control", fmt.Errorf("send the configuration to the init: %w", err))
			}
		case <-drainC:
			eventsC = nil
		case <-setupC:
			setupC = nil
			if phase < 2 {
				fail("timeout", fmt.Errorf("the init was not ready within %v", setupPatience))
			}
		case <-env.floorTick:
			if phase == 2 {
				if err := env.floorCheck(); err != nil {
					slog.Warn("the free-space floor was crossed while a command ran", "err", err)
					trigger(sandbox.KillDiskFloor)
				}
			}
		case <-wallC:
			wallC = nil
			trigger(sandbox.KillWallTimeout)
		case <-killC:
			killC = nil
			env.killLeaf()
		case <-ctxDone:
			ctxDone = nil
			trigger(sandbox.KillCancelled)
		case <-stopC:
			stopC = nil
			trigger(sandbox.KillStopped)
		}
	}
}

// checkSettings compares the settings the init read back with those it was
// told to write. Optional settings may be missing, because the kernel lacks
// them; no other may, and none may differ or be unknown.
func checkSettings(got []sandbox.Setting, want []settingWant) error {
	have := map[string]string{}
	for _, g := range got {
		if _, dup := have[g.Name]; dup {
			return fmt.Errorf("the init reported %s twice", g.Name)
		}
		have[g.Name] = g.Value
	}
	for _, w := range want {
		v, ok := have[w.Name]
		delete(have, w.Name)
		switch {
		case !ok && w.Optional:
		case !ok:
			return fmt.Errorf("the init did not report %s", w.Name)
		case v != w.Value:
			return fmt.Errorf("%s reads %q in the sandbox, want %q", w.Name, v, w.Value)
		}
	}
	for name := range have {
		return fmt.Errorf("the init reported a setting that was not asked for: %s", name)
	}
	return nil
}

// verifyArmed reads the kernel's account of the two processes of the sandbox
// and refuses the command unless it is what the Spec requires. It runs when
// the second stage has installed its filter and before it may execute the
// command.
func (r *runner) verifyArmed(initPID int, a *armedInfo, settings []sandbox.Setting) error {
	spec := r.s.spec
	wantDigest, err := r.s.filterDigest()
	if err != nil {
		return err
	}
	if a.SeccompSHA256 != wantDigest {
		return fmt.Errorf("the second stage installed a filter with digest %q, want %q", a.SeccompSHA256, wantDigest)
	}
	procs, err := r.leaf.Procs()
	if err != nil {
		return fmt.Errorf("list the processes of the cgroup: %w", err)
	}
	workPID, err := workloadPID(procs, initPID)
	if err != nil {
		return err
	}
	leafPath := strings.TrimPrefix(r.leaf.Path(), cgroup.Root)
	seccompMode := 2
	if spec.SyscallProfile == policy.ProfileOff {
		seccompMode = 0
	}
	init, err := readProcOf(initPID)
	if err != nil {
		return fmt.Errorf("read the init: %w", err)
	}
	work, err := readProcOf(workPID)
	if err != nil {
		return fmt.Errorf("read the command: %w", err)
	}
	// The limits the init set are the table's, capped by the hard limits it
	// inherited from this process: the same ones, read here.
	limits, err := wantedLimits(supervisorHardLimit)
	if err != nil {
		return err
	}
	initWant := processWant{Umask: initUmask, Limits: limits, OOMScoreAtLeast: oomScoreFloor}
	workWant := initWant
	workWant.CleanSignals = true
	if err := errors.Join(
		init.checkPlacement("the init", leafPath, spec.IDBase),
		init.check(expectation{Who: "the init", Caps: caps.InitMask(), Seccomp: 0, Parent: os.Getpid(), Process: &initWant}),
		work.checkPlacement("the command", leafPath, spec.IDBase),
		work.check(expectation{Who: "the command", Caps: caps.Mask(), Seccomp: seccompMode, Parent: initPID, Process: &workWant}),
	); err != nil {
		return err
	}
	r.enforce = sandbox.Enforcement{
		SyscallProfile: spec.SyscallProfile,
		SeccompSHA256:  wantDigest,
		Workload:       work.posture(),
		Init:           init.posture(),
		UIDMap:         work.UIDMap,
		GIDMap:         work.GIDMap,
		Settings:       settings,
	}
	return nil
}

// workloadPID returns the process of the leaf that is not the init. At the
// moment the second stage is armed the leaf holds exactly two processes, the
// init and the second stage; any other count, or a leaf without the init,
// means that something else is in the sandbox and the command must not run.
func workloadPID(procs []int, initPID int) (int, error) {
	if len(procs) != 2 {
		return 0, fmt.Errorf("the cgroup of the command holds %d processes, want the init and the second stage", len(procs))
	}
	switch {
	case procs[0] == initPID:
		return procs[1], nil
	case procs[1] == initPID:
		return procs[0], nil
	}
	return 0, fmt.Errorf("the init (process %d) is not in the cgroup of the command", initPID)
}

// readProcOf reads one process through a descriptor of its /proc directory,
// opened once: the process read is the one that was opened.
func readProcOf(pid int) (procRead, error) {
	fd, err := unix.Open(fmt.Sprintf("/proc/%d", pid), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return procRead{}, err
	}
	defer unix.Close(fd)
	return readProc(os.DirFS(fmt.Sprintf("/proc/self/fd/%d", fd)))
}

// filterDigest returns the digest of the program the profile installs, or ""
// for the profile "off". It is the supervisor's own: the init reports the one
// it installed and the two must be the same.
func (s *session) filterDigest() (string, error) {
	s.digestOnce.Do(func() {
		rules, err := seccomp.Named(s.spec.SyscallProfile)
		switch {
		case errors.Is(err, seccomp.ErrNoFilter):
		case err != nil:
			s.digestErr = err
		default:
			var prog seccomp.Program
			if prog, s.digestErr = rules.Program(); s.digestErr == nil {
				s.digest = prog.Digest()
			}
		}
	})
	return s.digest, s.digestErr
}

// killLeaf ends every process of the command's cgroup.
func (r *runner) killLeaf() {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), teardownPatience)
	defer cancel()
	if err := r.leaf.Kill(ctx); err != nil {
		r.release("kill the cgroup of the command", err)
	}
}

// teardown takes down everything the command built, in the order that keeps
// the layers safe: every process first, then the counters, then the mount.
func (r *runner) teardown() {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), teardownPatience)
	defer cancel()
	s := r.s
	if r.leaf != nil {
		r.release("kill the cgroup of the command", r.leaf.Kill(ctx))
	}
	waitFor(&r.pumps, pumpPatience)
	if r.control != nil {
		r.control.Close()
	}
	if r.leaf != nil {
		c, err := r.leaf.Counters()
		c.Scope = sandbox.ScopeInitAndWorkload
		if err != nil && c.Err == "" {
			c.Err = err.Error()
		}
		r.res.Counters = c
		if c.OOMKills != nil && *c.OOMKills > 0 {
			r.facts.OOM = true
		}
	}
	if applied, err := s.cg.ReadBack(); err == nil {
		r.enforce.CPUMax, r.enforce.MemoryMax = applied.CPUMax, applied.MemoryMax
		r.enforce.MemorySwapMax, r.enforce.PIDsMax = applied.MemorySwapMax, applied.PIDsMax
	} else {
		slog.Warn("the limits of the session could not be read back", "err", err)
	}
	if r.mounted != nil {
		r.enforce.MountOptions = r.mounted.Options()
		if err := r.mounted.Unmount(ctx); err != nil {
			s.mu.Lock()
			s.broken = err
			s.mu.Unlock()
			r.release("unmount the root file system", err)
		}
	}
	s.mu.Lock()
	broken := s.broken != nil
	s.mu.Unlock()
	if !broken && r.mounted != nil {
		r.res.Storage = r.storageAfter()
	}
	if r.leaf != nil {
		r.release("remove the cgroup of the command", r.leaf.Remove(ctx))
	}
}

func waitFor(wg *sync.WaitGroup, d time.Duration) {
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
		slog.Warn("the output of a command was not read to its end", "within", d)
	}
}

// storageFacts is the storage part of the result before the command ran:
// the quota, with nothing measured.
func (r *runner) storageFacts() sandbox.StorageFacts {
	spec := r.s.spec
	f := sandbox.StorageFacts{Upper: spec.Storage}
	if spec.Storage == sandbox.StorageTmpfs {
		if v, ok := spec.Limits.DiskBytes.Get(); ok {
			f.QuotaBytes = &v
		}
		if v, ok := spec.Limits.DiskInodes.Get(); ok {
			f.QuotaInodes = &v
		}
	}
	return f
}

// storageAfter adds what the writable layer holds, when it is on a tmpfs: the
// tmpfs stays mounted between commands, and its own accounting is exact. The
// layer on disk has no quota and no figure of its own: nothing is guessed.
func (r *runner) storageAfter() sandbox.StorageFacts {
	f := r.storageFacts()
	if r.s.spec.Storage != sandbox.StorageTmpfs {
		return f
	}
	view, err := r.s.tree.Layers()
	if err != nil {
		return f
	}
	var st unix.Statfs_t
	if err := unix.Statfs(view.Upper, &st); err != nil {
		return f
	}
	bytes := int64((st.Blocks - st.Bfree) * uint64(st.Bsize))
	inodes := int64(st.Files - st.Ffree)
	f.UsedBytes, f.UsedInodes = &bytes, &inodes
	return f
}

// conclude turns the facts into the Result.
func (r *runner) conclude() sandbox.Result {
	res := r.res
	if r.setupErr != nil {
		res.Status = sandbox.StatusSetupFailed
		res.Error = r.setupErr.Error()
	} else {
		r.facts.Started = r.goSent
		r.facts.Cause = r.causes.reason
		o := judge(r.facts)
		res.Status, res.ExitCode, res.Signal, res.KillReason, res.Error = o.Status, o.ExitCode, o.Signal, o.KillReason, o.Error
	}
	res.Enforcement = r.enforce
	res.CleanupErr = errors.Join(r.cleanup...)
	return res
}
