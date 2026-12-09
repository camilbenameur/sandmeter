//go:build linux

package native

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/caps"
	"github.com/camilbenameur/sandmeter/internal/hidden/entry"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// The first stage of the init.
//
// It is process 1 of the sandbox's pid namespace, uid 0 of its user
// namespace, and it lives for as long as the command does. It is a Go program
// in a small number of tasks, which share the leaf cgroup of the command and
// so its task limit: the supervisor reserves room for them.
//
// What it does, in order: shut every door it inherited; catch every signal
// and forward none; read the sandbox's configuration; leave the host's cgroup
// namespace; name the host; bring the loopback up; build the root file system
// from the descriptor it was handed, set the kernel settings, mask what must
// not be seen and pivot into the new root; start the second stage; give up
// every privilege but the one it needs to signal the command; report; then
// wait, reap and enforce the end of the command.
//
// Invariant: when the control channel ends, the sandbox ends. The first stage
// then exits, and the kernel takes down every process of its pid namespace.

// initGrace is how long the init gives a command between SIGTERM and SIGKILL
// when it is not told otherwise.
const initGrace = 2 * time.Second

// reapGrace is how long what the command left behind has, after its first
// process ended, before it is killed.
const reapGrace = 100 * time.Millisecond

// init locks the main goroutine to the main thread in the processes that run
// an init stage. Credentials, keyrings and the signal mask belong to a
// thread, and the second stage is started from, and executes on, this one.
func init() {
	if len(os.Args) > 1 && (os.Args[1] == entry.Init || os.Args[1] == entry.Exec) {
		runtime.LockOSThread()
	}
}

// InitMain is the hidden entry point entry.Init: the first stage of the
// init of a native sandbox, which stays process 1 of the sandbox's pid
// namespace for the life of one command. It builds the root filesystem,
// starts the second stage, gives up its privileges, reaps, and ends the
// whole sandbox the moment its supervisor on the host goes away.
//
// It never returns. It refuses to run without the handshake on its control
// descriptor.
func InitMain() {
	// No goroutine dump if the runtime gives up: the init's standard error is
	// the command's output, and a dump would hand the command the paths and
	// the layout of the host's binary.
	//
	// Known limit: the runtime takes SIGSEGV, SIGBUS and SIGFPE for a real
	// fault unless they were sent with kill or tgkill, and the syscall filter
	// lets a command send them with rt_sigqueueinfo. A command can therefore
	// make process 1 crash and so end its own sandbox. It cannot do more than
	// that: the init exits, the kernel ends every process of the namespace,
	// and the result is a command whose end the init never reported (reason
	// init-lost). It chooses how it ends, not what it can reach.
	debug.SetTraceback("none")
	// Before anything else: every signal has a handler and none ends the
	// program. A process of the sandbox can send process 1 only the signals
	// it has a handler for, and the Go runtime installs a handler for most of
	// them whose default action is to end the program. Nothing received is
	// forwarded.
	sigs := make(chan os.Signal, 64)
	signal.Notify(sigs)
	go func() {
		for range sigs {
		}
	}()
	ctl := entry.MustAccept(entry.ControlFD, entry.Init)
	os.Exit(runInit(ctl))
}

// control serializes the writes to the control channel.
type control struct {
	mu sync.Mutex
	f  *os.File
}

func (c *control) send(m *message) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return writeReport(c.f, m, maxFrame)
}

// runInit is the whole life of the first stage; its result is the exit status.
func runInit(f *os.File) int {
	ctl := &control{f: f}
	fail := func(stage string, err error) int {
		_ = ctl.send(&message{Type: msgFail, Fail: &failInfo{Stage: stage, Text: err.Error()}})
		return exitInitFailed
	}

	first, err := readFrame(f, maxConfigFrame)
	if err != nil {
		// Nothing can be said to a supervisor that sent nothing readable.
		return exitInitFailed
	}
	switch first.Type {
	case msgTrial:
		return runUsernsTrial(ctl)
	case msgConfig:
	default:
		return fail("config", fmt.Errorf("the first message is %q, not the configuration", first.Type))
	}
	cfg := first.Config

	if os.Getpid() != 1 {
		return fail("namespaces", fmt.Errorf("this is process %d, not process 1 of a pid namespace of its own", os.Getpid()))
	}
	if err := hardenProcess(); err != nil {
		return fail("process", err)
	}
	if err := unshareCgroupNS(); err != nil {
		return fail("cgroup", err)
	}
	if err := unix.Sethostname([]byte(cfg.Hostname)); err != nil {
		return fail("hostname", fmt.Errorf("set the host name: %w", err))
	}
	if err := bringUpLoopback(); err != nil {
		return fail("network", err)
	}

	settings, err := buildSandboxRoot(cfg)
	if err != nil {
		return fail("root", err)
	}

	st, err := startStage2(cfg)
	if err != nil {
		return fail("exec", err)
	}

	// Everything this process still needs is open. It keeps CAP_KILL and
	// nothing else, and cannot get anything back.
	if err := dropTo(caps.InitMask()); err != nil {
		return fail("privileges", err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fail("privileges", fmt.Errorf("make the init not dumpable: %w", err))
	}

	if err := ctl.send(&message{Type: msgReady, Ready: &readyInfo{Settings: settings, Stage2: st.pid}}); err != nil {
		return exitInitFailed
	}
	return st.supervise(ctl, cfg)
}

// hardenProcess closes what the init inherited and sets its own limits: no
// descriptor other than the control channel survives into the second stage,
// the session keyring and the umask are the init's own, and every resource
// limit, the nice value and the scheduling class are the table's, not the
// host unit's (see hardening.go).
func hardenProcess() error {
	// Descriptors 0 to 2 are the command's streams and 3 is the control
	// channel. Everything above is marked close-on-exec: the overlay on 4 is
	// closed by its user, and whatever else the launcher left open is not
	// passed to the command.
	if err := unix.CloseRange(5, ^uint(0), unix.CLOSE_RANGE_CLOEXEC); err != nil {
		return fmt.Errorf("mark the inherited descriptors close-on-exec: %w", err)
	}
	unix.CloseOnExec(entry.ControlFD)
	unix.CloseOnExec(overlayFD)
	if err := joinFreshSessionKeyring(); err != nil {
		return err
	}
	unix.Umask(initUmask)
	// The limits are the table's, never above what the supervisor was given
	// (open files and core size among them: see limitTable), and the nice
	// value and the scheduling class are the normal ones. The OOM score is
	// set once the procfs of the sandbox is mounted.
	if err := applyLimits(); err != nil {
		return err
	}
	return hardenScheduling()
}

// overlayFD is the descriptor of the detached overlay that the supervisor
// hands to the init.
const overlayFD = 4

// bringUpLoopback sets the loopback interface of the sandbox's network
// namespace up. It is the only interface the namespace has.
func bringUpLoopback() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open a socket to configure the loopback: %w", err)
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return fmt.Errorf("read the flags of lo: %w", err)
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr); err != nil {
		return fmt.Errorf("bring lo up: %w", err)
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return fmt.Errorf("read the flags of lo again: %w", err)
	}
	if ifr.Uint16()&unix.IFF_UP == 0 {
		return errors.New("lo is not up after it was brought up")
	}
	return nil
}

// buildSandboxRoot builds the root file system and pivots into it, and returns
// the kernel settings as they read back.
func buildSandboxRoot(cfg *bootConfig) (_ []sandbox.Setting, err error) {
	root, err := attachRoot(overlayFD)
	if err != nil {
		return nil, err
	}
	// The detached copy is attached; the descriptor is not needed again.
	unix.Close(overlayFD)
	defer root.close()

	proc, err := root.mountPseudo()
	if err != nil {
		return nil, err
	}
	defer proc.Close()
	settings, err := writeSettings(int(proc.Fd()), settingsFor(cfg))
	if err != nil {
		return nil, fmt.Errorf("kernel settings: %w", err)
	}
	if err := setOOMScore(int(proc.Fd())); err != nil {
		return nil, err
	}
	if err := root.applyMasks(); err != nil {
		return nil, err
	}
	if cfg.ReadOnlyRoot {
		if err := root.makeReadOnly(); err != nil {
			return nil, err
		}
	}
	if err := root.pivot(); err != nil {
		return nil, err
	}
	return settings, nil
}

// stage2 is the second stage as the first one sees it.
type stage2 struct {
	pid    int
	goW    *os.File
	statR  *os.File
	report stageReport
}

// stageReport is what the second stage said, kept for the end of the run.
type stageReport struct {
	mu        sync.Mutex
	execError *execErrorInfo
	failed    *failInfo
	done      chan struct{}
}

// startStage2 starts the second stage in the new root, in a process group of
// its own, and hands it its configuration. It is called from the main
// goroutine, which is locked to the main thread: the credentials and the
// keyring the child inherits are that thread's.
func startStage2(cfg *bootConfig) (*stage2, error) {
	cfgR, cfgW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	statR, statW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	goR, goW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	pid, err := syscall.ForkExec("/proc/self/exe", []string{"/proc/self/exe", entry.Exec}, &syscall.ProcAttr{
		Env:   append(entry.Environ(os.Environ()), "GOMAXPROCS=1"),
		Files: []uintptr{0, 1, 2, cfgR.Fd(), statW.Fd(), goR.Fd()},
		// A process group of its own: the handle by which the command is
		// stopped.
		Sys: &syscall.SysProcAttr{Setpgid: true},
	})
	cfgR.Close()
	statW.Close()
	goR.Close()
	if err != nil {
		cfgW.Close()
		statR.Close()
		goW.Close()
		return nil, fmt.Errorf("start the second stage: %w", err)
	}
	s := &stage2{pid: pid, goW: goW, statR: statR, report: stageReport{done: make(chan struct{})}}
	go func() {
		defer cfgW.Close()
		if err := entry.Offer(cfgW, entry.Exec); err != nil {
			return
		}
		_ = writeFrame(cfgW, &message{Type: msgConfig, Config: &bootConfig{Exec: cfg.Exec}}, maxConfigFrame)
	}()
	return s, nil
}

// supervise is the life of the init once the sandbox is built: it relays the
// second stage's reports, releases it on the order, and ends the command.
func (s *stage2) supervise(ctl *control, cfg *bootConfig) int {
	go s.relay(ctl)

	ctlMsgs := make(chan *message, 4)
	ctlGone := make(chan struct{})
	go func() {
		defer close(ctlGone)
		for {
			m, err := readFrame(ctl.f, maxFrame)
			if err != nil {
				return
			}
			ctlMsgs <- m
		}
	}()

	exits := make(chan syscall.WaitStatus, 1)
	allGone := make(chan struct{})
	go func() {
		defer close(allGone)
		for {
			var ws syscall.WaitStatus
			pid, err := syscall.Wait4(-1, &ws, 0, nil)
			if err == syscall.EINTR {
				continue
			}
			if err != nil {
				return // ECHILD: nothing is left
			}
			if pid == s.pid {
				exits <- ws
			}
		}
	}()

	var (
		goSent  bool
		stopped bool
		wallC   <-chan time.Time
		killC   <-chan time.Time
	)
	stop := func(grace time.Duration) {
		if stopped {
			return
		}
		stopped = true
		_ = syscall.Kill(-s.pid, syscall.SIGTERM)
		killC = time.After(grace)
	}
	for {
		select {
		case m := <-ctlMsgs:
			switch m.Type {
			case msgGo:
				if goSent {
					return exitInitFailed
				}
				goSent = true
				// The byte is the order; a pipe that closes without it is an
				// abort. The init's clock runs a second longer than the
				// supervisor's, which always wins unless it is stuck.
				if err := s.release(); err != nil {
					return exitInitFailed
				}
				if cfg.WallMS > 0 {
					wallC = time.After(time.Duration(cfg.WallMS)*time.Millisecond + time.Second)
				}
			case msgStop:
				grace := initGrace
				if m.StopGraceMS > 0 {
					grace = time.Duration(m.StopGraceMS) * time.Millisecond
				}
				stop(grace)
			default:
				return exitInitFailed
			}
		case <-ctlGone:
			// The supervisor is gone. Exiting is all process 1 has to do: the
			// kernel ends every process of the namespace with it.
			return exitInitFailed
		case <-wallC:
			wallC = nil
			stop(initGrace)
		case <-killC:
			killC = nil
			_ = syscall.Kill(-1, syscall.SIGKILL)
		case ws := <-exits:
			return s.finish(ctl, ws, goSent, allGone)
		}
	}
}

// release gives the second stage the order to run: the byte, then the end of
// the pipe.
func (s *stage2) release() error {
	defer s.goW.Close()
	return writeGo(s.goW)
}

// writeGo writes the order to run.
func writeGo(w io.Writer) error {
	if _, err := w.Write([]byte{goByte}); err != nil {
		return fmt.Errorf("give the order to run: %w", err)
	}
	return nil
}

// relay forwards what the second stage writes on its status pipe to the
// supervisor, and notes it. It ends when the pipe does: at exec, or when the
// second stage ends.
func (s *stage2) relay(ctl *control) {
	defer close(s.report.done)
	for {
		m, err := readFrame(s.statR, maxFrame)
		if err != nil {
			return
		}
		switch m.Type {
		case msgArmed:
		case msgExecError:
			s.report.mu.Lock()
			s.report.execError = m.ExecError
			s.report.mu.Unlock()
		case msgFail:
			s.report.mu.Lock()
			s.report.failed = m.Fail
			s.report.mu.Unlock()
		default:
			return
		}
		_ = ctl.send(m)
	}
}

// finish ends the run after the first process of the command ended: what it
// left behind is stopped, everything is reaped, and the end is reported.
func (s *stage2) finish(ctl *control, ws syscall.WaitStatus, goSent bool, allGone <-chan struct{}) int {
	_ = syscall.Kill(-s.pid, syscall.SIGTERM)
	select {
	case <-allGone:
	case <-time.After(reapGrace):
		_ = syscall.Kill(-1, syscall.SIGKILL)
		select {
		case <-allGone:
		case <-time.After(10 * time.Second):
			// A process that does not die: the supervisor kills the leaf.
		}
	}
	select {
	case <-s.report.done:
	case <-time.After(2 * time.Second):
	}
	s.report.mu.Lock()
	execErr, failed := s.report.execError, s.report.failed
	s.report.mu.Unlock()
	switch {
	case failed != nil:
		return exitInitFailed
	case execErr != nil:
		return execStatus(execErr.Errno)
	case !goSent:
		// The second stage ended before it was released: nothing of the
		// command ran, and there is nothing to report but the status.
		return exitInitFailed
	}
	var child childInfo
	var code int
	if ws.Signaled() {
		child = childInfo{Kind: "signalled", Value: int(ws.Signal())}
		code = 128 + int(ws.Signal())
	} else {
		child = childInfo{Kind: "exited", Value: ws.ExitStatus()}
		code = ws.ExitStatus()
	}
	if err := ctl.send(&message{Type: msgChild, Child: &child}); err != nil {
		return exitInitFailed
	}
	return code
}
