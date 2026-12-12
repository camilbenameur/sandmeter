package image

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/camilbenameur/sandmeter/internal/hidden/entry"
)

// SpawnConfig says how a fetcher is to be started.
type SpawnConfig struct {
	// UID and GID are the ids the fetcher runs under, with no supplementary
	// groups. They are set only when the process that pulls is root: an
	// unprivileged parent starts the fetcher under its own ids.
	UID, GID uint32
	// SetIDs says that UID and GID are to be applied.
	SetIDs bool
	// Cgroup, when it is not nil, is a descriptor of the cgroup directory
	// the fetcher is to be started in.
	Cgroup *os.File
}

// Fetcher is a started fetcher as its parent sees it.
type Fetcher interface {
	// Control is where the parent writes the request and the commands.
	// Closing it tells the fetcher that nothing more is coming.
	Control() io.WriteCloser
	// Output is what the fetcher writes: the frames.
	Output() io.Reader
	// Wait returns when the fetcher has ended. It is nil when it ended with
	// status 0, and also when Kill ended it: whoever killed it knows why, and
	// what it says is not the cause. Otherwise the error says how it ended
	// and carries what it wrote on its standard error.
	Wait() error
	// Kill ends the fetcher at once. It may be called any number of times,
	// and before or after Wait.
	Kill()
}

// Spawner starts fetchers. The parent trusts nothing of what comes back from
// one, so an implementation needs no care beyond starting it: the tests
// replace it with one that plays a fetcher's part in the same process.
type Spawner interface {
	Spawn(ctx context.Context, cfg SpawnConfig) (Fetcher, error)
}

// ExecSpawner starts the fetcher by executing this very binary with the
// hidden argument that selects it, under the ids and in the cgroup that the
// configuration names. It is what a Store uses when its Spawner is nil.
//
// The binary that runs it must hand control to the hidden entry points
// before anything else in its main or TestMain (package hidden): a binary
// that does not runs its own main again, and the fetcher it started never
// greets. Pull says so in its error, after a few seconds at most.
type ExecSpawner struct{}

// execFetcher is the child process of an ExecSpawner.
type execFetcher struct {
	cmd    *exec.Cmd
	ctl    *os.File
	out    *os.File
	stderr *tail
	once   sync.Once
	killed atomic.Bool
	done   chan struct{}
	err    error
}

// Spawn starts the process.
//
// When cfg.SetIDs is false, the child runs under the id of the caller: an
// unprivileged caller has no other to give, and the child can then do to the
// caller's files what the caller can.
//
// Invariants: the environment is the one entry.Environ writes and nothing
// of the parent's; the control channel is a pipe that carries the greeting
// first; the child dies with its parent (Pdeathsig) and with the context;
// and its working directory is the root, which every id can enter.
func (ExecSpawner) Spawn(ctx context.Context, cfg SpawnConfig) (Fetcher, error) {
	ctlR, ctlW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("create the control pipe: %w", err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		ctlR.Close()
		ctlW.Close()
		return nil, fmt.Errorf("create the output pipe: %w", err)
	}
	// The greeting goes first, before the child exists: a pipe holds it.
	if err := entry.Offer(ctlW, entry.Fetch); err != nil {
		ctlR.Close()
		ctlW.Close()
		outR.Close()
		outW.Close()
		return nil, err
	}
	f := &execFetcher{ctl: ctlW, out: outR, stderr: &tail{max: 2048}, done: make(chan struct{})}
	f.cmd = exec.Command("/proc/self/exe", entry.Fetch)
	f.cmd.Env = entry.Environ(os.Environ())
	f.cmd.Dir = "/"
	f.cmd.Stdin = nil
	f.cmd.Stdout = outW
	f.cmd.Stderr = f.stderr
	f.cmd.ExtraFiles = []*os.File{ctlR}
	f.cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if cfg.SetIDs {
		f.cmd.SysProcAttr.Credential = &syscall.Credential{Uid: cfg.UID, Gid: cfg.GID, Groups: []uint32{}}
	}
	if cfg.Cgroup != nil {
		f.cmd.SysProcAttr.UseCgroupFD = true
		f.cmd.SysProcAttr.CgroupFD = int(cfg.Cgroup.Fd())
	}
	err = f.cmd.Start()
	// The child has its ends; the parent closes its copies, so that the
	// child's death ends the stream.
	ctlR.Close()
	outW.Close()
	if err != nil {
		ctlW.Close()
		outR.Close()
		return nil, fmt.Errorf("start the image fetcher: %w", err)
	}
	go func() {
		select {
		case <-ctx.Done():
			f.Kill()
		case <-f.done:
		}
	}()
	return f, nil
}

func (f *execFetcher) Control() io.WriteCloser { return f.ctl }
func (f *execFetcher) Output() io.Reader       { return f.out }

func (f *execFetcher) Kill() {
	f.killed.Store(true)
	if f.cmd.Process != nil {
		_ = f.cmd.Process.Kill()
	}
}

// Wait reaps the process and closes the pipes. It may be called again.
func (f *execFetcher) Wait() error {
	f.once.Do(func() {
		// The child may be waiting for a command; it is not going to get
		// one.
		f.ctl.Close()
		err := f.cmd.Wait()
		close(f.done)
		f.out.Close()
		// A fetcher that Kill ended did not fail by itself: the reason the
		// caller killed it is the one to report.
		var exit *exec.ExitError
		if errors.As(err, &exit) && f.killed.Load() {
			if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() && ws.Signal() == syscall.SIGKILL {
				err = nil
			}
		}
		if err != nil {
			f.err = fmt.Errorf("the image fetcher ended: %w%s", err, f.stderr.text())
		}
	})
	return f.err
}

// tail keeps the first bytes and the last bytes written to it: the standard
// error of a fetcher. The end says where it stopped, and the beginning says
// why: the message of a Go runtime that gave up comes first, and the dump of
// the goroutines that follows it is long enough to push it out.
type tail struct {
	mu   sync.Mutex
	max  int // the bytes kept at the end
	head []byte
	buf  []byte
	cut  bool // bytes between head and buf were dropped
}

// headBytes is how much of the beginning a tail keeps.
const headBytes = 512

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := len(p)
	if room := headBytes - len(t.head); room > 0 && len(t.buf) == 0 {
		take := min(room, len(p))
		t.head = append(t.head, p[:take]...)
		p = p[take:]
	}
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = t.buf[len(t.buf)-t.max:]
		t.cut = true
	}
	return n, nil
}

func (t *tail) text() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	kept := string(bytes.ToValidUTF8(t.head, []byte("?")))
	if t.cut {
		kept += " [...] "
	}
	kept += string(bytes.ToValidUTF8(t.buf, []byte("?")))
	s := strings.TrimSpace(kept)
	if s == "" {
		return ""
	}
	// What the fetcher writes here includes what a registry told it, and
	// the text goes to a terminal and to logs: quoted, so that no escape
	// sequence or control character of a stranger reaches either.
	return ": " + strconv.Quote(s)
}

// deadliner is what a pipe offers to bound a read.
type deadliner interface {
	SetReadDeadline(t time.Time) error
}

// withIdle wraps r so that every Read has the idle time to return, when r
// supports deadlines; otherwise r is returned as it is.
func withIdle(r io.Reader, idle time.Duration) io.Reader {
	d, ok := r.(deadliner)
	if !ok || idle <= 0 {
		return r
	}
	return &idleReader{r: r, d: d, idle: idle}
}

// idleReader makes a read from a pipe give up when nothing arrives for
// the given time. It is for the parent's side of the stream: the fetcher
// has its own timers, and this one is what remains if it hangs where its
// own do not reach.
type idleReader struct {
	r    io.Reader
	d    deadliner
	idle time.Duration
}

func (i *idleReader) Read(p []byte) (int, error) {
	_ = i.d.SetReadDeadline(time.Now().Add(i.idle))
	n, err := i.r.Read(p)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		err = fmt.Errorf("the image fetcher said nothing for %v", i.idle)
	}
	return n, err
}
