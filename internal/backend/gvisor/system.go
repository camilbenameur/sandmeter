//go:build linux

package gvisor

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/camilbenameur/sandmeter/internal/cgroup"
	"github.com/camilbenameur/sandmeter/internal/fsx"
	"github.com/camilbenameur/sandmeter/internal/ids"
	"github.com/camilbenameur/sandmeter/internal/layers"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// The host as the backend sees it: each thing it asks of the kernel, of the
// cgroup hierarchy, of the layers and of the state directory is behind an
// interface, so that the logic around them (the lifecycle of a command, the
// kill loop, the order and the retry of the release steps) is tested without
// root, against a fake runsc. The real implementations are the packages of
// the same names and nothing else.

// cgParent is the group under which the session groups are made.
type cgParent interface {
	NewSession(id ids.ID, limits sandbox.Limits, pidsReserve int64) (cgSession, error)
}

// cgSession is the group of one session, which carries its limits.
type cgSession interface {
	NewLeaf(name string) (cgLeaf, error)
	ReadBack() (cgroup.Applied, error)
	Remove(ctx context.Context) error
}

// cgLeaf is the group of one command.
type cgLeaf interface {
	// Open returns a descriptor to start the command in the leaf through
	// CLONE_INTO_CGROUP. A nil file means that the leaf is not a real group
	// (a test double) and the command starts where the caller is.
	Open() (*os.File, error)
	Kill(ctx context.Context) error
	Remove(ctx context.Context) error
	Counters() (sandbox.Counters, error)
	Procs() ([]int, error)
}

// mountedRoot is the overlay while it is mounted.
type mountedRoot interface {
	Root() string
	Options() string
	Unmount(ctx context.Context) error
}

// layerTree is the layers of one session.
type layerTree interface {
	Mount(ctx context.Context) (mountedRoot, error)
	Snapshot() (ids.ID, error)
	Restore(to sandbox.Base) error
	Layers() (sandbox.LayerView, error)
	Close(ctx context.Context) error
}

// floorGuard is the free-space guard of the state filesystem, with whatever
// it holds open to do its work.
type floorGuard interface {
	Check() error
	Watch(ctx context.Context, interval time.Duration, onCross func(error))
	Close() error
}

// system holds every dependency of the backend on the host.
type system struct {
	fs  fileSystem
	run command
	// inPrivateMountNS says whether this process has a mount namespace of
	// its own.
	inPrivateMountNS func() bool
	openParent       func(path string) (cgParent, error)
	createTree       func(dir string, cfg layers.Config) (layerTree, error)
	openFloor        func(dir string, minBytes, minInodes int64) (floorGuard, error)
	// runtimeProcs reads, from the host, the Sentry and the gofer among the
	// processes of a group.
	runtimeProcs func(pids []int) []sandbox.RuntimeProcess
	// unsearchable is firstUnsearchable.
	unsearchable func(dir string, uid, gid uint32) (*blocker, error)
	// chown changes the owner of a directory of the session's own.
	chown func(path string, uid, gid int) error
	// killInterval is the pause of the kill loop, and floorInterval the
	// pause between two readings of the free space.
	killInterval, floorInterval time.Duration
	// releaseWindow is how long the release of one command, or of the
	// session, may take once it has begun. Zero means releaseTimeout.
	releaseWindow time.Duration
}

// releaseContext returns a context for a release that starts now: it
// outlives the caller's cancellation (the release must run when the caller
// gave up) and ends after the release window. It is made when the release
// starts, never earlier: a command that ran longer than the window must
// still be taken down with the whole window.
func (b *backend) releaseContext(parent context.Context) (context.Context, context.CancelFunc) {
	d := b.sys.releaseWindow
	if d <= 0 {
		d = releaseTimeout
	}
	return context.WithTimeout(context.WithoutCancel(parent), d)
}

// hostSystem returns the system of a real host.
func hostSystem() system {
	return system{
		fs:               osFS{},
		run:              runHelper,
		inPrivateMountNS: privateMountNS,
		openParent: func(path string) (cgParent, error) {
			p, err := cgroup.OpenParent(path)
			if err != nil {
				return nil, err
			}
			return realParent{p}, nil
		},
		createTree: func(dir string, cfg layers.Config) (layerTree, error) {
			t, err := layers.Create(dir, cfg)
			if err != nil {
				return nil, err
			}
			return realTree{t}, nil
		},
		openFloor:     newSpaceFloor,
		chown:         os.Lchown,
		runtimeProcs:  readRuntimeProcs,
		unsearchable:  firstUnsearchable,
		killInterval:  500 * time.Millisecond,
		floorInterval: time.Second,
	}
}

// privateMountNS says whether this process is in a mount namespace of its
// own. When that cannot be found out, which is the case of a process that is
// not root, the answer is no: code that is about to mount treats "cannot
// tell" as "no".
func privateMountNS() bool {
	private, err := fsx.InPrivateMountNS()
	if err != nil {
		slog.Debug("gvisor: the mount namespace of this process cannot be compared with the host's", "err", err)
		return false
	}
	return private
}

type realParent struct{ *cgroup.Parent }

func (p realParent) NewSession(id ids.ID, limits sandbox.Limits, pidsReserve int64) (cgSession, error) {
	s, err := p.Parent.NewSession(id, limits, pidsReserve)
	if err != nil {
		return nil, err
	}
	return realSession{s}, nil
}

type realSession struct{ *cgroup.Session }

func (s realSession) NewLeaf(name string) (cgLeaf, error) {
	l, err := s.Session.NewLeaf(name)
	if err != nil {
		return nil, err
	}
	return l, nil
}

type realTree struct{ *layers.Tree }

func (t realTree) Mount(ctx context.Context) (mountedRoot, error) {
	m, err := t.Tree.Mount(ctx)
	if err != nil {
		return nil, err
	}
	return m, nil
}

// readRuntimeProcs reads /proc for the processes of a command's group and
// returns the Sentry and the gofer with the user and group ids they really
// ran under (the effective ids of /proc/<pid>/status). runsc starts both as
// its own sub-commands ("runsc ... boot", "runsc ... gofer"); the process
// that is neither is runsc itself and is not listed. A process that is gone
// by the time it is read is skipped.
func readRuntimeProcs(pids []int) []sandbox.RuntimeProcess {
	var out []sandbox.RuntimeProcess
	for _, pid := range pids {
		dir := filepath.Join("/proc", strconv.Itoa(pid))
		cmdline, err := os.ReadFile(filepath.Join(dir, "cmdline"))
		if err != nil {
			continue
		}
		role := ""
		for _, arg := range strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00") {
			switch arg {
			case "boot":
				role = "sentry"
			case "gofer":
				role = "gofer"
			}
		}
		if role == "" {
			continue
		}
		status, err := os.ReadFile(filepath.Join(dir, "status"))
		if err != nil {
			continue
		}
		uid, gid, ok := parseIDs(string(status))
		if !ok {
			continue
		}
		out = append(out, sandbox.RuntimeProcess{Role: role, UID: uid, GID: gid})
	}
	return out
}

// parseIDs reads the effective user and group ids from the text of
// /proc/<pid>/status.
func parseIDs(status string) (uid, gid uint32, ok bool) {
	var gotU, gotG bool
	for _, line := range strings.Split(status, "\n") {
		f := strings.Fields(line)
		if len(f) != 5 {
			continue
		}
		switch f[0] {
		case "Uid:", "Gid:":
			v, err := strconv.ParseUint(f[2], 10, 32)
			if err != nil {
				return 0, 0, false
			}
			if f[0] == "Uid:" {
				uid, gotU = uint32(v), true
			} else {
				gid, gotG = uint32(v), true
			}
		}
	}
	return uid, gid, gotU && gotG
}
