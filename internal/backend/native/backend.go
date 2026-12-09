//go:build linux

package native

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"github.com/camilbenameur/sandmeter/internal/cgroup"
	"github.com/camilbenameur/sandmeter/internal/fsx"
	"github.com/camilbenameur/sandmeter/internal/hostprobe"
	"github.com/camilbenameur/sandmeter/internal/layers"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// Config is what the native backend needs that a Spec does not carry. The
// session's directory, id base, free-space floor and working directory are in
// the Spec, and nothing here has a default that decides a protection.
type Config struct {
	// CgroupParent is the cgroup v2 group under which the session groups are
	// created: an absolute path below the cgroup mount, which the backend
	// creates when only its last component is missing. It has no default.
	CgroupParent string
	// SandboxBudget is the number of sandboxes the host is meant to hold at
	// once, all backends together. A sandbox is given the host's inotify
	// limits divided by twice this number, which keeps one of them from
	// using up what every root process of the host can create. The backend
	// refuses a command when it already runs this many; a program that makes
	// more than one backend must keep the total within the number itself
	// (see the package comment). Zero means 16.
	SandboxBudget int
}

// defaultSandboxBudget is the SandboxBudget of a Config that sets none.
const defaultSandboxBudget = 16

// nativeBackend is the sandbox.Backend of this package.
type nativeBackend struct {
	cfg Config

	// mu guards running, the number of commands running on this backend.
	mu      sync.Mutex
	running int

	// privateNS says whether this process is in a mount namespace of its
	// own; fsx.InPrivateMountNS, replaced in tests.
	privateNS func() (bool, error)
	// readLimit reads a limit of the host's /proc/sys/user, corePattern the
	// kernel's core pattern and checkBuild asks whether this program can be
	// the init of a sandbox; replaced in tests, which cannot change the host.
	readLimit   hostLimitReader
	corePattern func() (string, error)
	checkBuild  func() error
}

// budget returns the sandbox budget; a nil backend has the default.
func (b *nativeBackend) budget() int {
	if b == nil || b.cfg.SandboxBudget < 1 {
		return defaultSandboxBudget
	}
	return b.cfg.SandboxBudget
}

// limitReader returns the reader of the host's user limits.
func (b *nativeBackend) limitReader() hostLimitReader {
	if b == nil || b.readLimit == nil {
		return hostLimit
	}
	return b.readLimit
}

// admit takes one of the places of the sandbox budget for a command and
// returns the function that gives it back.
//
// Invariant: no more commands than the budget run at once on one backend. The
// inotify limits of a sandbox are the host's divided by twice the budget, so
// that the sandboxes of the budget stay under half of what the host allows.
// A command over the budget is refused with ErrBusy and nothing is built for
// it.
//
// The count is the backend's own. It does not see the commands of another
// backend, in this process or in another one, so a program that makes several
// backends (the service makes one for each worker) keeps the host-wide
// guarantee only if it bounds the commands of all of them by the same budget,
// for instance by capping its connections at Config.SandboxBudget. This
// package cannot do it from the inside: nothing in it is shared between
// processes.
func (b *nativeBackend) admit() (release func(), err error) {
	if b == nil {
		return func() {}, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.running >= b.budget() {
		return nil, fmt.Errorf("%w: %d commands already run on this host and the sandbox budget is %d; wait for one to end, or raise Config.SandboxBudget together with the host's inotify limits", sandbox.ErrBusy, b.running, b.budget())
	}
	b.running++
	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			b.running--
			b.mu.Unlock()
		})
	}, nil
}

// NewBackend returns the native backend: commands run on the namespaces,
// cgroups and seccomp of the host's kernel (see the package comment). It
// checks the configuration and touches nothing of the host.
func NewBackend(cfg Config) (sandbox.Backend, error) {
	if !filepath.IsAbs(cfg.CgroupParent) || filepath.Clean(cfg.CgroupParent) != cfg.CgroupParent {
		return nil, fmt.Errorf("%w: the cgroup parent %q is not an absolute, clean path", sandbox.ErrInvalid, cfg.CgroupParent)
	}
	if cfg.SandboxBudget < 0 {
		return nil, fmt.Errorf("%w: the sandbox budget is %d", sandbox.ErrInvalid, cfg.SandboxBudget)
	}
	if cfg.SandboxBudget == 0 {
		cfg.SandboxBudget = defaultSandboxBudget
	}
	return &nativeBackend{
		cfg:         cfg,
		privateNS:   fsx.InPrivateMountNS,
		readLimit:   hostLimit,
		corePattern: readCorePattern,
		checkBuild:  checkProgramBuild,
	}, nil
}

// Info describes the backend.
func (b *nativeBackend) Info() sandbox.Info {
	return sandbox.Info{
		Name:      "native",
		Isolation: "user, mount, pid, uts, ipc and network namespaces, cgroup v2 and seccomp on the host's kernel",
		Scope:     sandbox.ScopeInitAndWorkload,
	}
}

// Capabilities reports what the backend enforces on the host the report
// describes.
func (b *nativeBackend) Capabilities(report hostprobe.Report) sandbox.Capabilities {
	return capabilitiesFor(report)
}

// errNotPrivate is the refusal to mount in the mount namespace of the host.
var errNotPrivate = errors.New("this process is not in a private mount namespace: the native backend mounts the roots of its sandboxes and will not do it where the host sees them. Call state.EnterPrivateMountNS when the program starts, or run it from the service unit, which gives it a namespace of its own")

// Start creates a session: its cgroup and its layers, and nothing that runs.
func (b *nativeBackend) Start(ctx context.Context, spec sandbox.Spec) (sandbox.Sandbox, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if spec.Network.Mode != sandbox.NetworkNone {
		return nil, fmt.Errorf("%w: %w: network mode %q", sandbox.ErrUnsupported, sandbox.ErrNotBuilt, spec.Network.Mode)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if private, err := b.inPrivateMountNS(); err != nil || !private {
		// A process that cannot tell is treated as one that is not private:
		// code about to mount takes "cannot tell" for "no".
		if err != nil {
			slog.Debug("the mount namespace of this process cannot be compared with the host's", "err", err)
		}
		return nil, errNotPrivate
	}
	if err := checkSelfExecutable(spec.IDBase); err != nil {
		return nil, err
	}
	if err := b.checkHost(spec); err != nil {
		return nil, err
	}
	parent, err := cgroup.OpenParent(b.cfg.CgroupParent)
	if err != nil {
		return nil, fmt.Errorf("open the cgroup parent: %w", err)
	}
	cg, err := parent.NewSession(spec.ID, spec.Limits, initPIDReserve)
	if err != nil {
		return nil, fmt.Errorf("create the cgroup of the session: %w", err)
	}
	var upper layers.Upper = layers.Disk{}
	if spec.Storage == sandbox.StorageTmpfs {
		upper = layers.Tmpfs{Bytes: spec.Limits.DiskBytes, Inodes: spec.Limits.DiskInodes}
	}
	tree, err := layers.Create(spec.Dir, layers.Config{
		Image:     spec.Layers,
		Workspace: spec.Workspace,
		IDBase:    spec.IDBase,
		Hostname:  hostnameOf(spec),
		Upper:     upper,
	})
	if err != nil {
		if rmErr := cg.Remove(context.WithoutCancel(ctx)); rmErr != nil {
			err = errors.Join(err, fmt.Errorf("remove the cgroup of the session: %w", rmErr))
		}
		return nil, fmt.Errorf("create the layers: %w", err)
	}
	return &session{
		backend:     b,
		spec:        spec,
		cg:          cg,
		tree:        tree,
		floor:       newFloorGuard(spec.Dir, spec.Floor.MinFreeBytes, spec.Floor.MinFreeInodes),
		closeLayers: tree.Close,
		removeGroup: cg.Remove,
	}, nil
}

// checkHost refuses, before anything is made, a host or a program that cannot
// run a command of this spec: a core handler that the profile cannot keep
// from running, inotify limits too low to be shared by the budget, a program
// built in a way that cannot be the init. Each is a limit the first command
// would run into, late and as a raw error.
func (b *nativeBackend) checkHost(spec sandbox.Spec) error {
	if b.corePattern == nil || b.readLimit == nil || b.checkBuild == nil {
		return errors.New("the backend was not made by NewBackend: it has no way to read the host")
	}
	if err := checkCoreHandler(spec.SyscallProfile, b.corePattern); err != nil {
		return err
	}
	if _, _, err := inotifyShares(b.readLimit, b.budget()); err != nil {
		if errors.Is(err, errInotifyHostLimit) {
			return fmt.Errorf("%w: %w", sandbox.ErrUnsupported, err)
		}
		return err
	}
	return b.checkBuild()
}

// inPrivateMountNS is the check of Start, which a backend built without
// NewBackend (in a test) does not have: it then answers "cannot tell".
func (b *nativeBackend) inPrivateMountNS() (bool, error) {
	if b.privateNS == nil {
		return false, errors.New("no way to compare the mount namespace with the host's")
	}
	return b.privateNS()
}

// hostnameOf returns the host name inside the sandbox.
func hostnameOf(spec sandbox.Spec) string {
	if spec.Hostname == "" {
		return "sandbox"
	}
	return spec.Hostname
}

// hostLimit reads one of the host's inotify limits.
func hostLimit(name string) (int64, error) {
	b, err := os.ReadFile("/proc/sys/user/" + name)
	if err != nil {
		return 0, err
	}
	var v int64
	if _, err := fmt.Sscanf(string(b), "%d", &v); err != nil || v < 0 {
		return 0, fmt.Errorf("%s holds %q", name, string(b))
	}
	return v, nil
}
