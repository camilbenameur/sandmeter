//go:build linux

package native

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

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
	// once. A sandbox is given the host's inotify limits divided by twice
	// this number, which keeps one of them from using up what every root
	// process of the host can create. Zero means 16.
	SandboxBudget int
}

// defaultSandboxBudget is the SandboxBudget of a Config that sets none.
const defaultSandboxBudget = 16

// nativeBackend is the sandbox.Backend of this package.
type nativeBackend struct {
	cfg Config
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
	return &nativeBackend{cfg: cfg}, nil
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
	if private, err := fsx.InPrivateMountNS(); err != nil || !private {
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
