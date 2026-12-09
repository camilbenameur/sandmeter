//go:build linux

package gvisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/cgroup"
	"github.com/camilbenameur/sandmeter/internal/hostprobe"
	"github.com/camilbenameur/sandmeter/internal/layers"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/internal/seccomp"
	"github.com/camilbenameur/sandmeter/policy"
)

// Reasons the backend gives for what it does not offer.
const (
	reasonPIDs       = "the host limit counts the runtime's threads, not the sandbox's tasks; the session group carries a host guard (pids.max " + hostTaskGuardText + ") that protects the host's task table and is not the policy's limit"
	reasonProxy      = "not offered on gVisor in this version"
	reasonUserns     = "gVisor emulates user namespaces in its own kernel and this backend does not refuse them: only a syscall profile that filters the calls that create one would, and the profile off does not"
	reasonNoProject  = "gVisor preview on this host: no project"
	problemRuntimeID = "gvisor.runtime"
)

// hostTaskGuard is the pids.max of the session group. It is a guard for the
// host and not a limit of the policy: under systrap every task of the sandbox
// is a thread of the Sentry on the host, so a workload that is not held by a
// memory limit could otherwise create tasks until the host's task table is
// full, which stops every other session and service. The number is far above
// what a command that is not an attack creates, so the policy's limit on
// tasks stays refused for this backend (see reasonPIDs) and nothing reports
// this value as the sandbox's limit.
const (
	hostTaskGuard     = 32768
	hostTaskGuardText = "32768"
)

// backend is the gVisor backend.
type backend struct {
	cfg settled
	sys system
	// rt is what was found out about runsc when the backend was built.
	rt Runtime
}

// NewBackend returns the gVisor backend. It is a preview: network "none"
// only, no limit on the number of tasks, and counters that cover the runtime
// as well as the command (see the package comment).
//
// It looks at runsc once, now: the file is checked and "runsc --version" is
// run, and what was found is kept and shown by Capabilities. A runsc that is
// missing, untrusted or too old is not an error here: it is a problem that
// the capabilities report with the remedy, so that the operator sees it in
// the doctor command and a policy is refused before anything runs. Start
// looks again, and fails.
//
// The error is for a Config that cannot be used.
func NewBackend(cfg Config) (sandbox.Backend, error) {
	b, err := newBackend(cfg, hostSystem())
	if err != nil {
		// Not "return newBackend(...)": a nil *backend inside the interface
		// is not a nil Backend, and RuntimeOf and a test for nil would both
		// be misled.
		return nil, err
	}
	return b, nil
}

func newBackend(cfg Config, sys system) (*backend, error) {
	s, err := cfg.settle()
	if err != nil {
		return nil, err
	}
	b := &backend{cfg: s, sys: sys}
	ctx, cancel := context.WithTimeout(context.Background(), versionTimeout+helperWaitDelay)
	defer cancel()
	rt, err := inspect(ctx, b.sys.fs, b.sys.run, s.Runsc, s.minRelease)
	if err != nil {
		slog.Warn("gvisor: runsc cannot be used", "path", s.Runsc, "err", err)
	}
	b.rt = rt
	return b, nil
}

// RuntimeOf returns what a backend made by NewBackend found out about runsc,
// and false for any other backend.
func RuntimeOf(b sandbox.Backend) (Runtime, bool) {
	g, ok := b.(*backend)
	if !ok {
		return Runtime{}, false
	}
	return g.rt, true
}

// Info implements sandbox.Backend. Version is the release of runsc, empty
// when it could not be read; the path is in RuntimeOf.
func (b *backend) Info() sandbox.Info {
	return sandbox.Info{
		Name:      policy.BackendGVisor,
		Isolation: "gVisor user-space kernel (runsc, platform " + b.cfg.Platform + "), preview: network none only",
		Version:   b.rt.Release,
		Scope:     sandbox.ScopeRuntimeAndWorkload,
	}
}

// Capabilities implements sandbox.Backend.
//
// It starts from what the host report says for this backend and withdraws,
// each with its reason, what this backend does not offer: a limit on the
// number of tasks, the proxy, and the refusal of nested user namespaces. The
// report backs the last with the host's own user namespaces and, for this
// backend, nothing more; the Sentry emulates user namespaces inside the
// sandbox, and nothing here refuses them under the profile off. That control
// is always required, so no policy is accepted for this backend until the
// operator or the code that decides what an always-required control means
// for gVisor says otherwise. A project is carried only under the user
// namespace mapping, which needs the id base and the state directory in the
// Config and every directory from the state directory up to "/" searchable by
// the id base: the directories are read each time, never changed.
func (b *backend) Capabilities(report hostprobe.Report) sandbox.Capabilities {
	c := report.Capabilities(policy.BackendGVisor)
	c.MinMemoryBytes = MinMemoryBytes
	c.MinCPUMillis = cgroup.MinCPUMillis
	c.MinPIDs = 0
	if c.Controls == nil {
		c.Controls = map[policy.ControlID]policy.Control{}
	}
	withdraw := func(id policy.ControlID, reason string) {
		c.Controls[id] = policy.Control{Reason: reason}
	}
	withdraw(policy.ControlPIDs, reasonPIDs)
	withdraw(policy.ControlNetworkProxy, reasonProxy)
	withdraw(policy.ControlNoNestedUserns, reasonUserns)
	if c.Control(policy.ControlWorkspace).Enforced {
		if why := b.noProject(); why != "" {
			withdraw(policy.ControlWorkspace, reasonNoProject+": "+why)
		}
	}
	// The host probe's own check of runsc, when it found a problem, already
	// says it: the same defect is not listed twice.
	if !b.rt.Usable() && !hasProblem(c.Problems, string(hostprobe.CheckRunsc)) {
		c.Problems = append(c.Problems, policy.Problem{ID: problemRuntimeID, Detail: b.rt.Problem, Fix: b.rt.Fix})
	}
	return c
}

// hasProblem says whether the list holds a problem with the id.
func hasProblem(ps []policy.Problem, id string) bool {
	for _, p := range ps {
		if p.ID == id {
			return true
		}
	}
	return false
}

// noProject says why a project cannot be carried on this host, or returns ""
// when it can.
func (b *backend) noProject() string {
	switch {
	case b.cfg.IDBase == 0:
		return "the id base was not given to the backend, so it cannot tell whether the sandbox ids can reach the session directories"
	case b.cfg.StateDir == "":
		return "the state directory was not given to the backend, so it cannot tell whether the sandbox ids can reach the session directories"
	}
	blk, err := b.sys.unsearchable(b.cfg.StateDir, b.cfg.IDBase, b.cfg.IDBase)
	switch {
	case err != nil:
		return fmt.Sprintf("it cannot tell whether the sandbox ids can reach the session directories: %v", err)
	case blk != nil:
		return blk.describe(b.cfg.IDBase) + ": the files of a project are written under the sandbox's ids, which the Sentry and the gofer run as only when the whole way is searchable"
	}
	return ""
}

// Mapping says whether the commands of a session run under the user
// namespace mapping, and when they do not, why.
type Mapping struct {
	// Used is true when the OCI configuration maps ids 0 to 65535 of the
	// sandbox to the id base and up, so that the Sentry and the gofer run
	// under the id base and the files a command writes belong to it.
	Used bool
	// Reason says, when Used is false, which directory keeps the id base from
	// reaching the session and why. It is the recorded reason of a downgrade:
	// the Sentry and the gofer then run as the host's root.
	Reason string
}

// MappingOf returns the mapping of a sandbox made by this package's backend,
// and false for any other sandbox.
func MappingOf(sb sandbox.Sandbox) (Mapping, bool) {
	s, ok := sb.(*session)
	if !ok {
		return Mapping{}, false
	}
	return s.mapping, true
}

// Start implements sandbox.Backend.
func (b *backend) Start(ctx context.Context, spec sandbox.Spec) (sandbox.Sandbox, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := b.refuse(spec); err != nil {
		return nil, err
	}
	if !b.sys.inPrivateMountNS() {
		return nil, errors.New("gvisor: this process is in the mount namespace of the host, where sandmeter mounts nothing: call state.EnterPrivateMountNS when the program starts, or run the service from its unit, which gives it a mount namespace of its own")
	}
	if _, err := inspect(ctx, b.sys.fs, b.sys.run, b.cfg.Runsc, b.cfg.minRelease); err != nil {
		return nil, fmt.Errorf("gvisor: %w", err)
	}
	if err := checkDir(spec.Dir); err != nil {
		return nil, err
	}
	if b.cfg.StateDir != "" && filepath.Dir(spec.Dir) != b.cfg.StateDir {
		return nil, fmt.Errorf("%w: the session directory %s is not directly inside the state directory %s", sandbox.ErrInvalid, strconv.Quote(spec.Dir), strconv.Quote(b.cfg.StateDir))
	}

	m := Mapping{}
	blk, err := b.sys.unsearchable(spec.Dir, spec.IDBase, spec.IDBase)
	switch {
	case err != nil:
		m.Reason = fmt.Sprintf("it cannot be told whether the sandbox id %d can search the way to the session directory: %v", spec.IDBase, err)
	case blk != nil:
		m.Reason = blk.describe(spec.IDBase)
	default:
		m.Used = true
	}
	if !m.Used {
		if spec.Workspace != "" {
			return nil, fmt.Errorf("%w: %s: %s (a session directory that carries a project is made searchable by the group of the id base when it is created)", sandbox.ErrUnsupported, reasonNoProject, m.Reason)
		}
		slog.Warn("gvisor: the session runs without the user namespace mapping: the Sentry and the gofer are the host's root", "session", spec.ID.String(), "reason", m.Reason)
	}

	var raw json.RawMessage
	if spec.SyscallProfile != policy.ProfileOff {
		rs, err := seccomp.Named(spec.SyscallProfile)
		if err == nil {
			raw, err = rs.OCI()
		}
		if err != nil {
			return nil, fmt.Errorf("gvisor: the syscall profile %s: %w", strconv.Quote(spec.SyscallProfile), err)
		}
	}

	s := &session{b: b, spec: spec, mapping: m, seccomp: raw}
	undo := func(cause error) (sandbox.Sandbox, error) {
		stop, cancel := b.releaseContext(ctx)
		defer cancel()
		if err := s.release(stop); err != nil {
			cause = errors.Join(cause, err)
		}
		return nil, cause
	}

	parent, err := b.sys.openParent(b.cfg.CgroupParent)
	if err != nil {
		return nil, fmt.Errorf("gvisor: the cgroup parent %s: %w", b.cfg.CgroupParent, err)
	}
	// The session group carries no task limit of the policy: the host counts
	// the runtime's threads (see reasonPIDs), so Spec.Limits.PIDs is NoLimit
	// here. What the group gets is the host guard, with a reserve of 0.
	s.hostLimits = spec.Limits
	s.hostLimits.PIDs = sandbox.AtMost(hostTaskGuard)
	if s.group, err = parent.NewSession(spec.ID, s.hostLimits, 0); err != nil {
		return nil, fmt.Errorf("gvisor: %w", err)
	}
	var upper layers.Upper = layers.Disk{}
	if spec.Storage == sandbox.StorageTmpfs {
		upper = layers.Tmpfs{Bytes: spec.Limits.DiskBytes, Inodes: spec.Limits.DiskInodes}
	}
	s.tree, err = b.sys.createTree(spec.Dir, layers.Config{
		Image: spec.Layers, Workspace: spec.Workspace, IDBase: spec.IDBase, Hostname: spec.Hostname, Upper: upper,
	})
	if err != nil {
		return undo(fmt.Errorf("gvisor: %w", err))
	}
	if err := s.makeWorkDirs(); err != nil {
		return undo(fmt.Errorf("gvisor: %w", err))
	}
	s.floor, err = b.sys.openFloor(spec.Dir, max(spec.Floor.MinFreeBytes, b.cfg.MinFreeBytes), max(spec.Floor.MinFreeInodes, b.cfg.MinFreeInodes))
	if err != nil {
		return undo(fmt.Errorf("gvisor: the free-space guard of %s: %w", spec.Dir, err))
	}
	return s, nil
}

// refuse says no to a Spec that is well formed and that this backend does not
// honour: with ErrUnsupported, as the contract says, before anything is made.
func (b *backend) refuse(spec sandbox.Spec) error {
	if spec.Network.Mode != sandbox.NetworkNone {
		return fmt.Errorf("%w: network mode %s: the gvisor backend offers %s only (%s)", sandbox.ErrUnsupported, strconv.Quote(string(spec.Network.Mode)), strconv.Quote(string(sandbox.NetworkNone)), reasonProxy)
	}
	if n, limited := spec.Limits.PIDs.Get(); limited {
		return fmt.Errorf("%w: a limit of %d tasks: %s", sandbox.ErrUnsupported, n, reasonPIDs)
	}
	if n, limited := spec.Limits.MemoryBytes.Get(); limited && n < MinMemoryBytes {
		return fmt.Errorf("%w: a memory limit of %d bytes: under %d, which the Sentry and the gofer need to boot", sandbox.ErrUnsupported, n, int64(MinMemoryBytes))
	}
	if b.cfg.IDBase != 0 && spec.IDBase != b.cfg.IDBase {
		return fmt.Errorf("%w: the id base of the Spec is %d and the backend was configured with %d", sandbox.ErrInvalid, spec.IDBase, b.cfg.IDBase)
	}
	return nil
}

// checkDir refuses a session directory that is not a directory.
func checkDir(dir string) error {
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return fmt.Errorf("gvisor: the session directory %s: %w", strconv.Quote(dir), err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%w: the session directory %s is not a directory", sandbox.ErrInvalid, strconv.Quote(dir))
	}
	return nil
}

var (
	_ sandbox.Backend = (*backend)(nil)
	_ sandbox.Sandbox = (*session)(nil)
)
