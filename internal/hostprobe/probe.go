package hostprobe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/policy"
)

// This file runs the checks: the options of a run, the deadline that bounds
// each check and the rule that decides which checks may create something.
// The checks themselves are in the files beside it, one per subject.

// CheckTimeout is how long one check may take. A check that is not done by
// then is reported as Unknown and the probe goes on without it.
const CheckTimeout = 2 * time.Second

// grace is what a check gets, after its deadline, to say itself what timed
// out: a check that watches its context reports "runsc did not answer",
// which says more than "the check did not finish".
const grace = 250 * time.Millisecond

// drainTimeout is how long Run waits, once every check has answered, for a
// mount trial that was abandoned at its deadline to finish undoing itself.
const drainTimeout = time.Second

// MountPolicy says whether a run may carry out the checks that create
// something on the machine: the two that mount an overlay in a scratch
// directory. Every other check only reads, or is answered by a trial that a
// backend supplies (see Options.Trials).
//
// It is a value with no field a caller can set: the only ones outside this
// package are MountsAuto, which the zero value is, and MountsNever. The rule
// that the probe never changes the mount table of a host has no switch that
// a caller could reach, whether it comes from a flag, the operator file or a
// later code path. The root tests of this package, which run on a machine
// that is thrown away, have a third value of their own.
type MountPolicy struct{ mode mountMode }

type mountMode uint8

const (
	mountsModeAuto mountMode = iota
	mountsModeForced
	mountsModeNever
)

var (
	// MountsAuto runs them only where they cannot reach the host: the
	// process is root and its mount namespace is not the one of process 1
	// (or it says it made one, see Options.PrivateMountNamespace). That is
	// the worker of the root service. Anywhere else the two checks answer
	// Unknown and nothing is created.
	MountsAuto = MountPolicy{mountsModeAuto}
	// MountsNever runs none of them.
	MountsNever = MountPolicy{mountsModeNever}

	// mountsForced runs them as soon as the process is root, in whatever
	// mount namespace it is: the mounts appear in the host's mount table for
	// the time of the check. It is for the root tests of this package.
	mountsForced = MountPolicy{mountsModeForced}
)

// Options is what one run of the probe is told about the installation. The
// values are plain: the caller read them from the operator file, or leaves
// them zero for the built-in ones. The probe reads no configuration itself.
type Options struct {
	// Home is the home directory of the root side. Empty: layout.DefaultHome.
	Home string
	// State is the state directory. Empty: the directory "state" inside the
	// home.
	State string
	// IDBase is the host id that root of a sandbox maps to. Zero:
	// layout.DefaultIDBase.
	IDBase uint32
	// CgroupParent is the cgroup under which the service creates its groups,
	// as a path below the cgroup root ("sandmeter",
	// "system.slice/sandmeterd.service"). It need not exist yet. Empty: the
	// cgroup of the probing process.
	CgroupParent string
	// Backends lists the enabled backends. Empty: the native backend alone.
	// A check that concerns one backend only is carried out when that
	// backend is listed.
	Backends []string
	// RunscPath is the absolute path of the runsc binary, and RunscMinimum
	// the oldest release the gVisor backend accepts, as "release-20261019.0"
	// or "20261019.0". Both are read only when the gVisor backend is
	// enabled.
	RunscPath    string
	RunscMinimum string
	// MinFreeBytes and MinFreeInodes are the free-space floor of the state
	// filesystem. Both are positive: the guard is always on, and a run that
	// was given no floor says so instead of passing.
	MinFreeBytes  int64
	MinFreeInodes int64
	// Mounts says whether the checks that mount something may run. The
	// zero value is MountsAuto.
	Mounts MountPolicy
	// Trials holds the trials of the enabled backends, one for each check
	// the table marks as answered by a trial (userns.limit and
	// network.listener). The probe starts no child itself: a check without a
	// trial reads Unknown, so a caller that has none, such as an
	// unprivileged client probing its own host, gets that answer and nothing
	// is created. A trial is trusted to touch nothing of the host (see
	// Trial), which is why the mount policy does not gate it. The nil map is
	// valid and holds none.
	Trials Trials
	// PrivateMountNamespace says that the caller entered a mount namespace
	// of its own and made every mount in it a slave, so that what it mounts
	// is seen by nobody else. The worker of the root service sets it after it
	// did that, and nothing else sets it: no operator value is mapped to it.
	//
	// It matters where the probe cannot see for itself: the way to tell is to
	// compare the namespace with that of process 1, which a service that
	// dropped CAP_SYS_PTRACE is not allowed to read. The statement only
	// stands in for an answer that cannot be had. Where the probe can read
	// both namespaces and finds them the same, the statement is not believed.
	// Where it is relied on, it is held against the mount table: a table in
	// which any mount still shares its events with another namespace refuses
	// it, since a namespace whose every mount was made a slave has none. The
	// mount that holds the state directory is looked at in any case.
	PrivateMountNamespace bool

	// host is the machine: the real one unless a test of this package
	// replaces what it needs.
	host machine

	// timeout replaces CheckTimeout, and drain replaces drainTimeout, in the
	// tests of this package.
	timeout time.Duration
	drain   time.Duration
}

// probe is one run: the options with their defaults applied, and what
// several checks share.
type probe struct {
	opts    Options
	host    machine
	timeout time.Duration
	drain   time.Duration
	// home is the directory tree, and homeErr why the two paths cannot be
	// used.
	home    layout.Home
	homeErr error
	// cgroups reads the cgroup hierarchy once for the six checks about it.
	cgroups func() cgroupView

	// mounting counts the mount trials that are running, and abandoned
	// holds the checks that were cut at their deadline while their goroutine
	// ran on.
	mounting sync.WaitGroup

	mu        sync.Mutex
	release   string
	abandoned []CheckID
}

func newProbe(o Options) *probe {
	if o.Home == "" {
		o.Home = layout.DefaultHome
	}
	if o.IDBase == 0 {
		o.IDBase = layout.DefaultIDBase
	}
	if len(o.Backends) == 0 {
		o.Backends = []string{policy.BackendNative}
	}
	p := &probe{opts: o, host: o.host.withDefaults(), timeout: o.timeout}
	if p.timeout <= 0 {
		p.timeout = CheckTimeout
	}
	if p.drain = o.drain; p.drain <= 0 {
		p.drain = drainTimeout
	}
	p.home, p.homeErr = layout.NewHome(o.Home, o.State)
	p.cgroups = sync.OnceValue(p.readCgroups)
	return p
}

func (p *probe) enabled(backend string) bool { return slices.Contains(p.opts.Backends, backend) }

// Run probes the host and returns the report: every check of the table
// Checks, once, in its order. It never fails and never panics. A check that
// could not be carried out, ran out of time or broke is in the report as
// Unknown, with the reason.
//
// The checks run side by side, each under its own deadline (CheckTimeout),
// so the whole run takes little more than the slowest of them. Cancelling
// ctx ends the run early: the checks that were not done are Unknown.
//
// Run reads the machine and changes nothing on it, with the exception that
// Mounts describes. It keeps no state: two runs know nothing of each other.
func Run(ctx context.Context, o Options) Report {
	p := newProbe(o)
	report := Blank()

	// Every check that looks at the machine. The table is spelled out so
	// that reading it is enough to know what a run does.
	checks := []struct {
		id CheckID
		fn func(context.Context) Check
	}{
		{CheckPrivilege, p.checkPrivilege},
		{CheckKernel, p.checkKernel},
		{CheckInstall, p.checkInstall},
		{CheckCgroupV2, p.checkCgroupV2},
		{CheckCgroupCPU, p.checkController("cpu")},
		{CheckCgroupMemory, p.checkController("memory")},
		{CheckCgroupSwap, p.checkSwap},
		{CheckCgroupPIDs, p.checkController("pids")},
		{CheckCgroupCounters, p.checkCounters},
		{CheckNamespaces, p.checkNamespaces},
		{CheckUsernsLimit, p.trial(CheckUsernsLimit)},
		{CheckIDRange, p.checkIDRange},
		{CheckStateSpace, p.checkStateSpace},
		{CheckOverlay, p.checkOverlay},
		{CheckTmpfsUpper, p.checkTmpfsUpper},
		{CheckSeccomp, p.checkSeccomp},
		{CheckProxyListener, p.trial(CheckProxyListener)},
		{CheckRunsc, p.checkRunsc},
		{CheckLSM, p.checkLSM},
		{CheckCorePattern, p.checkCorePattern},
	}
	results := make([]Check, len(checks))
	var wg sync.WaitGroup
	for i, c := range checks {
		wg.Go(func() { results[i] = p.bounded(ctx, c.id, c.fn) })
	}
	wg.Wait()
	p.settle(results)
	for _, c := range results {
		report.Set(c)
	}
	p.mu.Lock()
	report.Kernel = p.release
	p.mu.Unlock()
	return report
}

// trial returns the check that a backend's trial answers, run under the
// deadline of the check (the context it is called with). A check of a
// backend that is not enabled is not tried: its trial, if one was given,
// is not called.
func (p *probe) trial(id CheckID) func(context.Context) Check {
	return func(ctx context.Context) Check {
		if spec, ok := SpecOf(id); ok && spec.Backend != "" && !p.enabled(spec.Backend) {
			return unknown("", "not checked: the %s backend is not enabled", spec.Backend)
		}
		return p.opts.Trials.Answer(ctx, id)
	}
}

// bounded runs one check under its deadline and returns its result under
// the given identifier. A check that panics, or that is still running after
// the deadline and the grace, is Unknown: a broken check never passes and
// never takes the probe down with it.
func (p *probe) bounded(ctx context.Context, id CheckID, fn func(context.Context) Check) Check {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	done := make(chan Check, 1)
	if mountTrials[id] {
		p.mounting.Add(1)
	}
	go func() {
		if mountTrials[id] {
			defer p.mounting.Done()
		}
		defer func() {
			if r := recover(); r != nil {
				done <- Check{Outcome: Unknown, Detail: fmt.Sprintf("the check broke: %v", r)}
			}
		}()
		done <- fn(ctx)
	}()

	var c Check
	select {
	case c = <-done:
	case <-ctx.Done():
		late := time.NewTimer(grace)
		defer late.Stop()
		select {
		case c = <-done:
		case <-late.C:
			// The check is abandoned, not stopped: nothing can interrupt a
			// system call. Its result, if it ever comes, is dropped.
			p.mu.Lock()
			p.abandoned = append(p.abandoned, id)
			p.mu.Unlock()
			c = Check{Outcome: Unknown, Detail: "the check did not finish within " + p.timeout.String()}
			if errors.Is(context.Cause(ctx), context.Canceled) {
				c.Detail = "the probe was cancelled before the check finished"
			}
		}
	}
	c.ID = id
	switch c.Outcome {
	case Yes, No, Unknown:
	default:
		c = Check{ID: id, Outcome: Unknown, Detail: fmt.Sprintf("the check returned the outcome %q", c.Outcome)}
	}
	if spec, ok := SpecOf(id); ok && spec.Required && c.Outcome == Unknown && c.Fix == "" {
		c.Fix = unknownFix(c.Detail)
	}
	return c
}

// noTrial is how the detail of a check begins when it is answered by a trial
// and the run was given none (see Trials.Answer).
const noTrial = "no trial of it was run"

// unknownFix is the line an Unknown check that no backend can run without
// gets when it has none of its own: such a check becomes a Problem, and a
// Problem with nothing to do is of no use to the person who reads it. The
// line follows from the reason the check gives.
func unknownFix(detail string) string {
	switch {
	case strings.HasPrefix(detail, errUntrustedState):
		return "give the state directory a path that root owns from / down, with no directory on it that group or others can write (chown root:root and chmod 755 the directories above it), or move it with paths.state in the operator file"
	case strings.HasPrefix(detail, needsService):
		return "ask the root service: run sandmeter doctor, which reads the answer of the service's worker, the only process that tries what needs a mount namespace of its own"
	case strings.HasPrefix(detail, noTrial):
		return "run sandmeter doctor, which reads the answer of the root service: its worker supplies the trials of the backend, and a probe that was given none cannot tell"
	case strings.Contains(detail, "did not finish within"), strings.Contains(detail, "did not answer in time"), strings.Contains(detail, "did not finish in time"):
		return "run the check again; if it keeps timing out, the host or the filesystem it reads is too busy to answer within " + CheckTimeout.String() + ", so wait for the load to drop"
	}
	return "run the check again: the detail names what could not be read or tried, and the answer stays unknown until it can be"
}

// mountTrials are the checks that create a scratch directory and mount in
// it. They stop at the next step once their context ends, and then undo what
// they made.
var mountTrials = map[CheckID]bool{CheckOverlay: true, CheckTmpfsUpper: true}

// settle is the last step of a run: it gives a mount trial that was
// abandoned at its deadline a moment to finish undoing itself, so that Run
// does not return, and the worker go on to its first session, while a trial
// is still mounting below the state directory. A trial that is stuck in a
// system call (a slow or network-backed state filesystem) cannot be waited
// for: its check says so, because whatever it leaves behind is not
// reported by anyone else.
func (p *probe) settle(results []Check) {
	p.mu.Lock()
	late := slices.Clone(p.abandoned)
	p.mu.Unlock()
	if !slices.ContainsFunc(late, func(id CheckID) bool { return mountTrials[id] }) {
		return
	}
	done := make(chan struct{})
	go func() {
		p.mounting.Wait()
		close(done)
	}()
	timer := time.NewTimer(p.drain)
	defer timer.Stop()
	select {
	case <-done:
		return
	case <-timer.C:
	}
	for i, c := range results {
		if slices.Contains(late, c.ID) && mountTrials[c.ID] {
			results[i].Detail += "; the trial was still running when the probe returned, and it may leave a scratch directory in the state store or a mount below it"
		}
	}
}

// The three ways a check ends.

func yes(format string, args ...any) Check {
	return Check{Outcome: Yes, Detail: fmt.Sprintf(format, args...)}
}

func no(fix, format string, args ...any) Check {
	return Check{Outcome: No, Detail: fmt.Sprintf(format, args...), Fix: fix}
}

func unknown(fix, format string, args ...any) Check {
	return Check{Outcome: Unknown, Detail: fmt.Sprintf(format, args...), Fix: fix}
}

// maxFile bounds what the probe reads from one file: the largest it reads
// are the account files of a host, and a host with more than this in one of
// them gets an Unknown, not a partial answer.
const maxFile = 16 << 20

// errTooLarge is the error of a read that met maxFile.
var errTooLarge = errors.New("the file is larger than the probe reads")

// read returns the content of a file of the host, named without its leading
// slash as io/fs wants it.
func (p *probe) read(name string) (string, error) {
	f, err := p.host.FS.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxFile {
		return "", fmt.Errorf("/%s: %w", name, errTooLarge)
	}
	return string(b), nil
}

// readLine is read for the files that hold one value: the content without
// the space around it.
func (p *probe) readLine(name string) (string, error) {
	s, err := p.read(name)
	return strings.TrimSpace(s), err
}

// exists reports whether a file of the host is there. An error other than
// "does not exist" is returned: a file that cannot be examined is not a
// file that is missing.
func (p *probe) exists(name string) (bool, error) {
	_, err := fs.Stat(p.host.FS, name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// why shortens an error of the file-system seam to what went wrong: the
// path is already in the sentence around it.
func why(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// count writes a number with the word it counts.
func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}
