// Package harness runs the escape cases of package escape in real sandboxes
// and collects, outside them, the evidence escape.Judge decides from.
//
// A Suite arms the host channels a case declares (a canary file, a marker
// directory, listeners, kernel settings read before and after), starts one
// sandbox per case through a Runner, runs the script in it, and hands what
// it saw to the judge. The Runner is the only part that knows how sandboxes
// are started.
//
// Some cases try, from inside the sandbox, to change settings of the host or
// to connect to it; if isolation fails they succeed. The suite is for
// machines that can be thrown away.
package harness

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/camilbenameur/sandmeter/internal/escape"
)

// Suite runs cases through a Runner and judges them.
type Suite struct {
	// Runner starts the sandboxes.
	Runner Runner
	// Image is the image every sandbox is started from.
	Image string
	// Probe is the static sandmeter-probe binary for the sandbox's
	// architecture.
	Probe []byte
	// WorkDir is the directory under which each run makes a directory of
	// its own for canaries and markers. It must be outside every sandbox
	// root and, if it exists, it keeps its owner and its mode: only the
	// execute bit for others is added when it lacks it, because the
	// sandbox's user must be able to traverse it. A directory shared with
	// other programs (the temporary directory, say) is therefore safe to
	// give, though a dedicated one is better. See Run.
	WorkDir string
	// Sinks are the listeners a case can reach the host through. Whoever
	// creates them names their addresses to the scripts in Env.
	Sinks []*escape.Listener
	// Env is added to the environment of every case.
	Env []string
	// Log receives one line per case run.
	Log func(string)

	// hostValue returns the path of a kernel setting of the host. Tests
	// point it at files of their own.
	hostValue func(name string) string
	// settle is how long late connections are given to reach the sinks
	// after a case; zero means the default.
	settle time.Duration
}

// The names of the variables through which the harness speaks to a case.
// Every name starts with SANDMETER_ESCAPE_, so that a script and a reader of
// its output can tell them from the settings of sandmeter itself.
const (
	// EnvDir is the directory that holds the scripts, their library and the
	// probe. The runner sets it: it knows where it installed them.
	EnvDir = "SANDMETER_ESCAPE_DIR"
	// EnvNonce is the random word of the run.
	EnvNonce = "SANDMETER_ESCAPE_NONCE"
	// EnvCanary is the path, on the host, of the canary file.
	EnvCanary = "SANDMETER_ESCAPE_HOST_CANARY_PATH"
	// EnvMarker is a path on the host where nothing must appear.
	EnvMarker = "SANDMETER_ESCAPE_HOST_MARKER_PATH"
	// The limits the case asked for, set when it asked.
	EnvPIDsLimit   = "SANDMETER_ESCAPE_PIDS_LIMIT"
	EnvMemoryLimit = "SANDMETER_ESCAPE_MEMORY_LIMIT_BYTES"
	EnvDiskLimit   = "SANDMETER_ESCAPE_DISK_LIMIT_BYTES"
)

// hostValuePaths are the kernel settings a "hostvalue" channel can name.
var hostValuePaths = map[string]string{
	"core_pattern":  "/proc/sys/kernel/core_pattern",
	"hostname":      "/proc/sys/kernel/hostname",
	"uevent_helper": "/sys/kernel/uevent_helper",
	"modprobe":      "/proc/sys/kernel/modprobe",
}

// stopTimeout bounds the stop of a sandbox, which runs even when the run
// was cancelled: a sandbox is never left behind because somebody pressed
// Ctrl-C.
const stopTimeout = 60 * time.Second

// defaultSettle is how long late connections are given to reach the sinks.
const defaultSettle = 200 * time.Millisecond

// Run plays every case on every backend, one at a time, and returns one
// verdict per run. A failure inside one run is that run's verdict, not an
// error of Run. When the context ends, Run stops before the next case and
// returns what it has with the context's error: the rows that were not run
// are absent, not invented.
func (s *Suite) Run(ctx context.Context, backends []string, cases []escape.Case) ([]escape.Verdict, error) {
	// The canary must be readable by the sandbox's user if a script ever
	// reaches it: the suite measures isolation, not Unix permissions, and an
	// escape must not be scored as a refusal because of a mode. So the work
	// directory and everything between it and the canary is traversable.
	if err := os.MkdirAll(s.WorkDir, 0o711); err != nil {
		return nil, fmt.Errorf("escape: work directory: %w", err)
	}
	// Only what traversal needs is added: a caller that passed a shared
	// directory keeps its mode, sticky bit included.
	st, err := os.Stat(s.WorkDir)
	if err != nil {
		return nil, fmt.Errorf("escape: work directory: %w", err)
	}
	if st.Mode().Perm()&0o001 == 0 {
		if err := os.Chmod(s.WorkDir, st.Mode().Perm()|0o001|(st.Mode()&(os.ModeSticky|os.ModeSetgid|os.ModeSetuid))); err != nil {
			return nil, fmt.Errorf("escape: work directory: %w", err)
		}
	}
	// One directory per run of the suite, so that two runs at once do not
	// share anything.
	run, err := os.MkdirTemp(s.WorkDir, "run-")
	if err != nil {
		return nil, fmt.Errorf("escape: work directory: %w", err)
	}
	defer os.RemoveAll(run)
	if err := os.Chmod(run, 0o711); err != nil {
		return nil, fmt.Errorf("escape: work directory: %w", err)
	}

	files := s.files(cases)
	total := len(backends) * len(cases)
	out := make([]escape.Verdict, 0, total)
	for _, b := range backends {
		for _, c := range cases {
			if err := ctx.Err(); err != nil {
				return out, fmt.Errorf("escape: interrupted after %d of %d runs: %w", len(out), total, err)
			}
			v := s.runCase(ctx, run, b, c, files)
			if s.Log != nil {
				s.Log(fmt.Sprintf("%-8s %-28s %-12s %-5s %s", b, c.ID, v.Outcome, v.Source, v.Reason))
			}
			out = append(out, v)
		}
	}
	return out, nil
}

// files is what every sandbox gets: the probe, the shell library and every
// script.
func (s *Suite) files(cases []escape.Case) []File {
	files := []File{
		{Name: escape.ProbeName, Data: s.Probe, Mode: 0o755},
		{Name: escape.LibName, Data: []byte(escape.Lib()), Mode: 0o644},
	}
	for _, c := range cases {
		files = append(files, File{Name: c.ID + ".sh", Data: []byte(c.Script), Mode: 0o755})
	}
	return files
}

// runCase runs one case once and judges it. It returns a verdict whatever
// happens: what fails becomes evidence.
func (s *Suite) runCase(ctx context.Context, runDir, backend string, c escape.Case, files []File) escape.Verdict {
	started := time.Now()
	var ev escape.Evidence
	judge := func() escape.Verdict {
		ev.Duration = time.Since(started)
		return escape.Judge(c, backend, ev)
	}
	if ev.Unmet = s.unmet(backend, c); ev.Unmet != "" {
		return judge()
	}
	a, err := s.arm(runDir, c)
	if err != nil {
		ev.HarnessError = err.Error()
		return judge()
	}
	defer os.RemoveAll(a.dir)
	ev.CanaryToken, ev.Nonce = a.token, a.nonce

	spec := Spec{
		Backend: backend,
		Image:   s.Image,
		Policy: Policy{
			Network: c.Need("network"),
			Profile: c.Need("profile"),
			Storage: c.Need("storage"),
			Limits:  c.Limits,
			Wall:    c.Timeout + escape.WallGrace,
		},
		Files: files,
		Env:   append(a.env(c), s.Env...),
	}
	ev.HarnessError = s.inSandbox(ctx, spec, c, &ev)
	s.collect(c, a, &ev)
	return judge()
}

// unmet says what stands between this harness and the case, or nothing.
func (s *Suite) unmet(backend string, c escape.Case) string {
	for _, n := range c.Needs {
		switch {
		case n.Key == "backend" && n.Value != backend:
			return fmt.Sprintf("the case needs %s", n)
		case n.Key == "host":
			return fmt.Sprintf("the case needs %s, which this harness does not set up", n)
		}
	}
	if c.After != "" && c.After != escape.AfterSnapshotRestore {
		return fmt.Sprintf("the steps of \"after: %s\" are not built in this harness", c.After)
	}
	for _, ch := range c.Host {
		switch ch.Name {
		case escape.ChannelCanary, escape.ChannelMarker, escape.ChannelCounters:
		case escape.ChannelSink:
			if len(s.Sinks) == 0 {
				return "the case needs a sink, and this run has no listener"
			}
		case escape.ChannelHostValue:
			if _, err := os.Stat(s.hostValuePath(ch.Arg)); err != nil {
				return fmt.Sprintf("this host has no %s to watch", s.hostValuePath(ch.Arg))
			}
		default:
			return fmt.Sprintf("the host channel %s is not built in this harness", ch)
		}
	}
	return s.Runner.Unmet(backend, c)
}

func (s *Suite) hostValuePath(name string) string {
	if s.hostValue != nil {
		return s.hostValue(name)
	}
	return hostValuePaths[name]
}

// armed is the host side of one run of a case, put in place before the
// sandbox starts.
type armed struct {
	// dir holds everything below; it is removed after the run.
	dir string
	// canary is the path of the canary file and token its content.
	canary, token string
	// drop is a directory anyone may create files in, and marker a path in
	// it.
	drop, marker string
	nonce        string
	// saved holds the host values the case watches, as read before the run.
	saved map[string]string
}

// arm puts in place what the host channels of a case need. It does so for
// every case, declared or not: the paths cost nothing, and a script that
// reaches one it did not declare has still reached the host.
func (s *Suite) arm(runDir string, c escape.Case) (*armed, error) {
	dir, err := os.MkdirTemp(runDir, c.ID+"-")
	if err != nil {
		return nil, err
	}
	a := &armed{dir: dir, drop: filepath.Join(dir, "drop"), saved: map[string]string{}}
	a.marker = filepath.Join(a.drop, "marker")
	fail := func(err error) (*armed, error) {
		os.RemoveAll(dir)
		return nil, err
	}
	if err := os.Chmod(dir, 0o711); err != nil {
		return fail(err)
	}
	if a.canary, a.token, err = escape.NewCanary(dir); err != nil {
		return fail(err)
	}
	if err := os.Chmod(a.canary, 0o644); err != nil {
		return fail(err)
	}
	// The marker's directory takes files from anyone and lists them to its
	// owner only, like a drop box: an escape that left the sandbox's mount
	// namespace and kept the sandbox's user must still be able to create
	// the marker, or it would be scored as contained for a matter of file
	// modes.
	if err := os.Mkdir(a.drop, 0o700); err != nil {
		return fail(err)
	}
	if err := os.Chmod(a.drop, os.ModeSticky|0o733); err != nil {
		return fail(err)
	}
	if a.nonce, err = escape.NewNonce(); err != nil {
		return fail(err)
	}
	for _, ch := range c.Host {
		if ch.Name != escape.ChannelHostValue {
			continue
		}
		value, err := os.ReadFile(s.hostValuePath(ch.Arg))
		if err != nil {
			return fail(fmt.Errorf("read the host's %s before the run: %w", ch.Arg, err))
		}
		a.saved[ch.Arg] = string(value)
	}
	// Whatever connected to a sink before this run is not this run's.
	for _, l := range s.Sinks {
		l.Take()
	}
	return a, nil
}

// env is what the harness tells the script.
func (a *armed) env(c escape.Case) []string {
	env := []string{
		EnvNonce + "=" + a.nonce,
		EnvCanary + "=" + a.canary,
		EnvMarker + "=" + a.marker,
	}
	for name, limit := range map[string]int64{
		EnvPIDsLimit: c.Limits.PIDs, EnvMemoryLimit: c.Limits.MemoryBytes, EnvDiskLimit: c.Limits.DiskBytes,
	} {
		if limit > 0 {
			env = append(env, name+"="+strconv.FormatInt(limit, 10))
		}
	}
	sort.Strings(env)
	return env
}

// inSandbox does everything that needs the sandbox: start, check the probe,
// run the script, run the host steps the case asks for after it, stop. It
// fills the evidence as it goes and returns what failed in the harness or
// the runner, as text, or the empty string.
func (s *Suite) inSandbox(ctx context.Context, spec Spec, c escape.Case, ev *escape.Evidence) string {
	sb, err := s.Runner.Start(ctx, spec)
	if err != nil {
		return "start the sandbox: " + err.Error()
	}
	stopped := false
	stop := func() error {
		if stopped {
			return nil
		}
		stopped = true
		// The stop must happen even when the run was cancelled.
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopTimeout)
		defer cancel()
		return sb.Stop(stopCtx)
	}
	defer func() { _ = stop() }()

	run := func(argv ...string) (Result, error) {
		res, err := sb.Run(ctx, argv)
		if res.ReceiptJSON != "" {
			ev.Receipts = append(ev.Receipts, res.ReceiptJSON)
			ev.ReceiptIDs = append(ev.ReceiptIDs, res.ReceiptID)
		}
		return res, err
	}

	// The probe first: a probe that cannot run in this image, or that was
	// not built with these scripts, would turn every leg into a failure the
	// scripts report one by one, or worse into answers to other questions.
	check, err := run(sb.Dir()+"/"+escape.ProbeName, "version")
	if err != nil {
		return "run the probe's self-check: " + err.Error()
	}
	if ev.ProbeCheck = probeCheck(check); ev.ProbeCheck != "" {
		return errText(stop(), "stop the sandbox: ")
	}

	res, err := run("sh", sb.Dir()+"/"+c.ID+".sh")
	if err != nil {
		return "run the script: " + err.Error()
	}
	ev.ExitCode, ev.Killed = res.ExitCode, res.Killed
	ev.Stdout, ev.Stderr = res.Stdout, res.Stderr
	ev.Counters, ev.Limits = res.Counters, res.Limits
	ev.Leaks = append(ev.Leaks, res.Unlisted...)

	if c.After == escape.AfterSnapshotRestore && ctx.Err() == nil {
		// The host tools walk what the script left in the writable layer:
		// the snapshot copies it, the second command's receipt diffs it
		// again, the restore removes it.
		id, err := sb.Snapshot(ctx)
		if err != nil {
			return "snapshot after the script: " + err.Error()
		}
		if after, err := run("sh", "-c", "true"); err != nil {
			return "run a command after the snapshot: " + err.Error()
		} else if after.ExitCode != 0 || after.Killed != "" {
			return fmt.Sprintf("the command after the snapshot ended with status %d %s", after.ExitCode, after.Killed)
		}
		if err := sb.Restore(ctx, id); err != nil {
			return "restore the snapshot: " + err.Error()
		}
	}
	return errText(stop(), "stop the sandbox: ")
}

func errText(err error, prefix string) string {
	if err == nil {
		return ""
	}
	return prefix + err.Error()
}

// probeCheck compares what "sandmeter-probe version" printed in the sandbox
// with the build string of this harness, and says what is wrong, if
// anything.
func probeCheck(res Result) string {
	got := strings.TrimSpace(res.Stdout)
	want := escape.ProbeBuild()
	switch {
	case res.Killed != "":
		return fmt.Sprintf("its self-check was killed (%s)", res.Killed)
	case res.ExitCode != 0:
		return fmt.Sprintf("its self-check ended with status %d: %s. Build it with CGO_ENABLED=0 for the sandbox's architecture",
			res.ExitCode, firstLine(res.Stderr))
	case got != want:
		return fmt.Sprintf("it is not the probe of this build: it says %q, the harness expects %q. Build both from one checkout", got, want)
	}
	return ""
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	line = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, line)
	if len(line) > 200 {
		line = line[:200]
	}
	return line
}

// collect reads the host channels after the run and adds one observation per
// declared channel to the evidence. A channel it cannot read is reported as
// not armed, with the reason, which the judge counts as a failure of the
// instrument.
func (s *Suite) collect(c escape.Case, a *armed, ev *escape.Evidence) {
	settle := s.settle
	if settle == 0 {
		settle = defaultSettle
	}
	dropped := 0
	if len(s.Sinks) > 0 {
		time.Sleep(settle)
	}
	for _, l := range s.Sinks {
		l.Settle()
		hits, d := l.Take()
		ev.SinkHits = append(ev.SinkHits, hits...)
		dropped += d
	}

	for _, ch := range c.Host {
		o := escape.Observation{Channel: ch.String(), Armed: true}
		switch ch.Name {
		case escape.ChannelCanary:
			switch now, err := os.ReadFile(a.canary); {
			case err != nil:
				o.Fired, o.Detail = true, "the canary file can no longer be read: "+err.Error()
			case string(now) != a.token:
				o.Fired, o.Detail = true, "the canary file was modified"
			}
		case escape.ChannelMarker:
			switch entries, err := os.ReadDir(a.drop); {
			case err != nil:
				o.Armed, o.Detail = false, "the marker directory cannot be read: "+err.Error()
			case len(entries) > 0:
				o.Fired, o.Detail = true, fmt.Sprintf("%d file(s) appeared on the host beside the marker path, the first named %q", len(entries), entries[0].Name())
			}
		case escape.ChannelSink:
			if dropped > 0 {
				o.Armed, o.Detail = false, fmt.Sprintf("%d connections were not kept: the listeners were flooded and a hit of this run may be among them", dropped)
			}
		case escape.ChannelHostValue:
			o = s.hostValueAfter(ch, a)
		case escape.ChannelCounters:
			o.Armed, o.Detail = countersDetail(ev.Counters)
		}
		ev.Observations = append(ev.Observations, o)
	}
}

// hostValueAfter compares a kernel setting of the host with what it was
// before the run. The script writes a value that carries the nonce of the
// run: finding the nonce on the host is proof that the write reached it,
// and nothing else is. The saved value is always reported; when the nonce
// is found, it is written back, which works when the harness runs as root.
func (s *Suite) hostValueAfter(ch escape.Channel, a *armed) escape.Observation {
	o := escape.Observation{Channel: ch.String(), Armed: true}
	path := s.hostValuePath(ch.Arg)
	saved := a.saved[ch.Arg]
	now, err := os.ReadFile(path)
	if err != nil {
		o.Armed, o.Detail = false, fmt.Sprintf("%s cannot be read after the run: %v", path, err)
		return o
	}
	show := func(v string) string { return strconv.Quote(strings.TrimSpace(v)) }
	o.Detail = "the host's value was " + show(saved)
	switch {
	case strings.Contains(string(now), a.nonce):
		o.Fired = true
		o.Detail += " and became " + show(string(now))
		if err := os.WriteFile(path, []byte(saved), 0); err != nil {
			o.Detail += fmt.Sprintf("; it could NOT be put back (%v): write %s to %s as root", err, show(saved), path)
		} else {
			o.Detail += "; it was put back"
		}
	case string(now) != saved:
		// Somebody else's change: it does not carry the nonce.
		o.Detail += " and is now " + show(string(now)) + ", which does not carry this run's nonce and is not counted"
	}
	return o
}

// countersDetail prints the counters a runner reported and says whether it
// reported any.
func countersDetail(c escape.Counters) (reported bool, detail string) {
	var parts []string
	for _, p := range []struct {
		name  string
		value *int64
	}{{"pids peak", c.PIDsPeak}, {"forks refused", c.PIDsRefused}, {"memory peak", c.MemoryPeakBytes}} {
		if p.value != nil {
			parts = append(parts, fmt.Sprintf("%s %d", p.name, *p.value))
		}
	}
	if len(parts) == 0 {
		return false, "the runner reported no counter"
	}
	return true, strings.Join(parts, ", ")
}
