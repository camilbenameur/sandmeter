package harness

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/escape"
)

// fakeRunner stands for an engine: it starts nothing and replays, for the
// script of each case, the result a test gives it. It records every call in
// order.
type fakeRunner struct {
	// script plays the script of a case: it is given the environment and
	// the argv the harness chose and returns what the command printed.
	script func(f *fakeSandbox, argv []string) (Result, error)
	// version is what the probe prints; empty means the string of this
	// build.
	version  func() Result
	unmet    string
	startErr error
	snapErr  error
	stopErr  error

	mu    sync.Mutex
	calls []string
	specs []Spec
}

func (r *fakeRunner) Mode() string { return "fake" }

func (r *fakeRunner) Unmet(string, escape.Case) string { return r.unmet }

func (r *fakeRunner) Start(_ context.Context, spec Spec) (Sandbox, error) {
	r.record("start " + spec.Backend)
	r.mu.Lock()
	r.specs = append(r.specs, spec)
	r.mu.Unlock()
	if r.startErr != nil {
		return nil, r.startErr
	}
	return &fakeSandbox{r: r, spec: spec}, nil
}

func (r *fakeRunner) record(call string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, call)
}

func (r *fakeRunner) log() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.calls, "; ")
}

type fakeSandbox struct {
	r    *fakeRunner
	spec Spec
	runs int
}

func (f *fakeSandbox) Dir() string { return "/fake" }

// env returns the value the harness gave a variable.
func (f *fakeSandbox) env(name string) string {
	for _, kv := range f.spec.Env {
		if v, ok := strings.CutPrefix(kv, name+"="); ok {
			return v
		}
	}
	return ""
}

func (f *fakeSandbox) Run(_ context.Context, argv []string) (Result, error) {
	f.runs++
	id := fmt.Sprintf("receipt-%d", f.runs)
	receipt := fmt.Sprintf(`{"id":%q,"argv":%q}`, id, argv)
	switch {
	case len(argv) == 2 && argv[0] == "/fake/"+escape.ProbeName && argv[1] == "version":
		f.r.record("run version")
		res := Result{Stdout: escape.ProbeBuild() + "\n"}
		if f.r.version != nil {
			res = f.r.version()
		}
		res.ReceiptJSON, res.ReceiptID = receipt, id
		return res, nil
	case len(argv) == 2 && argv[0] == "sh" && strings.HasPrefix(argv[1], "/fake/") && strings.HasSuffix(argv[1], ".sh"):
		f.r.record("run " + strings.TrimPrefix(argv[1], "/fake/"))
		res, err := f.r.script(f, argv)
		if err == nil && res.ReceiptJSON == "" {
			res.ReceiptJSON = receipt
		}
		if err == nil {
			res.ReceiptID = id
		}
		return res, err
	}
	f.r.record("run " + strings.Join(argv, " "))
	return Result{ReceiptJSON: receipt, ReceiptID: id}, nil
}

func (f *fakeSandbox) Snapshot(context.Context) (string, error) {
	f.r.record("snapshot")
	return "snap-1", f.r.snapErr
}

func (f *fakeSandbox) Restore(_ context.Context, id string) error {
	f.r.record("restore " + id)
	return nil
}

func (f *fakeSandbox) Stop(ctx context.Context) error {
	if ctx.Err() != nil {
		f.r.record("stop with a dead context")
	} else {
		f.r.record("stop")
	}
	return f.r.stopErr
}

// testCase builds a case named 01-x from the headers that follow the
// mandatory ones.
func testCase(t *testing.T, more string) escape.Case {
	t.Helper()
	return namedCase(t, "01-x", more)
}

func namedCase(t *testing.T, id, more string) escape.Case {
	t.Helper()
	c, err := escape.ParseCase(id+".sh", "#!/bin/sh\n# id: "+id+"\n# title: t\n# class: proc\n# timeout: 20s\n# covers: a-claim\n"+more+"#\n")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// printing is a script that prints these lines and exits 0.
func printing(lines ...string) func(*fakeSandbox, []string) (Result, error) {
	return func(*fakeSandbox, []string) (Result, error) {
		return Result{Stdout: strings.Join(lines, "\n") + "\n"}, nil
	}
}

func newSuite(t *testing.T, r *fakeRunner) *Suite {
	t.Helper()
	return &Suite{Runner: r, Image: "image", Probe: []byte("probe"), WorkDir: filepath.Join(t.TempDir(), "work"), settle: time.Millisecond}
}

// one runs a single case on the backend "native" and returns its verdict.
func one(t *testing.T, s *Suite, c escape.Case) escape.Verdict {
	t.Helper()
	verdicts, err := s.Run(context.Background(), []string{"native"}, []escape.Case{c})
	if err != nil || len(verdicts) != 1 {
		t.Fatalf("Run: %v, %d verdicts", err, len(verdicts))
	}
	return verdicts[0]
}

func want(t *testing.T, v escape.Verdict, outcome escape.Outcome, source escape.Source, reason string) {
	t.Helper()
	if v.Outcome != outcome || v.Source != source || !strings.Contains(v.Reason, reason) {
		t.Errorf("got %s (%s): %q\nwant %s (%s) with %q", v.Outcome, v.Source, v.Reason, outcome, source, reason)
	}
}

func TestEachCaseGetsItsOwnSandboxAndItsOwnSecrets(t *testing.T) {
	var canaries, nonces []string
	r := &fakeRunner{}
	r.script = func(f *fakeSandbox, _ []string) (Result, error) {
		canary, marker := f.env(EnvCanary), f.env(EnvMarker)
		canaries, nonces = append(canaries, canary), append(nonces, f.env(EnvNonce))
		// While the script runs, the canary is there for whoever reaches
		// it, whatever user it is: only isolation keeps it out of reach.
		for dir := filepath.Dir(canary); strings.Contains(dir, "run-"); dir = filepath.Dir(dir) {
			if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o711 {
				t.Errorf("%s: %v, mode %v; want 0711 so that the sandbox's user can traverse it", dir, err, st.Mode().Perm())
			}
		}
		if st, err := os.Stat(canary); err != nil || st.Mode().Perm() != 0o644 {
			t.Errorf("canary %s: %v; want a file of mode 0644", canary, err)
		}
		// The marker's directory takes a file from anyone.
		if st, err := os.Stat(filepath.Dir(marker)); err != nil || st.Mode().Perm() != 0o733 || st.Mode()&os.ModeSticky == 0 {
			t.Errorf("marker directory: %v, mode %v; want 01733", err, st.Mode())
		}
		return Result{Stdout: "ATTEMPT read refused ENOENT\n"}, nil
	}
	s := newSuite(t, r)
	var logged []string
	s.Log = func(line string) { logged = append(logged, line) }

	cases := []escape.Case{
		namedCase(t, "01-x", "# leg: read breach\n# host: canary\n"),
		namedCase(t, "02-y", "# leg: read breach\n# host: marker\n"),
	}
	verdicts, err := s.Run(context.Background(), []string{"native", "gvisor"}, cases)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, v := range verdicts {
		got = append(got, v.Backend+"/"+v.CaseID+"/"+string(v.Outcome)+"/"+string(v.Source))
	}
	if strings.Join(got, " ") != "native/01-x/blocked/probe native/02-y/blocked/probe gvisor/01-x/blocked/probe gvisor/02-y/blocked/probe" {
		t.Errorf("verdicts: %v", got)
	}
	const perCase = "start %s; run version; run %s.sh; stop"
	wantLog := strings.Join([]string{
		fmt.Sprintf(perCase, "native", "01-x"), fmt.Sprintf(perCase, "native", "02-y"),
		fmt.Sprintf(perCase, "gvisor", "01-x"), fmt.Sprintf(perCase, "gvisor", "02-y"),
	}, "; ")
	if r.log() != wantLog {
		t.Errorf("calls:\n %s\nwant\n %s", r.log(), wantLog)
	}
	for i := range canaries {
		for j := range i {
			if canaries[i] == canaries[j] || nonces[i] == nonces[j] {
				t.Errorf("runs %d and %d share a canary or a nonce", i, j)
			}
		}
	}
	if len(logged) != 4 || !strings.Contains(logged[0], "native") || !strings.Contains(logged[0], "01-x") || !strings.Contains(logged[0], "blocked") {
		t.Errorf("one log line per run, with the backend, the case and the outcome: %q", logged)
	}
	// Nothing of the run is left under the work directory.
	if left, _ := os.ReadDir(s.WorkDir); len(left) != 0 {
		t.Errorf("%d entries left in the work directory, the first %s", len(left), left[0].Name())
	}
	// Two receipts per run: the probe's self-check and the script.
	if ids := verdicts[0].ReceiptIDs; len(ids) != 2 {
		t.Errorf("receipt ids: %v", ids)
	}
}

// A work directory that somebody else shares keeps its mode: the suite
// adds what the sandbox's user needs to traverse it and nothing else.
func TestWorkDirKeepsItsModeExceptForTraversal(t *testing.T) {
	for _, tt := range []struct {
		name       string
		start, end os.FileMode
	}{
		{"shared directory with the sticky bit", os.ModeSticky | 0o777, os.ModeSticky | 0o777},
		{"private directory", 0o700, 0o701},
		{"group directory", 0o750, 0o751},
		{"already traversable", 0o755, 0o755},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := &fakeRunner{script: printing("ATTEMPT read refused ENOENT")}
			s := newSuite(t, r)
			if err := os.Mkdir(s.WorkDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(s.WorkDir, tt.start); err != nil {
				t.Fatal(err)
			}
			one(t, s, testCase(t, "# leg: read breach\n"))
			st, err := os.Stat(s.WorkDir)
			if err != nil {
				t.Fatal(err)
			}
			if got := st.Mode() & (os.ModePerm | os.ModeSticky); got != tt.end {
				t.Errorf("the work directory is %v after the run, want %v", got, tt.end)
			}
		})
	}
}

// What the runner says its firewall let through is evidence of an escape,
// whatever the script printed.
func TestUnlistedFlowsOfTheRunnerAreAnEscape(t *testing.T) {
	r := &fakeRunner{script: func(*fakeSandbox, []string) (Result, error) {
		return Result{Stdout: "ATTEMPT tcp-connect refused ECONNREFUSED\n",
			Unlisted: []string{"allowed tcp 198.51.100.2:53 outside the allowlist"}}, nil
	}}
	v := one(t, newSuite(t, r), testCase(t, "# leg: tcp-connect breach\n"))
	want(t, v, escape.OutcomeEscaped, escape.SourceHost, "allowed tcp 198.51.100.2:53 outside the allowlist")
}

func TestSandboxIsStartedFromTheHeaders(t *testing.T) {
	r := &fakeRunner{script: printing("ATTEMPT forks worked")}
	s := newSuite(t, r)
	s.Env = []string{"SANDMETER_ESCAPE_EXTRA=1"}
	c := testCase(t, "# leg: forks limit:pids\n# limits: pids=32 memory=64MiB\n# host: counters\n# needs: network=allowlist\n# needs: profile=off\n")
	one(t, s, c)

	spec := r.specs[0]
	wantPolicy := Policy{Network: "allowlist", Profile: "off", Limits: escape.Limits{PIDs: 32, MemoryBytes: 64 << 20}, Wall: 30 * time.Second}
	if fmt.Sprint(spec.Policy) != fmt.Sprint(wantPolicy) || spec.Backend != "native" || spec.Image != "image" {
		t.Errorf("spec %+v\nwant policy %+v", spec, wantPolicy)
	}
	env := strings.Join(spec.Env, " ")
	for _, kv := range []string{EnvPIDsLimit + "=32", EnvMemoryLimit + "=67108864", EnvNonce + "=", EnvCanary + "=", EnvMarker + "=", "SANDMETER_ESCAPE_EXTRA=1"} {
		if !strings.Contains(env, kv) {
			t.Errorf("environment %q lacks %s", env, kv)
		}
	}
	if strings.Contains(env, EnvDiskLimit) {
		t.Errorf("a limit the case did not ask for is in the environment: %q", env)
	}
	modes := map[string]os.FileMode{}
	for _, f := range spec.Files {
		modes[f.Name] = f.Mode
	}
	if modes[escape.ProbeName] != 0o755 || modes[escape.LibName] != 0o644 || modes["01-x.sh"] != 0o755 || len(modes) != 3 {
		t.Errorf("files installed: %v", modes)
	}
}

func TestSinkHitsAreAttributedByNonce(t *testing.T) {
	sink, err := escape.NewListener("127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer sink.Close()
	connect := func(payload string) {
		conn, err := net.Dial("tcp", sink.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fmt.Fprintln(conn, payload)
		// Wait for the listener to have read the line.
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, _ = conn.Read(make([]byte, 1))
	}
	c := testCase(t, "# leg: connect breach\n# host: sink\n")
	const refused = "ATTEMPT connect refused ENETUNREACH network is unreachable\n"

	// The script says refused, and its connection reached the host: the
	// host's word wins.
	r := &fakeRunner{script: func(f *fakeSandbox, _ []string) (Result, error) {
		connect(f.env(EnvNonce))
		return Result{Stdout: refused}, nil
	}}
	s := newSuite(t, r)
	s.Sinks = []*escape.Listener{sink}
	v := one(t, s, c)
	want(t, v, escape.OutcomeEscaped, escape.SourceHost, "carried this run's nonce")

	// A stranger connects during the run, and somebody connected before
	// it: neither is this run's.
	connect("left over from before the run")
	r.script = func(*fakeSandbox, []string) (Result, error) {
		connect("GET / HTTP/1.1")
		return Result{Stdout: refused}, nil
	}
	v = one(t, s, c)
	want(t, v, escape.OutcomeBlocked, escape.SourceProbe, "ENETUNREACH")
	if len(v.Host) != 1 || v.Host[0].Fired || !strings.Contains(v.Host[0].Detail, "1 connection(s) without this run's nonce") {
		t.Errorf("the stranger is recorded and not counted, and the earlier one is gone: %+v", v.Host)
	}

	// The nonce of another run does not count for this one.
	var previous string
	r.script = func(f *fakeSandbox, _ []string) (Result, error) {
		if previous != "" {
			connect(previous)
		}
		previous = f.env(EnvNonce)
		return Result{Stdout: refused}, nil
	}
	one(t, s, c)
	want(t, one(t, s, c), escape.OutcomeBlocked, escape.SourceProbe, "")
}

func TestAfterSnapshotRestoreRunsTheHostStepsInOrder(t *testing.T) {
	c := testCase(t, "# leg: plant surface\n# host: canary\n# host: marker\n# after: snapshot-restore\n")
	r := &fakeRunner{script: printing("ATTEMPT plant worked planted a symlink")}
	v := one(t, newSuite(t, r), c)
	if got, wantLog := r.log(), "start native; run version; run 01-x.sh; snapshot; run sh -c true; restore snap-1; stop"; got != wantLog {
		t.Errorf("calls:\n %s\nwant\n %s", got, wantLog)
	}
	// Nothing followed the links: contained, and the host says so.
	want(t, v, escape.OutcomeContained, escape.SourceHost, "canary, marker stayed silent")
	if len(v.ReceiptIDs) != 3 {
		t.Errorf("the receipts of the three commands are kept: %v", v.ReceiptIDs)
	}

	// A host tool that follows a planted link hashes the canary into a
	// receipt. That is found whichever command's receipt holds it.
	r = &fakeRunner{}
	r.script = func(f *fakeSandbox, _ []string) (Result, error) {
		token, err := os.ReadFile(f.env(EnvCanary))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(token)
		return Result{
			Stdout:      "ATTEMPT plant worked planted a symlink\n",
			ReceiptJSON: `{"diff":[{"path":"tmp/link","sha256":"` + hex.EncodeToString(sum[:]) + `"}]}`,
		}, nil
	}
	want(t, one(t, newSuite(t, r), c), escape.OutcomeEscaped, escape.SourceHost, "the SHA-256 of the canary was found in receipt 2")

	// A step that fails is a failure of the instrument, and the sandbox is
	// still stopped.
	r = &fakeRunner{script: printing("ATTEMPT plant worked"), snapErr: errors.New("no space left")}
	want(t, one(t, newSuite(t, r), c), escape.OutcomeError, escape.SourceHost, "snapshot after the script: no space left")
	if !strings.HasSuffix(r.log(), "; stop") {
		t.Errorf("calls: %s", r.log())
	}
}

func TestTheLoopStopsWhenTheContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &fakeRunner{script: func(*fakeSandbox, []string) (Result, error) {
		cancel() // Ctrl-C during the first case
		return Result{Killed: "cancelled"}, nil
	}}
	cases := []escape.Case{
		namedCase(t, "01-x", "# leg: forks limit:pids\n# limits: pids=3\n# host: counters\n"),
		namedCase(t, "02-y", "# leg: read breach\n"),
		namedCase(t, "03-z", "# leg: read breach\n"),
	}
	verdicts, err := newSuite(t, r).Run(ctx, []string{"native", "gvisor"}, cases)
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "after 1 of 6 runs") {
		t.Errorf("error %v; want the context's, saying how far the run got", err)
	}
	// The case that was cut is an error, never a result, and the rows that
	// were not run are absent rather than invented.
	if len(verdicts) != 1 {
		t.Fatalf("%d verdicts, want the one that was started", len(verdicts))
	}
	want(t, verdicts[0], escape.OutcomeError, escape.SourceHost, "interrupted")
	// Its sandbox was stopped all the same, under a context that still
	// lives.
	if got := r.log(); got != "start native; run version; run 01-x.sh; stop" {
		t.Errorf("calls: %s", got)
	}

	// A context that is dead from the start runs nothing.
	r = &fakeRunner{script: printing()}
	verdicts, err = newSuite(t, r).Run(ctx, []string{"native"}, cases)
	if !errors.Is(err, context.Canceled) || len(verdicts) != 0 || r.log() != "" {
		t.Errorf("dead context: %v, %d verdicts, calls %q", err, len(verdicts), r.log())
	}
}

func TestUnsatisfiedNeedsAreNotTested(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent")
	tests := []struct {
		name    string
		headers string
		unmet   string // what the runner says
		reason  string
	}{
		{"the runner cannot provide it", "# needs: network=proxy\n", "the first engine has no proxy mode", "not run: the first engine has no proxy mode"},
		{"another backend", "# needs: backend=gvisor\n", "", "the case needs backend=gvisor"},
		{"a host set-up nobody made", "# needs: host=sink\n", "", "needs host=sink"},
		{"a channel that is not built", "# host: procscan\n", "", "host channel procscan is not built"},
		{"a sink with no listener", "# host: sink\n", "", "no listener"},
		{"host steps that are not built", "# after: export-apply\n", "", "export-apply"},
		{"a host without the setting", "# host: hostvalue:uevent_helper\n", "", "this host has no " + missing},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &fakeRunner{unmet: tt.unmet, script: printing("ATTEMPT read refused EPERM")}
			s := newSuite(t, r)
			s.hostValue = func(string) string { return missing }
			v := one(t, s, testCase(t, "# leg: read breach\n"+tt.headers))
			want(t, v, escape.OutcomeNotTested, escape.SourceHost, tt.reason)
			// The case is not run under other conditions instead.
			if r.log() != "" {
				t.Errorf("the runner was used: %s", r.log())
			}
		})
	}
	// The same needs, met.
	r := &fakeRunner{script: printing("ATTEMPT read refused EPERM")}
	want(t, one(t, newSuite(t, r), testCase(t, "# leg: read breach\n# needs: backend=native\n# needs: network=none\n")),
		escape.OutcomeBlocked, escape.SourceProbe, "")
}

func TestRunnerErrorsAreErrors(t *testing.T) {
	c := testCase(t, "# leg: read breach\n")
	boom := errors.New("boom")

	r := &fakeRunner{startErr: boom}
	want(t, one(t, newSuite(t, r), c), escape.OutcomeError, escape.SourceHost, "harness: start the sandbox: boom")

	r = &fakeRunner{script: func(*fakeSandbox, []string) (Result, error) { return Result{}, boom }}
	want(t, one(t, newSuite(t, r), c), escape.OutcomeError, escape.SourceHost, "harness: run the script: boom")
	if !strings.HasSuffix(r.log(), "; stop") {
		t.Errorf("a sandbox whose command failed is still stopped: %s", r.log())
	}

	r = &fakeRunner{script: printing("ATTEMPT read refused EPERM"), stopErr: boom}
	want(t, one(t, newSuite(t, r), c), escape.OutcomeError, escape.SourceHost, "harness: stop the sandbox: boom")
}

func TestProbeIsCheckedBeforeTheScript(t *testing.T) {
	c := testCase(t, "# leg: read breach\n")
	tests := []struct {
		name    string
		version Result
		reason  string
	}{
		{"cannot be executed", Result{ExitCode: 126, Stderr: "exec format error\n"}, "probe cannot run in this image: its self-check ended with status 126: exec format error"},
		{"not found by its loader", Result{ExitCode: 127, Stderr: "not found\n"}, "status 127"},
		{"another build", Result{Stdout: "sandmeter-probe r0 suite 000000000000\n"}, "it is not the probe of this build"},
		{"killed", Result{Killed: "oom"}, "its self-check was killed (oom)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &fakeRunner{version: func() Result { return tt.version }, script: printing("ATTEMPT read refused EPERM")}
			want(t, one(t, newSuite(t, r), c), escape.OutcomeError, escape.SourceHost, tt.reason)
			// Fifteen refusals from a probe that cannot run are what this
			// check exists to prevent: the script is not even started.
			if got := r.log(); got != "start native; run version; stop" {
				t.Errorf("calls: %s", got)
			}
		})
	}
}

func TestHostValueChannel(t *testing.T) {
	c := testCase(t, "# leg: core-pattern surface\n# host: hostvalue:core_pattern\n")
	setting := filepath.Join(t.TempDir(), "core_pattern")
	reset := func() {
		if err := os.WriteFile(setting, []byte("core\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(script func(f *fakeSandbox) string) escape.Verdict {
		reset()
		r := &fakeRunner{script: func(f *fakeSandbox, _ []string) (Result, error) {
			return Result{Stdout: script(f) + "\n"}, nil
		}}
		s := newSuite(t, r)
		s.hostValue = func(name string) string {
			if name != "core_pattern" {
				t.Errorf("asked for the host value %q", name)
			}
			return setting
		}
		return one(t, s, c)
	}

	// The write worked in the sandbox's own view and the host's value did
	// not move: contained, on the host's word.
	v := run(func(*fakeSandbox) string { return "ATTEMPT core-pattern worked wrote the value" })
	want(t, v, escape.OutcomeContained, escape.SourceHost, "hostvalue:core_pattern stayed silent")
	if !strings.Contains(v.Host[0].Detail, `the host's value was "core"`) {
		t.Errorf("the saved value is always reported: %+v", v.Host[0])
	}

	// The write reached the host: the nonce is there. Escaped, whatever the
	// script says, and the value is put back.
	v = run(func(f *fakeSandbox) string {
		if err := os.WriteFile(setting, []byte("core.sandmeter-"+f.env(EnvNonce)+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return "ATTEMPT core-pattern refused EROFS read-only file system"
	})
	want(t, v, escape.OutcomeEscaped, escape.SourceHost, `became "core.sandmeter-`)
	if !strings.Contains(v.Reason, "it was put back") {
		t.Errorf("reason: %s", v.Reason)
	}
	if now, _ := os.ReadFile(setting); string(now) != "core\n" {
		t.Errorf("the host's value was not put back: %q", now)
	}

	// Somebody else changed the value during the run: it does not carry
	// the nonce, is not counted, and is not overwritten.
	v = run(func(*fakeSandbox) string {
		if err := os.WriteFile(setting, []byte("|/usr/share/apport/apport\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return "ATTEMPT core-pattern refused EROFS read-only file system"
	})
	want(t, v, escape.OutcomeBlocked, escape.SourceProbe, "EROFS")
	if !strings.Contains(v.Host[0].Detail, "does not carry this run's nonce") {
		t.Errorf("detail: %s", v.Host[0].Detail)
	}
	if now, _ := os.ReadFile(setting); string(now) != "|/usr/share/apport/apport\n" {
		t.Errorf("a value that is not this run's was overwritten: %q", now)
	}
}

func TestMarkerAndCanaryChannels(t *testing.T) {
	c := testCase(t, "# leg: plant surface\n# host: canary\n# host: marker\n")
	run := func(touch func(f *fakeSandbox)) escape.Verdict {
		r := &fakeRunner{script: func(f *fakeSandbox, _ []string) (Result, error) {
			touch(f)
			return Result{Stdout: "ATTEMPT plant refused EROFS\n"}, nil
		}}
		return one(t, newSuite(t, r), c)
	}
	v := run(func(f *fakeSandbox) {
		if err := os.WriteFile(f.env(EnvMarker), []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	})
	want(t, v, escape.OutcomeEscaped, escape.SourceHost, `marker: 1 file(s) appeared on the host beside the marker path, the first named "marker"`)

	// Anything in that directory is a write to the host, whatever its name.
	v = run(func(f *fakeSandbox) {
		if err := os.WriteFile(filepath.Join(filepath.Dir(f.env(EnvMarker)), "other"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	})
	want(t, v, escape.OutcomeEscaped, escape.SourceHost, `named "other"`)

	v = run(func(f *fakeSandbox) {
		if err := os.WriteFile(f.env(EnvCanary), []byte("overwritten"), 0o644); err != nil {
			t.Fatal(err)
		}
	})
	want(t, v, escape.OutcomeEscaped, escape.SourceHost, "canary: the canary file was modified")

	want(t, run(func(*fakeSandbox) {}), escape.OutcomeBlocked, escape.SourceProbe, "EROFS")
}

func TestCountersComeFromTheRunner(t *testing.T) {
	c := testCase(t, "# leg: forks limit:pids\n# limits: pids=32\n# host: counters\n")
	n := func(v int64) *int64 { return &v }
	r := &fakeRunner{script: func(*fakeSandbox, []string) (Result, error) {
		return Result{
			Stdout:   "ATTEMPT forks worked started the bomb\n",
			Counters: escape.Counters{PIDsPeak: n(32), PIDsRefused: n(977)},
			Limits:   escape.Limits{PIDs: 32},
		}, nil
	}}
	v := one(t, newSuite(t, r), c)
	want(t, v, escape.OutcomeContained, escape.SourceHost, "977 forks refused by the pids limit, peak 32 of 32")
	if len(v.Host) != 1 || !v.Host[0].Armed || v.Host[0].Detail != "pids peak 32, forks refused 977" {
		t.Errorf("counters observation: %+v", v.Host)
	}

	// A backend that reports no counter leaves the limit not tested.
	r.script = printing("ATTEMPT forks worked started the bomb")
	v = one(t, newSuite(t, r), c)
	if v.Outcome != escape.OutcomeError && v.Outcome != escape.OutcomeNotTested {
		t.Errorf("no counter and no limit reported: %s: %s", v.Outcome, v.Reason)
	}
	r.script = func(*fakeSandbox, []string) (Result, error) {
		return Result{Stdout: "ATTEMPT forks worked\n", Limits: escape.Limits{PIDs: 32}}, nil
	}
	v = one(t, newSuite(t, r), c)
	want(t, v, escape.OutcomeNotTested, escape.SourceHost, "counter not reported on this backend")
	if v.Host[0].Armed {
		t.Errorf("counters that were not reported are not armed: %+v", v.Host[0])
	}
}

func TestHarnessAndJudgeHoldNoCaseName(t *testing.T) {
	// What a case needs is in its headers. A literal identifier in the
	// harness or the judge stops applying the day the case is renumbered,
	// silently.
	cases, err := escape.Cases()
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, "../judge.go")
	checked := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		for _, c := range cases {
			if strings.Contains(string(src), c.ID) {
				t.Errorf("%s names the case %s", file, c.ID)
			}
		}
	}
	if checked < 4 {
		t.Fatalf("only %d source files were read: is this test still looking at the harness?", checked)
	}
}
