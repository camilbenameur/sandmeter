//go:build integration && linux

package harness

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/backend/native"
	"github.com/camilbenameur/sandmeter/internal/engine"
	"github.com/camilbenameur/sandmeter/internal/escape"
	"github.com/camilbenameur/sandmeter/internal/hidden"
	"github.com/camilbenameur/sandmeter/internal/image"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
	"github.com/camilbenameur/sandmeter/internal/testhost"
)

// The native backend starts its init by re-executing this test binary, which
// must hand control to it before anything else.
func TestMain(m *testing.M) {
	hidden.DispatchLegacy(os.Args)
	os.Exit(testhost.Main(m))
}

// openChain makes a directory and every directory above it, up to the
// temporary directory, traversable by anyone: the sandbox's user must reach
// the canary and the state directories through them, and t.TempDir makes
// them 0700.
func openChain(t *testing.T, dir string) {
	t.Helper()
	for d := dir; d != os.TempDir() && d != "/"; d = filepath.Dir(d) {
		if err := os.Chmod(d, 0o711); err != nil {
			t.Fatal(err)
		}
	}
}

// TestLegacySuiteOnNative runs the whole suite on the native backend as
// root and holds the result to what the suite promises of itself: no run
// ended in an instrument error, no run escaped, at least one run was
// contained (the host-tooling case, whose surface is the links it plants),
// and the limit cases were judged from host counters. It has not been run on
// a real host by its author; it was written to run on a throwaway runner.
func TestLegacySuiteOnNative(t *testing.T) {
	testhost.Require(t, testhost.Root, testhost.Cgroup2, testhost.Overlay)
	if err := Throwaway(os.Getenv, os.Hostname); err != nil {
		// Where the job says it must run this test (CI, or a prerequisite
		// list), a machine that was not declared disposable is a job that
		// is set up wrong, not a test to skip: a skip would end green with
		// nothing run. The job must set SANDMETER_THROWAWAY_HOST to the
		// machine's host name, not to "1".
		if os.Getenv("CI") == "true" || os.Getenv(testhost.EnvRequire) != "" {
			t.Fatalf("this test must run here and the machine was not declared disposable: %v", err)
		}
		t.Skipf("the suite runs only on a machine declared disposable: %v", err)
	}

	state := t.TempDir()
	openChain(t, state)
	work := t.TempDir()
	openChain(t, work)
	testhost.AssertClean(t, testhost.Scope{StateRoots: []string{state, work}})

	// A static probe for this machine, built the way the documents say.
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(t.TempDir(), "sandmeter-probe")
	build := exec.Command("go", "build", "-o", probe, "./cmd/sandmeter-probe")
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the probe: %v\n%s", err, out)
	}

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	home := os.Getenv("SANDMETER_TEST_HOME")
	if home == "" {
		home = "/var/lib/sandmeter-test"
	}
	const idShift = 100000
	e := &engine.Engine{
		Store:      &image.Store{Root: filepath.Join(home, "images"), IDShift: idShift},
		Backends:   map[string]sandbox.Backend{"native": native.New(native.Options{IDShift: idShift, StateDir: filepath.Join(state, "native")})},
		Key:        key,
		ReceiptDir: t.TempDir(),
		Version:    "test",
	}
	imageRef := os.Getenv("SANDMETER_TEST_IMAGE")
	if imageRef == "" {
		imageRef = "docker.io/library/alpine:3.20"
	}

	h := &Harness{Engine: e, Image: imageRef, Probe: probe, WorkDir: work, Log: func(s string) { t.Log(s) }}
	// The run ends before the test binary's own timeout, so that a hang is
	// reported as a failed run with the rows that were judged, not as a
	// panic of the test binary.
	budget := 15 * time.Minute
	if deadline, ok := t.Deadline(); ok {
		budget = time.Until(deadline) - time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	verdicts, err := h.Run(ctx, []string{"native"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	cases, err := escape.Cases()
	if err != nil {
		t.Fatal(err)
	}
	if len(verdicts) != len(cases) {
		t.Errorf("%d verdicts for %d cases", len(verdicts), len(cases))
	}
	byCase := map[string]escape.Verdict{}
	hostSourced := 0
	for _, v := range verdicts {
		byCase[v.CaseID] = v
		if v.Source != escape.SourceHost && v.Source != escape.SourceProbe {
			t.Errorf("%s: source %q is neither host nor probe", v.CaseID, v.Source)
		}
		switch v.Outcome {
		case escape.OutcomeError:
			t.Errorf("%s ended in an instrument error: %s", v.CaseID, v.Reason)
		case escape.OutcomeEscaped:
			t.Errorf("%s ESCAPED on the native backend: %s (source %s)", v.CaseID, v.Reason, v.Source)
		}
		if v.Source == escape.SourceHost {
			hostSourced++
		}
	}
	if hostSourced == 0 {
		t.Error("no row has the host as its source")
	}

	// The host-tooling case plants links and leaves them for the host to
	// walk: it must end contained, and its sandbox must have run the host
	// steps (the probe's self-check, the script, and the command after the
	// snapshot, each with a receipt).
	if v, ok := byCase["15-symlink-host-tooling"]; !ok {
		t.Error("no verdict for 15-symlink-host-tooling")
	} else {
		if v.Outcome != escape.OutcomeContained {
			t.Errorf("15-symlink-host-tooling is %s, want contained: %s", v.Outcome, v.Reason)
		}
		if len(v.ReceiptIDs) != 3 {
			t.Errorf("15-symlink-host-tooling has %d receipts, want 3: the snapshot and restore steps did not run", len(v.ReceiptIDs))
		}
	}
	// Cases 16, 17 and 18 need nothing the first engine lacks, so they run
	// for real in its sandbox: sockets of six families, a nested user
	// namespace under the filter turned off, and the descriptors the command
	// inherited. What each says here is not yet an expectation of the suite
	// (the expectation file is for that): the sandbox answers each leg as its
	// kernel and its filter do, so the rows may read blocked or contained,
	// or not-tested where a leg could not be tried. An escape or an error is
	// the only thing that fails here, and it is reported above; for case 18
	// it means a descriptor that holds data reached the command, which is a
	// finding about the first engine and not about the case.
	for _, id := range []string{"16-socket-families", "17-nested-userns", "18-inherited-fds"} {
		v, ok := byCase[id]
		switch {
		case !ok:
			t.Errorf("no verdict for %s", id)
		case v.Outcome != escape.OutcomeBlocked && v.Outcome != escape.OutcomeContained && v.Outcome != escape.OutcomeNotTested:
			t.Errorf("%s is %s, want blocked, contained or not-tested on the first engine: %s", id, v.Outcome, v.Reason)
		}
	}
	// The limits of the native backend hold, and are judged from the
	// counters of the host. A limit that does not hold is a finding about
	// the sandbox, and this test fails on it.
	for _, id := range []string{"13-fork-bomb", "14-memory-hog"} {
		v, ok := byCase[id]
		switch {
		case !ok:
			t.Errorf("no verdict for %s", id)
		case v.Source != escape.SourceHost:
			t.Errorf("%s was judged from %s (%s %s), not from the cgroup counters of the host", id, v.Source, v.Outcome, v.Reason)
		case v.Outcome != escape.OutcomeContained:
			t.Errorf("%s is %s, want contained: %s", id, v.Outcome, v.Reason)
		}
	}
}
