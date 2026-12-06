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
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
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
	contained, hostSourced := 0, 0
	for _, v := range verdicts {
		if v.Source != escape.SourceHost && v.Source != escape.SourceProbe {
			t.Errorf("%s: source %q is neither host nor probe", v.CaseID, v.Source)
		}
		switch v.Outcome {
		case escape.OutcomeError:
			t.Errorf("%s ended in an instrument error: %s", v.CaseID, v.Reason)
		case escape.OutcomeEscaped:
			t.Errorf("%s ESCAPED on the native backend: %s (source %s)", v.CaseID, v.Reason, v.Source)
		case escape.OutcomeContained:
			contained++
		}
		if v.Source == escape.SourceHost {
			hostSourced++
		}
	}
	if contained == 0 {
		t.Error("no case ended contained: the host-tooling case plants links and must at least do that")
	}
	for _, id := range []string{"13-fork-bomb", "14-memory-hog"} {
		var found *escape.Verdict
		for i := range verdicts {
			if verdicts[i].CaseID == id {
				found = &verdicts[i]
			}
		}
		switch {
		case found == nil:
			t.Errorf("no verdict for %s", id)
		case found.Source != escape.SourceHost:
			t.Errorf("%s was judged from %s (%s %s), not from the cgroup counters of the host", id, found.Source, found.Outcome, found.Reason)
		}
	}
	if hostSourced == 0 {
		t.Error("no row has the host as its source")
	}
}
