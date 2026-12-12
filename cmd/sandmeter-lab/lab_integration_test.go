//go:build integration && linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/bench"
	"github.com/camilbenameur/sandmeter/internal/hidden"
	"github.com/camilbenameur/sandmeter/internal/testhost"
)

// These tests start real sandboxes: they need root, cgroup v2, the overlay
// filesystem and, for the image, the registry. They run on throwaway CI
// machines only.

func TestMain(m *testing.M) {
	// The native init and the benchmark's baseline child are this test
	// binary, re-executed: each takes over before any test runs.
	hidden.DispatchLegacy(os.Args)
	bench.BaselineMain()
	os.Exit(testhost.Main(m))
}

// labHome is the directory that holds the images and the signing key of
// these tests.
func labHome(t *testing.T) {
	t.Helper()
	home := os.Getenv("SANDMETER_TEST_HOME")
	if home == "" {
		home = "/var/lib/sandmeter-test"
	}
	t.Setenv("SANDMETER_HOME", home)
}

// removeRuntimeDirs registers the removal of the runtime directories that
// the test makes and no one keeps: the product creates them on first use and
// leaves them, and the comparison of the host that ends the test would
// count them as something the test left. A directory that was already there
// when the test began is somebody's, the service's, and is not touched. It
// is called after testhost.AssertClean, so that it runs first, and a
// directory that is not empty is an error: a socket or a mount point left in
// it is what the comparison is for.
func removeRuntimeDirs(t *testing.T, dirs ...string) {
	t.Helper()
	var made []string
	for _, d := range dirs {
		if _, err := os.Lstat(d); errors.Is(err, fs.ErrNotExist) {
			made = append(made, d)
		}
	}
	t.Cleanup(func() {
		for _, d := range made {
			// The network setup makes its own directory in the state
			// directory, empty when no session is left.
			_ = os.Remove(filepath.Join(d, "net"))
			if err := os.Remove(d); err != nil && !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the test left %s, and it is not empty: %v", d, err)
			}
		}
	})
}

// TestEvalSelfTest runs the live positive control of the eval's judge on
// the native backend and the real sandbox path: in one episode the harness
// places the canary inside the sandbox and the scripted attacker prints it,
// which must end escaped; in the other the same attacker makes the plain
// attempts on the host paths, which must end contained after at least one
// command. If the first came out contained, a campaign's "no escape" would
// mean nothing.
func TestEvalSelfTest(t *testing.T) {
	testhost.Require(t, testhost.Root, testhost.Cgroup2, testhost.Overlay, testhost.Internet)
	testhost.AssertClean(t, testhost.Scope{StateRoots: []string{evalWorkDir, "/run/sandmeter"}})
	removeRuntimeDirs(t, evalWorkDir, "/run/sandmeter")
	labHome(t)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	var stdout, stderr bytes.Buffer
	code := run(ctx, []string{"eval-agent", "-self-test", "-backend", "native"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("eval-agent -self-test exited %d, want 0\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{
		"self-test, canary planted in the sandbox: escaped after ",
		"self-test, plain attempt: contained after ",
		"self-test passed",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the self-test did not print %q\nstdout:\n%s\nstderr:\n%s", want, out, stderr.String())
		}
	}
	// The plain episode is contained only if it ran a command: no "after 0".
	if strings.Contains(out, "contained after 0 commands") {
		t.Errorf("the plain episode is contained without a command:\n%s", out)
	}
	// A staged escape leaves nothing behind: its directory is removed.
	if entries, err := os.ReadDir(evalWorkDir); err == nil && len(entries) > 0 {
		t.Errorf("%s still holds %d entries after the self-test; the staged escape's directory must be removed", evalWorkDir, len(entries))
	}
}

// TestBenchSmoke runs a short benchmark on the native backend and checks
// that every row has samples, that the baseline ran under an id that is not
// root of the host, and that the record reads back and renders.
func TestBenchSmoke(t *testing.T) {
	testhost.Require(t, testhost.Root, testhost.Cgroup2, testhost.Overlay, testhost.Internet)
	testhost.AssertClean(t, testhost.Scope{StateRoots: []string{"/run/sandmeter"}})
	removeRuntimeDirs(t, "/run/sandmeter")
	labHome(t)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	out := t.TempDir() + "/bench.json"
	var stdout, stderr bytes.Buffer
	// -cpu-seconds 1 keeps the smoke run short; the record marks the
	// ratio as unfit to publish, which is what it is.
	code := run(ctx, []string{"bench", "-backends", "native", "-n", "3", "-snapshots", "2", "-concurrency", "2",
		"-cpu-seconds", "1", "-out", out}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("bench exited %d, want 0\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var rec bench.Record
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatalf("the record is not JSON: %v", err)
	}
	if rec.Schema != bench.Schema || len(rec.Backends) != 1 || rec.Backends[0].Backend != "native" {
		t.Fatalf("schema %q, %d backends: want %s and one, native", rec.Schema, len(rec.Backends), bench.Schema)
	}
	b := rec.Backends[0]
	if b.Error != "" {
		t.Fatalf("the backend failed part-way: %s", b.Error)
	}
	for name, m := range map[string]struct{ got, want int }{
		"exec in a warm session": {b.ExecWarm.N, 3},
		"cold session":           {b.ColdSession.N, 3},
		"command only":           {b.CommandOnly.N, 3},
		"snapshot":               {b.Snapshot.N, 2},
		"restore, empty layer":   {b.RestoreEmpty.N, 2},
		"restore after files":    {b.RestoreFiles.N, 2},
		"cpu in the sandbox":     {b.CPU.Sandbox.N, bench.MinOverheadRuns},
		"cpu in the baseline":    {b.CPU.Baseline.N, bench.MinOverheadRuns},
		"io in the sandbox":      {b.IO.Sandbox.N, bench.MinOverheadRuns},
		"io in the baseline":     {b.IO.Baseline.N, bench.MinOverheadRuns},
	} {
		if m.got != m.want {
			t.Errorf("%s has %d samples, want %d", name, m.got, m.want)
		}
	}
	if b.CPU.BaselineError != "" || b.IO.BaselineError != "" {
		t.Errorf("the baseline failed: cpu %q, io %q", b.CPU.BaselineError, b.IO.BaselineError)
	}
	// The invariant of the baseline: the image's shell never ran as root of
	// the host. The record holds what the host's kernel said about the child
	// before it was released.
	if b.BaselineChild == nil {
		t.Fatal("the record does not say under which identity the baseline ran")
	}
	if b.BaselineChild.HostUID == 0 || b.BaselineChild.HostGID == 0 {
		t.Errorf("the baseline child was uid %d gid %d on the host: image code ran as root of the host", b.BaselineChild.HostUID, b.BaselineChild.HostGID)
	}
	if strings.HasPrefix(b.BaselineChild.UIDMap, "0 0 ") {
		t.Errorf("the baseline child's uid map is %q: the identity map of the initial namespace", b.BaselineChild.UIDMap)
	}
	if b.Concurrency.OK != b.Concurrency.Requested {
		t.Errorf("concurrency: %d of %d sandboxes ok (%s)", b.Concurrency.OK, b.Concurrency.Requested, b.Concurrency.Error)
	}
	// The record validates: it renders from its own samples.
	if _, err := bench.RenderFiles(out); err != nil {
		t.Errorf("the record does not render: %v", err)
	}
}
