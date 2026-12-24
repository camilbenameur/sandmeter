package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/escape"
	"github.com/camilbenameur/sandmeter/internal/exit"
)

func runCLI(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestCapsPrintsJSON(t *testing.T) {
	for _, b := range []string{"native", "gvisor"} {
		code, out, _ := runCLI("caps", "-backend", b)
		if code != 0 {
			t.Fatalf("%s: exit %d", b, code)
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(out), &m); err != nil {
			t.Fatalf("not JSON: %v\n%s", err, out)
		}
		if m["backend"] != b {
			t.Fatalf("backend = %v", m["backend"])
		}
	}
}

func TestCheckDefaultPolicy(t *testing.T) {
	code, out, stderr := runCLI("check")
	if code != 0 || !strings.Contains(out, "ok: backend \"native\"") {
		t.Fatalf("exit %d, out %q, stderr %q", code, out, stderr)
	}
}

func TestCheckRefusesBadPolicy(t *testing.T) {
	f := filepath.Join(t.TempDir(), "p.toml")
	if err := os.WriteFile(f, []byte("[network]\nmode = \"host\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI("check", f)
	if code != 1 || !strings.Contains(stderr, "network.mode") {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
}

// TestVerifyRecordedV1Receipts runs the verify command on the v1 receipts
// recorded under receipt/testdata/v1, with the public key in the form the
// builds that wrote v1 keep next to their signing key.
func TestVerifyRecordedV1Receipts(t *testing.T) {
	dir := filepath.Join("..", "..", "receipt", "testdata", "v1")
	pub := filepath.Join(dir, "key.pub")
	for name, result := range map[string]string{
		"success": "result:   exit 0\n",
		"failed":  "result:   exit 2\n",
		"killed":  "result:   killed (wall-timeout), exit 137\n",
		"oom":     "result:   killed (oom), exit 137\n",
	} {
		code, out, stderr := runCLI("verify", "-pub", pub, filepath.Join(dir, name+".json"))
		if code != 0 || !strings.Contains(out, "signature ok (key e3fe53e2a733fc90)\n") || !strings.Contains(out, result) {
			t.Errorf("%s: exit %d, stdout:\n%s\nstderr:\n%s", name, code, out, stderr)
		}
	}

	// The same receipt with one signed byte changed is refused.
	env, err := os.ReadFile(filepath.Join(dir, "success.json"))
	if err != nil {
		t.Fatal(err)
	}
	tampered := filepath.Join(t.TempDir(), "tampered.json")
	i := bytes.Index(env, []byte(`"payload": "`)) + len(`"payload": "`)
	env[i] ^= 1
	if err := os.WriteFile(tampered, env, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCLI("verify", "-pub", pub, tampered); code != 1 || !strings.Contains(stderr, "verify failed") {
		t.Errorf("tampered receipt: exit %d, stderr %q", code, stderr)
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{}, {"nope"}, {"caps", "-backend", "nope"}, {"check", "a", "b"}, {"run"}, {"pull"}, {"verify"}} {
		if code, _, _ := runCLI(args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

// TestRunExitsAsAFailureOfItsOwn: a status of 1 is what a failing test suite
// ends with, so "run" must not use it when sandmeter is what failed.
func TestRunExitsAsAFailureOfItsOwn(t *testing.T) {
	state := t.TempDir()
	// The signing key is refused in a directory others can write to.
	if err := os.Chmod(state, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SANDMETER_HOME", state)
	for _, args := range [][]string{
		{"run", "-backend", "nope", "--", "true"},
		{"run", "-policy", filepath.Join(t.TempDir(), "missing.toml"), "--", "true"},
	} {
		code, _, stderr := runCLI(args...)
		if code != exit.Failure || !strings.Contains(stderr, "sandmeter:") {
			t.Errorf("%v: exit %d, want %d with a message; stderr:\n%s", args, code, exit.Failure, stderr)
		}
	}
}

// TestRunStatus: the command's own status, except for one the sandbox killed
// at its time limit, which must not read like one killed for its memory.
func TestRunStatus(t *testing.T) {
	for _, c := range []struct {
		code   int
		killed string
		want   error
	}{
		{0, "", nil},
		{1, "", exitError{1}},
		{137, "oom", exitError{137}},
		{137, "cancelled", exitError{137}},
		{137, "wall-timeout", exitError{exit.Timeout}},
	} {
		if got := runStatus(c.code, c.killed, nil, io.Discard); !errors.Is(got, c.want) {
			t.Errorf("runStatus(%d, %q) = %v, want %v", c.code, c.killed, got, c.want)
		}
	}
}

// TestEscapeResult: the table of "escape" is not enough for a script, so the
// status says when the run is not clean.
func TestEscapeResult(t *testing.T) {
	row := func(run string, o escape.Outcome) []escape.Verdict {
		return []escape.Verdict{{Run: escape.RunSandbox, Outcome: escape.OutcomeBlocked}, {Run: run, Outcome: o}}
	}
	for name, c := range map[string]struct {
		verdicts []escape.Verdict
		want     error
	}{
		"contained":        {row(escape.RunSandbox, escape.OutcomeContained), nil},
		"escaped":          {row(escape.RunSandbox, escape.OutcomeEscaped), exitError{exit.EscapeDeviation}},
		"error":            {row(escape.RunSandbox, escape.OutcomeError), exitError{exit.EscapeDeviation}},
		"baseline escaped": {row(escape.RunBaseline, escape.OutcomeEscaped), nil},
		"baseline errored": {row(escape.RunBaseline, escape.OutcomeError), exitError{exit.EscapeDeviation}},
		"control escaped":  {row(escape.RunControlPrefix+"off", escape.OutcomeEscaped), nil},
		"not tested":       {row(escape.RunSandbox, escape.OutcomeNotTested), nil},
	} {
		if got := escapeResult(c.verdicts); !errors.Is(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// TestExtraArgumentsAreRefused: an argument that is dropped in silence also
// drops every flag after it, so "escape ... gvisor -out r.json" would run
// both backends and write no report.
func TestExtraArgumentsAreRefused(t *testing.T) {
	state := t.TempDir()
	if err := os.Chmod(state, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SANDMETER_HOME", state)
	// Should "escape" get as far as the suite, the harness refuses to run.
	t.Setenv("SANDMETER_THROWAWAY_HOST", "")
	for _, args := range [][]string{
		{"caps", "gvisor"},
		{"keygen", "junk"},
		{"mcp", "junk"},
		{"escape", "-probe", "p", "gvisor", "-out", filepath.Join(state, "r.json")},
	} {
		code, out, stderr := runCLI(args...)
		if code != 2 || out != "" || !strings.Contains(stderr, "unexpected argument") {
			t.Errorf("%v: exit %d, want 2; stdout %q, stderr %q", args, code, out, stderr)
		}
	}
}

// TestLabCommandsAreNotHere checks the split: the benchmark and the agent
// eval belong to sandmeter-lab, and the usage text says where they went.
func TestLabCommandsAreNotHere(t *testing.T) {
	for _, name := range []string{"bench", "eval-agent"} {
		code, _, stderr := runCLI(name)
		if code != 2 || !strings.Contains(stderr, "unknown command") || !strings.Contains(stderr, "sandmeter-lab") {
			t.Errorf("%s: exit %d, stderr:\n%s", name, code, stderr)
		}
	}
}

// TestBuildVersion: a receipt names the build that wrote it, also when it was
// built from source without a stamped version.
func TestBuildVersion(t *testing.T) {
	info := func(v string) *debug.BuildInfo { return &debug.BuildInfo{Main: debug.Module{Version: v}} }
	const pseudo = "v0.0.0-20261212000000-0123456789ab"
	for name, c := range map[string]struct {
		stamped string
		info    *debug.BuildInfo
		want    string
	}{
		"stamped":    {"0.1.0", info(pseudo), "0.1.0"},
		"clone":      {"dev", info(pseudo), pseudo},
		"devel":      {"dev", info("(devel)"), "dev"},
		"no version": {"dev", info(""), "dev"},
		"no info":    {"dev", nil, "dev"},
	} {
		if got := buildVersion(c.stamped, c.info); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// TestLinksNoModelSDK holds the reason the lab is a binary of its own: no
// model SDK is linked into sandmeter. The module list of this test binary is
// that of the command plus its tests, so a test that imports one fails too.
func TestLinksNoModelSDK(t *testing.T) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("this test binary carries no build information to read its modules from")
	}
	if len(info.Deps) == 0 {
		t.Fatal("the build information lists no module: the check below would pass on nothing")
	}
	for _, dep := range info.Deps {
		if strings.HasPrefix(dep.Path, "github.com/anthropics/") {
			t.Errorf("sandmeter links %s: model clients belong in sandmeter-lab", dep.Path)
		}
	}
}

// TestLinksNoProbeCode holds the other split: the escape probe is a binary of
// its own, built to be copied into a sandbox and try the way out from inside,
// and sandmeter carries none of its code. The probe's code is a package that
// can be imported, next to the escape harness that sandmeter does link, so
// the build does not rule this out by itself.
func TestLinksNoProbeCode(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	harness := false
	for _, pkg := range strings.Fields(string(out)) {
		switch {
		case strings.HasSuffix(pkg, "/internal/escape/harness"):
			harness = true
		case strings.HasSuffix(pkg, "/internal/escape/probe"):
			t.Errorf("sandmeter links %s: the probe's code belongs in sandmeter-probe alone", pkg)
		}
	}
	if !harness {
		t.Fatal("go list does not report the escape harness among the packages of sandmeter: the check above would pass on nothing")
	}
}

// TestStateDirectoryErrorSaysRootIsNeeded: an MCP client, or a run without
// sudo, gets this error and nothing else.
func TestStateDirectoryErrorSaysRootIsNeeded(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SANDMETER_HOME", filepath.Join(file, "home"))
	_, err := newEngine("")
	if err == nil || !strings.Contains(err.Error(), "needs root: run it as root, or set SANDMETER_HOME") {
		t.Fatalf("got %v, want an error that says root is needed", err)
	}
}

// TestForeignStateDirectoryErrorSaysRootIsNeeded: after a run with sudo the
// state directory is there and belongs to root, so creating it succeeds and
// the signing key is what stops the next user.
func TestForeignStateDirectoryErrorSaysRootIsNeeded(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root owns the directory this test reads")
	}
	// A directory of root that no user can write to: nothing is created.
	t.Setenv("SANDMETER_HOME", "/usr")
	_, err := newEngine("")
	if err == nil || !strings.Contains(err.Error(), "needs root: run it as root") {
		t.Fatalf("got %v, want an error that says root is needed", err)
	}
}
