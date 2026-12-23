package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/prototype/policy"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
)

// TestReplayTellsWhatDiffers runs a command on the stand-in backend, then
// replays its receipt on one that answers the same, and on others that differ
// in one thing each.
func TestReplayTellsWhatDiffers(t *testing.T) {
	ctx := context.Background()
	store := newFixtureStore(t, t.TempDir())
	argv := []string{"sh", "-c", "report"}
	// engine returns an engine whose command exits and prints as result says,
	// and writes the file content to the workspace.
	engine := func(result sandbox.Result, content string) *Engine {
		sc := v1Scenario{
			caps: nativeCaps(), argv: argv, result: result,
			writes: func(t *testing.T, upper string) {
				w := tree{t, upper}
				w.dir("workspace", 0o755)
				w.check(os.WriteFile(filepath.Join(upper, "workspace", "out"), []byte(content), 0o644))
			},
		}
		return &Engine{
			Store:    store,
			Backends: map[string]sandbox.Backend{"native": &standIn{t: t, sc: sc, root: t.TempDir()}},
			Key:      v1FixtureKey(),
			Version:  "test",
		}
	}
	recorded := sandbox.Result{ExitCode: 3, Stdout: []byte("out\n"), Duration: time.Millisecond}

	s, err := engine(recorded, "one").Start(ctx, "native", v1FixtureImage, policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	original, err := s.Run(ctx, argv)
	if err != nil {
		t.Fatal(err)
	}

	otherExit, otherKill, otherStdout := recorded, recorded, recorded
	otherExit.ExitCode = 0
	otherKill.Killed = "oom"
	otherStdout.Stdout = []byte("else\n")
	for _, tc := range []struct {
		name               string
		result             sandbox.Result
		content            string
		exit, diff, stdout bool // whether each is the same
		difference         string
	}{
		{name: "the same", result: recorded, content: "one", exit: true, diff: true, stdout: true},
		{name: "another exit code", result: otherExit, content: "one", diff: true, stdout: true, difference: "exit 0"},
		{name: "killed", result: otherKill, content: "one", diff: true, stdout: true, difference: `"oom"`},
		{name: "another output", result: otherStdout, content: "one", exit: true, diff: true, difference: "stdout differs"},
		{name: "another file", result: recorded, content: "two", exit: true, stdout: true, difference: "diff "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := engine(tc.result, tc.content).Replay(ctx, original.Receipt)
			if err != nil {
				t.Fatal(err)
			}
			if r.SameExit != tc.exit || r.SameDiff != tc.diff || r.SameStdout != tc.stdout {
				t.Errorf("same exit %v, diff %v, stdout %v; want %v, %v, %v",
					r.SameExit, r.SameDiff, r.SameStdout, tc.exit, tc.diff, tc.stdout)
			}
			got := strings.Join(r.Differences, "; ")
			if tc.difference == "" && got != "" || tc.difference != "" && (len(r.Differences) != 1 || !strings.Contains(got, tc.difference)) {
				t.Errorf("differences %q, want one that says %q", got, tc.difference)
			}
		})
	}

	t.Run("another image", func(t *testing.T) {
		// Without a digest the reference is loaded by its name, and what is
		// loaded is not what the receipt names.
		rec := original.Receipt
		rec.Image.Digest = ""
		if _, err := engine(recorded, "one").Replay(ctx, rec); err == nil || !strings.Contains(err.Error(), "image digest") {
			t.Errorf("replay on another image: %v", err)
		}
	})
}
