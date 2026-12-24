package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
)

// standInImage is an image of no layer that the store of standInHome holds,
// under a name that cannot resolve.
const standInImage = "registry.example/sandmeter/stand-in:1"

// standInHome makes a state directory whose store holds standInImage, and
// puts in the place of the backends one that starts nothing and answers
// every command with result. The commands then run without root.
func standInHome(t *testing.T, result sandbox.Result) {
	t.Helper()
	// Not the directory of the test itself: the command refuses a key
	// directory that others can write to, which the umask may make it.
	home := filepath.Join(t.TempDir(), "home")
	t.Setenv("SANDMETER_HOME", home)
	sum := sha256.Sum256([]byte("sandmeter stand-in image"))
	digest := hex.EncodeToString(sum[:])
	root := filepath.Join(home, "images")
	if err := os.MkdirAll(filepath.Join(root, "images"), 0o700); err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string]any{
		filepath.Join("images", digest+".json"): map[string]any{"digest": "sha256:" + digest, "platform": "linux/" + runtime.GOARCH},
		"refs.json":                             map[string]string{standInImage: "sha256:" + digest},
	} {
		data, err := json.Marshal(content)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, path), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "format"), []byte("images 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	saved := backends
	t.Cleanup(func() { backends = saved })
	backends = func() map[string]sandbox.Backend {
		return map[string]sandbox.Backend{"native": standIn{result}}
	}
}

type standIn struct{ result sandbox.Result }

func (standIn) Capabilities() sandbox.Capabilities {
	return sandbox.Capabilities{
		Backend: "native", Isolation: "stand-in",
		CPULimit: true, MemoryLimit: true, PIDsLimit: true, WallTimeout: true,
		Networks:     []sandbox.NetworkMode{sandbox.NetworkNone},
		ReadOnlyRoot: true, Seccomp: true, DropCaps: true, Snapshot: true,
	}
}

func (b standIn) Start(context.Context, sandbox.Spec) (sandbox.Sandbox, error) { return b, nil }

func (standIn) ID() string { return "000000000001" }

func (b standIn) Exec(context.Context, []string) (sandbox.Result, error) { return b.result, nil }

func (standIn) Snapshot(context.Context) (sandbox.SnapshotID, error) {
	return "", errors.New("stand-in: no snapshot")
}

func (standIn) Restore(context.Context, sandbox.SnapshotID) error {
	return errors.New("stand-in: no snapshot")
}

func (standIn) Stop(context.Context) error { return nil }
