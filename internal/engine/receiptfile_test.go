package engine

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/prototype/policy"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
)

type execOnly struct{ sandbox.Sandbox }

func (execOnly) Exec(context.Context, []string) (sandbox.Result, error) {
	return sandbox.Result{}, nil
}

// The engine runs as root and the name of a receipt can be guessed: a link
// planted there in a receipt directory that another user writes to must not
// make root overwrite what it points to.
func TestRunWritesNoReceiptThroughALink(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, "session-1.json")); err != nil {
		t.Fatal(err)
	}
	s := &Session{ID: "session", Policy: policy.Default(), sb: execOnly{}, e: &Engine{Key: key, ReceiptDir: dir}}
	if _, err := s.Run(context.Background(), []string{"true"}); err == nil {
		t.Error("Run wrote its receipt over a link")
	}
	if got, err := os.ReadFile(victim); err != nil || string(got) != "kept" {
		t.Errorf("the target of the link now holds %d bytes (%v)", len(got), err)
	}
	// The next command has a name of its own and gets its receipt.
	o, err := s.Run(context.Background(), []string{"true"})
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Lstat(o.ReceiptPath); err != nil || !st.Mode().IsRegular() {
		t.Errorf("no receipt at %s: %v", o.ReceiptPath, err)
	}
}
