package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/layout"
)

// The first account of a host usually holds 100000-165535 as its subordinate
// ids and can act as any of them: sandboxes must not live there.
func TestIDBaseIsTheReservedOne(t *testing.T) {
	if idShift != layout.DefaultIDBase {
		t.Errorf("idShift = %d, want %d", idShift, layout.DefaultIDBase)
	}
}

func TestReceiptFlagWritesThroughNoLink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "receipt.json")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	if err := writeReceiptFile(link, []byte("{}")); err == nil {
		t.Error("the receipt was written through a link")
	}
	if got, _ := os.ReadFile(victim); string(got) != "kept" {
		t.Errorf("the target of the link holds %q", got)
	}
	// A file that is there already is replaced, as before.
	plain := filepath.Join(dir, "plain.json")
	for _, data := range []string{"a longer receipt", "{}"} {
		if err := writeReceiptFile(plain, []byte(data)); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(plain); string(got) != data {
			t.Errorf("got %q, want %q", got, data)
		}
	}
}

// With the default directories the mount options of an overlay name 35 image
// layers: a pull refuses more distinct ones.
func TestPullRefusesImagesThatCannotStart(t *testing.T) {
	t.Setenv("SANDMETER_HOME", "")
	if got := store().Limits.MaxStackedLayers; got != 33 {
		t.Errorf("the pull accepts %d distinct layers, want 33", got)
	}
}
