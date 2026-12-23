package main

import (
	"os"
	"path/filepath"
	"testing"
)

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
