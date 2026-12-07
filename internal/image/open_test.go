package image

import (
	"path/filepath"
	"testing"
	"time"
)

// TestOpeningAStoreDoesNotWaitForItself covers the store directory being
// locked twice by one open: layout.Ensure takes the flock of the directory,
// and a second descriptor on it, held by the caller, would wait for the
// first for ever.
func TestOpeningAStoreDoesNotWaitForItself(t *testing.T) {
	skipAsRoot(t)
	root := filepath.Join(t.TempDir(), "store")
	for _, step := range []string{"a fresh directory", "a directory that is marked"} {
		done := make(chan error, 1)
		go func() {
			_, err := (&Store{Root: root}).open()
			done <- err
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("%s: %v", step, err)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: open did not return within 20 s", step)
		}
	}
}
