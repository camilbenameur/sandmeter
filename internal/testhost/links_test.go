package testhost

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// TestLinksSkipThoseWithHardware: a test makes virtual interfaces, and a
// physical one that appears while it runs is not its leftover.
func TestLinksSkipThoseWithHardware(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"lo", "veth0", "eth0", "enP1s1"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"eth0", "enP1s1"} {
		if err := os.Symlink("../../../devices/pci0000:00", filepath.Join(dir, name, "device")); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := links(dir), []string{"lo", "veth0"}; !reflect.DeepEqual(got, want) {
		t.Errorf("links = %v, want %v", got, want)
	}
}
