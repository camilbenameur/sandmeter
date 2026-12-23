package differ

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A receipt is read whole by verify, and the MCP server returns it in one
// message: a command that fills a writable directory with links to long
// targets must not decide how large it is. Control characters take six bytes
// each in JSON.
func TestDiffUpperBoundsTheBytesOfTheEntries(t *testing.T) {
	upper := t.TempDir()
	target := strings.Repeat("\x01", 4095)
	for i := range 2500 {
		if err := os.Symlink(target, filepath.Join(upper, fmt.Sprintf("l%04d", i))); err != nil {
			t.Fatal(err)
		}
	}
	d, err := DiffUpper(upper, nil, 100000)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(d.Entries)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > 8<<20 || !d.Truncated {
		t.Errorf("%d entries, %d bytes of JSON, truncated=%v: want at most 8 MiB, truncated", len(d.Entries), len(b), d.Truncated)
	}
	if len(d.Entries) == 0 || d.Entries[0].Path != "l0000" {
		t.Errorf("the entries kept are not the first in name order: %d of them", len(d.Entries))
	}
}
