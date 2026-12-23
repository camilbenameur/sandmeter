package packaging

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestOperatorFileSaysWhoReadsIt: while no shipped program links the reader
// of the operator file, the file and the security policy say that this
// release does not read it.
func TestOperatorFileSaysWhoReadsIt(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", "../cmd/sandmeter", "../cmd/sandmeterd")
	cmd.Env = os.Environ()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	for _, pkg := range strings.Fields(string(out)) {
		if strings.HasSuffix(pkg, "/internal/config") {
			return // the file is read: the statement below would be false
		}
	}
	const want = "0.1.0-alpha.1 reads no operator file"
	for _, name := range []string{"SECURITY.md", "packaging/config.toml"} {
		flat := strings.Join(strings.Fields(strings.ReplaceAll(read(t, name), "#", " ")), " ")
		if !strings.Contains(flat, want) {
			t.Errorf("%s does not say %q", name, want)
		}
	}
}
