//go:build integration && linux

package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/prototype/policy"
)

// A command that changes the mode or the owner of a directory it was given has
// that in its receipt, and one that does not has no entry for the directories
// that overlayfs copied up on its way.
func TestDiffListsChangedDirectories(t *testing.T) {
	e, _ := newTestEngine(t)
	forEachBackend(t, e, func(t *testing.T, backend string) {
		for _, tc := range []struct{ command, want string }{
			{"true", ""},
			{"echo x > /workspace/x && echo x > /tmp/x", ""},
			{"chmod 700 /workspace", "workspace 700"},
			{"chown 1 /tmp", "tmp 1777"},
		} {
			t.Run(tc.command, func(t *testing.T) {
				o := runOK(t, start(t, e, backend, policy.Default()), "sh", "-c", tc.command)
				if o.Result.ExitCode != 0 {
					t.Fatalf("exit %d, stderr %s", o.Result.ExitCode, o.Result.Stderr)
				}
				var got []string
				for _, en := range o.Receipt.Diff.Entries {
					if en.Op == "modify" && en.Type == "dir" {
						got = append(got, fmt.Sprintf("%s %o", en.Path, en.Mode))
					}
				}
				if strings.Join(got, ", ") != tc.want {
					t.Errorf("changed directories %q, want %q", got, tc.want)
				}
			})
		}
	})
}
