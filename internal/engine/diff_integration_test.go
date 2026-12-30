//go:build integration && linux

package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/prototype/policy"
)

// A command that changes the mode or the owner of a directory it was given has
// that in its receipt, and the directories that overlayfs only copied up on
// its way have no entry. Every entry of the diff is compared: a receipt lists
// what the command changed and nothing else.
func TestDiffListsChangedDirectories(t *testing.T) {
	e, _ := newTestEngine(t)
	forEachBackend(t, e, func(t *testing.T, backend string) {
		for _, tc := range []struct{ command, want string }{
			{"true", ""},
			{"touch /workspace/x", "add file workspace/x"},
			{"echo x > /workspace/x && echo x > /tmp/x", "add file tmp/x, add file workspace/x"},
			{"chmod 700 /workspace", "modify dir workspace 700"},
			{"chown 1 /tmp", "modify dir tmp 1777"},
		} {
			t.Run(tc.command, func(t *testing.T) {
				o := runOK(t, start(t, e, backend, policy.Default()), "sh", "-c", tc.command)
				if o.Result.ExitCode != 0 {
					t.Fatalf("exit %d, stderr %s", o.Result.ExitCode, o.Result.Stderr)
				}
				var got []string
				for _, en := range o.Receipt.Diff.Entries {
					line := en.Op + " " + en.Type + " " + en.Path
					if en.Type == "dir" {
						line += fmt.Sprintf(" %o", en.Mode)
					}
					got = append(got, line)
				}
				if strings.Join(got, ", ") != tc.want {
					t.Errorf("entries %q, want %q", got, tc.want)
				}
			})
		}
	})
}
