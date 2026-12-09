package workspace

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/receipt"
)

// The project directory's own opaque mark and its whiteout hide what the host
// wrote; a host that only deleted files has nothing to show through them, so
// a sandbox that emptied the project does not get it back.
func TestSupersedeDeleteOnlyLeavesTheProjectDirectoryHiding(t *testing.T) {
	// An opaque project directory.
	upper := t.TempDir()
	ws := filepath.Join(upper, Dir)
	write(t, ws, "mine.txt", "sandbox", 0o644)
	fa := &fakeAttrs{marks: map[string]bool{ws: true}}
	res := supersedeBoth(t, []Layer{{"upper", upper}}, nil, []string{"other/file"}, supersedeHooks{attrs: fa})
	if len(res.Items) != 0 || res.Total != 0 {
		t.Errorf("a delete-only call dropped %+v", res.Items)
	}
	if !fa.marks[ws] {
		t.Error("the opaque mark of the project directory was cleared by a deletion")
	}
	// The same call, with something the host wrote, does clear it.
	res = supersedeBoth(t, []Layer{{"upper", upper}}, files("a/b"), []string{"other/file"}, supersedeHooks{attrs: fa})
	if fa.marks[ws] || len(res.Items) != 1 || res.Items[0].Path != "." || res.Items[0].Type != receipt.TypeOpaque {
		t.Errorf("marks %v, items %+v", fa.marks, res.Items)
	}

	// A whiteout of the project directory.
	upper = t.TempDir()
	mknodWhiteout(t, filepath.Join(upper, Dir))
	res = supersedeBoth(t, []Layer{{"upper", upper}}, nil, []string{"other/file"}, supersedeHooks{})
	if len(res.Items) != 0 || !exists(filepath.Join(upper, Dir)) {
		t.Errorf("a delete-only call removed the whiteout of the project directory: %+v", res.Items)
	}
	// A file where the project directory is.
	upper = t.TempDir()
	write(t, upper, Dir, "not a directory", 0o644)
	res = supersedeBoth(t, []Layer{{"upper", upper}}, nil, []string{"other/file"}, supersedeHooks{})
	if len(res.Items) != 0 || !exists(filepath.Join(upper, Dir)) {
		t.Errorf("a delete-only call removed a file standing for the project directory: %+v", res.Items)
	}
}

// unprivSupersede runs Supersede with an attribute table that holds no mark,
// as a test that is not root must: the real one needs CAP_SYS_ADMIN.
func unprivSupersede(ctx context.Context, layers []Layer, changed []Change, deleted []string) (*SupersedeResult, error) {
	return supersede(ctx, layers, changed, deleted, supersedeHooks{attrs: &fakeAttrs{}})
}

// A process without CAP_SYS_ADMIN is told "no such attribute" for a mark that
// is there, so it would skip every opaque directory and report a clean
// supersede. It must be an error, and nothing may be touched.
func TestSupersedeRefusesWithoutThePrivilegeToReadMarks(t *testing.T) {
	upper := t.TempDir()
	write(t, filepath.Join(upper, Dir), "a/b", "sandbox", 0o644)
	deny := func() error { return ErrNotPrivileged }
	hk := supersedeHooks{attrs: &fakeAttrs{}, privileged: deny}

	res, err := supersede(context.Background(), []Layer{{"upper", upper}}, files("a/b"), nil, hk)
	if !errors.Is(err, ErrNotPrivileged) {
		t.Fatalf("got %v, want ErrNotPrivileged", err)
	}
	if res == nil || res.Total != 0 || len(res.Items) != 0 {
		t.Errorf("got %+v", res)
	}
	if !exists(filepath.Join(upper, Dir, "a/b")) {
		t.Error("a refused call dropped something")
	}
	// A call that reads no mark needs no privilege.
	if _, err := supersede(context.Background(), []Layer{{"upper", upper}}, nil, []string{"a/b"}, hk); err != nil {
		t.Errorf("a delete-only call: %v", err)
	}
}

// The real probe agrees with the capability set the kernel reports in
// /proc/self/status, whichever way this test is run.
func TestRequireSysAdminMatchesTheProcessCapabilities(t *testing.T) {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Skip(err)
	}
	var eff uint64
	found := false
	for _, line := range strings.Split(string(status), "\n") {
		if v, ok := strings.CutPrefix(line, "CapEff:"); ok {
			eff, err = strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			if err != nil {
				t.Fatal(err)
			}
			found = true
		}
	}
	if !found {
		t.Skip("no CapEff line")
	}
	has := eff&(1<<unix.CAP_SYS_ADMIN) != 0
	err = requireSysAdmin()
	if has && err != nil || !has && !errors.Is(err, ErrNotPrivileged) {
		t.Errorf("CAP_SYS_ADMIN held: %v, probe says %v", has, err)
	}
	// The public entry point uses the probe: without the capability it
	// refuses a call that has paths to reconcile.
	if !has {
		upper := t.TempDir()
		write(t, filepath.Join(upper, Dir), "x", "sandbox", 0o644)
		if _, err := Supersede(context.Background(), []Layer{{"upper", upper}}, files("x"), nil); !errors.Is(err, ErrNotPrivileged) {
			t.Errorf("got %v", err)
		}
	}
}
