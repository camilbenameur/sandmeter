//go:build linux

package reclaim

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/claim"
)

const (
	native = "0123456789ab"
	gvisor = "gfedcba987654"
)

// testHost is a tree of plain directories that stands for the host, and a
// sweeper on it whose unmounts only record what they are asked.
type testHost struct {
	t    *testing.T
	root string
	sweeper
	calls []string
}

func newHost(t *testing.T) *testHost {
	h := &testHost{t: t, root: t.TempDir()}
	h.sweeper = sweeper{
		stateDir:     filepath.Join(h.root, "state"),
		cgroupParent: filepath.Join(h.root, "cgroup"),
		netnsDir:     filepath.Join(h.root, "netns"),
		removeGroup: func(_ context.Context, path string) error {
			h.call("kill", path)
			return os.Remove(path)
		},
		detach:   func(path string) error { h.call("detach", path); return nil },
		networks: func(context.Context, string) ([]int, []string, error) { h.call("networks", ""); return nil, nil, nil },
	}
	return h
}

func (h *testHost) call(what, path string) {
	rel := ""
	if path != "" {
		rel = " " + strings.TrimPrefix(path, h.root+"/")
	}
	h.calls = append(h.calls, what+rel)
}

// add makes files, and the directories above them.
func (h *testHost) add(names ...string) {
	h.t.Helper()
	for _, name := range names {
		path := filepath.Join(h.root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			h.t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			h.t.Fatal(err)
		}
	}
}

// addSandbox makes all that a sandbox of two commands can have on the host,
// with the claim on it, which the caller drops to make it a dead one.
func (h *testHost) addSandbox(id string) *claim.Claim {
	h.t.Helper()
	h.add("state/"+id+"/rw/upper/file", "netns/sandmeter-"+id+"-1",
		"state/runsc/"+id+"-1_sandbox:"+id+"-1.state", "state/runsc/runsc-"+id+"-1.sock")
	for _, dir := range []string{"state/" + id + "/merged", "cgroup/" + id + "-1", "cgroup/" + id + "-2"} {
		if err := os.MkdirAll(filepath.Join(h.root, dir), 0o755); err != nil {
			h.t.Fatal(err)
		}
	}
	c, err := claim.Take(filepath.Join(h.stateDir, id+".lock"))
	if err != nil {
		h.t.Fatal(err)
	}
	return c
}

// tree lists every file and every empty directory.
func (h *testHost) tree() []string {
	h.t.Helper()
	var out []string
	err := filepath.WalkDir(h.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if in, err := os.ReadDir(path); err != nil || len(in) > 0 {
				return err
			}
		}
		out = append(out, strings.TrimPrefix(path, h.root+"/"))
		return nil
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return out
}

func (h *testHost) mustSweep(sandboxes ...string) Report {
	h.t.Helper()
	r, err := h.sweep(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	if !slices.Equal(r.Sandboxes, sandboxes) {
		h.t.Errorf("removed %q, want %q", r.Sandboxes, sandboxes)
	}
	return r
}

func TestSweepRemovesADeadSandboxAndNothingElse(t *testing.T) {
	h := newHost(t)
	others := []string{
		"cgroup/" + native + "-x/file", "cgroup/service/file", "cgroup/x" + native + "-1/file",
		"netns/" + native + "-1", "netns/sandmeter-other",
		"state/net/0", "state/runsc/g" + native + "-1.state", "state/runsc/null-netns", "state/runsc/other-1.state", "state/sandmeter.sock",
	}
	h.add(others...)
	h.addSandbox(native).Close()
	remove := h.removeGroup
	h.removeGroup = func(ctx context.Context, path string) error {
		if _, err := os.Lstat(filepath.Join(h.stateDir, native, "rw/upper/file")); err != nil {
			t.Errorf("the files went before the processes: %v", err)
		}
		return remove(ctx, path)
	}
	h.mustSweep(native)
	if got := h.tree(); !slices.Equal(got, others) {
		t.Errorf("left\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(others, "\n"))
	}
	want := []string{
		"kill cgroup/" + native + "-1", "kill cgroup/" + native + "-2",
		"detach state/" + native + "/merged", "detach netns/sandmeter-" + native + "-1",
		"networks", "detach state/runsc/null-netns",
	}
	if !slices.Equal(h.calls, want) {
		t.Errorf("calls\n%s\nwant\n%s", strings.Join(h.calls, "\n"), strings.Join(want, "\n"))
	}
}

// The namespace that runsc shares between its sandboxes stays with the live
// one, too.
func TestSweepLeavesALiveSandboxAlone(t *testing.T) {
	h := newHost(t)
	live := h.addSandbox(gvisor)
	defer live.Close()
	before := h.tree()
	h.addSandbox(native).Close()
	h.mustSweep(native)
	if got := h.tree(); !slices.Equal(got, before) {
		t.Errorf("left\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(before, "\n"))
	}
	for _, call := range h.calls {
		if strings.Contains(call, gvisor) || strings.Contains(call, "null-netns") {
			t.Errorf("%s: it belongs to the live sandbox", call)
		}
	}
}

func TestAnUnfinishedSweepIsFinishedByTheNext(t *testing.T) {
	busy := errors.New("device busy")
	for step := range 2 {
		h := newHost(t)
		h.addSandbox(native).Close()
		sound := h.sweeper
		if step == 0 {
			h.removeGroup = func(context.Context, string) error { return busy }
		} else {
			h.detach = func(path string) error {
				if strings.HasSuffix(path, "/merged") {
					return busy
				}
				return nil
			}
		}
		r, err := h.sweep(context.Background())
		if !errors.Is(err, busy) || !strings.Contains(err.Error(), native) || len(r.Sandboxes)+len(r.Unknown) != 0 {
			t.Errorf("step %d: %+v, %v, want the failure of %s", step, r, err, native)
		}
		if _, err := os.Lstat(filepath.Join(h.stateDir, native, "rw/upper/file")); err != nil {
			t.Errorf("step %d: the files went although the step before failed: %v", step, err)
		}
		h.sweeper = sound
		h.mustSweep(native)
	}
}

func TestSweepNamesWhatItCannotTell(t *testing.T) {
	h := newHost(t)
	files := []string{"state/" + gvisor + "/file", "state/" + native + ".lock"}
	h.add(files...)
	r := h.mustSweep()
	want := []string{filepath.Join(h.root, "state", native+".lock"), filepath.Join(h.root, "state", gvisor)}
	if !slices.Equal(r.Unknown, want) {
		t.Errorf("unknown %q, want %q", r.Unknown, want)
	}
	if got := h.tree(); len(got) != 2 {
		t.Errorf("left %q, want both", got)
	}
	// It may be a live sandbox of that runtime.
	if !slices.Equal(h.calls, []string{"networks"}) {
		t.Errorf("calls %q", h.calls)
	}
}

func TestSweepOfAHostThatRanNothing(t *testing.T) {
	r := newHost(t).mustSweep()
	if len(r.Networks)+len(r.Unknown) != 0 {
		t.Errorf("%+v, want nothing", r)
	}
}

func TestTwoSweepsAtOnce(t *testing.T) {
	h := newHost(t)
	var ids []string
	for i := range 20 {
		id := native[:10] + string("0123456789"[i/10]) + string("0123456789"[i%10])
		h.addSandbox(id).Close()
		ids = append(ids, id)
	}
	h.removeGroup = func(_ context.Context, path string) error { return os.Remove(path) }
	h.detach = func(string) error { return nil }
	h.networks = func(context.Context, string) ([]int, []string, error) { return nil, nil, nil }
	var wait sync.WaitGroup
	var reports [2]Report
	for i := range reports {
		wait.Add(1)
		go func() {
			defer wait.Done()
			var err error
			if reports[i], err = h.sweep(context.Background()); err != nil {
				t.Error(err)
			}
		}()
	}
	wait.Wait()
	got := append(reports[0].Sandboxes, reports[1].Sandboxes...)
	slices.Sort(got)
	if !slices.Equal(got, ids) {
		t.Errorf("removed %q, want each once", got)
	}
}
