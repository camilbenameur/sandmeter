//go:build linux

package native

import (
	"fmt"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/camilbenameur/sandmeter/internal/caps"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

const testLeaf = "/sandmeter/s-0123/c1"

// statusSets are the capability sets a status file shows.
type statusSets struct {
	Inh, Prm, Eff, Bnd, Amb uint64
}

// statusWith writes a status file the way the kernel does, with the fields
// the backend reads among others it does not, and the sets given. A file
// without ambient set has no CapAmb line.
func statusWith(ppid, seccomp, nnp int, sets statusSets, ambient bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Name:\tx\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t7\nPid:\t7\nPPid:\t%d\nUid:\t0\t0\t0\t0\n", ppid)
	fmt.Fprintf(&b, "SigBlk:\t%016x\nSigIgn:\t%016x\n", 0, 0)
	fmt.Fprintf(&b, "CapInh:\t%016x\nCapPrm:\t%016x\nCapEff:\t%016x\nCapBnd:\t%016x\n", sets.Inh, sets.Prm, sets.Eff, sets.Bnd)
	if ambient {
		fmt.Fprintf(&b, "CapAmb:\t%016x\n", sets.Amb)
	}
	fmt.Fprintf(&b, "NoNewPrivs:\t%d\nSeccomp:\t%d\nSeccomp_filters:\t1\n", nnp, seccomp)
	return b.String()
}

// statusFile writes the status file of a process whose permitted, effective
// and bounding sets are all mask and whose inheritable and ambient sets are
// empty.
func statusFile(ppid, seccomp, nnp int, mask uint64, ambient bool) string {
	return statusWith(ppid, seccomp, nnp, statusSets{Prm: mask, Eff: mask, Bnd: mask}, ambient)
}

// tree is a recorded /proc/<pid> directory with the given tasks.
func tree(cgroup string, ppid int, tasks map[string]string) fstest.MapFS {
	fsys := fstest.MapFS{
		"cgroup":  {Data: []byte("0::" + cgroup + "\n")},
		"uid_map": {Data: []byte("         0     100000      65536\n")},
		"gid_map": {Data: []byte("         0     100000      65536\n")},
		"status":  {Data: []byte(statusFile(ppid, 2, 1, caps.Mask(), true))},
		"limits":  {Data: []byte(limitsFile(nil))},
		// The init sets 500: what a command starts with.
		"oom_score_adj": {Data: []byte("500\n")},
	}
	for tid, status := range tasks {
		fsys["task/"+tid+"/status"] = &fstest.MapFile{Data: []byte(status)}
	}
	return fsys
}

func TestReadProcOfTheCommand(t *testing.T) {
	good := statusFile(5, 2, 1, caps.Mask(), true)
	p, err := readProc(tree(testLeaf, 5, map[string]string{"7": good, "8": good, "9": good}))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.checkPlacement("the command", testLeaf, 100000); err != nil {
		t.Error(err)
	}
	if err := p.check(expectation{Who: "the command", Caps: caps.Mask(), Seccomp: 2, Parent: 5}); err != nil {
		t.Error(err)
	}
	if p.UIDMap != "0 100000 65536" || p.GIDMap != "0 100000 65536" {
		t.Errorf("maps %q, %q", p.UIDMap, p.GIDMap)
	}
	post := p.posture()
	if post.Tasks == nil || *post.Tasks != 3 || post.SeccompMode == nil || *post.SeccompMode != 2 || post.NoNewPrivs == nil || !*post.NoNewPrivs {
		t.Errorf("posture %+v", post)
	}
	if post.CapEff != "00000000000004fb" || post.CapBnd != "00000000000004fb" || post.CapInh != "0000000000000000" || post.CapAmb != "0000000000000000" {
		t.Errorf("capabilities %+v", post)
	}
}

func TestOneTaskOutOfLineIsRefused(t *testing.T) {
	good := statusFile(5, 2, 1, caps.Mask(), true)
	for _, tc := range []struct {
		name    string
		bad     string
		mention string
	}{
		{"no filter on one thread", statusFile(5, 0, 1, caps.Mask(), true), "task 9 of the command has seccomp mode 0"},
		{"one thread may gain privileges", statusFile(5, 2, 0, caps.Mask(), true), "no_new_privs 0"},
		{"one thread has every capability", statusFile(5, 2, 1, ^uint64(0)>>25, true), "CapEff"},
		{"one thread has one capability too many", statusFile(5, 2, 1, caps.Mask()|1<<21, true), "CapBnd"},
		{"no ambient line", statusFile(5, 2, 1, caps.Mask(), false), "ambient"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := readProc(tree(testLeaf, 5, map[string]string{"7": good, "8": good, "9": tc.bad}))
			if err != nil {
				t.Fatal(err)
			}
			err = p.check(expectation{Who: "the command", Caps: caps.Mask(), Seccomp: 2, Parent: 5})
			if err == nil || !strings.Contains(err.Error(), tc.mention) {
				t.Fatalf("error %v, want one that holds %q", err, tc.mention)
			}
			// The summary does not claim what the threads did not agree on.
			post := p.posture()
			if tc.name == "no filter on one thread" && post.SeccompMode != nil {
				t.Errorf("a seccomp mode %d is reported although the threads differ", *post.SeccompMode)
			}
			if tc.name == "one thread has every capability" && post.CapEff != "" {
				t.Errorf("CapEff %q is reported although the threads differ", post.CapEff)
			}
		})
	}
}

// Each of the five sets is checked on its own: a task that differs from what
// is wanted in one set only is refused, and the error names that set. The
// inheritable and ambient sets must be empty whatever the others say, and the
// permitted set is not the effective one.
func TestEverySetIsCheckedOnItsOwn(t *testing.T) {
	good := statusFile(5, 2, 1, caps.Mask(), true)
	m := caps.Mask()
	extra := uint64(1) << 21 // not in the mask
	if m&extra != 0 {
		t.Fatalf("capability 21 is in the mask %x", m)
	}
	for _, tc := range []struct {
		name    string
		sets    statusSets
		mention string
	}{
		{"inheritable set not empty", statusSets{Inh: 1, Prm: m, Eff: m, Bnd: m}, "CapInh"},
		{"inheritable set holds what the command keeps", statusSets{Inh: m, Prm: m, Eff: m, Bnd: m}, "CapInh"},
		{"ambient set not empty", statusSets{Amb: 1, Prm: m, Eff: m, Bnd: m}, "CapAmb"},
		{"ambient set holds what the command keeps", statusSets{Amb: m, Prm: m, Eff: m, Bnd: m}, "CapAmb"},
		{"permitted set larger only", statusSets{Prm: m | extra, Eff: m, Bnd: m}, "CapPrm"},
		{"permitted set smaller only", statusSets{Prm: m &^ 1, Eff: m, Bnd: m}, "CapPrm"},
		{"effective set larger only", statusSets{Prm: m, Eff: m | extra, Bnd: m}, "CapEff"},
		{"bounding set larger only", statusSets{Prm: m, Eff: m, Bnd: m | extra}, "CapBnd"},
		{"bounding set smaller only", statusSets{Prm: m, Eff: m, Bnd: m &^ 1}, "CapBnd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := statusWith(5, 2, 1, tc.sets, true)
			p, err := readProc(tree(testLeaf, 5, map[string]string{"7": good, "9": bad}))
			if err != nil {
				t.Fatal(err)
			}
			err = p.check(expectation{Who: "the command", Caps: m, Seccomp: 2, Parent: 5})
			if err == nil || !strings.Contains(err.Error(), "task 9") || !strings.Contains(err.Error(), tc.mention) {
				t.Fatalf("error %v, want one about task 9 that names %s", err, tc.mention)
			}
			// Only the set that differs is named.
			for _, other := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
				if other != tc.mention && strings.Contains(err.Error(), other) {
					t.Errorf("the error %q names %s too", err, other)
				}
			}
		})
	}
	// All sets right is accepted, and the same file read for the init.
	p, err := readProc(tree(testLeaf, 5, map[string]string{"7": good}))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.check(expectation{Who: "the command", Caps: m, Seccomp: 2, Parent: 5}); err != nil {
		t.Error(err)
	}
}

func TestPlacementIsRead(t *testing.T) {
	good := statusFile(5, 2, 1, caps.Mask(), true)
	for _, tc := range []struct {
		name    string
		fs      fstest.MapFS
		mention string
	}{
		{"another cgroup", tree("/sandmeter/s-0123", 5, map[string]string{"7": good}), "is in cgroup"},
		{"another session's leaf", tree("/sandmeter/s-9999/c1", 5, map[string]string{"7": good}), "is in cgroup"},
		{"the host's root cgroup", tree("/", 5, map[string]string{"7": good}), "is in cgroup"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := readProc(tc.fs)
			if err != nil {
				t.Fatal(err)
			}
			err = p.checkPlacement("the command", testLeaf, 100000)
			if err == nil || !strings.Contains(err.Error(), tc.mention) {
				t.Errorf("error %v, want one that holds %q", err, tc.mention)
			}
		})
	}

	t.Run("id maps", func(t *testing.T) {
		fsys := tree(testLeaf, 5, map[string]string{"7": good})
		fsys["uid_map"] = &fstest.MapFile{Data: []byte("0 0 4294967295\n")}
		fsys["gid_map"] = &fstest.MapFile{Data: []byte("0 100000 1\n")}
		p, err := readProc(fsys)
		if err != nil {
			t.Fatal(err)
		}
		err = p.checkPlacement("the command", testLeaf, 100000)
		if err == nil || !strings.Contains(err.Error(), "uid_map") || !strings.Contains(err.Error(), "gid_map") {
			t.Errorf("error %v, want both maps named", err)
		}
	})
}

func TestReadProcRefusesWhatIsMissing(t *testing.T) {
	good := statusFile(5, 2, 1, caps.Mask(), true)
	for _, tc := range []struct {
		name   string
		mutate func(fstest.MapFS)
	}{
		{"no cgroup file", func(m fstest.MapFS) { delete(m, "cgroup") }},
		{"a cgroup file without the unified line", func(m fstest.MapFS) { m["cgroup"] = &fstest.MapFile{Data: []byte("1:cpu:/x\n")} }},
		{"two unified lines", func(m fstest.MapFS) { m["cgroup"] = &fstest.MapFile{Data: []byte("0::/a\n0::/b\n")} }},
		{"no uid_map", func(m fstest.MapFS) { delete(m, "uid_map") }},
		{"no task", func(m fstest.MapFS) { delete(m, "task/7/status") }},
		{"a capability line that is not 16 digits", func(m fstest.MapFS) {
			m["task/7/status"] = &fstest.MapFile{Data: []byte("PPid:\t5\nCapEff:\t4fb\n")}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := tree(testLeaf, 5, map[string]string{"7": good})
			tc.mutate(m)
			if _, err := readProc(m); err == nil {
				t.Error("no error")
			}
		})
	}
}

func TestMissingFieldsAreNotZero(t *testing.T) {
	// A task whose status holds no Seccomp or NoNewPrivs line is refused, not
	// read as "no filter" or "no flag": the second would pass a check that
	// wants 0 and the first one that wants 2 would not, but neither claims
	// anything the kernel did not print.
	bare := "PPid:\t5\nCapInh:\t0000000000000000\nCapPrm:\t00000000000004fb\nCapEff:\t00000000000004fb\nCapBnd:\t00000000000004fb\nCapAmb:\t0000000000000000\n"
	p, err := readProc(tree(testLeaf, 5, map[string]string{"7": bare}))
	if err != nil {
		t.Fatal(err)
	}
	err = p.check(expectation{Who: "the init", Caps: caps.Mask(), Seccomp: 0, Parent: 5})
	if err == nil || !strings.Contains(err.Error(), "does not report its seccomp mode") || !strings.Contains(err.Error(), "no_new_privs") {
		t.Errorf("error %v", err)
	}
	if post := p.posture(); post.SeccompMode != nil || post.NoNewPrivs != nil {
		t.Errorf("posture %+v claims what was not printed", post)
	}
}

func TestInitPostureAndParent(t *testing.T) {
	initStatus := statusFile(4242, 0, 1, caps.InitMask(), true)
	p, err := readProc(tree(testLeaf, 4242, map[string]string{"1": initStatus, "2": initStatus}))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.check(expectation{Who: "the init", Caps: caps.InitMask(), Seccomp: 0, Parent: 4242}); err != nil {
		t.Error(err)
	}
	if err := p.check(expectation{Who: "the init", Caps: caps.InitMask(), Seccomp: 0, Parent: 1}); err == nil || !strings.Contains(err.Error(), "has parent 4242") {
		t.Errorf("a wrong parent: %v", err)
	}
	// The init must hold less than the command.
	if err := p.check(expectation{Who: "the init", Caps: caps.Mask(), Seccomp: 0}); err == nil {
		t.Error("an init that holds only CAP_KILL passed for one that holds the command's set")
	}
}

func TestPostureStaysOutOfTheContractTypes(t *testing.T) {
	// The summary is the contract's own type.
	var _ sandbox.Posture = procRead{}.posture()
}

func TestWorkloadPID(t *testing.T) {
	for _, tc := range []struct {
		name    string
		procs   []int
		want    int
		mention string
	}{
		{"init first", []int{100, 101}, 101, ""},
		{"init last", []int{101, 100}, 101, ""},
		{"nobody else", []int{100}, 0, "holds 1"},
		{"a third process", []int{100, 101, 102}, 0, "holds 3"},
		{"empty", nil, 0, "holds 0"},
		{"the init is elsewhere", []int{101, 102}, 0, "not in the cgroup"},
	} {
		got, err := workloadPID(tc.procs, 100)
		if tc.mention == "" {
			if err != nil || got != tc.want {
				t.Errorf("%s: %d, %v; want %d", tc.name, got, err, tc.want)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.mention) {
			t.Errorf("%s: error %v, want one that holds %q", tc.name, err, tc.mention)
		}
	}
}
