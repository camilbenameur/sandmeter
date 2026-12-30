//go:build linux

package gvisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/cgroup"
	"github.com/camilbenameur/sandmeter/internal/claim"
	"github.com/camilbenameur/sandmeter/internal/layers"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
	"github.com/camilbenameur/sandmeter/internal/seccomp"
)

func TestAFailedStopCanBeRetried(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("needs an unmount that is refused, which root's are not")
	}
	ctx := context.Background()
	s := &Sandbox{b: &Backend{opts: Options{StateDir: t.TempDir()}}, stack: &layers.Stack{}}
	lock := filepath.Join(s.b.opts.StateDir, "g000000000001.lock")
	var err error
	if s.claim, err = claim.Take(lock); err != nil {
		t.Fatal(err)
	}
	nullNetns := filepath.Join(s.b.opts.StateDir, "runsc", "null-netns")
	if err := os.MkdirAll(nullNetns, 0o700); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.Stop(ctx); err == nil {
			t.Fatal("the refused unmount was not reported")
		}
		// What is left still has an owner.
		if _, err := claim.Abandoned(lock); !errors.Is(err, claim.ErrHeld) {
			t.Errorf("the claim after a failed Stop: %v, want ErrHeld", err)
		}
	}
	if _, err := s.Exec(ctx, []string{"true"}); err == nil {
		t.Error("Exec was accepted after Stop")
	}
	if err := os.Remove(nullNetns); err != nil {
		t.Fatal(err)
	}
	if err := s.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := claim.Abandoned(lock); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the claim after Stop: %v, want none", err)
	}
}

// A command that could not remove what it made on the host leaves the claim
// behind, so that "sandmeterd gc" finds it.
func TestAStopKeepsTheClaimWhenACommandLeftSomething(t *testing.T) {
	ctx := context.Background()
	t.Cleanup(func() { newCgroup = cgroup.New })
	for _, tc := range []struct {
		name string
		// deleteStatus is what "runsc delete" ends with, and busy a control
		// group that cannot be removed.
		deleteStatus int
		busy         bool
		kept         bool
	}{
		{name: "everything removed"},
		{name: "a container that runsc does not delete", deleteStatus: 1, kept: true},
		{name: "a control group that stays", busy: true, kept: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, group := t.TempDir(), filepath.Join(t.TempDir(), "group")
			if err := os.Mkdir(group, 0o700); err != nil {
				t.Fatal(err)
			}
			if tc.busy {
				// A group with something in it cannot be removed.
				if err := os.WriteFile(filepath.Join(group, "leftover"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			newCgroup = func(string, string, sandbox.Limits) (*cgroup.Group, error) {
				return &cgroup.Group{Path: group}, nil
			}
			runsc := filepath.Join(dir, "runsc.sh")
			// "run" says in its debug log that its status is the command's.
			stub := fmt.Sprintf("#!/bin/sh\ncase \" $* \" in *' delete '*) exit %d ;; esac\n"+
				"while [ $# -gt 1 ]; do [ \"$1\" = --debug-log ] && echo '] Exiting with status: 0' >>\"$2\"; shift; done\n", tc.deleteStatus)
			if err := os.WriteFile(runsc, []byte(stub), 0o700); err != nil {
				t.Fatal(err)
			}
			// The root of a Stack with no directory, with the source of the bind
			// that Exec looks at.
			t.Chdir(t.TempDir())
			if err := os.MkdirAll("merged/tmp", 0o700); err != nil {
				t.Fatal(err)
			}
			b := &Backend{path: runsc, opts: Options{StateDir: dir, CgroupParent: cgroup.DefaultParent}}
			s := &Sandbox{b: b, id: "g000000000001", dir: dir, stack: &layers.Stack{}}
			lock := filepath.Join(t.TempDir(), "g000000000001.lock")
			var err error
			if s.claim, err = claim.Take(lock); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Exec(ctx, []string{"true"}); err != nil {
				t.Fatal(err)
			}
			if err := s.Stop(ctx); err != nil {
				t.Fatal(err)
			}
			left, err := claim.Abandoned(lock)
			if err == nil {
				defer left.Close()
			}
			if tc.kept && err != nil {
				t.Errorf("the claim after Stop: %v, want one that can be taken over", err)
			}
			if !tc.kept && !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the claim after Stop: %v, want none", err)
			}
		})
	}
}

func TestExecDoesNotStartACancelledCommand(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &Sandbox{b: &Backend{}, dir: filepath.Join(t.TempDir(), "missing"), stack: &layers.Stack{}}
	if _, err := s.Exec(ctx, []string{"true"}); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}

// The host resolves the source of a bind: a link there would lead out of the
// sandbox.
func TestExecRefusesABindSourceThatIsALink(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir("merged", 0o700); err != nil { // the root of a Stack with no directory
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), "merged/tmp"); err != nil {
		t.Fatal(err)
	}
	s := &Sandbox{b: &Backend{}, dir: t.TempDir(), stack: &layers.Stack{}}
	if _, err := s.Exec(context.Background(), []string{"true"}); err == nil || !strings.Contains(err.Error(), "merged/tmp is not a directory") {
		t.Errorf("err = %v, want the link refused", err)
	}
}

type ociRule struct {
	Names  []string `json:"names"`
	Action string   `json:"action"`
}

type ociSpec struct {
	Process struct {
		NoNewPrivileges bool                `json:"noNewPrivileges"`
		Capabilities    map[string][]string `json:"capabilities"`
	} `json:"process"`
	Mounts []struct {
		Destination string   `json:"destination"`
		Type        string   `json:"type"`
		Source      string   `json:"source"`
		Options     []string `json:"options"`
	} `json:"mounts"`
	Linux struct {
		Resources struct {
			Memory map[string]int64 `json:"memory"`
		} `json:"resources"`
		Seccomp *struct {
			DefaultAction string    `json:"defaultAction"`
			Syscalls      []ociRule `json:"syscalls"`
		} `json:"seccomp"`
	} `json:"linux"`
}

func parseOCI(t *testing.T, spec sandbox.Spec) ociSpec {
	t.Helper()
	data, err := ociConfig(spec, "/rootfs", []string{"true"}, "/group", "")
	if err != nil {
		t.Fatal(err)
	}
	var c ociSpec
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// TestOCIConfigHardening holds the configuration handed to runsc to what the
// README and the threat model promise of a sandboxed command. It needs no
// root; what runsc makes of it is checked by the root tests of the engine.
func TestOCIConfigHardening(t *testing.T) {
	c := parseOCI(t, sandbox.Spec{Seccomp: true})
	if !c.Process.NoNewPrivileges {
		t.Error("noNewPrivileges is not set")
	}
	kept := []string{"CAP_AUDIT_WRITE", "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL",
		"CAP_NET_BIND_SERVICE", "CAP_SETGID", "CAP_SETPCAP", "CAP_SETUID", "CAP_SYS_CHROOT"}
	for set, caps := range c.Process.Capabilities {
		sorted := slices.Sorted(slices.Values(caps))
		if !slices.Equal(sorted, kept) {
			t.Errorf("%s capabilities %v, want %v", set, sorted, kept)
		}
	}
	for _, set := range []string{"bounding", "effective", "permitted"} {
		if _, ok := c.Process.Capabilities[set]; !ok {
			t.Errorf("no %s capability set", set)
		}
	}

	sc := c.Linux.Seccomp
	if sc == nil {
		t.Fatal("no seccomp filter although the policy asks for one")
	}
	if sc.DefaultAction != "SCMP_ACT_ALLOW" {
		t.Errorf("default action %q", sc.DefaultAction)
	}
	refused := map[string]bool{}
	for _, r := range sc.Syscalls {
		if r.Action == "SCMP_ACT_ERRNO" {
			for _, n := range r.Names {
				refused[n] = true
			}
		}
	}
	for _, name := range append(seccomp.Default().Names(), "clone", "clone3") {
		if !refused[name] {
			t.Errorf("%s is not refused", name)
		}
	}
}

func TestOCIConfigWithoutSeccomp(t *testing.T) {
	if sc := parseOCI(t, sandbox.Spec{}).Linux.Seccomp; sc != nil {
		t.Errorf("a seccomp filter although the policy asks for none: %+v", sc)
	}
}

// With no mount of /tmp in the configuration, runsc puts a tmpfs of its own on
// an empty one: what the command writes there never reaches the layers.
func TestOCIConfigBindsTheWritableDirectories(t *testing.T) {
	for _, c := range []struct {
		readOnlyRoot bool
		want         []string
	}{
		{true, []string{"/tmp", "/workspace"}},
		{false, []string{"/tmp"}},
	} {
		var got []string
		for _, m := range parseOCI(t, sandbox.Spec{ReadOnlyRoot: c.readOnlyRoot}).Mounts {
			if m.Type != "bind" {
				continue
			}
			got = append(got, m.Destination)
			if m.Source != "/rootfs"+m.Destination || !slices.Equal(m.Options, []string{"rbind", "rw", "nodev"}) {
				t.Errorf("read-only root %v: %s is bound from %s with %v", c.readOnlyRoot, m.Destination, m.Source, m.Options)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("read-only root %v: %v bound, want %v", c.readOnlyRoot, got, c.want)
		}
	}
}

// The group that runsc is given already limits swap where the host can. runsc
// would write the limit again, and fail on a host that has no such file.
func TestOCIConfigLeavesSwapToTheGroup(t *testing.T) {
	c := parseOCI(t, sandbox.Spec{Limits: sandbox.Limits{MemoryBytes: 1 << 29}})
	if want := map[string]int64{"limit": 1 << 29}; !maps.Equal(c.Linux.Resources.Memory, want) {
		t.Errorf("memory %v, want %v", c.Linux.Resources.Memory, want)
	}
}
