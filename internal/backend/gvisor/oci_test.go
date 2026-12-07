//go:build linux

package gvisor

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/caps"
	"github.com/camilbenameur/sandmeter/internal/seccomp"
	"github.com/camilbenameur/sandmeter/policy"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// miniSeccomp stands for the profile in the golden files, which would
// otherwise hold the whole table.
var miniSeccomp = json.RawMessage(`{"defaultAction":"SCMP_ACT_ALLOW","architectures":["SCMP_ARCH_X86_64"],"syscalls":[]}`)

func goldenInput() ociInput {
	return ociInput{
		Args:     []string{"/bin/true", "a b"},
		Env:      []string{"PATH=/usr/bin:/bin", "HOME=/root"},
		Cwd:      "/",
		Hostname: "box",
		RootPath: "/state/0123/root",
		Seccomp:  miniSeccomp,
		IDBase:   65536,
	}
}

func TestConfigGolden(t *testing.T) {
	for name, change := range map[string]func(*ociInput){
		"plain":                func(in *ociInput) {},
		"mapped":               func(in *ociInput) { in.Mapped = true },
		"read_only_root":       func(in *ociInput) { in.ReadOnlyRoot = true },
		"profile_off":          func(in *ociInput) { in.Seccomp = nil },
		"project_mapped":       func(in *ociInput) { in.Mapped, in.ReadOnlyRoot, in.Cwd = true, true, "/workspace" },
		"default_host_and_env": func(in *ociInput) { in.Hostname, in.Env = "", nil },
	} {
		t.Run(name, func(t *testing.T) {
			in := goldenInput()
			change(&in)
			got, err := buildConfig(in)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, '\n')
			path := filepath.Join("testdata", name+".json")
			if *update {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v (run the test with -update to write it)", err)
			}
			if string(got) != string(want) {
				t.Errorf("the configuration differs from %s:\n%s", path, got)
			}
			var back map[string]any
			if err := json.Unmarshal(got, &back); err != nil {
				t.Errorf("the configuration is not JSON: %v", err)
			}
		})
	}
}

func TestConfigSaysWhatTheDesignSays(t *testing.T) {
	in := goldenInput()
	in.Mapped, in.ReadOnlyRoot = true, true
	raw, err := buildConfig(in)
	if err != nil {
		t.Fatal(err)
	}
	var cfg bundleConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Root.Path != in.RootPath || !cfg.Root.Readonly {
		t.Errorf("root %+v", cfg.Root)
	}
	kept := caps.OCINames()
	for name, set := range map[string][]string{"bounding": cfg.Process.Capabilities.Bounding, "effective": cfg.Process.Capabilities.Effective, "permitted": cfg.Process.Capabilities.Permitted} {
		if strings.Join(set, ",") != strings.Join(kept, ",") {
			t.Errorf("%s capabilities %v, want %v", name, set, kept)
		}
	}
	if cfg.Process.Capabilities.Inheritable == nil || len(cfg.Process.Capabilities.Inheritable) != 0 {
		t.Errorf("inheritable %v: want an empty set", cfg.Process.Capabilities.Inheritable)
	}
	var binds []string
	for _, m := range cfg.Mounts {
		if m.Type == "bind" {
			binds = append(binds, m.Destination+"<-"+m.Source)
			if !contains(m.Options, "rbind") || !contains(m.Options, "rw") {
				t.Errorf("bind %+v is not rbind rw", m)
			}
		}
	}
	if strings.Join(binds, ",") != "/tmp<-/state/0123/root/tmp,/workspace<-/state/0123/root/workspace" {
		t.Errorf("binds %v: want /tmp and /workspace of the same root", binds)
	}
	if strings.Contains(string(raw), "cgroupsPath") || strings.Contains(string(raw), `"resources"`) {
		t.Error("the configuration names a cgroup or resources: the limits are the session group's")
	}
	if !hasNamespace(cfg, "network") || !hasNamespace(cfg, "user") {
		t.Errorf("namespaces %+v", cfg.Linux.Namespaces)
	}
}

func TestConfigRefusesWhatCannotBeMeant(t *testing.T) {
	for name, change := range map[string]func(*ociInput){
		"no root":                 func(in *ociInput) { in.RootPath = "" },
		"no command":              func(in *ociInput) { in.Args = nil },
		"no directory":            func(in *ociInput) { in.Cwd = "" },
		"a mapping onto the root": func(in *ociInput) { in.Mapped, in.IDBase = true, 0 },
	} {
		in := goldenInput()
		change(&in)
		if _, err := buildConfig(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The seccomp section is the one the shared table makes, not a table of this
// package's own.
func TestTheSyscallProfileIsTheSharedTable(t *testing.T) {
	for _, profile := range []string{policy.ProfileDefault, policy.ProfileCompat} {
		rs, err := seccomp.Named(profile)
		if err != nil {
			t.Fatal(err)
		}
		want, err := rs.OCI()
		if err != nil {
			t.Fatal(err)
		}
		in := goldenInput()
		in.Seccomp = want
		raw, err := buildConfig(in)
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct {
			Linux struct {
				Seccomp json.RawMessage `json:"seccomp"`
			} `json:"linux"`
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		var a, b any
		if json.Unmarshal(cfg.Linux.Seccomp, &a) != nil || json.Unmarshal(want, &b) != nil {
			t.Fatal("not JSON")
		}
		ja, _ := json.Marshal(a)
		jb, _ := json.Marshal(b)
		if string(ja) != string(jb) {
			t.Errorf("%s: the section in the configuration is not the table's", profile)
		}
		if !strings.Contains(string(want), `"defaultErrnoRet"`) {
			t.Errorf("%s: the table's object names no default errno: the minimum release exists for it", profile)
		}
	}
	if _, err := seccomp.Named(policy.ProfileOff); err == nil {
		t.Error("the profile off has a ruleset")
	}
}
