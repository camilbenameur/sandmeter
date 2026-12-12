package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/policy"
)

func TestPrototypePolicyKeepsWhatThePolicyAsks(t *testing.T) {
	p := policy.Default()
	p.Limits.Wall = "30s"
	p.Limits.Memory = "256MiB"
	p.Limits.PIDs = policy.Num(64)
	p.Limits.CPU = policy.Num(0.5)
	p.Process.Env = map[string]string{"B": "2", "A": "1"}
	got, env, err := prototypePolicy(p)
	if err != nil {
		t.Fatal(err)
	}
	if got.Limits.Wall != "30s" || got.Limits.Memory != "256MiB" || got.Limits.PIDs != 64 || got.Limits.CPU != 0.5 {
		t.Errorf("limits %+v", got.Limits)
	}
	if got.Network.Mode != "none" || !got.Filesystem.ReadOnlyRoot || got.Syscalls.Filter != "default" {
		t.Errorf("protections %+v %+v %+v", got.Network, got.Filesystem, got.Syscalls)
	}
	if strings.Join(env, " ") != "A=1 B=2" {
		t.Errorf("environment %v", env)
	}
	// A policy that says nothing gets the defaults, never "no limit".
	blank, _, err := prototypePolicy(policy.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if blank.Limits.Memory == "" || blank.Limits.Wall == "" || blank.Limits.PIDs == 0 || blank.Limits.CPU == 0 || !blank.Filesystem.ReadOnlyRoot {
		t.Errorf("an empty policy lost a default: %+v", blank)
	}
}

func TestPrototypePolicyRefusesWhatItCannotExpress(t *testing.T) {
	writable := false
	tests := map[string]func(*policy.Policy){
		"network.mode":      func(p *policy.Policy) { p.Network.Mode = policy.NetworkProxy },
		"network.allow":     func(p *policy.Policy) { p.Network.Allow = []string{"example.com"} },
		"syscalls.profile":  func(p *policy.Policy) { p.Syscalls.Profile = policy.ProfileCompat },
		"storage.upper":     func(p *policy.Policy) { p.Storage.Upper = policy.UpperTmpfs },
		"limits.disk":       func(p *policy.Policy) { p.Limits.Disk = "1GiB" },
		"limits.pids":       func(p *policy.Policy) { p.Limits.PIDs = policy.Num(1.5) },
		"process.env_pass":  func(p *policy.Policy) { p.Process.EnvPass = []string{"TOKEN"} },
		"process.workdir":   func(p *policy.Policy) { p.Process.Workdir = "/srv" },
		"workspace.exclude": func(p *policy.Policy) { p.Workspace.Exclude = []string{"*.log"} },
	}
	for key, change := range tests {
		p := policy.Default()
		change(&p)
		if _, _, err := prototypePolicy(p); err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s: error %v, want a refusal that names the key", key, err)
		}
	}
	// A writable root and no filter are expressible, and are passed on.
	p := policy.Default()
	p.Filesystem.ReadOnlyRoot = &writable
	p.Syscalls.Profile = policy.ProfileOff
	got, _, err := prototypePolicy(p)
	if err != nil || got.Filesystem.ReadOnlyRoot || got.Syscalls.Filter != "off" {
		t.Errorf("%+v, %v", got, err)
	}
}

func TestFilesLayer(t *testing.T) {
	parent := t.TempDir()
	dir, err := filesLayer(parent, map[string][]byte{"/selftest/canary": []byte("token"), "/etc/x": nil})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "selftest", "canary"))
	if err != nil || string(data) != "token" {
		t.Fatalf("%q, %v", data, err)
	}
	for _, path := range []string{dir, filepath.Join(dir, "selftest"), filepath.Join(dir, "selftest", "canary")} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o004 == 0 {
			t.Errorf("%s has mode %v: a user of the sandbox cannot read it", path, info.Mode())
		}
	}
	for _, bad := range []string{"relative", "/a/../b", "/", "/a/"} {
		if d, err := filesLayer(parent, map[string][]byte{bad: nil}); err == nil {
			t.Errorf("%q was accepted (layer %s)", bad, d)
		}
	}
	// A refused layer leaves nothing behind.
	left, _ := filepath.Glob(filepath.Join(parent, "lab-files-*"))
	if len(left) != 1 || left[0] != dir {
		t.Errorf("directories under the parent: %v", left)
	}
}

func TestNewLabHostSaysWhatToDoWhenItCannotCreateItsHome(t *testing.T) {
	// A state directory below a file cannot be created, as one below a
	// directory of root cannot for a user who is not root.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SANDMETER_HOME", filepath.Join(file, "home"))
	_, err := newLabHost(t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "run it as root, or set SANDMETER_HOME") || !strings.Contains(err.Error(), filepath.Join(file, "home")) {
		t.Fatalf("error %v, want what failed and what to do about it", err)
	}
}
