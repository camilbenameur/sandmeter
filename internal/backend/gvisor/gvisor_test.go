//go:build linux

package gvisor

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
	"github.com/camilbenameur/sandmeter/internal/seccomp"
)

type ociRule struct {
	Names  []string `json:"names"`
	Action string   `json:"action"`
}

type ociSpec struct {
	Process struct {
		NoNewPrivileges bool                `json:"noNewPrivileges"`
		Capabilities    map[string][]string `json:"capabilities"`
	} `json:"process"`
	Linux struct {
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
