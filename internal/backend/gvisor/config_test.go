//go:build linux

package gvisor

import (
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/cgroup"
)

func TestConfigDefaults(t *testing.T) {
	s, err := Config{}.settle()
	if err != nil {
		t.Fatal(err)
	}
	if s.MinRelease != DefaultMinRelease || s.minRelease != (release{20261012, 0}) || s.Platform != DefaultPlatform || s.CgroupParent != cgroup.DirectParent {
		t.Errorf("defaults %+v", s)
	}
	if s.Runsc != "/usr/local/bin/runsc" && s.Runsc != "/usr/bin/runsc" {
		t.Errorf("runsc %q: want one of the two usual places, never a name for PATH", s.Runsc)
	}
	if s.IDBase != 0 {
		t.Errorf("id base %d: it has no default", s.IDBase)
	}
	if _, err := parseRelease(DefaultMinRelease, false); err != nil {
		t.Errorf("the default minimum does not parse: %v", err)
	}
}

func TestConfigRefusesWhatCannotBeUsed(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg  Config
		want string
	}{
		"a runsc found by name":      {Config{Runsc: "runsc"}, "absolute"},
		"an unclean runsc path":      {Config{Runsc: "/usr/bin/../bin/runsc"}, "absolute"},
		"a minimum that is no date":  {Config{MinRelease: "latest"}, "not a release"},
		"a minimum with a build":     {Config{MinRelease: "release-20261012.0-3-gabc"}, "not a release"},
		"an unknown platform":        {Config{Platform: "ptrace2"}, "platform"},
		"a relative state directory": {Config{StateDir: "state"}, "state directory"},
		"a negative floor":           {Config{MinFreeBytes: -1}, "negative"},
	} {
		_, err := tc.cfg.settle()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error that says %q", name, err, tc.want)
		}
		if _, err := NewBackend(tc.cfg); err == nil {
			t.Errorf("%s: NewBackend accepted it", name)
		}
	}
}

func TestConfigAcceptsTheShortFormOfARelease(t *testing.T) {
	s, err := Config{MinRelease: "20270101.2", Platform: "kvm", Runsc: "/opt/runsc"}.settle()
	if err != nil || s.minRelease != (release{20270101, 2}) || s.Platform != "kvm" || s.Runsc != "/opt/runsc" {
		t.Errorf("%+v, %v", s, err)
	}
}

func TestNewBackendNeverFailsForARunscThatCannotBeUsed(t *testing.T) {
	b, err := NewBackend(Config{Runsc: "/nonexistent/runsc"})
	if err != nil {
		t.Fatal(err)
	}
	rt, ok := RuntimeOf(b)
	if !ok || rt.Usable() || rt.Fix == "" || b.Info().Version != "" {
		t.Errorf("runtime %+v, info %+v", rt, b.Info())
	}
}
