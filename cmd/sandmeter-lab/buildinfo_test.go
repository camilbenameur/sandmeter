package main

import (
	"runtime/debug"
	"testing"
)

func TestBuildFrom(t *testing.T) {
	settings := func(rev, modified string) []debug.BuildSetting {
		return []debug.BuildSetting{{Key: "vcs", Value: "git"}, {Key: "vcs.revision", Value: rev}, {Key: "vcs.modified", Value: modified}}
	}
	tests := []struct {
		name       string
		stamped    string
		info       *debug.BuildInfo
		ok         bool
		ver, commt string
	}{
		{"no build information", "dev", nil, false, "dev", "unknown"},
		{"stamped version, clean tree", "v0.1.0", &debug.BuildInfo{Settings: settings("abc123", "false")}, true, "v0.1.0", "abc123"},
		{"dirty tree", "v0.1.0", &debug.BuildInfo{Settings: settings("abc123", "true")}, true, "v0.1.0", "abc123+dirty"},
		{"module version stands in for an unstamped one", "dev", &debug.BuildInfo{Main: debug.Module{Version: "v0.2.0"}, Settings: settings("def", "false")}, true, "v0.2.0", "def"},
		{"a development build keeps its name", "dev", &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}, true, "dev", "unknown"},
		{"dirty without a revision says nothing", "dev", &debug.BuildInfo{Settings: settings("", "true")}, true, "dev", "unknown"},
	}
	for _, tt := range tests {
		ver, commit := buildFrom(tt.stamped, tt.info, tt.ok)
		if ver != tt.ver || commit != tt.commt {
			t.Errorf("%s: %q %q, want %q %q", tt.name, ver, commit, tt.ver, tt.commt)
		}
	}
	if kernelRelease() == "" {
		t.Error("no kernel release")
	}
}
