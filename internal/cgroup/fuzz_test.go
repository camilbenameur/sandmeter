package cgroup

import (
	"strings"
	"testing"
)

// FuzzParseFlat: a file of the kernel's that is not what it should be is an
// error or a map of what was read, never a panic, and every key of the map
// is a field of the text.
func FuzzParseFlat(f *testing.F) {
	for _, seed := range []string{
		"populated 1\nfrozen 0\n",
		"low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n",
		"usage_usec 123\nuser_usec 100\n\n",
		"max 9223372036854775807\n",
		"max 9223372036854775808\n",
		"key\n",
		"a b c\n",
		"a -1\n",
		"",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		m, err := parseFlat(text)
		if err != nil {
			return
		}
		for key := range m {
			if !strings.Contains(text, key) {
				t.Fatalf("the key %q is not in %q", key, text)
			}
		}
	})
}

// FuzzCurrentFrom: whatever /proc/<pid>/cgroup holds, the answer is a path
// below the cgroup root or an error.
func FuzzCurrentFrom(f *testing.F) {
	for _, seed := range []string{
		"0::/user.slice/user-1000.slice/session-3.scope\n",
		"0::/\n",
		"12:cpu:/x\n0::/system.slice/sandmeter.service\n",
		"0::/a (deleted)\n",
		"0::../..\n",
		"0::/a/../b\n",
		"",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		dir, err := currentFrom(text)
		if err == nil && !strings.HasPrefix(dir, Root) {
			t.Fatalf("currentFrom(%q) = %q, outside %s", text, dir, Root)
		}
	})
}
