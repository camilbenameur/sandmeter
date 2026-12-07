//go:build linux

package layers

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// newTreeWith is newTree with a say over the configuration.
func newTreeWith(t *testing.T, edit func(*Config)) (*Tree, *fakeHost) {
	t.Helper()
	h := newFakeHost(t)
	layers := imageLayers(t, 2)
	cfg := Config{Image: layers, IDBase: idBase, Hostname: "box"}
	edit(&cfg)
	tree, err := create(h, filepath.Join(t.TempDir(), "session"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tree.Close(t.Context()) })
	return tree, h
}

// TestOwnMountNamespaceStatement: a caller that cannot look at process 1
// (the packaged unit has no CAP_SYS_PTRACE) says that it made its mount
// namespace and its mounts are slaves. The tree then reads its own mount
// table only and refuses what that table shows as shared. Without the
// statement, the comparison with process 1 is required, and a process that
// cannot make it does not mount.
func TestOwnMountNamespaceStatement(t *testing.T) {
	// parentShared makes the mount that holds the tree's directory shared
	// while the root mount is not.
	parentShared := func(h *fakeHost, tree *Tree) {
		h.extraLines = append(h.extraLines, "200 22 8:9 / "+filepath.Dir(tree.dir)+" rw,relatime shared:9 - ext4 /dev/sdb rw")
	}
	// elsewhereShared is a shared mount that does not hold the tree.
	elsewhereShared := func(h *fakeHost, tree *Tree) {
		h.extraLines = append(h.extraLines, "201 22 8:9 / /srv/elsewhere rw,relatime shared:9 - ext4 /dev/sdb rw")
	}
	for _, tc := range []struct {
		name      string
		statement bool
		arrange   func(*fakeHost, *Tree)
		wantErr   error // nil: the mount goes through
		wantText  string
	}{
		{name: "statement - slave mounts and process 1 unreadable", statement: true},
		{name: "statement - a shared mount elsewhere", statement: true, arrange: elsewhereShared},
		{name: "statement - the root mount is shared", statement: true, arrange: func(h *fakeHost, _ *Tree) { h.sharedRoot = true },
			wantErr: ErrSharedMounts, wantText: "peer group 1"},
		{name: "statement - the mount that holds the tree is shared", statement: true, arrange: parentShared,
			wantErr: ErrSharedMounts, wantText: "peer group 9"},
		{name: "statement - the own table cannot be read", statement: true, arrange: func(h *fakeHost, _ *Tree) { h.fail("mountinfo", 1) },
			wantErr: ErrSharedMounts, wantText: "read the mount table"},
		{name: "no statement - process 1 unreadable", wantErr: ErrHostMountNamespace, wantText: "EnterPrivateMountNS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree, h := newTreeWith(t, func(c *Config) { c.OwnMountNamespace = tc.statement })
			h.noProc1 = true
			if tc.arrange != nil {
				tc.arrange(h, tree)
			}
			h.proc1Reads = 0
			m, err := tree.Mount(t.Context())
			if tc.statement && h.proc1Reads != 0 {
				t.Errorf("the tree looked at process 1 %d times although the caller made the statement", h.proc1Reads)
			}
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("Mount: %v", err)
				}
				if h.calls["mount"] != 1 {
					t.Errorf("%d mounts, want 1", h.calls["mount"])
				}
				if err := m.Unmount(t.Context()); err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Mount returned %v, want %v", err, tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("the error %q does not say %q", err, tc.wantText)
			}
			if h.calls["mount"] != 0 || len(h.mounts) != 0 {
				t.Error("mount was called")
			}
		})
	}
}

// TestOwnMountNamespaceStatementForAMemoryBackedLayer: the tmpfs of the
// writable layer is a mount too, and is judged the same way.
func TestOwnMountNamespaceStatementForAMemoryBackedLayer(t *testing.T) {
	for _, tc := range []struct {
		name    string
		share   bool
		wantErr error
	}{
		{"slave mounts", false, nil},
		{"shared mounts", true, ErrSharedMounts},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newFakeHost(t)
			h.noProc1 = true
			h.sharedRoot = tc.share
			tree, err := create(h, filepath.Join(t.TempDir(), "session"), Config{
				Image: imageLayers(t, 1), IDBase: idBase, OwnMountNamespace: true,
				Upper: Tmpfs{Bytes: sandbox.AtMost(1 << 20), Inodes: sandbox.AtMost(1024)},
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Create returned %v, want %v", err, tc.wantErr)
			}
			if err != nil {
				if h.calls["mount"] != 0 {
					t.Error("the refused Create mounted")
				}
				return
			}
			if !slices.Contains(mountedTypes(h), "tmpfs") {
				t.Errorf("no tmpfs was mounted: %v", mountedTypes(h))
			}
			tree.Close(t.Context())
		})
	}
}

func mountedTypes(h *fakeHost) []string {
	var out []string
	for _, m := range h.mounts {
		out = append(out, m.fstype)
	}
	return out
}
