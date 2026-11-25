package differ

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/receipt"
)

// The model below knows nothing of how Diff works. Diff looks names up from
// the top of the stack and keeps track of which layers still show through;
// the model does what one would do to flatten an image: it starts from the
// bottom layer and lays each layer over the result, and so arrives at the
// merged view as a plain table of paths. What the upper layer changes is
// then read off that table.

// mnode is one name of a layer of the model.
type mnode struct {
	kind   string // receipt.TypeFile, TypeDir, TypeSymlink, or "whiteout"
	mode   uint32
	data   string // the content of a file, the target of a link
	opaque bool   // a directory marked trusted.overlay.opaque=y
}

// mlayer is one layer: its names by path, and the mode of its root.
type mlayer struct {
	root  uint32
	nodes map[string]mnode
}

func (l mlayer) paths() []string {
	paths := make([]string, 0, len(l.nodes))
	for p := range l.nodes {
		paths = append(paths, p)
	}
	// A parent sorts before what it holds.
	sort.Strings(paths)
	return paths
}

func (l mlayer) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "  root %#o\n", l.root)
	for _, p := range l.paths() {
		n := l.nodes[p]
		fmt.Fprintf(&b, "  %-8s %-10s %#o %q opaque=%v\n", n.kind, p, n.mode, n.data, n.opaque)
	}
	return b.String()
}

// view is a merged tree: what is visible, by path.
type view map[string]mnode

func (v view) clone() view {
	c := make(view, len(v))
	for p, n := range v {
		c[p] = n
	}
	return c
}

// prune removes everything beneath p.
func (v view) prune(p string) {
	for q := range v {
		if strings.HasPrefix(q, p+"/") {
			delete(v, q)
		}
	}
}

// lay puts a layer over a view, as overlayfs shows the two together.
func (v view) lay(l mlayer) {
	for _, p := range l.paths() {
		n := l.nodes[p]
		old, was := v[p]
		switch {
		case n.kind == "whiteout":
			v.prune(p)
			delete(v, p)
		case n.kind == receipt.TypeDir && was && old.kind == receipt.TypeDir:
			// Merged: the directory beneath keeps what it holds, unless
			// this one is opaque. The attributes are those of the top one.
			if n.opaque {
				v.prune(p)
			}
			v[p] = mnode{kind: receipt.TypeDir, mode: n.mode}
		default:
			v.prune(p)
			v[p] = mnode{kind: n.kind, mode: n.mode, data: n.data}
		}
	}
}

// expected is what the model says of one name of the upper layer.
type expected struct {
	op, typ string
	mode    uint32
	data    string
}

// expect reads the changes of the upper layer off the merged view of the
// lower ones.
func expect(before view, lowerRoot uint32, hasLower bool, upper mlayer) map[string]expected {
	want := map[string]expected{}
	if hasLower && upper.root != lowerRoot {
		want["."] = expected{op: receipt.OpModify, typ: receipt.TypeDir, mode: upper.root}
	}
	v := before.clone()
	for _, p := range upper.paths() {
		n := upper.nodes[p]
		old, was := v[p]
		switch {
		case n.kind == "whiteout":
			typ := receipt.TypeOther
			if was {
				typ = old.kind
			}
			want[p] = expected{op: receipt.OpDelete, typ: typ}
		case n.kind == receipt.TypeDir && was && old.kind == receipt.TypeDir:
			switch {
			case n.opaque:
				want[p] = expected{op: receipt.OpOpaque, typ: receipt.TypeDir, mode: n.mode}
			case n.mode != old.mode:
				want[p] = expected{op: receipt.OpModify, typ: receipt.TypeDir, mode: n.mode}
			}
		case was:
			want[p] = expected{op: receipt.OpModify, typ: n.kind, mode: n.mode, data: n.data}
		default:
			want[p] = expected{op: receipt.OpAdd, typ: n.kind, mode: n.mode, data: n.data}
		}
		// The view moves on as the layer is laid over it, so that a name
		// beneath an opaque or a new directory is judged against what is
		// left there.
		v.lay(mlayer{nodes: map[string]mnode{p: n}})
	}
	return want
}

// replay applies the entries of a diff to a view, knowing only what an
// entry means: a reader of a record who holds the tree before can do the
// same.
func replay(t *testing.T, before view, entries []receipt.DiffEntryV2) view {
	t.Helper()
	v := before.clone()
	for _, e := range entries {
		p := e.Path
		if p == "." {
			continue
		}
		old, was := v[p]
		switch e.Op {
		case receipt.OpDelete:
			v.prune(p)
			delete(v, p)
		case receipt.OpOpaque:
			if !was || old.kind != receipt.TypeDir {
				t.Errorf("%s: an opaque entry where the view before holds no directory", p)
			}
			v.prune(p)
			v[p] = mnode{kind: receipt.TypeDir, mode: e.Mode}
		case receipt.OpAdd, receipt.OpModify:
			if (e.Op == receipt.OpAdd) == was {
				t.Errorf("%s: %q although the view before %s the name", p, e.Op, map[bool]string{true: "holds", false: "does not hold"}[was])
			}
			if e.Type != receipt.TypeDir || !was || old.kind != receipt.TypeDir {
				v.prune(p)
			}
			n := mnode{kind: e.Type, mode: e.Mode}
			switch e.Type {
			case receipt.TypeFile:
				n.data = e.SHA256
			case receipt.TypeSymlink:
				n.data = e.Target
			}
			v[p] = n
		}
	}
	return v
}

// hashed returns the view with the content of files replaced by its hash,
// which is what an entry carries.
func (v view) hashed() view {
	c := v.clone()
	for p, n := range c {
		if n.kind == receipt.TypeFile {
			n.data = sum(n.data)
			c[p] = n
		}
		// Every link has mode 0777, whatever the model drew.
		if n.kind == receipt.TypeSymlink {
			n.mode = 0o777
			c[p] = n
		}
	}
	return c
}

// randomLayer draws a small tree over a small set of names, so that the
// layers of one stack meet at the same paths often.
func randomLayer(rng *rand.Rand) mlayer {
	dirModes := []uint32{0o755, 0o755, 0o700, 0o750}
	fileModes := []uint32{0o644, 0o644, 0o600, 0o755}
	l := mlayer{root: dirModes[rng.IntN(len(dirModes))], nodes: map[string]mnode{}}
	var fill func(dir string, depth int)
	fill = func(dir string, depth int) {
		for _, name := range []string{"a", "b", "c"} {
			if rng.IntN(100) >= 55 {
				continue
			}
			p := name
			if dir != "" {
				p = dir + "/" + name
			}
			switch r := rng.IntN(10); {
			case r < 4 && depth < 3:
				l.nodes[p] = mnode{kind: receipt.TypeDir, mode: dirModes[rng.IntN(len(dirModes))], opaque: rng.IntN(4) == 0}
				fill(p, depth+1)
			case r < 7:
				l.nodes[p] = mnode{kind: receipt.TypeFile, mode: fileModes[rng.IntN(len(fileModes))], data: []string{"", "one", "two"}[rng.IntN(3)]}
			case r < 8:
				l.nodes[p] = mnode{kind: receipt.TypeSymlink, mode: 0o777, data: []string{"a", "../b", "/nonexistent"}[rng.IntN(3)]}
			default:
				l.nodes[p] = mnode{kind: "whiteout"}
			}
		}
	}
	fill("", 1)
	return l
}

// write builds a layer of the model on disk.
func (l mlayer) write(t *testing.T, x *fakeXattrs, root string) {
	t.Helper()
	check(t, os.Mkdir(root, 0o755))
	check(t, os.Chmod(root, os.FileMode(l.root)))
	for _, p := range l.paths() {
		n := l.nodes[p]
		full := filepath.Join(root, p)
		switch n.kind {
		case receipt.TypeDir:
			check(t, os.Mkdir(full, 0o755))
			check(t, os.Chmod(full, os.FileMode(n.mode)))
			if n.opaque {
				x.markOpaque(t, full)
			}
		case receipt.TypeFile:
			check(t, os.WriteFile(full, []byte(n.data), 0o644))
			check(t, os.Chmod(full, os.FileMode(n.mode)))
		case receipt.TypeSymlink:
			check(t, os.Symlink(n.data, full))
		case "whiteout":
			check(t, unix.Mknod(full, unix.S_IFCHR, 0))
		}
	}
}

// TestDiffAgainstAModelOfTheMergedView builds two thousand random stacks and
// holds the diff of each to the model, twice over: every name must carry the
// label the model reads off the merged view, and the entries, applied to
// the view of the lower layers by someone who knows only what an entry
// means, must give the view of the whole stack.
func TestDiffAgainstAModelOfTheMergedView(t *testing.T) {
	const stacks = 2000
	rng := rand.New(rand.NewPCG(20261125, 1))
	base := t.TempDir()
	seen := map[string]int{}

	for i := range stacks {
		lowers := make([]mlayer, rng.IntN(4)) // topmost first
		for j := range lowers {
			lowers[j] = randomLayer(rng)
		}
		upper := randomLayer(rng)

		x := newFakeXattrs()
		dir := filepath.Join(base, fmt.Sprintf("s%d", i))
		check(t, os.Mkdir(dir, 0o755))
		in := Input{Upper: filepath.Join(dir, "upper"), Xattrs: x}
		upper.write(t, x, in.Upper)
		for j, l := range lowers {
			path := filepath.Join(dir, fmt.Sprintf("lower%d", j))
			l.write(t, x, path)
			in.Lowers = append(in.Lowers, path)
		}

		before := view{}
		for j := len(lowers) - 1; j >= 0; j-- {
			before.lay(lowers[j])
		}
		after := before.clone()
		after.lay(upper)
		var lowerRoot uint32
		if len(lowers) > 0 {
			lowerRoot = lowers[0].root
		}
		want := expect(before, lowerRoot, len(lowers) > 0, upper)

		res := walk(t, in, DefaultBudget())
		describe := func() string {
			var b strings.Builder
			fmt.Fprintf(&b, "stack %d\nupper:\n%s", i, upper)
			for j, l := range lowers {
				fmt.Fprintf(&b, "lower %d (0 is the topmost):\n%s", j, l)
			}
			return b.String()
		}

		got := map[string]expected{}
		for _, e := range res.Diff.Entries {
			g := expected{op: e.Op, typ: e.Type, mode: e.Mode}
			switch e.Type {
			case receipt.TypeFile:
				g.data = e.SHA256
			case receipt.TypeSymlink:
				g.data = e.Target
			}
			if e.Op == receipt.OpDelete {
				g.mode = 0
			}
			got[e.Path] = g
			seen[e.Op+" "+e.Type]++
		}
		for p, w := range want {
			// An entry carries the hash of a file, not its content, and a
			// link has mode 0777 whatever the model drew.
			if w.typ == receipt.TypeFile && w.op != receipt.OpDelete {
				w.data = sum(w.data)
			}
			if w.typ == receipt.TypeSymlink && w.op != receipt.OpDelete {
				w.mode = 0o777
			}
			if g, ok := got[p]; !ok {
				t.Errorf("%s: no entry, the model says %+v", p, w)
			} else if g != w {
				t.Errorf("%s: %+v, the model says %+v", p, g, w)
			}
		}
		for p, g := range got {
			if _, ok := want[p]; !ok {
				t.Errorf("%s: %+v, the model says nothing changed", p, g)
			}
		}

		replayed, afterHashed := replay(t, before.hashed(), res.Diff.Entries), after.hashed()
		for p, w := range afterHashed {
			if g, ok := replayed[p]; !ok {
				t.Errorf("%s: missing from the view the entries give; the stack shows %+v", p, w)
			} else if g != w {
				t.Errorf("%s: the entries give %+v, the stack shows %+v", p, g, w)
			}
		}
		for p, g := range replayed {
			if _, ok := afterHashed[p]; !ok {
				t.Errorf("%s: the entries give %+v, the stack does not show the name", p, g)
			}
		}

		if t.Failed() {
			t.Fatalf("the diff and the model disagree on:\n%s", describe())
		}
		check(t, os.RemoveAll(dir))
	}

	// A model test that never met a case proves nothing about it.
	for _, label := range []string{
		"add file", "add dir", "add symlink", "modify file", "modify dir", "modify symlink",
		"delete file", "delete dir", "delete symlink", "delete other", "opaque dir",
	} {
		if seen[label] < 20 {
			t.Errorf("the %d stacks produced only %d entries %q: the generator no longer covers the case", stacks, seen[label], label)
		}
	}
	t.Logf("entries by label over %d stacks: %v", stacks, seen)
}
