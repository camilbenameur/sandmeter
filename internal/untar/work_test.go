package untar

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// deepChain is a directory name of n components, each the string c.
func deepChain(c string, n int) string {
	return strings.TrimSuffix(strings.Repeat(c+"/", n), "/")
}

// An archive that alternates between two deep directories gives the
// extractor nothing in common between one entry and the next. What it has
// verified about a directory must not be forgotten for that: the cost of an
// entry is the cost of the entry, not of walking its path again.
func TestAlternatingBetweenTwoDeepDirectoriesIsCheap(t *testing.T) {
	a, b := deepChain("a", 250), deepChain("b", 250)
	var ents []ent
	for i := range 200 {
		name := "f" + strings.Repeat("0", i)
		ents = append(ents, fileE(a+"/"+name, "x", 0o644), fileE(b+"/"+name, "y", 0o644))
	}
	dst, _ := sandboxDirs(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	stats, err := Extract(ctx, buildTar(t, ents...), dst, Options{Whiteouts: WhiteoutRecord})
	took := time.Since(start)
	if err != nil {
		t.Fatalf("Extract after %v: %v", took, err)
	}
	// Walking each path from the destination for every entry takes minutes
	// for this archive; the bound is generous for a slow, loaded machine.
	if took > 3*time.Second {
		t.Errorf("400 entries in two deep directories took %v", took)
	}
	if stats.Files != 400 || stats.ImplicitDirs != 500 {
		t.Errorf("stats = %+v", stats)
	}
	if _, err := os.Stat(filepath.Join(dst, a, "f")); err != nil {
		t.Error(err)
	}
}

// What an archive costs in walking paths is bounded, so that one that
// defeats every cache still cannot keep the extractor busy for as long as it
// likes. Replacing a link forgets what was verified about the tree, so an
// archive that does so between two entries in a deep directory pays for the
// walk each time.
func TestTheWorkOfWalkingPathsIsBounded(t *testing.T) {
	deep := deepChain("d", 200)
	ents := []ent{dirE(deep, 0o755)}
	for i := range 100 {
		ents = append(ents,
			linkE("swap", "x"), linkE("swap", "y"),
			fileE(deep+"/f"+strings.Repeat("0", i), "x", 0o644))
	}
	dst, _ := sandboxDirs(t)
	_, err := Extract(context.Background(), buildTar(t, ents...), dst, Options{Whiteouts: WhiteoutRecord, MaxWork: 5_000})
	if !errors.Is(err, ErrLimit) || !strings.Contains(err.Error(), "walking") {
		t.Fatalf("err = %v, want ErrLimit about the work of walking paths", err)
	}

	// The same archive is fine with the default budget, and the budget is not
	// something an ordinary tree comes near.
	dst2, _ := sandboxDirs(t)
	if _, err := Extract(context.Background(), buildTar(t, ents...), dst2, Options{Whiteouts: WhiteoutRecord}); err != nil {
		t.Fatalf("with the default budget: %v", err)
	}
	var tree []ent
	for i := range 50 {
		for j := range 20 {
			tree = append(tree, fileE(deepChain("p", 8)+"/"+strings.Repeat("q", i+1)+"/"+strings.Repeat("r", j+1), "x", 0o644))
		}
	}
	dst3, _ := sandboxDirs(t)
	if _, err := Extract(context.Background(), buildTar(t, tree...), dst3, Options{Whiteouts: WhiteoutRecord, MaxWork: 5_000}); err != nil {
		t.Fatalf("an ordinary tree against a small budget: %v", err)
	}
}
