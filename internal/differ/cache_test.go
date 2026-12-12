package differ

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestHashCacheKeepsOnlySettledFiles(t *testing.T) {
	changed := time.Unix(1_700_000_000, 500)
	key := cacheKey{dev: 1, ino: 2, size: 3, ctimeSec: changed.Unix(), ctimeNsec: int64(changed.Nanosecond())}
	sum := sha256.Sum256([]byte("abc"))

	for _, tc := range []struct {
		name  string
		began time.Duration // when the hashing began, after the change
		kept  bool
	}{
		{"hashed in the same instant", 0, false},
		{"hashed a second after the change", time.Second, false},
		{"hashed just under two seconds after", 2*time.Second - time.Nanosecond, false},
		{"hashed two seconds after", 2 * time.Second, true},
		{"hashed an hour after", time.Hour, true},
		{"changed after the hashing began, by a clock that went back", -time.Minute, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := NewHashCache(nil)
			c.store(key, cached{sum: sum}, changed.Add(tc.began))
			got, ok := c.lookup(key)
			if ok != tc.kept {
				t.Fatalf("remembered = %v, want %v", ok, tc.kept)
			}
			if ok && got.sum != sum {
				t.Errorf("hash = %x, want %x", got.sum, sum)
			}
		})
	}
}

func TestHashCacheKeyNamesEveryFieldThatCanChange(t *testing.T) {
	c := NewHashCache(nil)
	base := cacheKey{dev: 1, ino: 2, size: 3, mtimeSec: 4, mtimeNsec: 5, ctimeSec: 6, ctimeNsec: 7}
	c.store(base, cached{sum: sha256.Sum256(nil)}, time.Unix(100, 0))
	if _, ok := c.lookup(base); !ok {
		t.Fatal("the stored key is not found")
	}
	for name, other := range map[string]cacheKey{
		"device":         {dev: 9, ino: 2, size: 3, mtimeSec: 4, mtimeNsec: 5, ctimeSec: 6, ctimeNsec: 7},
		"inode":          {dev: 1, ino: 9, size: 3, mtimeSec: 4, mtimeNsec: 5, ctimeSec: 6, ctimeNsec: 7},
		"size":           {dev: 1, ino: 2, size: 9, mtimeSec: 4, mtimeNsec: 5, ctimeSec: 6, ctimeNsec: 7},
		"mtime seconds":  {dev: 1, ino: 2, size: 3, mtimeSec: 9, mtimeNsec: 5, ctimeSec: 6, ctimeNsec: 7},
		"mtime fraction": {dev: 1, ino: 2, size: 3, mtimeSec: 4, mtimeNsec: 9, ctimeSec: 6, ctimeNsec: 7},
		"ctime seconds":  {dev: 1, ino: 2, size: 3, mtimeSec: 4, mtimeNsec: 5, ctimeSec: 9, ctimeNsec: 7},
		"ctime fraction": {dev: 1, ino: 2, size: 3, mtimeSec: 4, mtimeNsec: 5, ctimeSec: 6, ctimeNsec: 9},
	} {
		if _, ok := c.lookup(other); ok {
			t.Errorf("a file with another %s got the remembered hash", name)
		}
	}
}

func TestHashCacheIsBounded(t *testing.T) {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	c := NewHashCache(nil)
	began := time.Unix(1000, 0)
	for i := range MaxCacheKeys + 1000 {
		// Every file with the most attribute names a key may carry, and no
		// two alike, so that nothing is shared.
		names := fmt.Sprintf("user.%0*d\x00", maxCachedAttrs-6, i)
		c.store(cacheKey{ino: uint64(i)}, cached{attrs: names}, began)
		if n := c.Len(); n > MaxCacheKeys {
			t.Fatalf("after %d files the cache holds %d keys, over its bound of %d", i+1, n, MaxCacheKeys)
		}
	}

	runtime.GC()
	runtime.ReadMemStats(&after)
	held := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("a full cache of %d files holds %.1f MiB", c.Len(), float64(held)/(1<<20))
	if held > 64<<20 {
		t.Errorf("a full cache holds %d bytes, over 64 MiB", held)
	}
	// One byte more of names and a file is not remembered at all.
	c.store(cacheKey{dev: 1}, cached{attrs: strings.Repeat("n", maxCachedAttrs+1)}, began)
	if _, ok := c.lookup(cacheKey{dev: 1}); ok {
		t.Errorf("a file with %d bytes of attribute names was remembered", maxCachedAttrs+1)
	}
	// The key stored last is always there: room is made before it goes in.
	if _, ok := c.lookup(cacheKey{ino: MaxCacheKeys + 999}); !ok {
		t.Error("the key stored last was dropped")
	}
	c.Reset()
	if n := c.Len(); n != 0 {
		t.Errorf("after Reset the cache holds %d keys", n)
	}
}

func TestNilHashCacheRemembersNothing(t *testing.T) {
	var c *HashCache
	c.store(cacheKey{}, cached{}, time.Unix(1000, 0))
	if _, ok := c.lookup(cacheKey{}); ok {
		t.Error("a nil cache returned a hash")
	}
	if c.Len() != 0 {
		t.Error("a nil cache has a length")
	}
	c.Reset()
}

// later returns a clock that reads the given time after the moment it is
// made: far enough for every file of a test to have settled.
func later(d time.Duration) func() time.Time {
	t := time.Now().Add(d)
	return func() time.Time { return t }
}

func encode(t *testing.T, res Result) string {
	t.Helper()
	b, err := json.Marshal(res.Diff)
	check(t, err)
	return string(b)
}

// TestSecondWalkHashesNothing: a command that changed nothing must not pay
// for hashing the whole layer again, and must get the same diff.
func TestSecondWalkHashesNothing(t *testing.T) {
	upper := t.TempDir()
	const files = 30
	for i := range files {
		mkfile(t, upper, fmt.Sprintf("dir%d/file%02d", i%3, i), fmt.Sprintf("content %d", i))
	}
	in := Input{Upper: upper, Cache: NewHashCache(later(time.Hour))}

	first := walk(t, in, DefaultBudget())
	if s := first.Stats; s.FilesHashed != files || s.CacheHits != 0 {
		t.Fatalf("first walk: %+v, want %d files hashed", s, files)
	}
	if n := in.Cache.Len(); n != files {
		t.Fatalf("the cache holds %d files after the first walk, want %d", n, files)
	}
	second := walk(t, in, DefaultBudget())
	if s := second.Stats; s.FilesHashed != 0 || s.BytesHashed != 0 || s.CacheHits != files {
		t.Errorf("second walk: %+v, want nothing read and %d hashes from the cache", s, files)
	}
	if encode(t, first) != encode(t, second) {
		t.Error("the second walk returned another diff than the first")
	}
	// And the same as a walk that has no cache at all.
	if plain := walk(t, Input{Upper: upper}, DefaultBudget()); encode(t, plain) != encode(t, second) {
		t.Error("a walk with a cache and one without return different diffs")
	}

	in.Cache.Reset()
	if s := walk(t, in, DefaultBudget()).Stats; s.FilesHashed != files {
		t.Errorf("after Reset: %+v, want %d files hashed again", s, files)
	}
}

// TestChangedFileWithRestoredTimesIsHashedAgain: a program in the sandbox
// can rewrite a file with content of the same length and put the
// modification time back. It cannot put the change time back, and that is
// what keeps the old hash from being served.
func TestChangedFileWithRestoredTimesIsHashedAgain(t *testing.T) {
	upper := t.TempDir()
	path := mkfile(t, upper, "file", "one")
	mkfile(t, upper, "other", "same")
	in := Input{Upper: upper, Cache: NewHashCache(later(time.Hour))}

	var before unix.Stat_t
	check(t, unix.Stat(path, &before))
	if got := byPathV2(walk(t, in, DefaultBudget()))["file"].SHA256; got != sum("one") {
		t.Fatalf("first hash = %s", got)
	}

	// Rewrite in place, same length, and restore both times, until the
	// kernel's clock has moved on from the tick the file was created in.
	var after unix.Stat_t
	for range 200 {
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		check(t, err)
		_, err = f.WriteString("two")
		check(t, err)
		check(t, f.Close())
		check(t, unix.UtimesNanoAt(unix.AT_FDCWD, path, []unix.Timespec{before.Atim, before.Mtim}, 0))
		check(t, unix.Stat(path, &after))
		if after.Ctim != before.Ctim {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if after.Ino != before.Ino || after.Size != before.Size || after.Mtim != before.Mtim {
		t.Fatalf("the test did not restore the file: inode %d/%d, size %d/%d, mtime %v/%v", before.Ino, after.Ino, before.Size, after.Size, before.Mtim, after.Mtim)
	}
	if after.Ctim == before.Ctim {
		t.Fatal("the change time did not move in a second of rewriting: the kernel's clock is stuck")
	}

	res := walk(t, in, DefaultBudget())
	if got := byPathV2(res)["file"].SHA256; got != sum("two") {
		t.Errorf("hash after the rewrite = %s, want that of the new content %s", got, sum("two"))
	}
	if s := res.Stats; s.FilesHashed != 1 || s.CacheHits != 1 {
		t.Errorf("stats %+v, want the rewritten file hashed and the other from the cache", s)
	}
}

// TestCacheHitReadsNothingFromTheFile: what the cache remembers of a file is
// everything a walk reads from it, its attribute names included, so that a
// file that did not change is not even opened. A file whose names would
// take too much room is not remembered at all.
func TestCacheHitReadsNothingFromTheFile(t *testing.T) {
	x := newFakeXattrs()
	lists := 0
	x.onList = func() { lists++ }
	upper := t.TempDir()
	x.names[inodeOf(t, mkfile(t, upper, "labelled", "one"))] = []string{"user.note", "security.capability", "user.\xff"}
	mkfile(t, upper, "plain", "two")
	x.names[inodeOf(t, mkfile(t, upper, "crowded", "three"))] = []string{"user." + strings.Repeat("a", 30), "user." + strings.Repeat("b", 30)}
	in := Input{Upper: upper, Xattrs: x, Cache: NewHashCache(later(time.Hour))}

	first := walk(t, in, DefaultBudget())
	if lists != 3 || first.Stats.FilesHashed != 3 {
		t.Fatalf("first walk: %d attribute lists read, %+v; want 3 files opened", lists, first.Stats)
	}
	wantNames := []string{`"user.\xff"`, "security.capability", "user.note"}
	if e := byPathV2(first)["labelled"]; !reflect.DeepEqual(e.Xattrs, wantNames) || !e.XattrsEscaped {
		t.Fatalf("labelled: attributes %q, escaped %v", e.Xattrs, e.XattrsEscaped)
	}

	lists = 0
	second := walk(t, in, DefaultBudget())
	if encode(t, first) != encode(t, second) {
		t.Errorf("the second walk returned another diff than the first:\n %s\n %s", encode(t, first), encode(t, second))
	}
	// Only the file with too many names to remember was opened again.
	if s := second.Stats; lists != 1 || s.FilesHashed != 1 || s.CacheHits != 2 || s.PeakDescriptors != 2 {
		t.Errorf("second walk: %d attribute lists read, %+v; want one file opened and two served from the cache", lists, s)
	}
	if n := in.Cache.Len(); n != 2 {
		t.Errorf("the cache holds %d files, want 2", n)
	}
}

// A file whose attribute names could not be read is not remembered: the
// next walk has to try again, not repeat that it does not know.
func TestFileWithUnknownAttributesIsNotRemembered(t *testing.T) {
	upper := layer(t, nil, "f file=x")
	in := Input{Upper: upper, Xattrs: failingXattrs{unix.EIO}, Cache: NewHashCache(later(time.Hour))}
	for i := range 2 {
		res := walk(t, in, DefaultBudget())
		if e := byPathV2(res)["file"]; !e.XattrsTruncated || e.SHA256 != sum("x") {
			t.Errorf("walk %d: %+v", i+1, e)
		}
		if res.Stats.FilesHashed != 1 || in.Cache.Len() != 0 {
			t.Errorf("walk %d: %+v, %d files remembered; want the file read each time", i+1, res.Stats, in.Cache.Len())
		}
	}
}

// TestChangedAttributeIsReadAgain: setting an attribute moves the change
// time, like a write, so the names remembered with the hash go stale with
// it.
func TestChangedAttributeIsReadAgain(t *testing.T) {
	upper := t.TempDir()
	path := mkfile(t, upper, "file", "content")
	in := Input{Upper: upper, Cache: NewHashCache(later(time.Hour))}
	var before, after unix.Stat_t
	check(t, unix.Stat(path, &before))
	if e := byPathV2(walk(t, in, DefaultBudget()))["file"]; len(e.Xattrs) != 0 {
		t.Fatalf("a new file has attributes %q", e.Xattrs)
	}
	for i := range 200 {
		userXattr(t, path, "user.added", fmt.Sprint(i))
		check(t, unix.Stat(path, &after))
		if after.Ctim != before.Ctim {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if after.Ctim == before.Ctim {
		t.Fatal("the change time did not move in a second of setting attributes: the kernel's clock is stuck")
	}
	res := walk(t, in, DefaultBudget())
	if e := byPathV2(res)["file"]; !reflect.DeepEqual(e.Xattrs, []string{"user.added"}) || e.SHA256 != sum("content") {
		t.Errorf("after an attribute was set: attributes %q, hash %s", e.Xattrs, e.SHA256)
	}
	if res.Stats.CacheHits != 0 {
		t.Errorf("the entry of a file whose attributes changed came from the cache: %+v", res.Stats)
	}
}

// TestRecentlyChangedFileIsNotCached holds the two-second rule to the
// clock: a hash is kept only for a file that had been still for two seconds
// when its hashing began.
func TestRecentlyChangedFileIsNotCached(t *testing.T) {
	upper := t.TempDir()
	path := mkfile(t, upper, "file", "content")
	var st unix.Stat_t
	check(t, unix.Stat(path, &st))
	changed := time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec))

	for _, tc := range []struct {
		after  time.Duration
		cached bool
	}{
		{0, false},
		{time.Second, false},
		{2*time.Second - time.Nanosecond, false},
		{2 * time.Second, true},
		{time.Minute, true},
		{-time.Minute, false},
	} {
		now := changed.Add(tc.after)
		in := Input{Upper: upper, Cache: NewHashCache(func() time.Time { return now })}
		walk(t, in, DefaultBudget())
		second := walk(t, in, DefaultBudget())
		if got := second.Stats.CacheHits == 1; got != tc.cached {
			t.Errorf("hashed %v after its last change: served from the cache on the next walk = %v, want %v (%+v)", tc.after, got, tc.cached, second.Stats)
		}
		if got := byPathV2(second)["file"].SHA256; got != sum("content") {
			t.Errorf("hashed %v after its last change: hash %s", tc.after, got)
		}
	}
}

// TestCacheDoesNotChangeWhatABudgetCuts: a hash from the cache is charged
// to the walk's budget like one that was computed. Otherwise the files that
// carry a hash would depend on what earlier walks happened to cache, and an
// entry would change from one record to the next with no command touching
// its file.
func TestCacheDoesNotChangeWhatABudgetCuts(t *testing.T) {
	upper := layer(t, nil, "f a=12345678", "f b=12345678", "f c=1234")
	b := DefaultBudget()
	b.HashBytes = 12
	in := Input{Upper: upper, Cache: NewHashCache(later(time.Hour))}

	first := walk(t, in, b)
	want := map[string]string{"a": "add file", "b": "add file hash_budget", "c": "add file"}
	sameLabels(t, labels(first), want)
	second := walk(t, in, b)
	sameLabels(t, labels(second), want)
	if encode(t, first) != encode(t, second) {
		t.Error("the second walk returned another diff than the first")
	}
	if s := second.Stats; s.CacheHits != 2 || s.FilesHashed != 0 {
		t.Errorf("second walk: %+v, want the two hashed files from the cache", s)
	}

	// The same when the cache holds more than the budget allows: a walk
	// under a roomy budget remembers all three files, and the next one
	// under the small budget must still cut the same file.
	if n := len(walk(t, in, DefaultBudget()).Diff.Reasons); n != 0 || in.Cache.Len() != 3 {
		t.Fatalf("under the default budget: %d reasons, %d files remembered; want every file hashed", n, in.Cache.Len())
	}
	third := walk(t, in, b)
	sameLabels(t, labels(third), want)
	if encode(t, third) != encode(t, first) {
		t.Error("a walk whose cache held every file returned another diff than a walk with an empty cache")
	}
	for _, tooLarge := range []int64{7, 0} {
		b.FileBytes = tooLarge
		with, without := walk(t, in, b), walk(t, Input{Upper: upper}, b)
		if encode(t, with) != encode(t, without) {
			t.Errorf("with at most %d bytes hashed per file, the cache changes the diff:\n %s\n %s", tooLarge, encode(t, with), encode(t, without))
		}
	}
}
