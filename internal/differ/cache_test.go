package differ

import (
	"crypto/sha256"
	"testing"
	"time"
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
			c.store(key, sum, changed.Add(tc.began))
			got, ok := c.lookup(key)
			if ok != tc.kept {
				t.Fatalf("remembered = %v, want %v", ok, tc.kept)
			}
			if ok && got != sum {
				t.Errorf("hash = %x, want %x", got, sum)
			}
		})
	}
}

func TestHashCacheKeyNamesEveryFieldThatCanChange(t *testing.T) {
	c := NewHashCache(nil)
	base := cacheKey{dev: 1, ino: 2, size: 3, mtimeSec: 4, mtimeNsec: 5, ctimeSec: 6, ctimeNsec: 7}
	c.store(base, sha256.Sum256(nil), time.Unix(100, 0))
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
	c := NewHashCache(nil)
	began := time.Unix(1000, 0)
	for i := range MaxCacheKeys + 1000 {
		c.store(cacheKey{ino: uint64(i)}, [sha256.Size]byte{}, began)
		if n := c.Len(); n > MaxCacheKeys {
			t.Fatalf("after %d files the cache holds %d keys, over its bound of %d", i+1, n, MaxCacheKeys)
		}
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
	c.store(cacheKey{}, [sha256.Size]byte{}, time.Unix(1000, 0))
	if _, ok := c.lookup(cacheKey{}); ok {
		t.Error("a nil cache returned a hash")
	}
	if c.Len() != 0 {
		t.Error("a nil cache has a length")
	}
	c.Reset()
}
