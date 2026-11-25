package differ

import (
	"crypto/sha256"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// MaxCacheKeys is the largest number of files a HashCache remembers: about
// 30 MiB of memory at most.
const MaxCacheKeys = 200_000

// racyWindow is how much older than the start of its hashing the last
// change of a file must be for the hash to be remembered.
const racyWindow = 2 * time.Second

// HashCache remembers the SHA-256 of the files of one session's writable
// layer from one walk to the next, so that a command that changed nothing
// does not pay for hashing everything again. It lives in memory and belongs
// to one session; its methods may be called from several goroutines.
//
// A cache changes what a walk costs, never what it returns: a hash it
// supplies is charged to the walk's hashing budget like one that was
// computed. Dropping it at any time, with Reset or by starting a new one,
// is always correct.
type HashCache struct {
	mu   sync.Mutex
	now  func() time.Time
	sums map[cacheKey][sha256.Size]byte
}

// cacheKey names one state of one file: where it is, how large, and when
// its content and its inode last changed.
type cacheKey struct {
	dev, ino            uint64
	size                int64
	mtimeSec, mtimeNsec int64
	ctimeSec, ctimeNsec int64
}

func keyOf(st *unix.Stat_t) cacheKey {
	return cacheKey{
		dev: uint64(st.Dev), ino: uint64(st.Ino), size: st.Size,
		mtimeSec: int64(st.Mtim.Sec), mtimeNsec: int64(st.Mtim.Nsec),
		ctimeSec: int64(st.Ctim.Sec), ctimeNsec: int64(st.Ctim.Nsec),
	}
}

// NewHashCache returns an empty cache. now is the clock the cache compares
// change times with; nil means the host's clock, and it must be the clock
// the kernel stamps files with for the cache to be sound.
func NewHashCache(now func() time.Time) *HashCache {
	if now == nil {
		now = time.Now
	}
	return &HashCache{now: now, sums: map[cacheKey][sha256.Size]byte{}}
}

// Len returns the number of files remembered.
func (c *HashCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.sums)
}

// Reset forgets everything.
func (c *HashCache) Reset() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.sums)
}

// clock reads the cache's clock; a walk without a cache needs none.
func (c *HashCache) clock() time.Time {
	if c == nil {
		return time.Time{}
	}
	return c.now()
}

// lookup returns the hash remembered for a file in the state the key names.
//
// Invariant: a hash is returned only for content that cannot have changed
// since it was computed. That rests on three things. The key holds the
// change time of the inode (ctime), which the kernel sets on every write and
// which a program in the sandbox cannot set, unlike the modification time;
// the sandbox cannot set the host's clock either. No process of the sandbox
// runs while the host hashes, so a file does not change under the read. And
// store keeps no hash of a file whose change time is within two seconds of
// the moment its hashing began: timestamps are coarse, and a write that
// follows the hashing within the same tick would leave the key as it was.
func (c *HashCache) lookup(k cacheKey) ([sha256.Size]byte, bool) {
	if c == nil {
		return [sha256.Size]byte{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	sum, ok := c.sums[k]
	return sum, ok
}

// store remembers the hash of a file whose hashing began at the given
// time, unless the file changed too recently before that (see lookup) or,
// by a clock that went back, after it.
func (c *HashCache) store(k cacheKey, sum [sha256.Size]byte, began time.Time) {
	if c == nil {
		return
	}
	if began.Sub(time.Unix(k.ctimeSec, k.ctimeNsec)) < racyWindow {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.sums[k]; !ok && len(c.sums) >= MaxCacheKeys {
		// Full: make room by forgetting an eighth of the keys, whichever
		// the map yields first. A key of a file that has changed since is
		// never asked for again, so this is also what clears them out; a
		// live key that goes costs one more hashing.
		drop := MaxCacheKeys / 8
		for old := range c.sums {
			delete(c.sums, old)
			if drop--; drop == 0 {
				break
			}
		}
	}
	c.sums[k] = sum
}
