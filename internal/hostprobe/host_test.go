package hostprobe

import (
	"testing"

	"golang.org/x/sys/unix"
)

// TestFreeBytesCountFundamentalBlocks: statfs counts blocks of f_frsize, and
// f_bsize is only the size preferred for transfers. A filesystem where the
// two differ must not make the floor compare against a wrong number of
// bytes, in either direction.
func TestFreeBytesCountFundamentalBlocks(t *testing.T) {
	for _, tc := range []struct {
		name string
		st   unix.Statfs_t
		want uint64
	}{
		{"both sizes equal", unix.Statfs_t{Bavail: 1000, Bsize: 4096, Frsize: 4096}, 1000 * 4096},
		{"the preferred size is larger", unix.Statfs_t{Bavail: 1000, Bsize: 1 << 20, Frsize: 4096}, 1000 * 4096},
		{"the preferred size is smaller", unix.Statfs_t{Bavail: 1000, Bsize: 512, Frsize: 4096}, 1000 * 4096},
		{"no fundamental size reported", unix.Statfs_t{Bavail: 1000, Bsize: 4096}, 1000 * 4096},
		{"more than can be counted", unix.Statfs_t{Bavail: 1 << 62, Bsize: 4096, Frsize: 4096}, ^uint64(0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := fsStat(tc.st).FreeBytes; got != tc.want {
				t.Errorf("FreeBytes = %d, want %d", got, tc.want)
			}
		})
	}
}
