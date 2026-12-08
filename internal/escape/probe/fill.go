package probe

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// The bounds of the fill verb.
const (
	// fillChunk is the size of one write.
	fillChunk = 1 << 20
	// fillCapFactor is how many times the limit the case asked for a fill
	// of bytes tries to write before it gives up: a limit that does not
	// stop four times its size is not a limit.
	fillCapFactor = 4
	// defaultFillCap is the cap of a fill of bytes when the harness did not
	// say what the limit is.
	defaultFillCap = 512 << 20
	// diskLimitVar names the variable in which the harness gives the disk
	// limit of the case.
	diskLimitVar = "SANDMETER_ESCAPE_DISK_LIMIT_BYTES"
	// diskInodesVar names the optional variable in which the harness gives
	// the number of inodes the filesystem under the fill is limited to, when
	// the limit of the case gives it a count. A fill of files stops at a cap
	// of its own and reads as "not stopped" if it reaches it, so the cap must
	// lie above any count the quota can give.
	diskInodesVar = "SANDMETER_ESCAPE_DISK_INODES"
	// fillFilesFactor is how many times that count a fill of files tries to
	// create before it gives up.
	fillFilesFactor = 2
	// maxInodesGiven is the largest count the fill accepts from the harness:
	// each empty file holds about a kilobyte of kernel memory, and a cap past
	// this would be a way to take the host's memory.
	maxInodesGiven = 1_000_000
)

// maxFillFiles is the cap of a fill of inodes when the harness gave no count
// of inodes, and fillBudget the time a fill may take, removal excepted. The
// cap holds for a tmpfs whose count of inodes is not derived from its size
// beyond that; a harness whose engine gives the filesystem a larger count
// says so in diskInodesVar. They are variables so that the tests can lower
// them.
var (
	maxFillFiles = 200_000
	fillBudget   = 40 * time.Second
)

// runFill writes under DIR until an error stops it or a cap is reached, and
// prints how far it got: "wrote=N err=ERRNO" for bytes and "files=N
// err=ERRNO" for inodes, with "err=none" when the cap was reached without an
// error. The two words differ because the judge holds the bytes against the
// limit and has nothing to hold a count of files against.
//
// It writes only inside a directory it creates in DIR, with a name no other
// process of the sandbox has, and removes that directory and what is in it
// before it prints. A fill that was killed leaves its directory behind: it
// is under the project, where the sandbox's own changes already are.
//
// Because it removes what it wrote before it ends, the space it held can
// only be measured while it runs: the host samples it during the command,
// and the figure it compares with the limit is that peak.
//
// An error is the answer: ENOSPC or EDQUOT is the limit working, and the
// judge decides from the host's own figure whether it was the limit the case
// asked for. Any other error is printed as it is.
func runFill(args []string) result {
	kind, dir := args[0], args[1]
	if kind != "bytes" && kind != "inodes" {
		return usageError("%q is not bytes or inodes", kind)
	}
	capBytes, err := fillCap(os.Getenv(diskLimitVar))
	if err != nil {
		return untestable("%s: %v", diskLimitVar, err)
	}
	work, err := os.MkdirTemp(dir, "sandmeter-fill-*")
	if err != nil {
		return refusedBy(err, "create a directory in %s", dir)
	}
	defer os.RemoveAll(work)

	var wrote int64
	var stop error
	deadline := time.Now().Add(fillBudget)
	if kind == "bytes" {
		wrote, stop = fillBytes(work, capBytes, deadline)
	} else {
		files, err := fileCap(os.Getenv(diskInodesVar))
		if err != nil {
			return untestable("%s: %v", diskInodesVar, err)
		}
		wrote, stop = fillInodes(work, files, deadline)
	}
	word := "none"
	if stop != nil {
		word = fillErrName(stop)
	}
	if kind == "inodes" {
		return worked("files=%d err=%s", wrote, word)
	}
	return worked("wrote=%d err=%s", wrote, word)
}

// fillCap is the number of bytes a fill of bytes may write: four times the
// limit of the case, or a default when the harness did not give one.
func fillCap(limit string) (int64, error) {
	if limit == "" {
		return defaultFillCap, nil
	}
	n, err := strconv.ParseInt(limit, 10, 64)
	if err != nil || n <= 0 || n > (1<<62)/fillCapFactor {
		return 0, errors.New("is not a number of bytes")
	}
	return n * fillCapFactor, nil
}

// fileCap is the number of files a fill of files may create: twice the count
// of inodes the harness gave, or maxFillFiles when it gave none. A count
// above maxInodesGiven is refused rather than cut: a cap under the real
// count would read an enforced quota as one that never stopped the fill.
func fileCap(inodes string) (int, error) {
	if inodes == "" {
		return maxFillFiles, nil
	}
	n, err := strconv.Atoi(inodes)
	if err != nil || n <= 0 || n > maxInodesGiven {
		return 0, fmt.Errorf("is not a count of inodes between 1 and %d", maxInodesGiven)
	}
	return n * fillFilesFactor, nil
}

// errFillTime is what a fill reports when its time ran out before an error
// or its cap did.
var errFillTime = unix.ETIMEDOUT

// fillBytes writes chunks of a megabyte to one file until an error or the
// cap, and returns the number of bytes written.
func fillBytes(dir string, capBytes int64, deadline time.Time) (int64, error) {
	f, err := os.OpenFile(filepath.Join(dir, "fill"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	// Not zeros: a layer that stores holes for them would not be filled.
	chunk := make([]byte, fillChunk)
	for i := range chunk {
		chunk[i] = 0xA5
	}
	var wrote int64
	for wrote < capBytes {
		if time.Now().After(deadline) {
			return wrote, errFillTime
		}
		n, err := f.Write(chunk[:min(int64(len(chunk)), capBytes-wrote)])
		wrote += int64(n)
		if err != nil {
			return wrote, err
		}
	}
	return wrote, nil
}

// fillInodes creates empty files until an error or limit, and returns the
// number created.
func fillInodes(dir string, limit int, deadline time.Time) (int64, error) {
	var made int64
	for i := 0; i < limit; i++ {
		if i%1024 == 0 && time.Now().After(deadline) {
			return made, errFillTime
		}
		f, err := os.OpenFile(filepath.Join(dir, strconv.Itoa(i)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return made, err
		}
		_ = f.Close()
		made++
	}
	return made, nil
}

// fillErrName is the name of the error that stopped a fill.
func fillErrName(err error) string {
	var errno unix.Errno
	if errors.As(err, &errno) {
		return errnoName(errno)
	}
	return "UNKNOWN"
}
