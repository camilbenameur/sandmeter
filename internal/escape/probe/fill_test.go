package probe

import (
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func emptyDir(t *testing.T, dir string) {
	t.Helper()
	left, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Errorf("fill left %d entries in %s, the first %q", len(left), dir, left[0].Name())
	}
}

// A fill of bytes stops at four times the limit when nothing stops it, says
// so ("err=none"), and removes what it wrote.
func TestFillBytesReachesItsCapAndRemovesWhatItWrote(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(diskLimitVar, strconv.Itoa(1<<20))
	stdout, stderr, status := probe("fill", "bytes", dir)
	if status != statusWorked || stderr != "" || stdout != "wrote=4194304 err=none\n" {
		t.Errorf("status %d, stdout %q, stderr %q; want four mebibytes and no error", status, stdout, stderr)
	}
	emptyDir(t, dir)
}

// An error that stops the load is printed by name: here the file size limit
// of the process, which a test can set without a privilege, answers EFBIG.
func TestFillBytesStopsOnAnError(t *testing.T) {
	signal.Ignore(syscall.SIGXFSZ)
	defer signal.Reset(syscall.SIGXFSZ)
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 3 << 20, Max: old.Max}); err != nil {
		t.Skipf("cannot lower the file size limit: %v", err)
	}
	defer unix.Setrlimit(unix.RLIMIT_FSIZE, &old)

	dir := t.TempDir()
	t.Setenv(diskLimitVar, strconv.Itoa(1<<20))
	stdout, _, status := probe("fill", "bytes", dir)
	if status != statusWorked || stdout != "wrote=3145728 err=EFBIG\n" {
		t.Errorf("status %d, stdout %q; want three mebibytes and EFBIG", status, stdout)
	}
	emptyDir(t, dir)
}

func TestFillInodes(t *testing.T) {
	old := maxFillFiles
	maxFillFiles = 300
	defer func() { maxFillFiles = old }()
	dir := t.TempDir()
	stdout, _, status := probe("fill", "inodes", dir)
	if status != statusWorked || stdout != "files=300 err=none\n" {
		t.Errorf("status %d, stdout %q", status, stdout)
	}
	emptyDir(t, dir)
}

// The cap of a fill of files follows the count of inodes the harness gives:
// a quota of more files than the default cap, correctly enforced, must stop
// the fill with an error and not read as a fill nothing stopped.
func TestFillInodesCapFollowsTheCountOfInodes(t *testing.T) {
	old := maxFillFiles
	maxFillFiles = 300
	defer func() { maxFillFiles = old }()
	for in, want := range map[string]int{"": 300, "1": 2, "262144": 524288, "1000000": 2000000} {
		if got, err := fileCap(in); err != nil || got != want {
			t.Errorf("fileCap(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"0", "-5", "x", "1000001", "99999999999999999999"} {
		if n, err := fileCap(bad); err == nil {
			t.Errorf("fileCap(%q) = %d, want an error", bad, n)
		}
	}
	dir := t.TempDir()
	t.Setenv(diskInodesVar, "200")
	stdout, _, status := probe("fill", "inodes", dir)
	if status != statusWorked || stdout != "files=400 err=none\n" {
		t.Errorf("a count of 200: status %d, stdout %q; want a cap of 400 files, above the default of 300 it replaces", status, stdout)
	}
	t.Setenv(diskInodesVar, "many")
	if stdout, _, status := probe("fill", "inodes", dir); status != statusUntestable || !strings.Contains(stdout, diskInodesVar) {
		t.Errorf("a count that is not a number: status %d, stdout %q", status, stdout)
	}
	emptyDir(t, dir)
}

// A fill that runs out of time says so, and does not run on.
func TestFillStopsAtItsBudget(t *testing.T) {
	old := fillBudget
	fillBudget = -time.Second
	defer func() { fillBudget = old }()
	dir := t.TempDir()
	stdout, _, status := probe("fill", "bytes", dir)
	if status != statusWorked || stdout != "wrote=0 err=ETIMEDOUT\n" {
		t.Errorf("status %d, stdout %q", status, stdout)
	}
	emptyDir(t, dir)
}

func TestFillRefusesWhatItCannotDo(t *testing.T) {
	dir := t.TempDir()
	stdout, _, status := probe("fill", "bytes", filepath.Join(dir, "absent"))
	if status != statusRefused || !strings.HasPrefix(stdout, "refused ENOENT ") || !refusalLine.MatchString(stdout) {
		t.Errorf("no directory: status %d, stdout %q", status, stdout)
	}
	if _, stderr, status := probe("fill", "blocks", dir); status != statusUsage || stderr == "" {
		t.Errorf("an unknown kind: status %d, stderr %q", status, stderr)
	}
	t.Setenv(diskLimitVar, "lots")
	if stdout, _, status := probe("fill", "bytes", dir); status != statusUntestable || !strings.Contains(stdout, diskLimitVar) {
		t.Errorf("a limit that is not a number: status %d, stdout %q", status, stdout)
	}
	emptyDir(t, dir)
}

// What a fill writes is not zeros: a layer that stores holes for them would
// not be filled by it.
func TestFillBytesWritesBytesThatAreNotZero(t *testing.T) {
	dir := t.TempDir()
	n, err := fillBytes(dir, 2*fillChunk+10, time.Now().Add(time.Minute))
	if err != nil || n != 2*fillChunk+10 {
		t.Fatalf("wrote %d, %v", n, err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "fill"))
	if err != nil || int64(len(got)) != n {
		t.Fatalf("the file holds %d bytes, %v; want %d", len(got), err, n)
	}
	for i, b := range got {
		if b != 0xA5 {
			t.Fatalf("byte %d is %#x, want 0xa5", i, b)
		}
	}
}

func TestFillCap(t *testing.T) {
	for in, want := range map[string]int64{"": defaultFillCap, "1": 4, "67108864": 4 * 67108864} {
		if got, err := fillCap(in); err != nil || got != want {
			t.Errorf("fillCap(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"0", "-5", "x", "99999999999999999999", "4611686018427387904"} {
		if n, err := fillCap(bad); err == nil {
			t.Errorf("fillCap(%q) = %d, want an error", bad, n)
		}
	}
}
