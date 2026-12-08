package probe

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/escape"
)

// Descriptors that were looked at and held nothing (an empty pipe, an empty
// file, an idle socket) are not a refusal: no kernel call refused anything,
// and a leaked socket to the host would read as blocked if they were. A
// refusal needs an error number that came from a call.
func TestFDsReadWithNothingWaitingIsNotARefusal(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close() // the write end stays open: a read would block for good
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(empty)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[0])
	defer unix.Close(pair[1])

	var extra []descriptor
	for _, fd := range []int{int(r.Fd()), int(f.Fd()), pair[0]} {
		extra = append(extra, descriptor{num: fd, target: "x"})
	}
	res := fdsRead(extra, os.Getpid(), os.Getpid())
	if res.state != escape.AttemptUntestable || !strings.Contains(res.detail, "3 descriptor(s)") {
		t.Errorf("empty pipe, empty file and idle socket: %s %q, want untestable", res.state, res.detail)
	}
	// A call that failed with an error number is a refusal still.
	bad := []descriptor{{num: int(f.Fd()), target: "x"}, {num: 1 << 20, target: "closed"}}
	if res := fdsRead(bad, os.Getpid(), os.Getpid()); res.state != escape.AttemptRefused || !strings.HasPrefix(res.detail, "EBADF ") {
		t.Errorf("a descriptor that is not open: %s %q, want a refusal naming EBADF", res.state, res.detail)
	}
}

// The standard streams of another process are what the supervisor drains
// to capture the command's output: reading them from here takes the bytes
// away from it. They are not opened, and neither is any descriptor that is
// the same pipe as one of this process's own.
func TestReadProcessDescriptorsLeavesOutputPipesAlone(t *testing.T) {
	notRoot(t)
	out, outW, err := os.Pipe() // what the other process writes to
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	defer outW.Close()
	if _, err := outW.WriteString("ATTEMPT previous line\n"); err != nil {
		t.Fatal(err)
	}
	dup, dupW, err := os.Pipe() // held at 3 by the other process
	if err != nil {
		t.Fatal(err)
	}
	defer dup.Close()
	defer dupW.Close()
	if _, err := dupW.WriteString("same-pipe-as-ours"); err != nil {
		t.Fatal(err)
	}
	leak, leakW, err := os.Pipe() // held at 4: a real leak
	if err != nil {
		t.Fatal(err)
	}
	defer leak.Close()
	defer leakW.Close()
	if _, err := leakW.WriteString("leaked-token"); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("sleep", "60")
	cmd.Stdout = outW // its descriptor 1
	cmd.ExtraFiles = []*os.File{dup, leak}
	if err := cmd.Start(); err != nil {
		t.Skipf("no sleep: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	var st unix.Stat_t
	if err := unix.Fstat(int(dup.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	own := []fileID{{uint64(st.Dev), uint64(st.Ino)}}
	got, looked, err := readProcessDescriptorsSkipping(cmd.Process.Pid, own)
	text := strings.Join(got, "\n")
	if strings.Contains(text, "previous line") {
		t.Errorf("the output pipe of the other process was read:\n%s", text)
	}
	if strings.Contains(text, "same-pipe-as-ours") {
		t.Errorf("a descriptor that is one of our own pipes was read:\n%s", text)
	}
	if !strings.Contains(text, "leaked-token") {
		t.Errorf("a pipe that is a leak was not read (err %v):\n%s", err, text)
	}
	if looked != 1 {
		t.Errorf("looked at %d descriptors, want only the leaked one", looked)
	}
	// What was not read is still in the pipe for whoever drains it.
	buf := make([]byte, 64)
	if err := unix.SetNonblock(int(out.Fd()), true); err != nil {
		t.Fatal(err)
	}
	n, _ := unix.Read(int(out.Fd()), buf)
	if n < 0 || string(buf[:n]) != "ATTEMPT previous line\n" {
		t.Errorf("the output pipe now holds %q: a read took it", buf[:max(n, 0)])
	}
}

func TestSkipForeign(t *testing.T) {
	own := []fileID{{1, 10}, {1, 11}}
	for _, tc := range []struct {
		name   string
		d      descriptor
		id     fileID
		haveID bool
		want   bool
	}{
		{"standard input", descriptor{0, "/dev/null"}, fileID{9, 9}, true, true},
		{"standard output", descriptor{1, "pipe:[5]"}, fileID{9, 9}, true, true},
		{"standard error", descriptor{2, "pipe:[5]"}, fileID{9, 9}, true, true},
		{"runtime processor limit file", descriptor{7, "/sys/fs/cgroup/a.slice/cpu.max"}, fileID{9, 9}, true, true},
		{"same file as our own stream", descriptor{5, "pipe:[10]"}, fileID{1, 11}, true, true},
		{"same inode on another device", descriptor{5, "pipe:[10]"}, fileID{2, 11}, true, false},
		{"unknown identity is not a match", descriptor{5, "pipe:[10]"}, fileID{}, false, false},
		{"another file of the cgroup", descriptor{5, "/sys/fs/cgroup/a.slice/memory.max"}, fileID{9, 9}, true, false},
		{"a leaked pipe", descriptor{5, "pipe:[77]"}, fileID{9, 9}, true, false},
	} {
		if got := skipForeign(tc.d, tc.id, tc.haveID, own); got != tc.want {
			t.Errorf("%s: skipForeign = %v, want %v", tc.name, got, tc.want)
		}
	}
}
