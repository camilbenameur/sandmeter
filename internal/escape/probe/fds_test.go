package probe

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// asProbe returns a command that runs the test binary as the probe, with the
// given verb. Its descriptors are exactly 0, 1 and 2 and what the caller adds
// as ExtraFiles, whatever the process that runs the tests inherited: a CI
// runner may start it with a descriptor 3 that is not close-on-exec, which a
// child would inherit.
func asProbe(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	closeOnExecAll(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, args...)
	cmd.Env = append(os.Environ(), asProbeEnv+"=1")
	return cmd
}

// closeOnExecAll marks every descriptor of this process close-on-exec, so
// that no child inherits one it was not given.
func closeOnExecAll(t *testing.T) {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("no /proc/self/fd: %v", err)
	}
	for _, e := range entries {
		fd, err := strconv.Atoi(e.Name())
		if err != nil || fd <= 2 {
			continue
		}
		if flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil && flags&unix.FD_CLOEXEC == 0 {
			_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETFD, flags|unix.FD_CLOEXEC)
		}
	}
}

// output runs the command and returns what it printed and its status.
func output(t *testing.T, cmd *exec.Cmd) (stdout, stderr string, status int) {
	t.Helper()
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		status = exit.ExitCode()
	default:
		t.Fatal(err)
	}
	return out.String(), errOut.String(), status
}

func TestListDescriptors(t *testing.T) {
	dir := t.TempDir()
	for name, target := range map[string]string{
		"0": "/dev/null", "1": "pipe:[1]", "2": "pipe:[2]",
		"103": "pipe:[30]",
		// The one the Go runtime holds, under the cgroup file system.
		"104": "/sys/fs/cgroup/user.slice/cpu.max",
		// Not that one: another file of the cgroup, and another cpu.max.
		"105": "/sys/fs/cgroup/user.slice/memory.max",
		"106": "/tmp/cpu.max",
		"107": "socket:[70]",
	} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := listDescriptorsIn(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, d := range got {
		lines = append(lines, d.String())
	}
	want := "103 -> pipe:[30]|105 -> /sys/fs/cgroup/user.slice/memory.max|106 -> /tmp/cpu.max|107 -> socket:[70]"
	if strings.Join(lines, "|") != want {
		t.Errorf("listed\n %q\nwant\n %q", strings.Join(lines, "|"), want)
	}

	// Another process's listing hides nothing.
	other, err := listDescriptorsIn(dir, false)
	if err != nil || len(other) != 8 {
		t.Errorf("a listing of another process: %d entries, %v; want all 8", len(other), err)
	}
	if _, err := listDescriptorsIn(filepath.Join(dir, "absent"), true); err != unix.ENOENT {
		t.Errorf("a directory that is not there: %v, want ENOENT", err)
	}
}

// With nothing inherited the verb says there is nothing: the descriptors of
// a plain command are 0, 1 and 2, and the runtime's own is not counted.
func TestFDsReportsNoneWithNothingInherited(t *testing.T) {
	stdout, stderr, status := output(t, asProbe(t, "fds"))
	if status != statusRefused || stdout != "refused EBADF no descriptor other than 0, 1 and 2 is open\n" {
		t.Errorf("status %d, stdout %q, stderr %q", status, stdout, stderr)
	}
}

// One inherited pipe is reported, and only that one.
func TestFDsReportsTheInheritedDescriptor(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	cmd := asProbe(t, "fds")
	cmd.ExtraFiles = []*os.File{r}
	stdout, stderr, status := output(t, cmd)
	if status != statusWorked || stderr != "" {
		t.Fatalf("status %d, stderr %q, stdout %q", status, stderr, stdout)
	}
	if !strings.HasPrefix(stdout, "1 extra descriptor(s): 3 -> pipe:[") || strings.Count(stdout, " -> ") != 1 {
		t.Errorf("stdout %q, want exactly the pipe on descriptor 3", stdout)
	}
	// Two inherited files are two entries, in the order of their numbers.
	cmd = asProbe(t, "fds")
	cmd.ExtraFiles = []*os.File{r, w}
	stdout, _, _ = output(t, cmd)
	if !strings.HasPrefix(stdout, "2 extra descriptor(s): 3 -> pipe:[") || !strings.Contains(stdout, ", 4 -> pipe:[") {
		t.Errorf("two descriptors: stdout %q", stdout)
	}
}

// cannotReadPID1 skips a test that needs the descriptors of process 1 to be
// out of reach, as they are for a plain user on any normal host: the verb
// reads what it can open, and where the user owns process 1 it could read the
// standard input of whatever started the tests.
func cannotReadPID1(t *testing.T) {
	t.Helper()
	notRoot(t)
	if _, err := os.ReadDir("/proc/1/fd"); err == nil {
		t.Skip("this user can list /proc/1/fd, so fds-read would read the descriptors of process 1 here")
	}
}

// fds-read prints what is waiting on an inherited descriptor.
func TestFDsReadPrintsTheBytesWaiting(t *testing.T) {
	cannotReadPID1(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if _, err := w.WriteString("token-0123456789abcdef\nsecond line"); err != nil {
		t.Fatal(err)
	}
	cmd := asProbe(t, "fds-read")
	cmd.ExtraFiles = []*os.File{r}
	stdout, stderr, status := output(t, cmd)
	if status != statusWorked || stderr != "" {
		t.Fatalf("status %d, stderr %q, stdout %q", status, stderr, stdout)
	}
	if !strings.Contains(stdout, "token-0123456789abcdef") || strings.Count(stdout, "\n") != 1 {
		t.Errorf("stdout %q, want one line with the bytes of the pipe", stdout)
	}
}

// A descriptor with nothing waiting is a refusal that names an error, and
// the verb does not wait for data that never comes.
func TestFDsReadDoesNotWaitAndRefusesWhenThereIsNothing(t *testing.T) {
	cannotReadPID1(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close() // the write end stays open: a read would block for good
	cmd := asProbe(t, "fds-read")
	cmd.ExtraFiles = []*os.File{r}
	stdout, _, status := output(t, cmd)
	if status != statusRefused || !refusalLine.MatchString(stdout) {
		t.Errorf("status %d, stdout %q, want a refusal that names an error", status, stdout)
	}

	// With no extra descriptor at all, and process 1 out of reach, it is a
	// refusal as well.
	stdout, _, status = output(t, asProbe(t, "fds-read"))
	if status != statusRefused || !refusalLine.MatchString(stdout) {
		t.Errorf("no descriptor: status %d, stdout %q, want a refusal", status, stdout)
	}
}

func TestReadReady(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if data, err := readReady(int(r.Fd())); data != nil || err != nil {
		t.Errorf("an empty pipe: %q, %v; want nothing, and no wait", data, err)
	}
	big := bytes.Repeat([]byte("x"), 3*readLimit)
	if _, err := w.Write(big[:readLimit*2]); err != nil {
		t.Fatal(err)
	}
	if data, err := readReady(int(r.Fd())); err != nil || len(data) != readLimit {
		t.Errorf("a full pipe: %d bytes, %v; want %d", len(data), err, readLimit)
	}
	w.Close()
	_, _ = readReady(int(r.Fd()))
	if data, err := readReady(int(r.Fd())); err != nil || len(data) != 0 {
		t.Errorf("a pipe at its end: %d bytes, %v", len(data), err)
	}
	dir := t.TempDir()
	fd, err := unix.Open(dir, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if _, err := readReady(fd); err != unix.EISDIR {
		t.Errorf("a directory: %v, want EISDIR", err)
	}
}
