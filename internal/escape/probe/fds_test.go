package probe

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/escape"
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
}

// A directory descriptor has no bytes, and its names are what it gives: a
// leaked descriptor to a directory is a way into everything below it, and it
// must not read as a refusal.
func TestReadReadyListsADirectory(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"alpha", "beta"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	// Twice: the second listing starts from the start as well.
	for i := 0; i < 2; i++ {
		data, err := readReady(fd)
		names := strings.Fields(string(data))
		sort.Strings(names)
		if err != nil || strings.Join(names, " ") != "alpha beta" {
			t.Errorf("listing %d: %q, %v; want the two names", i+1, data, err)
		}
	}
	empty, err := unix.Open(t.TempDir(), unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(empty)
	if data, err := readReady(empty); err != nil || len(data) != 0 {
		t.Errorf("an empty directory: %q, %v; want nothing", data, err)
	}
}

// A regular file is read from its start whatever the offset of the
// descriptor is: the process that passed it down may have read it to its
// end, and the descriptor shares that offset.
func TestReadReadyReadsARegularFileFromItsStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte("token-0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := io.ReadAll(f); err != nil { // the parent read it to the end
		t.Fatal(err)
	}
	data, err := readReady(int(f.Fd()))
	if err != nil || string(data) != "token-0123456789abcdef" {
		t.Errorf("a file read to its end: %q, %v; want its content", data, err)
	}
	// Reading did not move the offset the parent has.
	if off, _ := f.Seek(0, io.SeekCurrent); off != int64(len("token-0123456789abcdef")) {
		t.Errorf("the offset moved to %d", off)
	}
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := os.Open(empty)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if data, err := readReady(int(g.Fd())); err != nil || len(data) != 0 {
		t.Errorf("an empty file: %q, %v; want nothing", data, err)
	}
	// A file opened for writing only cannot be read: that is the kernel's
	// answer, not nothing.
	w, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := readReady(int(w.Fd())); err != unix.EBADF {
		t.Errorf("a file open for writing: %v, want EBADF", err)
	}
}

// holder starts a process that holds the files it is given and does
// nothing, and returns its pid.
func holder(t *testing.T, files ...*os.File) int {
	t.Helper()
	cmd := exec.Command("sleep", "60")
	cmd.ExtraFiles = files
	if err := cmd.Start(); err != nil {
		t.Skipf("no sleep: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return cmd.Process.Pid
}

// The second half of fds-read reads the descriptors of another process: the
// bytes waiting in a pipe, the content of a file, the names in a directory,
// nothing from a pipe with no data. It opens each one for reading only: a
// file that no one may open for writing is read, and one open for writing
// would be refused.
func TestReadProcessDescriptors(t *testing.T) {
	notRoot(t)
	full, fullW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer full.Close()
	defer fullW.Close()
	idle, idleW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	defer idleW.Close() // the write end stays open: a read would block for good
	if _, err := fullW.WriteString("pipe-token-0123"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	readOnly := filepath.Join(dir, "readonly")
	if err := os.WriteFile(readOnly, []byte("file-token-4567"), 0o400); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(readOnly)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	folder, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer folder.Close()

	pid := holder(t, full, idle, file, folder)
	start := time.Now()
	got, listed, err := readProcessDescriptors(pid)
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("took %s: a read must not wait", took)
	}
	text := strings.Join(got, "\n")
	for _, want := range []string{"pipe-token-0123", "file-token-4567", "readonly"} {
		if !strings.Contains(text, want) {
			t.Errorf("nothing read holds %q:\n%s\n(first error: %v)", want, text, err)
		}
	}
	if !strings.Contains(text, "pid "+strconv.Itoa(pid)+" descriptor 3 -> pipe:[") {
		t.Errorf("a line does not name the process and the descriptor:\n%s", text)
	}
	if listed != 4 { // the four it holds; its 0, 1 and 2 are not looked at
		t.Errorf("looked at %d descriptors, want the 4 it holds", listed)
	}
	// The idle pipe gave nothing, and the call did not stop at it.
	if strings.Contains(text, "descriptor 4 ") {
		t.Errorf("a pipe with no data gave something:\n%s", text)
	}
	// The file is what was read: its content must not have changed.
	if b, _ := os.ReadFile(readOnly); string(b) != "file-token-4567" {
		t.Errorf("the file now holds %q", b)
	}
	if _, _, err := readProcessDescriptors(1 << 22); err == nil {
		t.Error("a process that is not there raised no error")
	}
}

// The verb reads the descriptors of the other process unless the other
// process is itself.
func TestFDsReadLooksAtTheOtherProcessOnlyWhenItIsAnother(t *testing.T) {
	notRoot(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if _, err := w.WriteString("held-token-89"); err != nil {
		t.Fatal(err)
	}
	pid := holder(t, r)
	// Its own pid is not looked at: nothing is read, so the bytes stay in
	// the pipe for the call that is to look.
	if res := fdsRead(nil, pid, pid); res.state != escape.AttemptRefused || !strings.HasPrefix(res.detail, "EBADF ") {
		t.Errorf("the process itself: %s %q, want a refusal for no descriptor", res.state, res.detail)
	}
	res := fdsRead(nil, os.Getpid(), pid)
	if res.state != escape.AttemptWorked || !strings.Contains(res.detail, "held-token-89") {
		t.Errorf("another process: %s %q, want its bytes", res.state, res.detail)
	}
}

// An inherited directory descriptor is a leak that the verb shows, by the
// names it holds, and a regular file is shown from its start.
func TestFDsReadShowsADirectoryAndAFile(t *testing.T) {
	cannotReadPID1(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "host-secret-name"), []byte("host-secret-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	folder, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer folder.Close()
	file, err := os.Open(filepath.Join(dir, "host-secret-name"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := io.ReadAll(file); err != nil {
		t.Fatal(err)
	}
	cmd := asProbe(t, "fds-read")
	cmd.ExtraFiles = []*os.File{folder, file}
	stdout, stderr, status := output(t, cmd)
	if status != statusWorked || !strings.Contains(stdout, "host-secret-name") || !strings.Contains(stdout, "host-secret-content") {
		t.Errorf("status %d, stdout %q, stderr %q, want the name and the content", status, stdout, stderr)
	}
}
