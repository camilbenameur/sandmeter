//go:build linux && (amd64 || arm64) && !seccomp_stub

package seccomp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/seccomp/corpus"
	"github.com/camilbenameur/sandmeter/internal/testhost"
)

func init() {
	helpers["runtime"] = runtimeHelper
	helpers["corpus"] = corpusHelper
}

// runtimeChecks is what a Go program must still be able to do under the
// bare default profile, in the order the helper tries it. The processes of
// sandmeter that run under this profile are Go programs: the first process
// of a sandbox, the child that serves the egress proxy and the child that
// fetches images.
var runtimeChecks = []struct {
	name string
	run  func() error
}{
	{"scheduler", checkScheduler},
	{"signals", checkSignals},
	{"files", checkFiles},
	{"http", checkHTTP},
	{"dns", checkDNS},
	{"exec", checkExec},
	{"pty", checkPTY},
}

// errNoPTY says that the host has no pseudo-terminal device to open.
var errNoPTY = errors.New("no /dev/ptmx on this host")

// runtimeHelper installs the default profile and prints, for each check,
// "ok <name>", "skip <name> <why>" or "FAIL <name> <error>".
func runtimeHelper(string) int {
	if err := installNamed(profileDefault); err != nil {
		fmt.Println("FAIL install:", err)
		return 2
	}
	status := 0
	for _, c := range runtimeChecks {
		switch err := c.run(); {
		case err == nil:
			fmt.Println("ok", c.name)
		case errors.Is(err, errNoPTY):
			fmt.Println("skip", c.name, err)
		default:
			fmt.Println("FAIL", c.name, err)
			status = 1
		}
	}
	return status
}

// checkScheduler makes the runtime start threads, collect garbage and fire
// timers.
func checkScheduler() error {
	var wg sync.WaitGroup
	results := make(chan int, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// A blocking system call takes a thread away from the
			// scheduler, which then starts another.
			var ts unix.Timespec = unix.NsecToTimespec(int64(2 * time.Millisecond))
			unix.Nanosleep(&ts, nil)
			results <- len(make([]byte, 1<<16))
		}()
	}
	wg.Wait()
	runtime.GC()
	if len(results) != 64 {
		return fmt.Errorf("%d of 64 goroutines finished", len(results))
	}
	// A timer, watched by the clock and not by another timer.
	start, fired := time.Now(), time.After(5*time.Millisecond)
	for {
		select {
		case <-fired:
			return nil
		default:
		}
		if time.Since(start) > 5*time.Second {
			return errors.New("a 5 ms timer did not fire in 5 s")
		}
		runtime.Gosched()
	}
}

func checkSignals() error {
	got := make(chan os.Signal, 1)
	signal.Notify(got, syscall.SIGUSR1)
	defer signal.Stop(got)
	if err := syscall.Kill(os.Getpid(), syscall.SIGUSR1); err != nil {
		return err
	}
	select {
	case <-got:
		return nil
	case <-time.After(5 * time.Second):
		return errors.New("SIGUSR1 sent to this process did not arrive")
	}
}

func checkFiles() error {
	dir, err := os.MkdirTemp("", "sandmeter-seccomp-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	if err := os.WriteFile(a, []byte("content"), 0o600); err != nil {
		return err
	}
	if err := os.Rename(a, b); err != nil {
		return err
	}
	if err := os.Symlink("b", a); err != nil {
		return err
	}
	got, err := os.ReadFile(a)
	if err != nil {
		return err
	}
	if string(got) != "content" {
		return fmt.Errorf("read back %q", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(entries) != 2 {
		return fmt.Errorf("%d directory entries, want 2", len(entries))
	}
	return nil
}

// checkHTTP serves and fetches one page on loopback.
func checkHTTP() error {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "served under the filter") }),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go srv.Serve(ln)
	defer srv.Close()
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get("http://" + ln.Addr().String() + "/")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if string(body) != "served under the filter" {
		return fmt.Errorf("fetched %q", body)
	}
	return nil
}

// checkDNS resolves localhost, by the resolver this binary would use and by
// the one written in Go. A test binary built without cgo has no C library
// resolver, so the first is Go's too; the getent entry of the corpus is what
// runs the C library's, which opens sockets of its own.
func checkDNS() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, r := range []*net.Resolver{net.DefaultResolver, {PreferGo: true}} {
		addrs, err := r.LookupHost(ctx, "localhost")
		if err != nil {
			return fmt.Errorf("resolver with PreferGo=%v: %w", r.PreferGo, err)
		}
		if len(addrs) == 0 {
			return fmt.Errorf("resolver with PreferGo=%v: no address for localhost", r.PreferGo)
		}
	}
	return nil
}

// checkExec starts a child the way os/exec does and reads what it prints.
func checkExec() error {
	out, err := exec.Command("/bin/sh", "-c", "echo from the child").Output()
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(out)) != "from the child" {
		return fmt.Errorf("the child printed %q", out)
	}
	return nil
}

// checkPTY opens a pseudo-terminal by hand: the master, the unlock, the
// number of the other side, then that side, and a byte across. The number
// is asked for twice, the second time with the request sign-extended as a C
// library that keeps requests in an int passes it.
func checkPTY() error {
	master, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return errNoPTY
	}
	if err != nil {
		return fmt.Errorf("open /dev/ptmx: %w", err)
	}
	defer unix.Close(master)
	if err := unix.IoctlSetPointerInt(master, unix.TIOCSPTLCK, 0); err != nil {
		return fmt.Errorf("unlock: %w", err)
	}
	n, err := unix.IoctlGetInt(master, unix.TIOCGPTN)
	if err != nil {
		return fmt.Errorf("TIOCGPTN: %w", err)
	}
	var again uint32
	const signExtended = uintptr(0xffffffff)<<32 | unix.TIOCGPTN
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(master), signExtended, uintptr(unsafe.Pointer(&again))); e != 0 {
		return fmt.Errorf("TIOCGPTN with a sign-extended request: %w", e)
	}
	if int(again) != n {
		return fmt.Errorf("TIOCGPTN answered %d, then %d for the sign-extended request", n, again)
	}
	slave, err := unix.Open(fmt.Sprintf("/dev/pts/%d", n), unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open the other side: %w", err)
	}
	defer unix.Close(slave)
	if _, err := unix.Write(slave, []byte("x\n")); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	buf := make([]byte, 16)
	if got, err := unix.Read(master, buf); err != nil || got == 0 || buf[0] != 'x' {
		return fmt.Errorf("read %q across the terminal, error %v", buf[:max(got, 0)], err)
	}
	return nil
}

// TestGoRuntimeUnderDefaultProfile runs the checks above in a helper that
// has installed the default profile on itself and nothing else: no
// namespace, no capability change.
func TestGoRuntimeUnderDefaultProfile(t *testing.T) {
	stdout, stderr, err := startHelper(t, "runtime", 2*time.Minute, nil)
	results := map[string]string{}
	for _, line := range strings.Split(stdout, "\n") {
		if f := strings.SplitN(line, " ", 3); len(f) >= 2 {
			results[f[1]] = line
		}
	}
	for _, c := range runtimeChecks {
		t.Run(c.name, func(t *testing.T) {
			line, reported := results[c.name]
			switch {
			case !reported:
				t.Errorf("the helper did not get as far as this check (helper error: %v)", err)
			case strings.HasPrefix(line, "skip "):
				if corpusRequired() {
					t.Errorf("%s, and %s says the corpus must run here: this is a failure, not a skip", line, testhost.EnvRequire)
				} else {
					t.Skip(line)
				}
			case !strings.HasPrefix(line, "ok "):
				t.Error(line)
			}
		})
	}
	if err != nil || t.Failed() {
		t.Errorf("the helper: %v\n%s", err, helperOutput(stdout, stderr))
	}
}

// corpusScript names the variable that carries the script to the helper.
const corpusScript = "SANDMETER_SECCOMP_SCRIPT"

// corpusHelper installs the default profile and becomes the shell that runs
// the script: everything the script starts inherits the filter.
func corpusHelper(string) int {
	if err := installNamed(profileDefault); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL install:", err)
		return 2
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL sh:", err)
		return 2
	}
	err = syscall.Exec(sh, []string{"sh", "-c", os.Getenv(corpusScript)}, os.Environ())
	fmt.Fprintln(os.Stderr, "FAIL exec sh:", err)
	return 2
}

// corpusRequired reports whether the tools of the corpus must be present, and
// the checks that need a feature of the host must not be skipped for the lack
// of it: SANDMETER_REQUIRE lists "corpus", or says "all".
func corpusRequired() bool {
	return requiredByEnv("corpus")
}

// requiredByEnv reports whether SANDMETER_REQUIRE lists word, or says "all".
// The variable is read here and not through testhost.Require, because the
// list of prerequisites that function knows is closed and does not have the
// words of this package ("corpus" and "probes"): with them in the variable,
// a test that called testhost.Require or testhost.Main would stop with "not a
// prerequisite". Until testhost knows them, no test in a binary that has
// this file may call either.
func requiredByEnv(word string) bool {
	for _, name := range strings.Split(os.Getenv(testhost.EnvRequire), ",") {
		if name = strings.TrimSpace(name); name == word || name == "all" {
			return true
		}
	}
	return false
}

func TestCorpusRequired(t *testing.T) {
	for value, want := range map[string]bool{
		"":                false,
		"root":            false,
		"root,cgroup2":    false,
		"corpus":          true,
		"root,corpus":     true,
		" corpus , root ": true,
		"all":             true,
		"corpuses":        false,
	} {
		t.Setenv(testhost.EnvRequire, value)
		if got := corpusRequired(); got != want {
			t.Errorf("%s=%q: corpus required = %v, want %v", testhost.EnvRequire, value, got, want)
		}
	}
}

func TestRequiredByEnv(t *testing.T) {
	for value, want := range map[string]bool{
		"":                false,
		"corpus":          false,
		"probes":          true,
		"root,probes":     true,
		" probes , root ": true,
		"all":             true,
		"probe":           false,
	} {
		t.Setenv(testhost.EnvRequire, value)
		if got := requiredByEnv("probes"); got != want {
			t.Errorf("%s=%q: probes required = %v, want %v", testhost.EnvRequire, value, got, want)
		}
	}
}

// TestCorpusUnderDefaultProfile runs every entry of the corpus under the
// bare default profile. A tool that is not installed skips its entry, by
// name; where SANDMETER_REQUIRE lists the corpus, it fails it instead.
func TestCorpusUnderDefaultProfile(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Fatalf("no shell on PATH: %v", err)
	}
	run := func(t *testing.T, script string) (stdout, stderr string, err error) {
		work := corpusDir(t)
		return startHelper(t, "corpus", 5*time.Minute, func(cmd *exec.Cmd) {
			cmd.Dir = work
			cmd.Env = append(cmd.Env, corpusScript+"="+script, "TMPDIR="+filepath.Join(work, ".tmp"), "LC_ALL=C")
			if os.Geteuid() == 0 {
				// The helper gives up root; the caches of root are not for
				// it.
				cmd.Env = append(cmd.Env, "HOME="+work, "GOCACHE="+filepath.Join(work, ".gocache"), "XDG_CACHE_HOME="+filepath.Join(work, ".cache"))
			}
		})
	}

	// First, that a script run this way is under the filter at all: a
	// process started by the script reads its own state. Without this the
	// entries below would pass just as well with no filter installed.
	t.Run("the filter is in force", func(t *testing.T) {
		stdout, stderr, err := run(t, "grep -E '^(Seccomp|NoNewPrivs):' /proc/self/status\n")
		if err != nil {
			t.Fatalf("%v\nstderr:\n%s", err, stderr)
		}
		state := strings.Join(strings.Fields(stdout), " ")
		if !strings.Contains(state, "Seccomp: 2") || !strings.Contains(state, "NoNewPrivs: 1") {
			t.Fatalf("a process started by the script has %q, want Seccomp: 2 and NoNewPrivs: 1", state)
		}
	})

	for _, entry := range corpus.Entries() {
		t.Run(entry.Name, func(t *testing.T) {
			missing := func(tool, why string) {
				if corpusRequired() {
					t.Fatalf("%s %s, and %s says the corpus must run here: this is a failure, not a skip", tool, why, testhost.EnvRequire)
				}
				t.Skipf("%s %s (set %s=corpus to make this a failure)", tool, why, testhost.EnvRequire)
			}
			for _, tool := range entry.Tools {
				if _, err := exec.LookPath(tool); err != nil {
					missing(tool, "is not installed")
				}
				// The parent found the tool as itself. Started as root, the
				// helper runs as an unprivileged uid, and a toolchain
				// under a directory closed to others (the home directory
				// of a hosted runner is mode 750) is not there for it.
				if os.Geteuid() == 0 {
					if _, _, err := run(t, "command -v "+tool+" > /dev/null\n"); err != nil {
						missing(tool, fmt.Sprintf("is installed but cannot be reached by uid %d, which the helper runs as", unprivilegedID))
					}
				}
			}
			stdout, stderr, err := run(t, entry.Script)
			if err != nil {
				t.Errorf("%s under the default profile: %v\nstderr:\n%s\nstdout:\n%s", entry.Name, err, stderr, stdout)
			}
		})
	}
}

// corpusDir makes the directory an entry runs in, with a directory for
// temporary files inside, and hands both to the uid the helper will have.
func corpusDir(t *testing.T) string {
	t.Helper()
	// Not t.TempDir: under root its parent is closed to the unprivileged
	// uid the helper takes.
	work, err := os.MkdirTemp("", "sandmeter-corpus-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(work) })
	tmp := filepath.Join(work, ".tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		for _, dir := range []string{work, tmp} {
			if err := os.Chown(dir, unprivilegedID, unprivilegedID); err != nil {
				t.Fatal(err)
			}
		}
	}
	return work
}
