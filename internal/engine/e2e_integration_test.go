//go:build integration && linux

package engine

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/backend/gvisor"
	"github.com/camilbenameur/sandmeter/internal/backend/native"
	"github.com/camilbenameur/sandmeter/internal/cgroup"
	"github.com/camilbenameur/sandmeter/internal/hidden"
	"github.com/camilbenameur/sandmeter/internal/image"
	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/internal/prototype/policy"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
	"github.com/camilbenameur/sandmeter/internal/testhost"
	"github.com/camilbenameur/sandmeter/receipt"
)

// testImage is pinned by digest so runs are comparable.
var testImage = envOr("SANDMETER_TEST_IMAGE", "docker.io/library/alpine:3.20")

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func TestMain(m *testing.M) {
	// The native backend re-executes this test binary as the sandbox init.
	hidden.DispatchLegacy(os.Args)
	os.Exit(testhost.Main(m))
}

func newTestEngine(t *testing.T) (*Engine, ed25519.PublicKey) {
	t.Helper()
	testhost.Require(t, testhost.Root, testhost.Cgroup2, testhost.Overlay)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	home := envOr("SANDMETER_TEST_HOME", "/var/lib/sandmeter-test")
	state := t.TempDir()
	// The native init runs as the sandbox uid and must traverse the state
	// directory and its parents; t.TempDir makes them 0700.
	for d := state; d != os.TempDir() && d != "/"; d = filepath.Dir(d) {
		if err := os.Chmod(d, 0o711); err != nil {
			t.Fatal(err)
		}
	}
	nativeState, gvisorState := filepath.Join(state, "native"), filepath.Join(state, "gvisor")
	nativeNet, gvisorNet := filepath.Join(nativeState, "net"), filepath.Join(gvisorState, "net")
	runscRoot := filepath.Join(gvisorState, "runsc")
	// The backends make these directories on first use and keep them. They
	// are made before the host is read, so that what the comparison finds in
	// them is a session, a network lock or a gVisor sandbox that was left.
	for _, dir := range []string{nativeNet, gvisorNet, runscRoot} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// After the first t.TempDir, whose removal then follows the comparison.
	testhost.AssertClean(t, testhost.Scope{
		StateRoots: []string{nativeState, nativeNet, gvisorState, gvisorNet},
		RunscRoots: []string{runscRoot},
	})
	bs := map[string]sandbox.Backend{
		"native": native.New(native.Options{StateDir: nativeState}),
	}
	if _, err := exec.LookPath("runsc"); err == nil {
		bs["gvisor"] = gvisor.New(gvisor.Options{StateDir: gvisorState})
	}
	return &Engine{
		Store:      &image.Store{Root: filepath.Join(home, "images"), IDShift: layout.DefaultIDBase},
		Backends:   bs,
		Key:        priv,
		ReceiptDir: t.TempDir(),
		Version:    "test",
	}, pub
}

func forEachBackend(t *testing.T, e *Engine, f func(t *testing.T, backend string)) {
	for _, name := range e.BackendNames() {
		t.Run(name, func(t *testing.T) { f(t, name) })
	}
}

func start(t *testing.T, e *Engine, backend string, p policy.Policy) *Session {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	s, err := e.Start(ctx, backend, testImage, p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Stop(context.Background()) })
	return s
}

func runOK(t *testing.T, s *Session, argv ...string) Output {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	o, err := s.Run(ctx, argv)
	if err != nil {
		t.Fatalf("%v: %v", argv, err)
	}
	return o
}

func TestEchoAndReceipt(t *testing.T) {
	e, pub := newTestEngine(t)
	forEachBackend(t, e, func(t *testing.T, backend string) {
		s := start(t, e, backend, policy.Default())
		o := runOK(t, s, "sh", "-c", "echo hello; id -u; hostname; echo data > /workspace/out.txt")
		if o.Result.ExitCode != 0 {
			t.Fatalf("exit %d, stderr %s", o.Result.ExitCode, o.Result.Stderr)
		}
		lines := strings.Split(strings.TrimSpace(string(o.Result.Stdout)), "\n")
		if len(lines) != 3 || lines[0] != "hello" || lines[1] != "0" || lines[2] != "sandbox" {
			t.Fatalf("stdout %q", o.Result.Stdout)
		}
		data, err := os.ReadFile(o.ReceiptPath)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := receipt.Verify(data, pub)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, en := range rec.Diff.Entries {
			if en.Path == "workspace/out.txt" || en.Path == "/workspace/out.txt" {
				found = en.Op == "add"
			}
		}
		if !found {
			t.Fatalf("diff does not show workspace/out.txt as added: %+v", rec.Diff.Entries)
		}
		if rec.Image.Digest == "" || rec.Backend != backend {
			t.Fatalf("receipt %+v", rec)
		}
	})
}

func TestExitStatus(t *testing.T) {
	e, pub := newTestEngine(t)
	forEachBackend(t, e, func(t *testing.T, backend string) {
		s := start(t, e, backend, policy.Default())
		// 128 is also what runsc ends with when it fails itself.
		for _, want := range []int{7, 128} {
			o := runOK(t, s, "sh", "-c", fmt.Sprintf("exit %d", want))
			if o.Result.ExitCode != want {
				t.Fatalf("exit %d, want %d; stderr %q", o.Result.ExitCode, want, o.Result.Stderr)
			}
			rec, err := receipt.Verify(o.Envelope, pub)
			if err != nil {
				t.Fatal(err)
			}
			if rec.ExitCode != want {
				t.Errorf("the receipt says exit %d, want %d", rec.ExitCode, want)
			}
		}
	})
}

// TestAProgramThatIsNotInTheImage runs nothing, so there is nothing to sign,
// and the session goes on.
func TestAProgramThatIsNotInTheImage(t *testing.T) {
	e, _ := newTestEngine(t)
	forEachBackend(t, e, func(t *testing.T, backend string) {
		s := start(t, e, backend, policy.Default())
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		o, err := s.Run(ctx, []string{"/nosuch"})
		if err == nil {
			t.Errorf("no error, exit %d, stderr %q", o.Result.ExitCode, o.Result.Stderr)
		}
		noReceipt(t, e, s)
		if o := runOK(t, s, "true"); o.Result.ExitCode != 0 {
			t.Errorf("the next command: exit %d, stderr %q", o.Result.ExitCode, o.Result.Stderr)
		}
	})
}

// TestASentryKilledUnderACommand takes the processes of a gVisor command away:
// the status that is left is that of the Sentry, and nothing is signed.
func TestASentryKilledUnderACommand(t *testing.T) {
	e, _ := newTestEngine(t)
	if _, ok := e.Backends["gvisor"]; !ok {
		t.Skip("no runsc in PATH")
	}
	s := start(t, e, "gvisor", policy.Default())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	killed := make(chan error, 1)
	go func() {
		started := filepath.Join(s.Sandbox().(*gvisor.Sandbox).Merged(), "workspace", "started")
		for ctx.Err() == nil {
			if _, err := os.Stat(started); err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		killed <- os.WriteFile(filepath.Join(cgroup.DefaultParent, s.Sandbox().ID()+"-1", "cgroup.kill"), []byte("1"), 0)
	}()
	o, err := s.Run(ctx, []string{"sh", "-c", "touch /workspace/started; sleep 60"})
	cancel()
	if kerr := <-killed; kerr != nil {
		t.Fatalf("kill: %v, run: %v", kerr, err)
	}
	if err == nil {
		t.Errorf("no error, exit %d, killed %q, stderr %q", o.Result.ExitCode, o.Result.Killed, o.Result.Stderr)
	}
	noReceipt(t, e, s)
}

func noReceipt(t *testing.T, e *Engine, s *Session) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(e.ReceiptDir, s.ID+"-*.json"))
	if err != nil || len(files) != 0 {
		t.Errorf("receipts written: %v (%v)", files, err)
	}
}

func TestReadOnlyRoot(t *testing.T) {
	e, _ := newTestEngine(t)
	forEachBackend(t, e, func(t *testing.T, backend string) {
		s := start(t, e, backend, policy.Default())
		o := runOK(t, s, "sh", "-c", "touch /etc/x 2>/dev/null && echo writable || echo readonly; touch /tmp/ok && echo tmp-ok")
		if got := strings.TrimSpace(string(o.Result.Stdout)); got != "readonly\ntmp-ok" {
			t.Fatalf("stdout %q stderr %q", got, o.Result.Stderr)
		}
	})
}

func TestSnapshotRestore(t *testing.T) {
	e, _ := newTestEngine(t)
	forEachBackend(t, e, func(t *testing.T, backend string) {
		s := start(t, e, backend, policy.Default())
		runOK(t, s, "sh", "-c", "echo one > /workspace/f")
		snap, err := s.Snapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		runOK(t, s, "sh", "-c", "echo two > /workspace/f; rm -f /workspace/g")
		if err := s.Restore(context.Background(), snap); err != nil {
			t.Fatal(err)
		}
		o := runOK(t, s, "cat", "/workspace/f")
		if strings.TrimSpace(string(o.Result.Stdout)) != "one" {
			t.Fatalf("after restore: %q", o.Result.Stdout)
		}
		if err := s.Restore(context.Background(), "image"); err != nil {
			t.Fatal(err)
		}
		o = runOK(t, s, "sh", "-c", "test -e /workspace/f && echo present || echo absent")
		if strings.TrimSpace(string(o.Result.Stdout)) != "absent" {
			t.Fatalf("after restore to image: %q", o.Result.Stdout)
		}
	})
}

// TestTmpWithAWritableRoot holds /tmp to what the rest of a writable root does:
// what a command writes there is in the diff, in a snapshot and there for the
// next command.
func TestTmpWithAWritableRoot(t *testing.T) {
	e, _ := newTestEngine(t)
	forEachBackend(t, e, func(t *testing.T, backend string) {
		p := policy.Default()
		p.Filesystem.ReadOnlyRoot = false
		s := start(t, e, backend, p)
		o := runOK(t, s, "sh", "-c", "echo one > /tmp/kept")
		listed := false
		for _, en := range o.Receipt.Diff.Entries {
			if strings.TrimPrefix(en.Path, "/") == "tmp/kept" {
				listed = en.Op == "add"
			}
		}
		if !listed {
			t.Errorf("the diff does not show tmp/kept as added: %+v", o.Receipt.Diff.Entries)
		}
		if o = runOK(t, s, "cat", "/tmp/kept"); string(o.Result.Stdout) != "one\n" {
			t.Fatalf("the next command reads %q, stderr %q", o.Result.Stdout, o.Result.Stderr)
		}
		snap, err := s.Snapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		runOK(t, s, "sh", "-c", "echo two > /tmp/kept")
		if err := s.Restore(context.Background(), snap); err != nil {
			t.Fatal(err)
		}
		if o = runOK(t, s, "cat", "/tmp/kept"); string(o.Result.Stdout) != "one\n" {
			t.Errorf("after restore: %q, stderr %q", o.Result.Stdout, o.Result.Stderr)
		}
	})
}

// TestSnapshotChain takes a second snapshot on top of the first: the second
// must still hold what only the first one has, and the first stays restorable.
func TestSnapshotChain(t *testing.T) {
	e, _ := newTestEngine(t)
	forEachBackend(t, e, func(t *testing.T, backend string) {
		s := start(t, e, backend, policy.Default())
		snapshot := func(script string) string {
			runOK(t, s, "sh", "-c", script)
			id, err := s.Snapshot(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			return id
		}
		first := snapshot("echo a > /workspace/a; echo one > /workspace/f")
		second := snapshot("echo b > /workspace/b; echo two > /workspace/f")
		runOK(t, s, "sh", "-c", "rm -f /workspace/a /workspace/b; echo three > /workspace/f")

		for _, tc := range []struct {
			id   string
			want string
		}{
			{second, "a b f\ntwo"},
			{first, "a f\none"},
		} {
			if err := s.Restore(context.Background(), tc.id); err != nil {
				t.Fatal(err)
			}
			o := runOK(t, s, "sh", "-c", "cd /workspace && echo *; cat f")
			if got := strings.TrimSpace(string(o.Result.Stdout)); got != tc.want {
				t.Errorf("after restore to %s: %q, want %q", tc.id, got, tc.want)
			}
		}
	})
}

func TestLimits(t *testing.T) {
	e, _ := newTestEngine(t)
	forEachBackend(t, e, func(t *testing.T, backend string) {
		p := policy.Default()
		p.Limits.Wall = "2s"
		s := start(t, e, backend, p)
		o := runOK(t, s, "sleep", "30")
		if o.Result.Killed != "wall-timeout" {
			t.Fatalf("killed %q exit %d", o.Result.Killed, o.Result.ExitCode)
		}

		p = policy.Default()
		p.Limits.Memory = "64MiB"
		s = start(t, e, backend, p)
		// Grow a shell string until the cgroup OOM-kills the sandbox.
		o = runOK(t, s, "sh", "-c", `x=aaaaaaaaaaaaaaaa; while :; do x="$x$x"; done`)
		if o.Result.Killed != "oom" {
			t.Fatalf("memory hog: killed %q exit %d stats %+v", o.Result.Killed, o.Result.ExitCode, o.Result.Stats)
		}
		if o.Result.Stats.MemoryPeakBytes > 64<<20*105/100 {
			t.Fatalf("memory peak %d over the limit", o.Result.Stats.MemoryPeakBytes)
		}

		p = policy.Default()
		p.Limits.CPU = 0.2
		p.Limits.Wall = "5s"
		s = start(t, e, backend, p)
		// A loop that never waits takes a whole CPU where nothing holds it
		// back: at a fifth of one it stays well under half of the run.
		o = runOK(t, s, "sh", "-c", "while :; do :; done")
		used := time.Duration(o.Result.Stats.CPUUsageUsec) * time.Microsecond
		if o.Result.Killed != "wall-timeout" || used <= 0 || used > o.Result.Duration/2 {
			t.Fatalf("busy loop: killed %q, %v of CPU in %v", o.Result.Killed, used, o.Result.Duration)
		}
	})
}

func TestNetworkNone(t *testing.T) {
	e, _ := newTestEngine(t)
	forEachBackend(t, e, func(t *testing.T, backend string) {
		s := start(t, e, backend, policy.Default())
		o := runOK(t, s, "sh", "-c", "ip -o link 2>/dev/null | wc -l; nc -w 2 1.1.1.1 80 </dev/null && echo connected || echo refused")
		if !strings.Contains(string(o.Result.Stdout), "refused") {
			t.Fatalf("stdout %q", o.Result.Stdout)
		}
	})
}

func TestNetworkAllowlist(t *testing.T) {
	if os.Getenv("SANDMETER_NET_TESTS") == "" {
		t.Skip("set SANDMETER_NET_TESTS=1 to test egress (needs internet and IP forwarding)")
	}
	e, _ := newTestEngine(t)
	forEachBackend(t, e, func(t *testing.T, backend string) {
		p := policy.Default()
		p.Network = policy.Network{Mode: "allowlist", Allow: []string{"1.1.1.1:80"}}
		s := start(t, e, backend, p)
		o := runOK(t, s, "sh", "-c",
			"nc -w 3 1.1.1.1 80 </dev/null && echo allowed-ok || echo allowed-fail; "+
				"nc -w 3 1.0.0.1 80 </dev/null && echo denied-open || echo denied-ok")
		out := string(o.Result.Stdout)
		if !strings.Contains(out, "allowed-ok") || !strings.Contains(out, "denied-ok") {
			t.Fatalf("stdout %q stderr %q", out, o.Result.Stderr)
		}
		var sawAllowed, sawDenied bool
		for _, c := range o.Result.Connections {
			if c.DstIP == "1.1.1.1" && c.Allowed {
				sawAllowed = true
			}
			if c.DstIP == "1.0.0.1" && !c.Allowed {
				sawDenied = true
			}
		}
		if !sawAllowed || !sawDenied {
			t.Fatalf("connection log %+v", o.Result.Connections)
		}
	})
}

// TestHardening holds a sandboxed command to what the README and the threat
// model promise about it: a syscall filter, no_new_privs, the short list of
// capabilities and, on the native backend, the masks of /proc.
func TestHardening(t *testing.T) {
	e, _ := newTestEngine(t)
	forEachBackend(t, e, func(t *testing.T, backend string) {
		s := start(t, e, backend, policy.Default())
		o := runOK(t, s, "grep", "-E", "^(CapBnd|NoNewPrivs|Seccomp):", "/proc/self/status")
		got := map[string]string{}
		for _, line := range strings.Split(string(o.Result.Stdout), "\n") {
			if f := strings.Fields(line); len(f) == 2 {
				got[f[0]] = f[1]
			}
		}
		for field, want := range map[string]string{
			// CHOWN, DAC_OVERRIDE, FOWNER, FSETID, KILL, SETGID, SETUID,
			// SETPCAP, NET_BIND_SERVICE, SYS_CHROOT and AUDIT_WRITE.
			"CapBnd:":     "00000000200405fb",
			"NoNewPrivs:": "1",
			"Seccomp:":    "2",
		} {
			if got[field] != want {
				t.Errorf("%s %q, want %q (stderr %q)", field, got[field], want, o.Result.Stderr)
			}
		}
		// gVisor serves a /proc of its own: there is no host file to mask.
		if backend != "native" {
			return
		}
		o = runOK(t, s, "sh", "-c",
			`for f in kallsyms kcore keys sched_debug sysrq-trigger timer_list; do
				if [ -e /proc/$f ] && [ ! -c /proc/$f ]; then echo "unmasked /proc/$f"; fi
			done
			awk '$5 ~ /^\/proc\/(bus|fs|irq|sys)$/ && $6 ~ /^ro(,|$)/ { print "ro", $5 }' /proc/self/mountinfo | sort`)
		if want := "ro /proc/bus\nro /proc/fs\nro /proc/irq\nro /proc/sys\n"; string(o.Result.Stdout) != want {
			t.Errorf("masks of /proc: %q, want %q (stderr %q)", o.Result.Stdout, want, o.Result.Stderr)
		}
	})
}
