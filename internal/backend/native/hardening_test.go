//go:build linux

package native

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/caps"
)

// recordedLimits is a limits file as the kernel prints it for a process that
// the init has hardened and whose supervisor had no hard limit but the ones
// below: one line for each resource of the table and the three the table does
// not set. The values are written out here, not computed from the table, so
// that the table is compared with something.
var recordedLimits = []struct{ name, soft, hard, units string }{
	{"Max cpu time", "unlimited", "unlimited", "seconds"},
	{"Max file size", "unlimited", "unlimited", "bytes"},
	{"Max data size", "unlimited", "unlimited", "bytes"},
	{"Max stack size", "8388608", "unlimited", "bytes"},
	{"Max core file size", "1", "1", "bytes"},
	{"Max resident set", "unlimited", "unlimited", "bytes"},
	{"Max processes", "unlimited", "unlimited", "processes"},
	{"Max open files", "4096", "4096", "files"},
	{"Max locked memory", "8388608", "8388608", "bytes"},
	{"Max address space", "unlimited", "unlimited", "bytes"},
	{"Max file locks", "unlimited", "unlimited", "locks"},
	{"Max pending signals", "65536", "65536", "signals"},
	{"Max msgqueue size", "819200", "819200", "bytes"},
	{"Max nice priority", "0", "0", ""},
	{"Max realtime priority", "0", "0", ""},
	{"Max realtime timeout", "unlimited", "unlimited", "us"},
}

// limitsFile writes the limits file of the recorded process, with the lines
// named in override ("soft hard") changed.
func limitsFile(override map[string]string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%-25s %-20s %-20s %-10s\n", "Limit", "Soft Limit", "Hard Limit", "Units")
	for _, l := range recordedLimits {
		soft, hard := l.soft, l.hard
		if o, ok := override[l.name]; ok {
			soft, hard, _ = strings.Cut(o, " ")
		}
		fmt.Fprintf(&b, "%-25s %-20s %-20s %-10s\n", l.name, soft, hard, l.units)
	}
	return b.String()
}

func noHardLimit(int) (uint64, error) { return unlimited, nil }

// The table of limits is what a recorded limits file shows when the
// supervisor had no ceiling of its own.
func TestTheLimitTableIsWhatTheKernelShows(t *testing.T) {
	recorded, err := parseLimits(limitsFile(nil))
	if err != nil {
		t.Fatal(err)
	}
	want, err := wantedLimits(noHardLimit)
	if err != nil {
		t.Fatal(err)
	}
	if len(want) != len(limitTable()) {
		t.Fatalf("%d lines wanted for a table of %d limits: two entries share a name", len(want), len(limitTable()))
	}
	for name, w := range want {
		if got, ok := recorded[name]; !ok || got != w {
			t.Errorf("%q: the table gives %s, the recorded file %s (present %v)", name, formatLimit(w), formatLimit(got), ok)
		}
	}
}

// The names of the table are the names of this kernel's limits file, and the
// calls of the table work on it: a name that is wrong would make every
// command fail its check.
func TestTheLimitNamesAreTheKernels(t *testing.T) {
	b, err := os.ReadFile("/proc/self/limits")
	if err != nil {
		t.Skipf("no /proc/self/limits: %v", err)
	}
	real, err := parseLimits(string(b))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range limitTable() {
		got, ok := real[l.Name]
		if !ok {
			t.Errorf("the kernel's limits file has no line %q", l.Name)
			continue
		}
		var lim unix.Rlimit
		if err := unix.Getrlimit(l.Resource, &lim); err != nil {
			t.Errorf("%q: %v", l.Name, err)
			continue
		}
		if got != (limitPair{Soft: lim.Cur, Hard: lim.Max}) {
			t.Errorf("%q: the file says %s, getrlimit %d and %d", l.Name, formatLimit(got), lim.Cur, lim.Max)
		}
	}
}

func TestLimitsAreNeverRaisedAboveWhatWasInherited(t *testing.T) {
	core := processLimit{Name: "core", Soft: 1, Hard: 1}
	stack := processLimit{Name: "stack", Soft: 8 << 20, Hard: unlimited}
	for _, tc := range []struct {
		l          processLimit
		inherited  uint64
		soft, hard uint64
	}{
		{core, unlimited, 1, 1},
		{core, 0, 0, 0}, // a hard limit of 0 stays 0
		{stack, unlimited, 8 << 20, unlimited},
		{stack, 1 << 20, 1 << 20, 1 << 20},
		{stack, 64 << 20, 8 << 20, 64 << 20},
		{processLimit{Name: "none", Soft: unlimited, Hard: unlimited}, 5000, 5000, 5000},
		{processLimit{Name: "none", Soft: unlimited, Hard: unlimited}, unlimited, unlimited, unlimited},
	} {
		soft, hard := limitFor(tc.l, tc.inherited)
		if soft != tc.soft || hard != tc.hard {
			t.Errorf("%s with an inherited hard limit of %d: %d and %d, want %d and %d", tc.l.Name, tc.inherited, soft, hard, tc.soft, tc.hard)
		}
		if hard > tc.inherited || soft > hard {
			t.Errorf("%s: soft %d hard %d above what was inherited (%d)", tc.l.Name, soft, hard, tc.inherited)
		}
	}
	// A supervisor with a low ceiling on processes gives the sandbox that
	// ceiling, and the table is otherwise the same.
	want, err := wantedLimits(func(res int) (uint64, error) {
		if res == unix.RLIMIT_NPROC {
			return 100, nil
		}
		return unlimited, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := want["Max processes"]; got != (limitPair{100, 100}) {
		t.Errorf("processes: %s", formatLimit(got))
	}
	if got := want["Max core file size"]; got != (limitPair{1, 1}) {
		t.Errorf("core: %s", formatLimit(got))
	}
}

func TestParseLimits(t *testing.T) {
	got, err := parseLimits(limitsFile(nil))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]limitPair{
		"Max core file size":    {1, 1},
		"Max nice priority":     {0, 0}, // no units column
		"Max stack size":        {8 << 20, unlimited},
		"Max realtime priority": {0, 0},
	} {
		if got[name] != want {
			t.Errorf("%q: %s, want %s", name, formatLimit(got[name]), formatLimit(want))
		}
	}
	for _, tc := range []struct{ name, text string }{
		{"empty", ""},
		{"only the header", "Limit Soft Limit Hard Limit Units\n"},
		{"a name without values", "Limit\nMax core file size\n"},
		{"one value", "Limit\nMax core file size 1\n"},
		{"a value that is not one", "Limit\nMax core file size 1 x bytes\n"},
		{"a line twice", "Limit\nMax core file size 1 1 bytes\nMax core file size 1 1 bytes\n"},
	} {
		if _, err := parseLimits(tc.text); err == nil {
			t.Errorf("%s: no error", tc.name)
		}
	}
}

func TestOOMScoreOfASandbox(t *testing.T) {
	for _, tc := range []struct{ current, want int }{
		{-1000, 500}, {-900, 500}, {0, 500}, {499, 500}, {500, 500}, {501, 501}, {1000, 1000},
	} {
		if got := oomScoreFor(tc.current); got != tc.want {
			t.Errorf("a supervisor at %d: the sandbox gets %d, want %d", tc.current, got, tc.want)
		}
	}
}

func TestNiceAndSchedulingClass(t *testing.T) {
	for _, tc := range []struct{ raw, nice int }{{20, 0}, {40, -20}, {1, 19}, {25, -5}} {
		if got := priorityToNice(tc.raw); got != tc.nice {
			t.Errorf("getpriority %d is nice %d, got %d", tc.raw, tc.nice, got)
		}
	}
	for _, tc := range []struct {
		policy int
		normal bool
	}{
		{schedOther, true}, {schedBatch, true}, {schedIdle, true},
		{unix.SCHED_FIFO, false}, {unix.SCHED_RR, false}, {unix.SCHED_DEADLINE, false},
		{schedOther | schedResetOnFork, true}, {unix.SCHED_RR | schedResetOnFork, false},
	} {
		if got := normalClass(tc.policy); got != tc.normal {
			t.Errorf("policy %#x: normal %v, want %v", tc.policy, got, tc.normal)
		}
	}
}

// What the init sets on the whole process is checked on recorded trees,
// task by task and line by line.
func TestTheProcessWideSettingsAreRead(t *testing.T) {
	want := func() processWant {
		lim, err := wantedLimits(noHardLimit)
		if err != nil {
			t.Fatal(err)
		}
		return processWant{Umask: 0o22, Limits: lim, OOMScoreAtLeast: 500, CleanSignals: true}
	}
	good := statusFile(5, 2, 1, caps.Mask(), true)
	expect := func(w processWant) expectation {
		return expectation{Who: "the command", Caps: caps.Mask(), Seccomp: 2, Parent: 5, Process: &w}
	}

	t.Run("the recorded process passes", func(t *testing.T) {
		p, err := readProc(tree(testLeaf, 5, map[string]string{"7": good, "8": good}))
		if err != nil {
			t.Fatal(err)
		}
		if err := p.check(expect(want())); err != nil {
			t.Error(err)
		}
	})

	for _, tc := range []struct {
		name    string
		mutate  map[string]string
		status  string
		mention string
	}{
		{"the core limit lowered to 0", map[string]string{"limits": limitsFile(map[string]string{"Max core file size": "0 1"})}, "", `"Max core file size" at 0/1, want 1/1`},
		{"the core limit left unlimited", map[string]string{"limits": limitsFile(map[string]string{"Max core file size": "unlimited unlimited"})}, "", `"Max core file size" at unlimited/unlimited`},
		{"open files inherited", map[string]string{"limits": limitsFile(map[string]string{"Max open files": "1048576 1048576"})}, "", `"Max open files" at 1048576/1048576, want 4096/4096`},
		{"a low process limit that was not inherited", map[string]string{"limits": limitsFile(map[string]string{"Max processes": "64 64"})}, "", `"Max processes" at 64/64, want unlimited/unlimited`},
		{"locked memory", map[string]string{"limits": limitsFile(map[string]string{"Max locked memory": "unlimited unlimited"})}, "", `"Max locked memory"`},
		{"message queues", map[string]string{"limits": limitsFile(map[string]string{"Max msgqueue size": "1 1"})}, "", `"Max msgqueue size"`},
		{"pending signals", map[string]string{"limits": limitsFile(map[string]string{"Max pending signals": "1 1"})}, "", `"Max pending signals"`},
		{"a way to take a real-time priority", map[string]string{"limits": limitsFile(map[string]string{"Max realtime priority": "99 99"})}, "", `"Max realtime priority" at 99/99`},
		{"a way to lower the nice value", map[string]string{"limits": limitsFile(map[string]string{"Max nice priority": "40 40"})}, "", `"Max nice priority" at 40/40`},
		{"an OOM score the host gave", map[string]string{"oom_score_adj": "-900\n"}, "", "oom_score_adj -900, want at least 500"},
		{"a launcher's umask", nil, strings.Replace(good, "Umask:\t0022", "Umask:\t0077", 1), "umask 0077, want 0022"},
		{"no umask line", nil, strings.Replace(good, "Umask:\t0022\n", "", 1), "does not report its umask"},
		{"a signal ignored", nil, strings.Replace(good, "SigIgn:\t0000000000000000", "SigIgn:\t0000000000000001", 1), "ignores signals 0000000000000001"},
		{"a signal blocked", nil, strings.Replace(good, "SigBlk:\t0000000000000000", "SigBlk:\t0000000000000800", 1), "blocks signals 0000000000000800"},
		{"no signal lines", nil, strings.Replace(strings.Replace(good, "SigIgn:\t0000000000000000\n", "", 1), "SigBlk:\t0000000000000000\n", "", 1), "does not report its blocked signals"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := tree(testLeaf, 5, map[string]string{"7": good, "8": good})
			for file, text := range tc.mutate {
				m[file].Data = []byte(text)
			}
			if tc.status != "" {
				m["status"].Data = []byte(tc.status)
				m["task/7/status"].Data = []byte(tc.status)
			}
			p, err := readProc(m)
			if err != nil {
				t.Fatal(err)
			}
			err = p.check(expect(want()))
			if err == nil || !strings.Contains(err.Error(), tc.mention) {
				t.Fatalf("error %v, want one that holds %q", err, tc.mention)
			}
		})
	}

	// A signal blocked by a task that is not the main one is a Go thread
	// that was just made, and does not count: only the thread that executes
	// the command passes its mask on. A signal ignored is the process's and
	// counts on any task.
	t.Run("a new thread that has not unblocked its signals yet", func(t *testing.T) {
		busy := strings.Replace(good, "SigBlk:\t0000000000000000", "SigBlk:\tfffffffffffffffe", 1)
		m := tree(testLeaf, 5, map[string]string{"7": good, "8": busy})
		p, err := readProc(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.check(expect(want())); err != nil {
			t.Error(err)
		}
	})

	// The init is not asked for clean signals: its Go runtime catches them.
	t.Run("the init may block and ignore what its runtime does", func(t *testing.T) {
		initStatus := strings.Replace(statusFile(4242, 0, 1, caps.InitMask(), true), "SigIgn:\t0000000000000000", "SigIgn:\t0000000000004000", 1)
		p, err := readProc(tree(testLeaf, 4242, map[string]string{"1": initStatus}))
		if err != nil {
			t.Fatal(err)
		}
		w := want()
		w.CleanSignals = false
		if err := p.check(expectation{Who: "the init", Caps: caps.InitMask(), Seccomp: 0, Parent: 4242, Process: &w}); err != nil {
			t.Error(err)
		}
	})
}
