package testhost

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// What a copy of this test binary, started through Main, is told.
const (
	helperScope = "SANDMETER_TESTHOST_HELPER_SCOPE" // the fixture scope, as JSON
	helperEUID  = "SANDMETER_TESTHOST_HELPER_EUID"  // the user the copy takes itself for
	helperLeak  = "SANDMETER_TESTHOST_HELPER_LEAK"  // set: the test leaves a cgroup
	helperAsk   = "SANDMETER_TESTHOST_HELPER_ASK"   // set: the test calls Require
)

// mainHelper is what TestMain does in a copy of this binary that stands for
// a root test binary: it hands over to Main, which is the function the
// real ones hand over to, with the scope of a fixture and the user the
// parent chose.
func mainHelper(m *testing.M, private string) int {
	defer os.Remove(private)
	patience = 0
	if v := os.Getenv(helperEUID); v != "" {
		euid, err := strconv.Atoi(v)
		if err != nil {
			panic(err)
		}
		realHost.geteuid = func() int { return euid }
	}
	var scope Scope
	if err := json.Unmarshal([]byte(os.Getenv(helperScope)), &scope); err != nil {
		panic(err)
	}
	scope.Self = 100
	return Main(m, scope)
}

// TestHelperMain is the only test the copy runs.
func TestHelperMain(t *testing.T) {
	if os.Getenv(helperEnv) != "main" {
		t.Skip("runs only in the copy of this binary that TestMainThroughTheExportedFunction starts")
	}
	var scope Scope
	if err := json.Unmarshal([]byte(os.Getenv(helperScope)), &scope); err != nil {
		t.Fatal(err)
	}
	if os.Getenv(helperLeak) != "" {
		write(t, scope.Sys, "fs/cgroup/sandmeter/leaked/cgroup.procs", "")
	}
	if os.Getenv(helperAsk) != "" {
		Require(t)
	}
}

// TestMainThroughTheExportedFunction runs Main itself, in a copy of this
// binary, and judges what the copy exits with. The cases of mainRun are
// tested one by one elsewhere; what only this test shows is the wiring of
// Main: that it compares the host where the user is root and nowhere else,
// reads SANDMETER_REQUIRE, counts the tests that got past Require and
// compares the scopes it was given.
func TestMainThroughTheExportedFunction(t *testing.T) {
	for _, tc := range []struct {
		name    string
		euid    string
		require string
		leak    bool
		ask     bool
		want    int
		stderr  string
	}{
		{name: "root, a clean run", euid: "0", require: "root", ask: true, want: 0},
		{name: "root, a passing run that left a cgroup", euid: "0", require: "root", ask: true, leak: true, want: 1,
			stderr: "did not leave the host as they found it:\n+ cgroup: sandmeter/leaked"},
		{name: "root, nothing asked the host for anything where root is required", euid: "0", require: "root", want: 1,
			stderr: "nothing was verified"},
		{name: "root, nothing asked and nothing required", euid: "0", want: 0},
		{name: "root, a misspelt requirement", euid: "0", require: "rot", want: 1, stderr: `names "rot"`},
		{name: "not root: the host is not compared", euid: "1000", require: "root", ask: true, leak: true, want: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := fixture(t)
			scopeJSON, err := json.Marshal(scope)
			if err != nil {
				t.Fatal(err)
			}
			env := []string{
				helperEnv + "=main",
				helperScope + "=" + string(scopeJSON),
				helperEUID + "=" + tc.euid,
				EnvRequire + "=" + tc.require,
				"PATH=" + os.Getenv("PATH"),
				"TMPDIR=" + t.TempDir(),
			}
			if tc.leak {
				env = append(env, helperLeak+"=1")
			}
			if tc.ask {
				env = append(env, helperAsk+"=1")
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestHelperMain$", "-test.count=1")
			cmd.Env = env
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			got := 0
			if err := cmd.Run(); err != nil {
				var ee *exec.ExitError
				if !errors.As(err, &ee) {
					t.Fatal(err)
				}
				got = ee.ExitCode()
			}
			if got != tc.want {
				t.Errorf("status %d, want %d; stderr:\n%s", got, tc.want, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.stderr) {
				t.Errorf("stderr lacks %q:\n%s", tc.stderr, stderr.String())
			}
		})
	}
}

// TestComparisonsWaitForTheKernel: the two places that compare the host,
// AssertClean and Main, give a teardown that the kernel is still finishing
// the time it needs, and report what stays. The other tests set the wait to
// nothing; here it is on.
func TestComparisonsWaitForTheKernel(t *testing.T) {
	old := patience
	patience = time.Second
	t.Cleanup(func() { patience = old })

	// removeLater stands for the kernel finishing a teardown.
	removeLater := func(scope Scope, name string) {
		go func() {
			time.Sleep(100 * time.Millisecond)
			os.RemoveAll(filepath.Join(scope.Sys, "fs/cgroup/sandmeter", name))
		}()
	}

	t.Run("AssertClean", func(t *testing.T) {
		scope := fixture(t)
		rec := &recorder{}
		AssertClean(rec, scope)
		write(t, scope.Sys, "fs/cgroup/sandmeter/dying/cgroup.procs", "")
		removeLater(scope, "dying")
		rec.finish()
		if len(rec.errors) != 0 {
			t.Errorf("a teardown the kernel finished within the wait is reported: %v", rec.errors)
		}

		stays := &recorder{}
		AssertClean(stays, scope)
		write(t, scope.Sys, "fs/cgroup/sandmeter/staying/cgroup.procs", "")
		start := time.Now()
		stays.finish()
		if len(stays.errors) != 1 || !strings.Contains(stays.errors[0], "+ cgroup: sandmeter/staying") {
			t.Errorf("a leak is not reported: %v", stays.errors)
		}
		if time.Since(start) < patience {
			t.Errorf("a leak was reported after %v, before the wait was up", time.Since(start))
		}
	})

	t.Run("Main", func(t *testing.T) {
		scope := fixture(t)
		var stderr strings.Builder
		code := mainRun{
			run: func() int {
				write(t, scope.Sys, "fs/cgroup/sandmeter/dying/cgroup.procs", "")
				removeLater(scope, "dying")
				return 0
			},
			passed:  func() int64 { return 1 },
			compare: true,
			scope:   scope,
			stderr:  &stderr,
		}.do()
		if code != 0 || stderr.Len() != 0 {
			t.Errorf("a teardown the kernel finished within the wait fails the run: status %d, %q", code, stderr.String())
		}

		start := time.Now()
		code = mainRun{
			run: func() int {
				write(t, scope.Sys, "fs/cgroup/sandmeter/staying/cgroup.procs", "")
				return 0
			},
			passed:  func() int64 { return 1 },
			compare: true,
			scope:   scope,
			stderr:  &stderr,
		}.do()
		if code != 1 || !strings.Contains(stderr.String(), "+ cgroup: sandmeter/staying") {
			t.Errorf("a leak does not fail the run: status %d, %q", code, stderr.String())
		}
		if time.Since(start) < patience {
			t.Errorf("a leak was reported after %v, before the wait was up", time.Since(start))
		}
	})
}

// orderRecorder calls during each time the code under test calls Helper,
// which AssertClean's comparison does as its first act.
type orderRecorder struct {
	recorder
	during func()
}

func (r *orderRecorder) Helper() {
	if r.during != nil {
		r.during()
	}
}

// TestAssertCleanComparesBeforeItLetsGoOfTheHost: the comparison of a test
// is made while the lock on the host is still held. A lock given back first
// would let another test binary start its sandboxes between the end of the
// test and its comparison, and its mounts would be taken for this test's.
func TestAssertCleanComparesBeforeItLetsGoOfTheHost(t *testing.T) {
	scope := fixture(t)
	rec := &orderRecorder{}
	AssertClean(rec, scope)

	var other sync.WaitGroup
	took := make(chan bool, 1)
	rec.during = func() {
		rec.during = nil
		other.Add(1)
		got := make(chan func(), 1)
		go func() {
			defer other.Done()
			unlock, err := lockHost(lockPath())
			if err != nil {
				t.Error(err)
				return
			}
			got <- unlock
		}()
		select {
		case unlock := <-got:
			unlock()
			took <- true
		case <-time.After(150 * time.Millisecond):
			took <- false
		}
	}
	rec.finish()
	other.Wait()
	select {
	case free := <-took:
		if free {
			t.Error("the host lock was free while the comparison ran")
		}
	default:
		t.Error("the comparison did not run")
	}
}

// TestTheInternetIsProbed: the prerequisite is a registry that answers, not
// a declaration.
func TestTheInternetIsProbed(t *testing.T) {
	// Any answer counts, a refusal as the registries give an anonymous
	// request included.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	oldURL := registryURL
	t.Cleanup(func() { registryURL = oldURL })
	registryURL = server.URL + "/v2/"
	if err := reachRegistry(); err != nil {
		t.Errorf("a registry that answers 401: %v", err)
	}
	server.Close()
	// What was asked before is remembered: a runner without network waits
	// for the probe once.
	if err := reachRegistry(); err != nil {
		t.Errorf("the answer was not remembered: %v", err)
	}
	registryURL = server.URL + "/other"
	if err := reachRegistry(); err == nil {
		t.Error("a registry that is gone answers")
	}
	// And the real host asks it where the job requires the prerequisite.
	ok, why := realHost.has(Internet, map[string]bool{Internet: true})
	if ok || !strings.Contains(why, "no container registry answers at "+registryURL) {
		t.Errorf("has(internet) = %v, %q for an address nobody serves", ok, why)
	}
	if ok, _ := realHost.has(Internet, nil); ok {
		t.Error("the internet is assumed where nothing requires it")
	}
}

// TestSocketsUnderTheOlderRuntimeDirectory: /var/run/sandmeter is the same
// directory as /run/sandmeter under its older name, and a socket that
// listens on a path under one of them is the service's.
func TestSocketsUnderTheOlderRuntimeDirectory(t *testing.T) {
	scope := fixture(t)
	scope.Run = "/run"
	write(t, scope.Proc, "net/unix", unixHeader+
		"0000000000000000: 00000002 00000000 00010000 0001 01 1 /var/run/sandmeter/sandmeter.sock\n"+
		"0000000000000000: 00000002 00000000 00010000 0001 01 2 /run/sandmeter/sandmeter.sock\n"+
		"0000000000000000: 00000002 00000000 00010000 0001 01 3 /var/run/docker.sock\n"+
		"0000000000000000: 00000003 00000000 00000000 0001 03 4 /var/run/sandmeter/sandmeter.sock\n")
	want := "/run/sandmeter/sandmeter.sock|/var/run/sandmeter/sandmeter.sock"
	if got := strings.Join(sockets(scope), "|"); got != want {
		t.Errorf("sockets = %q, want %q", got, want)
	}
	// Under another runtime directory, as the tests of other packages use,
	// only that directory counts.
	scope.Run = t.TempDir()
	write(t, scope.Proc, "net/unix", unixHeader+
		"0000000000000000: 00000002 00000000 00010000 0001 01 1 /var/run/sandmeter/sandmeter.sock\n")
	if got := sockets(scope); len(got) != 0 {
		t.Errorf("a socket of the real /var/run is listed for a fixture: %q", got)
	}
}

// TestWhatCannotBeReadIsRecorded: a state root and a directory of the
// runtime directory that cannot be listed are lines of the snapshot, so that
// losing the ability to read one is a difference and not silence.
func TestWhatCannotBeReadIsRecorded(t *testing.T) {
	scope := fixture(t)
	before := Take(scope)

	// A state root that is not a directory: ENOTDIR, not "does not exist".
	notDir := filepath.Join(t.TempDir(), "state-file")
	write(t, filepath.Dir(notDir), filepath.Base(notDir), "")
	scope.StateRoots = append(scope.StateRoots, notDir)
	state := Take(scope).State
	if len(state) != 1 || !strings.HasPrefix(state[0], "! "+notDir+": ") {
		t.Errorf("State = %q", state)
	}
	if diff := strings.Join(before.Diff(Take(scope)), "\n"); !strings.Contains(diff, "+ state entry: ! "+notDir) {
		t.Errorf("Diff = %s", diff)
	}
	// A root that does not exist has no entries and is no error.
	scope.StateRoots = []string{filepath.Join(t.TempDir(), "absent")}
	if got := Take(scope).State; len(got) != 0 {
		t.Errorf("State of a root that does not exist = %q", got)
	}

	// A directory of the runtime directory that cannot be listed.
	if os.Geteuid() == 0 {
		t.Skip("root can list any directory")
	}
	write(t, scope.Run, "sandmeter/sandmeter.sock", "")
	dir := filepath.Join(scope.Run, "sandmeter")
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o755) })
	got := runtimeEntries(scope.Run)
	if len(got) != 2 || got[1] != dir || !strings.HasPrefix(got[0], "! "+dir+": ") {
		t.Errorf("runtimeEntries = %q", got)
	}
}
