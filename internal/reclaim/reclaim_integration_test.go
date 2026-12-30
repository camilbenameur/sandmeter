//go:build integration && linux

package reclaim

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/testhost"
)

// The tests of this file kill the built commands while a sandbox runs and
// collect what they left. They need root, a runtime and a registry, and run on
// throwaway CI machines only.

func TestMain(m *testing.M) { os.Exit(testhost.Main(m)) }

const runDir = "/run/sandmeter"

// allowOne gives a sandbox a network, and needs no name to be resolved.
const allowOne = "[network]\nmode = \"allowlist\"\nallow = [\"192.0.2.1:80\"]\n"

// require declares what a test of this file needs, starts the comparison of
// the host and returns a policy file with a network.
func require(t *testing.T, more ...string) (policy string) {
	t.Helper()
	testhost.Require(t, append([]string{testhost.Root, testhost.Cgroup2, testhost.Overlay, testhost.Internet, testhost.Binaries}, more...)...)
	testhost.AssertClean(t, testhost.Scope{
		StateRoots: []string{runDir + "/net"},
		Binaries:   []string{testhost.Binary("sandmeter"), testhost.Binary("sandmeterd")},
		RunscRoots: []string{runDir + "/runsc"},
	})
	home := os.Getenv("SANDMETER_TEST_HOME")
	if home == "" {
		home = "/var/lib/sandmeter-test"
	}
	t.Setenv("SANDMETER_HOME", home)
	// The directories the first sandbox of a host makes and leaves.
	if _, err := os.Lstat(runDir); errors.Is(err, fs.ErrNotExist) {
		t.Cleanup(func() {
			_ = os.Remove(runDir + "/runsc/null-netns")
			for _, dir := range []string{runDir + "/runsc", runDir + "/net", runDir} {
				if err := os.Remove(dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("%s is not empty: %v", dir, err)
				}
			}
		})
	}
	// The comparison of the host does not see the tables.
	before := tables(t)
	t.Cleanup(func() {
		if after := tables(t); !slices.Equal(before, after) {
			t.Errorf("the nftables tables were %q and are %q", before, after)
		}
	})
	policy = filepath.Join(t.TempDir(), "policy.toml")
	if err := os.WriteFile(policy, []byte(allowOne), 0o600); err != nil {
		t.Fatal(err)
	}
	return policy
}

// onHost is a built command in the mount namespace of the host, where an
// operator starts it: the runner may have given this test one of its own.
func onHost(name string, args ...string) *exec.Cmd {
	return exec.Command("nsenter", append([]string{"--mount=/proc/1/ns/mnt", "--", testhost.Binary(name)}, args...)...)
}

func tables(t *testing.T) []string {
	t.Helper()
	out, err := exec.Command("nft", "list", "tables").CombinedOutput()
	if err != nil {
		t.Fatalf("nft list tables: %v\n%s", err, out)
	}
	var found []string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, " sandmeter_") {
			found = append(found, line)
		}
	}
	return found
}

// sandboxes lists the ids of the sandboxes that have a claim.
func sandboxes(t *testing.T) []string {
	t.Helper()
	names, err := list(runDir)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, name := range names {
		if id, ok := strings.CutSuffix(name, ".lock"); ok {
			ids = append(ids, id)
		}
	}
	return ids
}

func hostMounts(t *testing.T, id string) []string {
	t.Helper()
	data, err := os.ReadFile("/proc/1/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, runDir+"/"+id) {
			found = append(found, line)
		}
	}
	return found
}

// eventually waits for a condition of the host.
func eventually(t *testing.T, limit time.Duration, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(limit); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not within %v: %s", limit, what)
		}
	}
}

func exists(pid int) bool {
	_, err := os.Stat("/proc/" + strconv.Itoa(pid))
	return err == nil
}

// running is one "sandmeter run" whose command runs.
type running struct {
	client         *exec.Cmd
	worker         int
	id             string
	stdout, stderr bytes.Buffer
}

// start runs argv in a sandbox and returns when its cgroup holds processes and
// its network has its rules.
func start(t *testing.T, policy, backend string, argv ...string) *running {
	t.Helper()
	before := sandboxes(t)
	rules := len(tables(t))
	r := &running{}
	r.client = onHost("sandmeter", append([]string{"run", "-q", "-backend", backend, "-policy", policy, "--"}, argv...)...)
	r.client.Stdout, r.client.Stderr = &r.stdout, &r.stderr
	if err := r.client.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if r.client.ProcessState == nil {
			_ = r.client.Process.Kill()
			_ = r.client.Wait()
		}
		if t.Failed() {
			t.Logf("sandmeter run printed\n%s%s", r.stdout.String(), r.stderr.String())
		}
	})
	eventually(t, 3*time.Minute, "the command runs in its sandbox", func() bool {
		for _, id := range sandboxes(t) {
			if !slices.Contains(before, id) {
				r.id = id
			}
		}
		procs, err := os.ReadFile(filepath.Join("/sys/fs/cgroup/sandmeter", r.id+"-1", "cgroup.procs"))
		return r.id != "" && err == nil && len(procs) > 0 && len(tables(t)) > rules
	})
	r.worker = childOf(t, r.client.Process.Pid)
	return r
}

// childOf returns the one child of a process.
func childOf(t *testing.T, parent int) int {
	t.Helper()
	stats, err := filepath.Glob("/proc/[0-9]*/stat")
	if err != nil {
		t.Fatal(err)
	}
	var children []int
	for _, stat := range stats {
		data, err := os.ReadFile(stat)
		if err != nil {
			continue // it ended
		}
		// "pid (name) state ppid": the name may hold anything.
		fields := strings.Fields(string(data[bytes.LastIndexByte(data, ')')+1:]))
		if len(fields) > 1 && fields[1] == strconv.Itoa(parent) {
			pid, _ := strconv.Atoi(filepath.Base(filepath.Dir(stat)))
			children = append(children, pid)
		}
	}
	if len(children) != 1 {
		t.Fatalf("the client has the children %v, want one, its worker", children)
	}
	return children[0]
}

// gc runs the collector and returns what it says it removed.
func gc(t *testing.T) []string {
	t.Helper()
	cmd := onHost("sandmeterd", "gc")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil || stderr.Len() > 0 {
		t.Fatalf("sandmeterd gc: %v\n%s%s", err, stdout.String(), stderr.String())
	}
	return strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n")
}

// TestRootWhatAKilledRunLeavesIsCollected: whichever of its two processes is
// killed, something is left, and gc removes all of it.
func TestRootWhatAKilledRunLeavesIsCollected(t *testing.T) {
	for _, tc := range []struct{ backend, victim string }{
		{"native", "client"}, {"native", "worker"}, {"gvisor", "client"}, {"gvisor", "worker"},
	} {
		t.Run(tc.victim+" of "+tc.backend, func(t *testing.T) {
			var more []string
			if tc.backend == "gvisor" {
				more = append(more, testhost.Runsc)
			}
			policy := require(t, more...)
			r := start(t, policy, tc.backend, "sleep", "300")
			if tc.backend == "gvisor" {
				// Its processes are there before the sandbox has booted.
				time.Sleep(2 * time.Second)
			}
			if found := hostMounts(t, r.id); len(found) > 0 {
				t.Errorf("the sandbox shows among the mounts of the host: %q", found)
			}
			victim := r.client.Process.Pid
			if tc.victim == "worker" {
				victim = r.worker
			}
			if err := syscall.Kill(victim, syscall.SIGKILL); err != nil {
				t.Fatal(err)
			}
			_ = r.client.Wait()
			if code := r.client.ProcessState.ExitCode(); tc.victim == "worker" && code != 128+int(syscall.SIGKILL) {
				t.Errorf("the client of a killed worker exited with %d, want 137", code)
			}
			eventually(t, 15*time.Second, "the worker is gone", func() bool { return !exists(r.worker) })

			left := sandboxes(t)
			if !slices.Contains(left, r.id) || len(tables(t)) == 0 {
				t.Fatalf("nothing was left to collect (sandboxes %q, tables %q): the test would prove nothing", left, tables(t))
			}
			if got, want := gc(t), []string{"removed sandbox " + r.id, "removed network 0"}; !slices.Equal(got, want) {
				t.Errorf("gc printed %q, want %q", got, want)
			}
			// The comparison of the host that ends the test says the rest.
			if left := sandboxes(t); slices.Contains(left, r.id) {
				t.Errorf("still there: %q", left)
			}
			if _, err := os.Lstat(filepath.Join(runDir, r.id)); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the directory of the sandbox: %v, want none", err)
			}
			if got := gc(t); !slices.Equal(got, []string{""}) {
				t.Errorf("a second gc printed %q", got)
			}
		})
	}
}

// TestRootGCLeavesALiveSandboxAlone collects a dead sandbox, again and again,
// beside a live one, whose command must end as if nothing had happened.
func TestRootGCLeavesALiveSandboxAlone(t *testing.T) {
	policy := require(t)
	live := start(t, policy, "native", "sh", "-c", "sleep 8; echo alive > /tmp/f; cat /tmp/f")
	dead := start(t, policy, "native", "sleep", "300")
	if err := dead.client.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = dead.client.Wait()
	eventually(t, 15*time.Second, "the worker is gone", func() bool { return !exists(dead.worker) })
	if got, want := gc(t), []string{"removed sandbox " + dead.id, "removed network 1"}; !slices.Equal(got, want) {
		t.Errorf("gc printed %q, want %q", got, want)
	}
	for range 5 {
		if got := gc(t); !slices.Equal(got, []string{""}) {
			t.Errorf("gc printed %q with a live sandbox alone", got)
		}
	}
	if !exists(live.worker) || len(tables(t)) == 0 {
		t.Error("the live sandbox had ended before gc was done, or lost its rules: the test would prove nothing")
	}
	if err := live.client.Wait(); err != nil || live.stdout.String() != "alive\n" {
		t.Errorf("the live command ended with %v and printed %q, want success and \"alive\"", err, live.stdout.String())
	}
}

// TestRootAMountOnTheHostIsCollected: the MCP server still mounts in the mount
// namespace of the host, where the mount outlives it.
func TestRootAMountOnTheHostIsCollected(t *testing.T) {
	require(t)
	server := onHost("sandmeter", "mcp")
	var stderr bytes.Buffer
	server.Stderr = &stderr
	stdin, err := server.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := server.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if server.ProcessState == nil {
			_ = server.Process.Kill()
			_ = server.Wait()
		}
	})
	answers := bufio.NewScanner(stdout)
	answers.Buffer(nil, 1<<20)
	ask := func(id int, method, params string) string {
		t.Helper()
		fmt.Fprintf(stdin, `{"jsonrpc":"2.0","id":%d,"method":%q,"params":%s}`+"\n", id, method, params)
		for answers.Scan() {
			if strings.Contains(answers.Text(), fmt.Sprintf(`"id":%d`, id)) {
				return answers.Text()
			}
		}
		t.Fatalf("no answer to %s: %v\n%s", method, answers.Err(), stderr.String())
		return ""
	}
	ask(1, "initialize", `{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}`)
	fmt.Fprintln(stdin, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	answer := ask(2, "tools/call", `{"name":"start","arguments":{}}`)
	ids := sandboxes(t)
	if len(ids) != 1 {
		t.Fatalf("the server has the sandboxes %q, want one; it answered %s", ids, answer)
	}
	if len(hostMounts(t, ids[0])) == 0 {
		t.Fatal("the server mounts nothing on the host any more: this test can go")
	}
	if err := server.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = server.Wait()

	if got, want := gc(t), []string{"removed sandbox " + ids[0]}; !slices.Equal(got, want) {
		t.Errorf("gc printed %q, want %q", got, want)
	}
	if left := hostMounts(t, ids[0]); len(left) > 0 {
		t.Errorf("still mounted on the host: %q", left)
	}
}
