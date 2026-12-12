package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/testhost"
)

// write creates a file of a fixture tree, with its directories.
func write(t *testing.T, root, name, content string) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const mountinfo = `22 28 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw
28 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw,discard
`

// host is a fixture of a quiet machine and the options that point the
// command at it.
type host struct {
	proc, sys, run, netns, state, runsc string
}

func newHost(t *testing.T) host {
	t.Helper()
	root := t.TempDir()
	h := host{
		proc:  filepath.Join(root, "proc"),
		sys:   filepath.Join(root, "sys"),
		run:   filepath.Join(root, "run"),
		netns: filepath.Join(root, "netns"),
		state: filepath.Join(root, "state"),
		runsc: filepath.Join(root, "bin", "runsc"),
	}
	write(t, h.proc, "self/mountinfo", mountinfo)
	write(t, h.proc, "1/mountinfo", mountinfo)
	write(t, h.proc, "1/stat", "1 (systemd) S 0 1 1 0 -1")
	write(t, h.sys, "fs/cgroup/sandmeter/cgroup.procs", "")
	write(t, h.sys, "class/net/lo/mtu", "65536")
	write(t, h.sys, "block/loop0/size", "0")
	if err := os.MkdirAll(h.state, 0o700); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h host) options() []string {
	return []string{"-proc", h.proc, "-sys", h.sys, "-run", h.run, "-netns", h.netns, "-runsc", h.runsc, "-state", h.state}
}

// snapshot runs "hoststate snapshot" on the fixture and returns the file.
func (h host) snapshot(t *testing.T, more ...string) string {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if code := run(append(append([]string{"snapshot"}, h.options()...), more...), &stdout, &stderr); code != statusClean {
		t.Fatalf("snapshot: status %d, stderr %q", code, stderr.String())
	}
	file := filepath.Join(t.TempDir(), "before.json")
	if err := os.WriteFile(file, stdout.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return file
}

func diffOf(t *testing.T, file string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = run([]string{"diff", "-wait", "0s", file}, &out, &errb)
	return code, out.String(), errb.String()
}

func TestSnapshotThenDiffOfAQuietHost(t *testing.T) {
	h := newHost(t)
	file := h.snapshot(t)
	code, stdout, stderr := diffOf(t, file)
	if code != statusClean || stdout != "" {
		t.Errorf("status %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "as the snapshot found it") {
		t.Errorf("stderr = %q", stderr)
	}
}

// TestDiffNamesEachKindOfLeftover: the round trip through the file keeps
// every kind of state, and the exit status and the lines say what a step
// left behind.
func TestDiffNamesEachKindOfLeftover(t *testing.T) {
	for _, tc := range []struct {
		name  string
		leave func(t *testing.T, h host)
		want  string
	}{
		{"mount", func(t *testing.T, h host) {
			write(t, h.proc, "self/mountinfo", mountinfo+"90 28 0:60 / /mnt/leak rw - overlay overlay rw\n")
		}, "+ mount: /mnt/leak overlay overlay\n"},
		{"host mount", func(t *testing.T, h host) {
			write(t, h.proc, "1/mountinfo", mountinfo+"90 28 0:60 / /mnt/leak rw - tmpfs tmpfs rw\n")
		}, "+ host mount: /mnt/leak tmpfs tmpfs\n"},
		{"cgroup", func(t *testing.T, h host) {
			write(t, h.sys, "fs/cgroup/sandmeter/0011/cgroup.procs", "")
		}, "+ cgroup: sandmeter/0011\n"},
		{"cgroup of a parent the script named", func(t *testing.T, h host) {
			write(t, h.sys, "fs/cgroup/ci-parent/0011/cgroup.procs", "")
		}, "+ cgroup: ci-parent/0011\n"},
		{"network link", func(t *testing.T, h host) {
			write(t, h.sys, "class/net/veth0/mtu", "1500")
		}, "+ network link: veth0\n"},
		{"network namespace", func(t *testing.T, h host) {
			write(t, h.netns, "sm-test", "")
		}, "+ network namespace: sm-test\n"},
		{"loop device", func(t *testing.T, h host) {
			write(t, h.sys, "block/loop0/loop/backing_file", "/var/lib/sandmeter/disk.img\n")
		}, "+ loop device: loop0 /var/lib/sandmeter/disk.img\n"},
		{"process", func(t *testing.T, h host) {
			write(t, h.proc, "4242/stat", "4242 (sandmeterd) S 1 4242 4242 0 -1")
		}, "+ process: sandmeterd (pid 4242, named sandmeter* or runsc*)\n"},
		{"state entry", func(t *testing.T, h host) {
			write(t, h.state, "0011/owner", "")
		}, "+ state entry: STATE/0011\n"},
		{"runtime entry", func(t *testing.T, h host) {
			write(t, h.run, "sandmeter/sandmeter.sock", "")
		}, "+ runtime entry: RUN/sandmeter\n+ runtime entry: RUN/sandmeter/sandmeter.sock\n"},
		{"listening socket", func(t *testing.T, h host) {
			write(t, h.proc, "net/unix", "Num       RefCount Protocol Flags    Type St Inode Path\n"+
				"0000000000000000: 00000002 00000000 00010000 0001 01 4242 "+h.run+"/sandmeter/sandmeter.sock\n")
		}, "+ listening socket: RUN/sandmeter/sandmeter.sock\n"},
		{"runsc sandbox", func(t *testing.T, h host) {
			write(t, filepath.Dir(h.runsc), "runsc", "#!/bin/sh\necho 0123abcd\n")
			if err := os.Chmod(h.runsc, 0o755); err != nil {
				t.Fatal(err)
			}
		}, "+ runsc sandbox: 0123abcd (default directory)\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t)
			file := h.snapshot(t, "-cgroup", "ci-parent")
			tc.leave(t, h)
			code, stdout, stderr := diffOf(t, file)
			want := strings.NewReplacer("STATE", h.state, "RUN", h.run).Replace(tc.want)
			if code != statusDiffers || stdout != want {
				t.Errorf("status %d, stdout %q, want status %d and %q (stderr %q)", code, stdout, statusDiffers, want, stderr)
			}
		})
	}
}

// TestDiffRefusesWhatItCannotCompare: a file that is not a snapshot, or one
// another user took, must never read as "nothing differs".
func TestDiffRefusesWhatItCannotCompare(t *testing.T) {
	h := newHost(t)
	good, err := os.ReadFile(h.snapshot(t))
	if err != nil {
		t.Fatal(err)
	}
	otherUser := strings.Replace(string(good), `"uid": `+strconv.Itoa(os.Geteuid()), `"uid": `+strconv.Itoa(os.Geteuid()+1), 1)
	if otherUser == string(good) {
		t.Fatalf("the record does not hold the uid of its author:\n%s", good)
	}
	for _, tc := range []struct {
		name, content, want string
	}{
		{"an empty file, as a failed redirection leaves", "", "not a host-state record"},
		{"another format", `{"format":"sandmeter.hoststate/v0"}`, "format"},
		{"a field this build does not know", `{"format":"` + testhost.RecordFormat + `","surprise":1}`, "not a host-state record"},
		{"two records", string(good) + string(good), "data after the record"},
		{"a record of another user", otherUser, "take and compare as one user"},
	} {
		file := filepath.Join(t.TempDir(), "before.json")
		if err := os.WriteFile(file, []byte(tc.content), 0o644); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := diffOf(t, file)
		if code != statusFailed || stdout != "" || !strings.Contains(stderr, tc.want) {
			t.Errorf("%s: status %d, stdout %q, stderr %q, want status %d and %q", tc.name, code, stdout, stderr, statusFailed, tc.want)
		}
	}
	if code, _, stderr := diffOf(t, filepath.Join(t.TempDir(), "absent.json")); code != statusFailed || stderr == "" {
		t.Errorf("a missing file: status %d, stderr %q", code, stderr)
	}
}

// TestSnapshotSaysWhatItCouldNotRead: a kind of state that cannot be read is
// compared as the same error twice, which finds nothing. The log must show
// where the comparison is blind.
func TestSnapshotSaysWhatItCouldNotRead(t *testing.T) {
	h := newHost(t)
	if err := os.Remove(filepath.Join(h.proc, "1/mountinfo")); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run(append([]string{"snapshot"}, h.options()...), &stdout, &stderr); code != statusClean {
		t.Fatalf("status %d, stderr %q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "hoststate: not read, so not compared: host mount: ") {
		t.Errorf("stderr = %q", stderr.String())
	}
	if _, err := testhost.ReadRecord(&stdout); err != nil {
		t.Errorf("the record is not written whole: %v", err)
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"status"},
		{"snapshot", "extra"},
		{"snapshot", "-no-such-option"},
		{"diff"},
		{"diff", "a.json", "b.json"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != statusFailed || stdout.Len() != 0 || !strings.Contains(stderr.String(), "usage: hoststate") {
			t.Errorf("%q: status %d, stdout %q, stderr %q", args, code, stdout.String(), stderr.String())
		}
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"help"}, &stdout, &stderr); code != statusClean || !strings.Contains(stdout.String(), "usage: hoststate") {
		t.Errorf("help: status %d, stdout %q", code, stdout.String())
	}
}

// TestSnapshotOfThisHost reads the real machine, which the command only
// ever reads, as whoever runs the tests: the record names the default state
// directory and holds the mount table.
func TestSnapshotOfThisHost(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"snapshot"}, &stdout, &stderr); code != statusClean {
		t.Fatalf("status %d, stderr %q", code, stderr.String())
	}
	record, err := testhost.ReadRecord(&stdout)
	if err != nil {
		t.Fatal(err)
	}
	if len(record.Snapshot.Mounts) == 0 {
		t.Error("the record holds no mount")
	}
	if len(record.Scope.StateRoots) != 1 || record.Scope.StateRoots[0] != "/var/lib/sandmeter/state" {
		t.Errorf("state roots = %q", record.Scope.StateRoots)
	}
	if record.UID != os.Geteuid() || record.Scope.Proc != "/proc" {
		t.Errorf("record = uid %d, proc %q", record.UID, record.Scope.Proc)
	}
}
