package testhost

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The parsers of this package read files that something else controls: the
// name of a process or of a mount source can be chosen by a process in a
// sandbox, and a record is a file a script keeps between two steps. Each
// target checks that no input makes a parser panic and that a snapshot of
// what was read agrees with itself. Their seeds run as ordinary tests.

// selfAgreement fails the fuzz test when a list of lines read from a file
// differs from itself in the comparison.
func selfAgreement(t *testing.T, kind string, s Snapshot) {
	t.Helper()
	if diff := s.Diff(s); len(diff) != 0 {
		t.Fatalf("a snapshot differs from itself in %s: %v", kind, diff)
	}
}

func FuzzReadRecord(f *testing.F) {
	scope := Scope{Proc: "/nonexistent/proc", Sys: "/nonexistent/sys", Run: "/nonexistent/run", NetnsDir: "/nonexistent/netns", Runsc: "/nonexistent/runsc", Self: 100}
	rec := NewRecord(scope)
	var good bytes.Buffer
	if err := rec.Write(&good); err != nil {
		f.Fatal(err)
	}
	f.Add(good.Bytes())
	f.Add([]byte(""))
	f.Add([]byte("{}"))
	f.Add([]byte(`{"format":"sandmeter.hoststate/v1"}`))
	f.Add([]byte(`{"format":"sandmeter.hoststate/v1","uid":-1,"scope":{"proc":"\u0000"},"snapshot":{"mounts":["a"],"processes":null}} {}`))
	f.Add([]byte(`{"format":"other/v9"}`))
	f.Add([]byte("\xff\xfe not json"))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := ReadRecord(bytes.NewReader(data))
		if err != nil {
			return
		}
		if got.Format != RecordFormat {
			t.Fatalf("a record of format %q was accepted", got.Format)
		}
		selfAgreement(t, "a record", got.Snapshot)
		// What was read is written and read again as it was.
		var again bytes.Buffer
		if err := got.Write(&again); err != nil {
			t.Fatal(err)
		}
		back, err := ReadRecord(&again)
		if err != nil {
			t.Fatalf("a record that was read does not read back: %v", err)
		}
		if !reflect.DeepEqual(back, got) {
			t.Fatalf("read back\n%+v\nwrote\n%+v", back, got)
		}
	})
}

func FuzzMounts(f *testing.F) {
	f.Add(mountinfo)
	f.Add("")
	f.Add("garbage line without a separator\n")
	f.Add("36 35 98:0 /root /mount/point rw - ext4\n")
	f.Add("36 35 98:0 /root /mnt\\040x rw shared:1 - overlay overlay rw,lowerdir=/a - b\n")
	f.Add(" - \n - - - - -\n\n\n")
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, content string) {
		path := filepath.Join(dir, "mountinfo")
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		lines := mounts(path)
		selfAgreement(t, "mounts", Snapshot{Mounts: lines})
		for _, line := range lines {
			if strings.Contains(line, "\n") {
				t.Fatalf("a line of a snapshot holds a newline: %q", line)
			}
		}
	})
}

func FuzzSockets(f *testing.F) {
	f.Add(unixHeader +
		"0000000000000000: 00000002 00000000 00010000 0001 01 4242 /run/sandmeter/sandmeter.sock\n" +
		"0000000000000000: 00000003 00000000 00000000 0001 03 4244 /run/sandmeter/sandmeter.sock\n" +
		"0000000000000000: 00000003 00000000 00000000 0001 03 4246\n" +
		"0000000000000000: 00000002 00000000 00010000 0001 01 4243 /var/run/sandmeter/old name.sock\n")
	f.Add("")
	f.Add(unixHeader)
	f.Add("0: 1 2 zz 4 5 6 /run/sandmeter/x\n")
	f.Add("0: 1 2 10000 4 5 6 /run/sandmeter/\x00\n")
	f.Add("   0:   1   2   10000   4   5   6    /run/sandmeter/ spaced   \n")
	proc := f.TempDir()
	f.Fuzz(func(t *testing.T, content string) {
		if err := os.MkdirAll(filepath.Join(proc, "net"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(proc, "net/unix"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		scope := Scope{Proc: proc, Run: "/run"}.withDefaults()
		lines := sockets(scope)
		selfAgreement(t, "sockets", Snapshot{Sockets: lines})
		for _, line := range lines {
			if !strings.HasPrefix(line, "/run/sandmeter") && !strings.HasPrefix(line, "/var/run/sandmeter") {
				t.Fatalf("a socket outside the runtime directory of sandmeter is listed: %q", line)
			}
		}
	})
}

// FuzzProcessStat feeds the parser of /proc/<pid>/stat and of the command
// line: the name of a process is whatever the process called itself.
func FuzzProcessStat(f *testing.F) {
	f.Add("200 (native.test) S 100 200 50 0 -1", "native.test\x00--flag\x00")
	f.Add("201 (runsc-sandbox) S 1 201 201 0 -1", "/usr/local/bin/runsc\x00run\x00")
	f.Add("202 (a) b) (c) S 1 202 202 0 -1", "")
	f.Add("203 (sandmeterd) S 1 203 203 0 -1", "sandmeterd")
	f.Add("204 () S", "\x00\x00")
	f.Add("205 (x", "x")
	f.Add("206 x) S 1", "x")
	f.Add("207 (x) S", "x")
	f.Add("208 (x) S notanumber 1", "/\x00")
	f.Add("100 (loop) S 100 1 1 0 -1", "sandmeter")
	root := f.TempDir()
	for name, content := range map[string]string{
		"1/stat":   "1 (systemd) S 0 1 1 0 -1",
		"100/stat": "100 (native.test) S 1 100 100 0 -1",
	} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			f.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			f.Fatal(err)
		}
	}
	f.Fuzz(func(t *testing.T, stat, cmdline string) {
		write(t, root, "300/stat", stat)
		write(t, root, "300/cmdline", cmdline)
		lines := processes(Scope{Proc: root, Self: 100}.withDefaults())
		selfAgreement(t, "processes", Snapshot{Processes: lines})
		for _, line := range lines {
			if !strings.Contains(line, "(pid ") {
				t.Fatalf("a process line that names no pid: %q", line)
			}
		}
	})
}
