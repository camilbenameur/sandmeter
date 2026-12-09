//go:build linux

package native

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io/fs"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
	"time"
	"unicode/utf8"

	"github.com/camilbenameur/sandmeter/internal/caps"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// Everything the init says is untrusted input of the supervisor, and
// everything the supervisor says is read by a process in a hostile place:
// each parser has a target, seeded with what it must accept and what it must
// refuse. The seeds run as ordinary tests.

func FuzzReadFrame(f *testing.F) {
	for _, m := range []*message{
		{Type: msgGo},
		{Type: msgStop, StopGraceMS: 2000},
		{Type: msgReady, Ready: &readyInfo{Settings: []sandbox.Setting{{Name: "user.max_user_namespaces", Value: "0"}}, Stage2: 2}},
		{Type: msgArmed, Armed: &armedInfo{SeccompSHA256: "ab"}},
		{Type: msgExecError, ExecError: &execErrorInfo{Stage: "lookup", Errno: 2, Text: "x: command not found"}},
		{Type: msgChild, Child: &childInfo{Kind: "signalled", Value: 9}},
		{Type: msgFail, Fail: &failInfo{Stage: "root", Text: "no <&>"}},
		{Type: msgTrial},
		{Type: msgConfig, Config: &bootConfig{Hostname: "h", Exec: execConfig{Argv: []string{"true"}, Workdir: "/", Profile: "default"}}},
	} {
		b, err := encodeFrame(m, maxConfigFrame)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0, 13})
	f.Add(binary.BigEndian.AppendUint32(nil, 1<<32-1))
	f.Add(append(binary.BigEndian.AppendUint32(nil, 14), `{"type":"go"}}`...))
	f.Add(append(binary.BigEndian.AppendUint32(nil, 26), `{"type":"go"}{"type":"go"}`...))
	f.Fuzz(func(t *testing.T, in []byte) {
		for _, limit := range []int{maxFrame, maxConfigFrame} {
			m, err := readFrame(bytes.NewReader(in), limit)
			if err != nil {
				continue
			}
			// An accepted frame is one the rest of the code can use: it
			// passes its own check again and survives being sent on. The
			// limit of the second leg is wide: the JSON encoding of a text
			// may be several times longer than the bytes that were read.
			if err := m.validate(); err != nil {
				t.Fatalf("an accepted frame does not validate: %v", err)
			}
			b, err := encodeFrame(m, 8*limit+1024)
			if err != nil {
				t.Fatalf("an accepted frame cannot be encoded: %v", err)
			}
			again, err := readFrame(bytes.NewReader(b), 8*limit+1024)
			if err != nil {
				t.Fatalf("an encoded frame cannot be read: %v", err)
			}
			if !reflect.DeepEqual(m, again) {
				t.Fatalf("the frame changed on the way: %+v then %+v", m, again)
			}
		}
	})
}

// FuzzReadProc feeds readProc a process directory whose files are cut out of
// the input; whatever it accepts, the checks and the summary must be able to
// handle.
func FuzzReadProc(f *testing.F) {
	good := statusFile(5, 2, 1, caps.Mask(), true)
	f.Add("0::"+testLeaf+"\n", "0 100000 65536\n", "0 100000 65536\n", good, good, limitsFile(nil), "500\n")
	f.Add("1:cpu:/x\n", "", "", "", "", "", "")
	f.Add("0::/a\n0::/b\n", "0 0 4294967295", "x", "PPid:\t5\nCapEff:\t4fb\n", "Seccomp:\tx\n", "Max core file size 1\n", "x")
	f.Add("0::/\n", "  0   1   2  \n\n", "0 1 2", "CapAmb:\t"+strings.Repeat("f", 16)+"\nPPid:\t1\n", good, "Limit\nMax open files unlimited unlimited\n", "-1000")
	f.Fuzz(func(t *testing.T, cgroup, uidMap, gidMap, status, taskStatus, limits, oom string) {
		fsys := fstest.MapFS{
			"cgroup":             {Data: []byte(cgroup)},
			"uid_map":            {Data: []byte(uidMap)},
			"gid_map":            {Data: []byte(gidMap)},
			"status":             {Data: []byte(status)},
			"limits":             {Data: []byte(limits)},
			"oom_score_adj":      {Data: []byte(oom)},
			"task/7/status":      {Data: []byte(taskStatus)},
			"task/8/status":      {Data: []byte(status)},
			"task/not-a-task/zz": {Data: []byte("x")},
		}
		p, err := readProc(fsys)
		if err != nil {
			return
		}
		_ = p.check(expectation{Who: "x", Caps: caps.Mask(), Seccomp: 2, Parent: 5})
		if lim, err := wantedLimits(noHardLimit); err == nil {
			_ = p.check(expectation{Who: "x", Caps: caps.Mask(), Seccomp: 2, Parent: 5, Process: &processWant{Umask: 0o22, Limits: lim, OOMScoreAtLeast: 500, CleanSignals: true}})
		}
		_ = p.checkPlacement("x", testLeaf, 100000)
		post := p.posture()
		if post.Tasks == nil || *post.Tasks != len(p.Tasks) {
			t.Fatalf("posture counts %v tasks of %d", post.Tasks, len(p.Tasks))
		}
		// A posture is never filled with what the tasks did not agree on.
		if post.SeccompMode != nil {
			for _, ts := range p.Tasks {
				if !ts.hasSeccomp || ts.Seccomp != *post.SeccompMode {
					t.Fatalf("seccomp mode %d reported, task %s has %d (present %v)", *post.SeccompMode, ts.Tid, ts.Seccomp, ts.hasSeccomp)
				}
			}
		}
		if strings.Contains(p.UIDMap, "  ") || strings.HasSuffix(p.UIDMap, "\n") {
			t.Fatalf("the id map is not normalized: %q", p.UIDMap)
		}
	})
}

// fuzzStat answers for a path from its bytes alone: some paths are missing,
// some are directories, some are not executable, some are programs.
func fuzzStat(path string) (fs.FileInfo, error) {
	h := 0
	for i := 0; i < len(path); i++ {
		h = h*31 + int(path[i])
	}
	if h < 0 {
		h = -h
	}
	switch h % 5 {
	case 0:
		return nil, &fs.PathError{Op: "stat", Path: path, Err: syscall.ENOENT}
	case 1:
		return nil, &fs.PathError{Op: "stat", Path: path, Err: syscall.ENOTDIR}
	case 2:
		return fakeInfo{mode: fs.ModeDir | 0o755}, nil
	case 3:
		return fakeInfo{mode: 0o644}, nil
	}
	return fakeInfo{mode: 0o755}, nil
}

func FuzzFindProgram(f *testing.F) {
	f.Add("tool", defaultPath)
	f.Add("/opt/x/y", "")
	f.Add("./script", "/nope::/usr/bin")
	f.Add("", ":")
	f.Add("a/b", "/\x00:\xff")
	f.Fuzz(func(t *testing.T, name, path string) {
		got, err := findProgram(name, path, fuzzStat)
		if err != nil {
			if got != "" && !strings.Contains(name, "/") {
				t.Fatalf("the program %q came with the error %v", got, err)
			}
			if !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.EACCES) && !errors.Is(err, syscall.ENOTDIR) {
				t.Fatalf("error %v is none of ENOENT, EACCES and ENOTDIR", err)
			}
			return
		}
		// What was found is the name itself, or the name in a directory of
		// the path, and it is runnable as far as the file system said.
		if !(got == name || strings.HasSuffix(got, "/"+name)) {
			t.Fatalf("%q was found for %q", got, name)
		}
		if err := checkRunnable(got, fuzzStat); err != nil {
			t.Fatalf("%q was returned and is not runnable: %v", got, err)
		}
	})
}

func FuzzCheckExec(f *testing.F) {
	f.Add("echo", "hi", "/work", "A=b", int64(time.Second))
	f.Add("", "", "", "", int64(0))
	f.Add("a\x00", "\xff", "rel", "NOEQ", int64(-1))
	f.Add("x", "y", "/", "=v", int64(1<<62))
	f.Fuzz(func(t *testing.T, name, arg, workdir, env string, timeout int64) {
		argv := []string{name, arg}
		opts := sandbox.ExecOptions{Workdir: workdir, Env: []string{env}, Timeout: time.Duration(timeout)}
		err := checkExec(argv, opts, sandbox.AtMost(int64(time.Hour)))
		if err != nil {
			return
		}
		// What is accepted travels to a C string unchanged.
		for _, s := range []string{name, arg, workdir, env} {
			if !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
				t.Fatalf("%q was accepted", s)
			}
		}
		if name == "" || (workdir != "" && workdir[0] != '/') || strings.IndexByte(env, '=') <= 0 {
			t.Fatalf("argv %q workdir %q env %q was accepted", argv, workdir, env)
		}
		if opts.Timeout < 0 || opts.Timeout > time.Hour {
			t.Fatalf("a timeout of %v was accepted", opts.Timeout)
		}
	})
}
