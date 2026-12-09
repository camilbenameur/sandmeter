//go:build linux

package native

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/internal/sandbox/sandboxtest"
	"github.com/camilbenameur/sandmeter/policy"
)

func TestPipedCoresAreRecognized(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		piped   bool
	}{
		{"core", false},
		{"/var/crash/core.%e.%p", false},
		{"|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h", true},
		{"|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -- %E", true},
		{"  |/bin/handler", true},
		{"", false},
		{"core|x", false},
	} {
		if got := pipesCores(tc.pattern); got != tc.piped {
			t.Errorf("%q: piped %v, want %v", tc.pattern, got, tc.piped)
		}
	}
}

// Without a filter a command can lower its core limit to 0, which starts a
// handler that the host runs as root: the profile off is refused on a host
// that has one. The filter of the two other profiles refuses the call, and
// they are not.
func TestTheProfileOffIsRefusedWhereCrashesArePiped(t *testing.T) {
	piped := func() (string, error) { return "|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h", nil }
	file := func() (string, error) { return "core", nil }
	unreadable := func() (string, error) { return "", errors.New("permission denied") }
	for _, tc := range []struct {
		name    string
		profile string
		read    func() (string, error)
		mention string // empty: accepted
	}{
		{"off, piped", policy.ProfileOff, piped, "kernel.core_pattern pipes crashes"},
		{"off, a file", policy.ProfileOff, file, ""},
		{"off, unreadable", policy.ProfileOff, unreadable, "could not be read"},
		{"default, piped", policy.ProfileDefault, piped, ""},
		{"compat, piped", policy.ProfileCompat, piped, ""},
		{"default, unreadable", policy.ProfileDefault, unreadable, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkCoreHandler(tc.profile, tc.read)
			if tc.mention == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if !errors.Is(err, sandbox.ErrUnsupported) || !strings.Contains(err.Error(), tc.mention) {
				t.Fatalf("error %v, want ErrUnsupported and %q", err, tc.mention)
			}
			// The remedy is in the message: another profile, or the setting.
			for _, remedy := range []string{`"default"`, "kernel.core_pattern"} {
				if !strings.Contains(err.Error(), remedy) {
					t.Errorf("the error %q does not say %s", err, remedy)
				}
			}
		})
	}
}

// hostBackend returns a backend whose host is what the arguments say, in a
// private mount namespace, over a cgroup parent that does not exist: a Start
// that gets past the host checks fails on the parent, and says so.
func hostBackend(t *testing.T, limit int64, pattern string, build error) *nativeBackend {
	t.Helper()
	b, err := NewBackend(Config{CgroupParent: "/nonexistent/cgroup/parent"})
	if err != nil {
		t.Fatal(err)
	}
	nb := b.(*nativeBackend)
	nb.privateNS = func() (bool, error) { return true, nil }
	nb.readLimit = func(string) (int64, error) { return limit, nil }
	nb.corePattern = func() (string, error) { return pattern, nil }
	nb.checkBuild = func() error {
		if build == nil {
			return nil
		}
		return fmt.Errorf("%w: %w", sandbox.ErrUnsupported, build)
	}
	if err := checkSelfExecutable(layout.DefaultIDBase); err != nil {
		t.Skipf("the test program cannot be executed by the sandbox's id, which Start checks first: %v", err)
	}
	return nb
}

// A host that cannot run the sandboxes of the budget, or a program that
// cannot be their init, is refused when the session is started, before a
// cgroup or a layer exists, and not by the first command.
func TestStartRefusesAHostThatCannotRunACommand(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		limit   int64
		pattern string
		profile string
		build   error
		mention string // empty: past the host checks
	}{
		{"stock inotify limit", 128, "core", policy.ProfileDefault, nil, "fs.inotify.max_user_instances"},
		{"stock inotify limit, the value to set", 128, "core", policy.ProfileDefault, nil, "256"},
		{"enough inotify", 1280, "core", policy.ProfileDefault, nil, ""},
		{"profile off and a piped handler", 1280, "|/bin/handler", policy.ProfileOff, nil, "kernel.core_pattern pipes crashes"},
		{"profile off and a file", 1280, "core", policy.ProfileOff, nil, ""},
		{"a build with cgo", 1280, "core", policy.ProfileDefault, errCgo, "CGO_ENABLED=0"},
		{"the host's limit wins over the build", 64, "core", policy.ProfileDefault, errCgo, "fs.inotify"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := hostBackend(t, tc.limit, tc.pattern, tc.build)
			spec := sandboxtest.NewSpec(t)
			spec.SyscallProfile = tc.profile
			_, err := b.Start(ctx, spec)
			if err == nil {
				t.Fatal("Start succeeded over a cgroup parent that does not exist")
			}
			if tc.mention == "" {
				if errors.Is(err, sandbox.ErrUnsupported) || !strings.Contains(err.Error(), "cgroup parent") {
					t.Fatalf("Start: %v, want it to get past the host checks and fail on the cgroup parent", err)
				}
				return
			}
			if !errors.Is(err, sandbox.ErrUnsupported) || !strings.Contains(err.Error(), tc.mention) {
				t.Fatalf("Start: %v, want ErrUnsupported and %q", err, tc.mention)
			}
			if entries, _ := os.ReadDir(spec.Dir); len(entries) != 0 {
				t.Errorf("the session directory holds %d entries after a refusal", len(entries))
			}
		})
	}

	t.Run("the limits are read for the budget of the backend", func(t *testing.T) {
		// 128 is enough for a budget of 8 (2 x 8 x 8) and not for 16.
		b := hostBackend(t, 128, "core", nil)
		b.cfg.SandboxBudget = 8
		_, err := b.Start(ctx, sandboxtest.NewSpec(t))
		if errors.Is(err, sandbox.ErrUnsupported) {
			t.Errorf("a budget of 8 on a limit of 128: %v", err)
		}
	})

	t.Run("a backend that was not made by NewBackend", func(t *testing.T) {
		b := &nativeBackend{privateNS: func() (bool, error) { return true, nil }}
		if err := checkSelfExecutable(layout.DefaultIDBase); err != nil {
			t.Skip(err)
		}
		if _, err := b.Start(ctx, sandboxtest.NewSpec(t)); err == nil || !strings.Contains(err.Error(), "NewBackend") {
			t.Errorf("Start: %v", err)
		}
	})
}

// elfWith builds an ELF64 file for x86-64 that has the program headers of
// the given types and nothing else.
func elfWith(t *testing.T, types ...uint32) []byte {
	t.Helper()
	var b bytes.Buffer
	w := func(v any) {
		if err := binary.Write(&b, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	b.Write([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	w(uint16(2))  // ET_EXEC
	w(uint16(62)) // EM_X86_64
	w(uint32(1))
	w(uint64(0))  // entry
	w(uint64(64)) // program headers follow the header
	w(uint64(0))  // no section headers
	w(uint32(0))  // flags
	w(uint16(64)) // header size
	w(uint16(56)) // program header size
	w(uint16(len(types)))
	w(uint16(64)) // section header size
	w(uint16(0))
	w(uint16(0))
	for _, typ := range types {
		w(typ)
		w(uint32(4)) // flags
		for i := 0; i < 6; i++ {
			w(uint64(0))
		}
	}
	return b.Bytes()
}

func TestAStaticProgramHasNoInterpreter(t *testing.T) {
	const ptLoad, ptInterp = 1, 3
	for _, tc := range []struct {
		name    string
		file    []byte
		dynamic bool
		bad     bool
	}{
		{"static", elfWith(t, ptLoad, ptLoad), false, false},
		{"dynamic", elfWith(t, ptLoad, ptInterp, ptLoad), true, false},
		{"no program header", elfWith(t), false, false},
		{"not ELF", []byte("#!/bin/sh\necho hi\n"), false, true},
		{"empty", nil, false, true},
		{"cut short", elfWith(t, ptLoad)[:40], false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dynamic, err := hasInterpreter(bytes.NewReader(tc.file))
			if tc.bad != (err != nil) {
				t.Fatalf("error %v, want an error: %v", err, tc.bad)
			}
			if dynamic != tc.dynamic {
				t.Errorf("dynamic %v, want %v", dynamic, tc.dynamic)
			}
		})
	}
}

// The check of the build answers with ErrUnsupported or nothing: whatever
// this test binary is, a refusal carries the remedy.
func TestTheBuildCheckRefusesWithARemedy(t *testing.T) {
	err := checkProgramBuild()
	if err == nil {
		return
	}
	if !errors.Is(err, sandbox.ErrUnsupported) && !strings.Contains(err.Error(), "running program") {
		t.Fatalf("%v", err)
	}
	if errors.Is(err, sandbox.ErrUnsupported) && !strings.Contains(err.Error(), "CGO_ENABLED=0") {
		t.Errorf("the refusal %q does not say how to build the program", err)
	}
}
