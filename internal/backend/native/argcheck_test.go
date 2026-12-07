//go:build linux

package native

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

func TestCheckExec(t *testing.T) {
	minute := sandbox.AtMost(int64(time.Minute))
	for _, tc := range []struct {
		name    string
		argv    []string
		opts    sandbox.ExecOptions
		wall    sandbox.Limit
		want    error
		mention string
	}{
		{"fine", []string{"true"}, sandbox.ExecOptions{}, minute, nil, ""},
		{"no argv", nil, sandbox.ExecOptions{}, minute, sandbox.ErrInvalid, "no command"},
		{"empty name", []string{""}, sandbox.ExecOptions{}, minute, sandbox.ErrInvalid, "empty"},
		{"nul in an argument", []string{"echo", "a\x00b"}, sandbox.ExecOptions{}, minute, sandbox.ErrInvalid, "argument 1"},
		{"invalid utf-8 in the name", []string{"\xff"}, sandbox.ExecOptions{}, minute, sandbox.ErrInvalid, "argument 0"},
		{"invalid utf-8 in an argument", []string{"echo", "ok", "\xc3\x28"}, sandbox.ExecOptions{}, minute, sandbox.ErrInvalid, "argument 2"},
		{"nul in the working directory", []string{"true"}, sandbox.ExecOptions{Workdir: "/a\x00"}, minute, sandbox.ErrInvalid, "working directory"},
		{"invalid utf-8 in the working directory", []string{"true"}, sandbox.ExecOptions{Workdir: "/\xff"}, minute, sandbox.ErrInvalid, "working directory"},
		{"relative working directory", []string{"true"}, sandbox.ExecOptions{Workdir: "tmp"}, minute, sandbox.ErrInvalid, "absolute"},
		{"nul in the environment", []string{"true"}, sandbox.ExecOptions{Env: []string{"A=b", "C=d\x00"}}, minute, sandbox.ErrInvalid, "environment entry 1"},
		{"invalid utf-8 in the environment", []string{"true"}, sandbox.ExecOptions{Env: []string{"A=\xff"}}, minute, sandbox.ErrInvalid, "environment entry 0"},
		{"environment without a name", []string{"true"}, sandbox.ExecOptions{Env: []string{"=x"}}, minute, sandbox.ErrInvalid, "NAME=value"},
		{"negative timeout", []string{"true"}, sandbox.ExecOptions{Timeout: -time.Second}, minute, sandbox.ErrUnsupported, "negative"},
		{"timeout over the limit", []string{"true"}, sandbox.ExecOptions{Timeout: 2 * time.Minute}, minute, sandbox.ErrUnsupported, "wall limit"},
		{"timeout at the limit", []string{"true"}, sandbox.ExecOptions{Timeout: time.Minute}, minute, nil, ""},
		{"timeout without a limit", []string{"true"}, sandbox.ExecOptions{Timeout: 24 * time.Hour}, sandbox.NoLimit(), nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkExec(tc.argv, tc.opts, tc.wall)
			if tc.want == nil {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("error %v, want one wrapping %v", err, tc.want)
			}
			if !strings.Contains(err.Error(), tc.mention) {
				t.Errorf("error %q does not mention %q", err, tc.mention)
			}
			// What was refused is never printed back: the argument names the
			// place, not the content.
			for _, bad := range []string{"\x00", "\xff", "\xc3("} {
				if strings.Contains(err.Error(), bad) {
					t.Errorf("error %q repeats the offending bytes", err)
				}
			}
		})
	}
}

func TestEffectiveWall(t *testing.T) {
	const m = time.Minute
	for _, tc := range []struct {
		name    string
		wall    sandbox.Limit
		timeout time.Duration
		want    time.Duration
	}{
		{"limit only", sandbox.AtMost(int64(m)), 0, m},
		{"shorter timeout", sandbox.AtMost(int64(m)), time.Second, time.Second},
		{"no limit, no timeout", sandbox.NoLimit(), 0, 0},
		{"no limit, timeout", sandbox.NoLimit(), time.Second, time.Second},
	} {
		if got := effectiveWall(tc.wall, tc.timeout); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestMergeEnv(t *testing.T) {
	got := mergeEnv([]string{"A=1", "B=2", "A=3"}, []string{"B=4", "C=5", "C="})
	want := []string{"A=3", "B=4", "C="}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := mergeEnv(nil, nil); len(got) != 0 {
		t.Errorf("got %v from nothing", got)
	}
}
