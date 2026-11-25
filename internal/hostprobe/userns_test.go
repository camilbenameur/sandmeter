package hostprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/policy"
)

// reexec is the Host.UsernsTrial of the tests: it starts the test binary
// again as the child of the trial (see TestMain).
func reexec(ctx context.Context, attr *syscall.SysProcAttr) ([]byte, error) {
	// The magic link, not a path: under other ids the child may not be
	// allowed to walk to the directory the test binary was built in.
	cmd := exec.CommandContext(ctx, "/proc/self/exe", trialArg)
	cmd.SysProcAttr = attr
	cmd.Env = []string{}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil && stderr.Len() > 0 {
		err = errors.Join(err, errors.New(strings.TrimSpace(stderr.String())))
	}
	return out, err
}

func TestUsernsTrialVerdict(t *testing.T) {
	good := TrialResult{Before: "2147483647", Write: "ok", After: "0", Create: "ENOSPC", Raise: "EACCES", AfterRaise: "0", CreateBare: "ENOSPC"}
	change := func(f func(r *TrialResult)) TrialResult {
		r := good
		f(&r)
		return r
	}
	for _, tc := range []struct {
		name    string
		result  TrialResult
		outcome Outcome
		says    string
	}{
		{"every step as expected", good, Yes, "failed with ENOSPC"},
		{"the raise refused with EPERM", change(func(r *TrialResult) { r.Raise = "EPERM" }), Yes, "refused (EPERM)"},
		{"the limit could not be written", change(func(r *TrialResult) { r.Write, r.After = "EACCES", "2147483647" }), No, "answered EACCES"},
		{"the write did not hold", change(func(r *TrialResult) { r.After = "2147483647" }), No, "then read 2147483647"},
		{"a namespace was created with capabilities", change(func(r *TrialResult) { r.Create = "created" }), No, "answered created with every capability"},
		{"a namespace was created without capabilities", change(func(r *TrialResult) { r.CreateBare = "created" }), No, "and created with none"},
		{"something else than the limit refused it", change(func(r *TrialResult) { r.Create, r.CreateBare = "EPERM", "EPERM" }), No, "only ENOSPC shows that the limit refused it"},
		{"the limit was raised again", change(func(r *TrialResult) { r.Raise, r.AfterRaise = "ok", "2147483647" }), No, "wrote user.max_user_namespaces back"},
		{"the raise was refused and the value changed all the same", change(func(r *TrialResult) { r.AfterRaise = "5" }), No, "then read 5"},
		{"the procfs could not be mounted", TrialResult{Failed: "mounting a procfs in the new namespaces: EPERM"}, No, "mounting a procfs in the new namespaces: EPERM"},
		{"the child was started in the wrong place", TrialResult{Refused: "it is process 4242, not process 1 of a pid namespace of its own"}, Unknown, "refused to run"},
		{"an empty answer", TrialResult{}, No, "writing 0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			f.trial = tc.result
			r := f.run(t)
			c := want(t, r, CheckUsernsLimit, tc.outcome, tc.says)
			if tc.outcome == Yes {
				return
			}
			if tc.outcome == No && c.Fix == "" {
				t.Error("no fix line")
			}
			// Every session needs the control: the native backend cannot
			// run, and gVisor, whose user namespaces are its own kernel's,
			// is not concerned.
			if ctl := r.Control(policy.ControlNoNestedUserns, policy.BackendNative); ctl.Enforced {
				t.Error("userns.nested is enforced on native")
			}
			if ps := r.Problems(policy.BackendNative); len(ps) != 1 || ps[0].ID != string(CheckUsernsLimit) {
				t.Errorf("problems of native: %+v", ps)
			}
			if ps := r.Problems(policy.BackendGVisor); len(ps) != 0 {
				t.Errorf("problems of gvisor: %+v", ps)
			}
		})
	}
}

func TestUsernsTrialThatGivesNoAnswer(t *testing.T) {
	f := newFake()
	o := f.options()
	var got *syscall.SysProcAttr
	o.Host.UsernsTrial = func(_ context.Context, attr *syscall.SysProcAttr) ([]byte, error) {
		got = attr
		return nil, syscall.ENOSPC
	}
	want(t, runOptions(t, o), CheckUsernsLimit, No, "could not be started: ENOSPC")

	// The child is asked for the namespaces of a sandbox and for its ids.
	const flags = syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID
	if got == nil || got.Cloneflags != flags {
		t.Fatalf("the child was asked for %+v", got)
	}
	wantMap := []syscall.SysProcIDMap{{ContainerID: 0, HostID: int(layout.DefaultIDBase), Size: layout.IDCount}}
	if len(got.UidMappings) != 1 || got.UidMappings[0] != wantMap[0] || len(got.GidMappings) != 1 || got.GidMappings[0] != wantMap[0] {
		t.Errorf("the id maps of the child are %+v and %+v, want %+v", got.UidMappings, got.GidMappings, wantMap)
	}
	if got.Credential == nil || got.Credential.Uid != 0 || got.Credential.Gid != 0 {
		t.Errorf("the child is not root of its namespace: %+v", got.Credential)
	}

	o.Host.UsernsTrial = func(context.Context, *syscall.SysProcAttr) ([]byte, error) {
		return []byte("this is not an answer\n"), nil
	}
	want(t, runOptions(t, o), CheckUsernsLimit, Unknown, "no answer that can be read")

	o.Host.UsernsTrial = func(ctx context.Context, _ *syscall.SysProcAttr) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	o.timeout = 50 * time.Millisecond
	want(t, runOptions(t, o), CheckUsernsLimit, Unknown, "did not answer in time")

	// A program that has no way into itself cannot try, and says so.
	o = f.options()
	o.Host.UsernsTrial = nil
	want(t, runOptions(t, o), CheckUsernsLimit, Unknown, "no way to start the child")

	o = f.options()
	o.Backends = []string{policy.BackendGVisor}
	before := f.trialCalls.Load()
	want(t, runOptions(t, o), CheckUsernsLimit, Unknown, "native backend is not enabled")
	if f.trialCalls.Load() != before {
		t.Error("the trial ran for a backend that is not enabled")
	}
}

// answer runs the child of the trial with the attributes given and returns
// what it said.
func answer(t *testing.T, attr *syscall.SysProcAttr) (TrialResult, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, runErr := reexec(ctx, attr)
	var r TrialResult
	if err := json.Unmarshal(bytes.TrimSpace(out), &r); err != nil {
		return r, errors.Join(errors.New("no answer from the child"), runErr, err)
	}
	return r, nil
}

// TestUsernsTrialRefusesTheHost starts the child where the trial does not
// belong: in the namespaces of the test, with no new one. It must do nothing
// and say why. The trial itself, in namespaces of its own, is a root test.
func TestUsernsTrialRefusesTheHost(t *testing.T) {
	r, err := answer(t, &syscall.SysProcAttr{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.Refused, "not process 1") {
		t.Errorf("started in the namespaces of the test, the child answered %+v", r)
	}
	if r.Write != "" || r.Create != "" || r.Failed != "" {
		t.Errorf("the child went on after refusing: %+v", r)
	}
}
