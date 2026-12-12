package hostprobe

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/policy"
)

// TestNoTrialsReadUnknown: the probe starts no child of its own. A run that
// was given no trials (an unprivileged client, a build whose backend
// supplies none) reports the checks they answer as Unknown, and the native
// backend, which requires one of them, has a problem with a line to follow.
func TestNoTrialsReadUnknown(t *testing.T) {
	for name, trials := range map[string]Trials{"nil": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			f := newFake()
			o := f.options()
			o.Trials = trials
			r := runOptions(t, o)
			for _, id := range []CheckID{CheckUsernsLimit, CheckProxyListener} {
				want(t, r, id, Unknown, noTrial)
			}
			if f.trialCalls.Load() != 0 {
				t.Errorf("%d trials ran without being supplied", f.trialCalls.Load())
			}
			found := false
			for _, p := range r.Problems(policy.BackendNative) {
				if p.ID == string(CheckUsernsLimit) {
					found = true
					if !strings.HasPrefix(p.Detail, "could not be verified") || !strings.Contains(p.Fix, "root service") {
						t.Errorf("the problem of the missing trial: %+v", p)
					}
				}
			}
			if !found {
				t.Errorf("the native backend has no problem without the user-namespace trial: %+v", r.Problems(policy.BackendNative))
			}
			if c := r.Control(policy.ControlNetworkProxy, policy.BackendNative); c.Enforced || !strings.HasPrefix(c.Reason, "could not be verified") {
				t.Errorf("network.proxy without a trial: %+v", c)
			}
		})
	}
}

// TestTheAnswerOfATrialReachesTheReport: what a supplied trial says, with
// its detail and its fix line, is what the report holds for its check.
func TestTheAnswerOfATrialReachesTheReport(t *testing.T) {
	f := newFake()
	o := f.options()
	o.Trials = Trials{
		CheckUsernsLimit: func(context.Context) Check {
			return Check{ID: CheckUsernsLimit, Outcome: No, Detail: "a nested user namespace was created after the limit was written", Fix: "use a kernel that honours user.max_user_namespaces"}
		},
		CheckProxyListener: func(context.Context) Check {
			return Check{ID: CheckProxyListener, Outcome: Yes, Detail: "the listener handed over is served"}
		},
	}
	r := runOptions(t, o)
	c := want(t, r, CheckUsernsLimit, No, "a nested user namespace was created")
	if !strings.Contains(c.Fix, "user.max_user_namespaces") {
		t.Errorf("the fix line of the trial is lost: %q", c.Fix)
	}
	want(t, r, CheckProxyListener, Yes, "the listener handed over is served")
	if c := r.Control(policy.ControlNoNestedUserns, policy.BackendNative); c.Enforced {
		t.Errorf("userns.nested is enforced although its trial said no: %+v", c)
	}
	if c := r.Control(policy.ControlNetworkProxy, policy.BackendNative); !c.Enforced {
		t.Errorf("network.proxy is not enforced although its trial said yes: %s", c.Reason)
	}
}

// TestATrialIsCutAtTheDeadlineOfItsCheck: a trial that ignores its context
// holds neither the report nor the run past the deadline of one check.
func TestATrialIsCutAtTheDeadlineOfItsCheck(t *testing.T) {
	f := newFake()
	o := f.options()
	o.timeout = 200 * time.Millisecond
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	o.Trials = Trials{CheckUsernsLimit: func(context.Context) Check {
		<-release
		return Check{ID: CheckUsernsLimit, Outcome: Yes, Detail: "too late"}
	}}
	start := time.Now()
	r := runOptions(t, o)
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("the run took %v with a stuck trial", took)
	}
	want(t, r, CheckUsernsLimit, Unknown, "abandoned")
	want(t, r, CheckCgroupCPU, Yes)
}

// TestATrialOfABackendThatIsNotEnabledIsNotCalled: the two trials belong to
// the native backend; on a host that runs gVisor alone they are not started,
// even if they were given.
func TestATrialOfABackendThatIsNotEnabledIsNotCalled(t *testing.T) {
	f := newFake()
	o := f.options()
	o.Backends = []string{policy.BackendGVisor}
	r := runOptions(t, o)
	want(t, r, CheckProxyListener, Unknown, "native backend is not enabled")
	want(t, r, CheckUsernsLimit, Unknown, "native backend is not enabled")
	if f.trialCalls.Load() != 0 {
		t.Errorf("%d trials ran for a backend that is not enabled", f.trialCalls.Load())
	}
}

// TestATrialDoesNotDependOnTheMountPolicy: the mount policy gates what the
// probe mounts itself. A trial runs in a child of its own, so a run told to
// mount nothing still asks for the trials that were supplied.
func TestATrialDoesNotDependOnTheMountPolicy(t *testing.T) {
	f := newFake()
	o := f.options()
	o.Mounts = MountsNever
	r := runOptions(t, o)
	want(t, r, CheckOverlay, Unknown)
	want(t, r, CheckUsernsLimit, Yes)
	want(t, r, CheckProxyListener, Yes)
	if f.overlayCalls.Load()+f.tmpfsCalls.Load() != 0 {
		t.Error("something was mounted by a run told to mount nothing")
	}
}
