//go:build linux

package native

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// loopHarness drives the run loop with scripted messages and timers. Every
// channel the loop reads is unbuffered or is fired by the test, and the loop
// is one goroutine, so a message sent is handled before anything sent after
// it is looked at: the order of a script is the order of the events.
type loopHarness struct {
	t *testing.T
	r *runner

	events      chan event
	waited      chan struct{}
	sent        chan error
	setup, tick chan time.Time

	cancel context.CancelFunc

	mu       sync.Mutex
	timers   []timerReq
	wrote    []*message
	kills    int
	floorErr error
	armedErr error
	sendErr  error
	checks   int

	done chan struct{}
}

type timerReq struct {
	d  time.Duration
	ch chan time.Time
}

// newLoopHarness starts the loop on a run whose wall limit is wall.
func newLoopHarness(t *testing.T, wall time.Duration) *loopHarness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h := &loopHarness{
		t:      t,
		cancel: cancel,
		events: make(chan event),
		waited: make(chan struct{}),
		sent:   make(chan error),
		setup:  make(chan time.Time),
		tick:   make(chan time.Time),
		done:   make(chan struct{}),
	}
	h.r = &runner{
		ctx:  ctx,
		rc:   newRunControl(),
		wall: wall,
		boot: bootConfig{MaxInotifyInstances: 8, MaxInotifyWatches: 8},
	}
	go func() {
		defer close(h.done)
		h.r.loop(loopIO{
			events:    h.events,
			waited:    h.waited,
			sent:      h.sent,
			setup:     h.setup,
			floorTick: h.tick,
			after: func(d time.Duration) <-chan time.Time {
				h.mu.Lock()
				defer h.mu.Unlock()
				ch := make(chan time.Time)
				h.timers = append(h.timers, timerReq{d, ch})
				return ch
			},
			floorCheck: func() error {
				h.mu.Lock()
				defer h.mu.Unlock()
				h.checks++
				return h.floorErr
			},
			verifyArmed: func(*armedInfo, []sandbox.Setting) error {
				h.mu.Lock()
				defer h.mu.Unlock()
				return h.armedErr
			},
			send: func(m *message) error {
				h.mu.Lock()
				defer h.mu.Unlock()
				if h.sendErr != nil {
					return h.sendErr
				}
				h.wrote = append(h.wrote, m)
				return nil
			},
			killLeaf: func() {
				h.mu.Lock()
				h.kills++
				h.mu.Unlock()
			},
		})
	}()
	return h
}

// ev sends one frame to the loop and waits until it was handled: the loop is
// one goroutine, so that it takes the next thing sent means that it is done
// with this one.
func (h *loopHarness) ev(m *message) {
	h.t.Helper()
	h.send(event{msg: m})
	h.sync()
}

func (h *loopHarness) send(e event) {
	h.t.Helper()
	select {
	case h.events <- e:
	case <-h.done:
		h.t.Fatal("the loop ended before the script did")
	case <-time.After(5 * time.Second):
		h.t.Fatal("the loop did not take a message")
	}
}

// sync sends the end of a stream, which the loop notes and does nothing
// about, and so returns when everything sent before it was handled.
func (h *loopHarness) sync() {
	h.t.Helper()
	h.send(event{err: io.EOF})
}

// until syncs until a condition that the callbacks of the loop make true
// holds. It is for the closed channels (the caller's context and Stop), which
// are always ready: the loop may take a message before them.
func (h *loopHarness) until(what string, cond func() bool) {
	h.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		h.mu.Lock()
		ok := cond()
		h.mu.Unlock()
		if ok {
			return
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("the loop never %s", what)
		}
		h.sync()
	}
}

// wroteAtLeast is true when the supervisor wrote n messages; use in until.
func (h *loopHarness) wroteAtLeast(n int) func() bool {
	return func() bool { return len(h.wrote) >= n }
}

// evErr sends the end of the stream or a bad frame.
func (h *loopHarness) evErr(err error) {
	h.t.Helper()
	h.send(event{err: err})
	h.sync()
}

// readyMsg is a ready message with the settings the run asks for.
func (h *loopHarness) readyMsg() *message {
	var have []sandbox.Setting
	for _, w := range settingsFor(&h.r.boot) {
		have = append(have, sandbox.Setting{Name: w.Name, Value: w.Value})
	}
	return &message{Type: msgReady, Ready: &readyInfo{Settings: have, Stage2: 2}}
}

func armedMsg() *message { return &message{Type: msgArmed, Armed: &armedInfo{}} }
func childMsg(kind string, v int) *message {
	return &message{Type: msgChild, Child: &childInfo{Kind: kind, Value: v}}
}

// timer waits for the loop to ask for a timer of this duration and returns
// its channel.
func (h *loopHarness) timer(d time.Duration) chan time.Time {
	h.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		h.mu.Lock()
		for i := len(h.timers) - 1; i >= 0; i-- {
			if h.timers[i].d == d {
				ch := h.timers[i].ch
				h.mu.Unlock()
				return ch
			}
		}
		h.mu.Unlock()
		if time.Now().After(deadline) {
			h.t.Fatalf("the loop never asked for a timer of %v", d)
		}
		time.Sleep(time.Millisecond)
	}
}

// fire makes the timer of this duration go off and returns when the loop has
// handled it.
func (h *loopHarness) fire(d time.Duration) {
	h.t.Helper()
	h.push(h.timer(d))
}

// push sends a time on a timer channel and waits until the loop has handled
// it.
func (h *loopHarness) push(ch chan time.Time) {
	h.t.Helper()
	select {
	case ch <- time.Now():
	case <-h.done:
		h.t.Fatal("the loop ended before the script did")
	case <-time.After(5 * time.Second):
		h.t.Fatal("the loop did not take a timer")
	}
	h.sync()
}

// pushErr delivers the result of writing the configuration.
func (h *loopHarness) pushErr(err error) {
	h.t.Helper()
	select {
	case h.sent <- err:
	case <-time.After(5 * time.Second):
		h.t.Fatal("the loop did not take the result of the write")
	}
	h.sync()
}

// finish ends the stream and the init, waits for the loop to end and returns
// what it wrote, in order.
func (h *loopHarness) finish() []string {
	h.t.Helper()
	close(h.events)
	close(h.waited)
	select {
	case <-h.done:
	case <-time.After(5 * time.Second):
		h.t.Fatal("the loop did not end")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	var types []string
	for _, m := range h.wrote {
		types = append(types, m.Type)
	}
	return types
}

func (h *loopHarness) killed() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.kills
}

func wantTypes(t *testing.T, got []string, want ...string) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("the supervisor wrote %v, want %v", got, want)
	}
}

// A command that ends by itself: the init is released once, and the report of
// the end is the end.
func TestLoopTheCommandEndsByItself(t *testing.T) {
	h := newLoopHarness(t, time.Minute)
	h.ev(h.readyMsg())
	h.ev(armedMsg())
	h.ev(childMsg("exited", 0))
	wantTypes(t, h.finish(), msgGo)
	r := h.r
	if !r.goSent || r.facts.Child == nil || !r.causes.finished || r.causes.reason != "" || h.killed() != 0 {
		t.Errorf("goSent %v child %v finished %v cause %q kills %d", r.goSent, r.facts.Child, r.causes.finished, r.causes.reason, h.killed())
	}
	if r.endAt.IsZero() || r.goAt.IsZero() {
		t.Error("the start and the end of the command were not noted")
	}
}

// The race the task names: the wall timer fires after the init reported the
// end of the command. The command ended by itself; the timer must neither
// record a cause nor send a stop. Without the wiring that marks the causes
// finished when the report comes, it does both.
func TestLoopATimerThatFiresAfterTheChildLostTheRace(t *testing.T) {
	for _, tc := range []struct {
		name string
		fire func(h *loopHarness)
	}{
		{"wall clock", func(h *loopHarness) { h.fire(time.Minute) }},
		{"caller's context", func(h *loopHarness) { h.cancel() }},
		{"a call of Stop", func(h *loopHarness) { h.r.rc.requestStop() }},
		{"the floor", func(h *loopHarness) {
			h.mu.Lock()
			h.floorErr = errBelowFloor
			h.mu.Unlock()
			h.push(h.tick)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newLoopHarness(t, time.Minute)
			h.ev(h.readyMsg())
			h.ev(armedMsg())
			h.ev(childMsg("exited", 0))
			tc.fire(h)
			h.sync()
			wantTypes(t, h.finish(), msgGo)
			if h.r.causes.reason != "" || h.killed() != 0 {
				t.Errorf("cause %q and %d kills for a timer that lost the race", h.r.causes.reason, h.killed())
			}
			f := h.r.facts
			f.Started = h.r.goSent
			f.Cause = h.r.causes.reason
			f.InitReaped = true
			if o := judge(f); o.Status != sandbox.StatusExited || o.KillReason != "" {
				t.Errorf("the run was judged %+v", o)
			}
		})
	}
}

// A timer that fires while the command runs stops it: SIGTERM by the init
// with the grace, then the supervisor's own kill a second after the grace.
func TestLoopTheWallClockStopsTheCommand(t *testing.T) {
	h := newLoopHarness(t, 3*time.Second)
	h.ev(h.readyMsg())
	h.ev(armedMsg())
	h.fire(3 * time.Second)
	// The kill comes only if the init does not end the command in time.
	h.fire(stopGrace + time.Second)
	h.ev(childMsg("signalled", 9))
	types := h.finish()
	wantTypes(t, types, msgGo, msgStop)
	if h.r.causes.reason != sandbox.KillWallTimeout {
		t.Errorf("cause %q", h.r.causes.reason)
	}
	if h.killed() != 1 {
		t.Errorf("%d kills of the leaf after the grace, want 1", h.killed())
	}
	h.mu.Lock()
	grace := h.wrote[1].StopGraceMS
	h.mu.Unlock()
	if grace != stopGrace.Milliseconds() {
		t.Errorf("the init was given a grace of %d ms, want %d", grace, stopGrace.Milliseconds())
	}
}

// The first cause counts, and a command that ends within the grace is not
// killed a second time.
func TestLoopTheFirstCauseWins(t *testing.T) {
	h := newLoopHarness(t, time.Second)
	h.ev(h.readyMsg())
	h.ev(armedMsg())
	h.r.rc.requestStop()
	h.until("sent the stop", h.wroteAtLeast(2))
	h.fire(time.Second) // the wall clock, after Stop
	h.cancel()          // and the context
	h.sync()
	h.ev(childMsg("signalled", 15))
	wantTypes(t, h.finish(), msgGo, msgStop)
	if h.r.causes.reason != sandbox.KillStopped {
		t.Errorf("cause %q, want the first, %q", h.r.causes.reason, sandbox.KillStopped)
	}
	if h.killed() != 0 {
		t.Errorf("%d kills although the command ended within the grace", h.killed())
	}
}

// A stop that comes before the order to run ends the leaf at once and the
// order is never given, whatever the init says next.
func TestLoopAStopBeforeTheOrderNeverGivesIt(t *testing.T) {
	h := newLoopHarness(t, time.Minute)
	h.ev(h.readyMsg())
	h.r.rc.requestStop()
	h.until("killed the leaf", func() bool { return h.kills >= 1 })
	h.ev(armedMsg())
	wantTypes(t, h.finish())
	if h.r.goSent || h.killed() != 1 || h.r.causes.reason != sandbox.KillStopped {
		t.Errorf("goSent %v kills %d cause %q", h.r.goSent, h.killed(), h.r.causes.reason)
	}
}

// A context that ends before the init is armed is the same.
func TestLoopAContextThatEndsBeforeTheOrderNeverGivesIt(t *testing.T) {
	h := newLoopHarness(t, time.Minute)
	h.cancel()
	h.until("killed the leaf", func() bool { return h.kills >= 1 })
	h.ev(h.readyMsg())
	h.ev(armedMsg())
	wantTypes(t, h.finish())
	if h.r.goSent || h.r.causes.reason != sandbox.KillCancelled {
		t.Errorf("goSent %v cause %q", h.r.goSent, h.r.causes.reason)
	}
}

// The floor is watched only while the command runs; when it is crossed the
// command is stopped for that reason.
func TestLoopTheFloorKillsARunningCommand(t *testing.T) {
	h := newLoopHarness(t, time.Minute)
	h.mu.Lock()
	h.floorErr = fmt.Errorf("%w: test", errBelowFloor)
	h.mu.Unlock()
	h.ev(h.readyMsg())
	h.push(h.tick)
	h.mu.Lock()
	before := h.checks
	h.mu.Unlock()
	if before != 0 {
		t.Fatalf("the floor was read %d times before the command ran", before)
	}
	h.ev(armedMsg())
	h.push(h.tick)
	h.fire(stopGrace + time.Second)
	h.ev(childMsg("signalled", 15))
	wantTypes(t, h.finish(), msgGo, msgStop)
	if h.r.causes.reason != sandbox.KillDiskFloor {
		t.Errorf("cause %q, want %q", h.r.causes.reason, sandbox.KillDiskFloor)
	}
	if h.killed() != 1 {
		t.Errorf("%d kills, want 1 after the grace", h.killed())
	}
}

// A floor that holds does nothing.
func TestLoopAFloorThatHoldsDoesNothing(t *testing.T) {
	h := newLoopHarness(t, time.Minute)
	h.ev(h.readyMsg())
	h.ev(armedMsg())
	h.push(h.tick)
	h.ev(childMsg("exited", 0))
	wantTypes(t, h.finish(), msgGo)
	if h.checks != 1 || h.r.causes.reason != "" {
		t.Errorf("%d floor reads, cause %q", h.checks, h.r.causes.reason)
	}
}

// A stop that cannot be written ends the leaf at once.
func TestLoopAStopThatCannotBeSentKillsTheLeaf(t *testing.T) {
	h := newLoopHarness(t, time.Minute)
	h.ev(h.readyMsg())
	h.ev(armedMsg())
	h.mu.Lock()
	h.sendErr = errors.New("broken pipe")
	h.mu.Unlock()
	h.r.rc.requestStop()
	h.until("killed the leaf", func() bool { return h.kills >= 1 })
	h.ev(childMsg("signalled", 9))
	h.finish()
	if h.killed() != 1 {
		t.Errorf("%d kills, want 1", h.killed())
	}
}

// A command that cannot be started: the init says so before it is armed, the
// order to run is never given and the report is kept for the judgement.
func TestLoopACommandThatCannotBeStarted(t *testing.T) {
	h := newLoopHarness(t, time.Minute)
	h.ev(h.readyMsg())
	h.ev(&message{Type: msgExecError, ExecError: &execErrorInfo{Stage: "lookup", Errno: int(2), Text: "x: command not found"}})
	wantTypes(t, h.finish())
	if h.r.facts.ExecError == nil || h.r.goSent || h.killed() != 0 || h.r.facts.Fail != nil {
		t.Errorf("exec error %v goSent %v kills %d fail %v", h.r.facts.ExecError, h.r.goSent, h.killed(), h.r.facts.Fail)
	}
}

// What the init may say in each phase, and what it may not: anything else is
// a protocol failure that ends the leaf and is recorded once, first.
func TestLoopOutOfOrderMessagesAreProtocolFailures(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(h *loopHarness)
		bad   *message
	}{
		{"armed before ready", func(h *loopHarness) {}, armedMsg()},
		{"child before ready", func(h *loopHarness) {}, childMsg("exited", 0)},
		{"exec error before ready", func(h *loopHarness) {}, &message{Type: msgExecError, ExecError: &execErrorInfo{Stage: "lookup", Errno: 2}}},
		{"ready twice", func(h *loopHarness) { h.ev(h.readyMsg()) }, nil},
		{"child before armed", func(h *loopHarness) { h.ev(h.readyMsg()) }, childMsg("exited", 0)},
		{"armed twice", func(h *loopHarness) { h.ev(h.readyMsg()); h.ev(armedMsg()) }, armedMsg()},
		{"a go from the init", func(h *loopHarness) { h.ev(h.readyMsg()) }, &message{Type: msgGo}},
		{"a stop from the init", func(h *loopHarness) { h.ev(h.readyMsg()) }, &message{Type: msgStop}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newLoopHarness(t, time.Minute)
			tc.setup(h)
			bad := tc.bad
			if bad == nil {
				bad = h.readyMsg()
			}
			h.ev(bad)
			// The first failure stays the one that is recorded.
			h.ev(&message{Type: msgFail, Fail: &failInfo{Stage: "later", Text: "second"}})
			h.finish()
			f := h.r.facts.Fail
			if f == nil || f.Stage != "protocol" {
				t.Fatalf("fail %+v, want the protocol failure first", f)
			}
			if h.killed() == 0 {
				t.Error("the leaf was not killed")
			}
		})
	}
}

func TestLoopSettingsAndPostureThatDoNotMatchEndTheRun(t *testing.T) {
	t.Run("settings", func(t *testing.T) {
		h := newLoopHarness(t, time.Minute)
		m := h.readyMsg()
		m.Ready.Settings[0].Value = "999999"
		h.ev(m)
		h.ev(armedMsg())
		wantTypes(t, h.finish())
		if f := h.r.facts.Fail; f == nil || f.Stage != "settings" {
			t.Errorf("fail %+v", f)
		}
		if h.r.goSent {
			t.Error("the order was given after the settings were refused")
		}
	})
	t.Run("posture", func(t *testing.T) {
		h := newLoopHarness(t, time.Minute)
		h.armedErr = errors.New("task 9 of the command has seccomp mode 0")
		h.ev(h.readyMsg())
		h.ev(armedMsg())
		wantTypes(t, h.finish())
		if f := h.r.facts.Fail; f == nil || f.Stage != "posture" || h.killed() != 1 || h.r.goSent {
			t.Errorf("fail %+v kills %d goSent %v", f, h.killed(), h.r.goSent)
		}
	})
	t.Run("the order cannot be written", func(t *testing.T) {
		h := newLoopHarness(t, time.Minute)
		h.sendErr = errors.New("broken pipe")
		h.ev(h.readyMsg())
		h.ev(armedMsg())
		h.finish()
		if f := h.r.facts.Fail; f == nil || f.Stage != "control" || h.r.goSent {
			t.Errorf("fail %+v goSent %v", f, h.r.goSent)
		}
	})
}

func TestLoopTheInitThatIsNotReadyInTimeIsEnded(t *testing.T) {
	t.Run("before the order", func(t *testing.T) {
		h := newLoopHarness(t, time.Minute)
		h.ev(h.readyMsg())
		h.push(h.setup)
		h.finish()
		if f := h.r.facts.Fail; f == nil || f.Stage != "timeout" || h.killed() != 1 {
			t.Errorf("fail %+v kills %d", f, h.killed())
		}
	})
	t.Run("not after it", func(t *testing.T) {
		h := newLoopHarness(t, time.Minute)
		h.ev(h.readyMsg())
		h.ev(armedMsg())
		// The timer of the set-up is gone once the order was given: nobody
		// receives, and the send does not complete.
		select {
		case h.setup <- time.Now():
			t.Error("the loop still watched the set-up after the order was given")
		case <-time.After(50 * time.Millisecond):
		}
		h.ev(childMsg("exited", 0))
		h.finish()
		if h.r.facts.Fail != nil || h.killed() != 0 {
			t.Errorf("fail %+v kills %d", h.r.facts.Fail, h.killed())
		}
	})
}

func TestLoopTheEndOfTheStreamAndBadFrames(t *testing.T) {
	t.Run("a bad frame", func(t *testing.T) {
		h := newLoopHarness(t, time.Minute)
		h.evErr(fmt.Errorf("%w: x", errBadFrame))
		h.finish()
		if f := h.r.facts.Fail; f == nil || f.Stage != "protocol" || h.killed() != 1 {
			t.Errorf("fail %+v kills %d", f, h.killed())
		}
	})
	t.Run("a frame over its limit", func(t *testing.T) {
		h := newLoopHarness(t, time.Minute)
		h.evErr(errFrameTooLarge)
		h.finish()
		if f := h.r.facts.Fail; f == nil || f.Stage != "protocol" {
			t.Errorf("fail %+v", f)
		}
	})
	t.Run("the end of the stream is not a failure by itself", func(t *testing.T) {
		h := newLoopHarness(t, time.Minute)
		h.evErr(errors.New("EOF"))
		h.finish()
		if h.r.facts.Fail != nil || h.killed() != 0 {
			t.Errorf("fail %+v kills %d", h.r.facts.Fail, h.killed())
		}
	})
}

func TestLoopTheConfigurationThatCouldNotBeSent(t *testing.T) {
	h := newLoopHarness(t, time.Minute)
	h.pushErr(errors.New("broken pipe"))
	h.ev(&message{Type: msgFail, Fail: &failInfo{Stage: "x", Text: "second"}})
	h.finish()
	if f := h.r.facts.Fail; f == nil || f.Stage != "control" || h.killed() != 1 {
		t.Errorf("fail %+v kills %d", f, h.killed())
	}

	// A write that fails because the run is already being ended is not the
	// cause of anything.
	h = newLoopHarness(t, time.Minute)
	h.r.rc.requestStop()
	h.until("killed the leaf", func() bool { return h.kills >= 1 })
	h.ev(h.readyMsg())
	h.pushErr(errors.New("broken pipe"))
	h.ev(&message{Type: msgFail, Fail: &failInfo{Stage: "x", Text: "second"}})
	h.finish()
	if f := h.r.facts.Fail; f == nil || f.Stage != "x" {
		t.Errorf("fail %+v, want the one the init reported", f)
	}
}

// After the init ended, what it wrote is read within a bounded time and no
// more: the loop asks for the patience timer and ends when it fires.
func TestLoopWaitsBoundedlyForTheLastWordsOfTheInit(t *testing.T) {
	h := newLoopHarness(t, time.Minute)
	h.ev(h.readyMsg())
	close(h.waited)
	h.sync()
	// The loop ends as it takes the timer: there is nobody left to sync with.
	h.timer(pumpPatience) <- time.Now()
	select {
	case <-h.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop did not end when the patience ran out")
	}
	if h.r.endAt.IsZero() {
		t.Error("the end of the init was not noted")
	}
}
