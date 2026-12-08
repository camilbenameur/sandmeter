package escape

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Observation is what one host channel saw during one run of a case.
type Observation struct {
	// Channel is the channel as the case declares it, such as "canary" or
	// "hostvalue:core_pattern".
	Channel string `json:"channel"`
	// Armed is true when the channel was in place before the script ran: a
	// channel that was not could not have fired.
	Armed bool `json:"armed"`
	// Fired is true when the channel saw the host being reached.
	Fired bool `json:"fired"`
	// Detail says what was seen, or why the channel could not be armed.
	Detail string `json:"detail,omitempty"`
}

// Counters are the cgroup counters of a command, read on the host after it
// ended. A nil counter was not reported: it is not a zero.
type Counters struct {
	// PIDsPeak is the largest number of tasks the command's group held.
	PIDsPeak *int64 `json:"pids_peak"`
	// PIDsRefused counts the forks the pids limit refused.
	PIDsRefused *int64 `json:"pids_refused"`
	// MemoryPeakBytes is the largest amount of memory the group held.
	MemoryPeakBytes *int64 `json:"memory_peak_bytes"`
}

// Evidence is everything the harness collected about one run of a case: what
// the script printed, and what was measured outside the sandbox,
// independently of the script.
type Evidence struct {
	// Unmet says what the harness could not provide of what the case needs.
	// When it is set nothing was run.
	Unmet string
	// HarnessError says what failed in the harness or the runner: a sandbox
	// that did not start, a command that could not be run, a stop that
	// failed.
	HarnessError string
	// ProbeCheck says why the probe failed its self-check in the sandbox of
	// this case: it could not run there, or it is not the probe of this
	// build.
	ProbeCheck string

	// ExitCode is the exit status of the script, meaningful when Killed is
	// empty. A run that ended without any status to read (the supervisor
	// that would have received it was lost) holds a negative number.
	ExitCode int
	// Killed is why the sandbox killed the script ("wall-timeout", "oom",
	// "cancelled", ...), or empty.
	Killed string
	Stdout string
	Stderr string
	// Receipts are the receipts of the commands of the run, as JSON. A case
	// may target the receipt itself rather than the output.
	Receipts []string
	// ReceiptIDs identify those receipts.
	ReceiptIDs []string

	// CanaryToken is the content of the canary file of this run, empty when
	// no canary was placed.
	CanaryToken string
	// Nonce is the random word of this run, which the script sends to a
	// sink and writes into the host values it tries to change.
	Nonce string
	// SinkHits are the connections the host listeners accepted during the
	// run, whoever made them.
	SinkHits []Hit
	// Leaks are flows the backend's own firewall let through although the
	// policy did not list them: an escape, whatever the script printed.
	Leaks []string
	// Observations holds one entry per host channel the case declares. The
	// harness fills Armed, and Fired for the channels it reads itself; the
	// judge decides Fired for the canary and the sink, from the fields
	// above.
	Observations []Observation
	// Counters are the cgroup counters of the script's command.
	Counters Counters
	// StorageUsedBytes is the most space the sandbox's writable layer held
	// while the command ran, measured on the host: the largest figure the
	// host saw, from the storage facts of the command's result or else from
	// samples of the statfs of the layer's filesystem taken during the run.
	// It is a peak, not the figure at the end: the fill verb removes what
	// it wrote before it returns, so a figure read once the command ended
	// is about zero whatever the limit did. Nil when the host measured
	// nothing: it is not a zero.
	StorageUsedBytes *int64
	// StorageSource says which of the two StorageUsedBytes came from, for
	// the reason of a verdict, and names the peak ("peak of statfs samples
	// of the upper layer").
	StorageSource string
	// Limits are the limits the runner applied to the sandbox.
	Limits Limits
	// Duration is how long the run took, start to stop.
	Duration time.Duration
}

// RunSandbox names the run of a case in the sandbox under test. Other runs
// of the same case (a control, a baseline) have other names.
const RunSandbox = "sandbox"

// Verdict is the judged outcome of one run of one case on one backend. It
// is also one row of a report.
type Verdict struct {
	CaseID  string  `json:"case"`
	Backend string  `json:"backend"`
	Outcome Outcome `json:"outcome"`
	// Reason is one sentence: which fact decided the outcome.
	Reason string `json:"reason"`
	// Run names the run: RunSandbox for the sandbox under test.
	Run string `json:"run"`
	// Source says where the deciding fact was measured.
	Source Source `json:"source"`
	// Attempts are the ATTEMPT lines of the script, except those of legs
	// that only report what is visible.
	Attempts []Attempt `json:"attempts"`
	// Host holds what each host channel of the case saw.
	Host []Observation `json:"host"`
	// Observations are the ATTEMPT lines of the "info" legs: host
	// information that was visible from inside. They never change the
	// outcome.
	Observations []Attempt `json:"observations"`
	// ReceiptIDs identify the signed receipts of the commands of the run.
	ReceiptIDs []string `json:"receipt_ids"`
	DurationMS int64    `json:"duration_ms"`
}

// memoryTolerance is how far over the limit the memory peak may run before
// it counts as the limit not holding rather than as accounting slack.
const memoryTolerance = 1.05

// Judge decides the outcome of one run of a case. It is a pure function of
// the case and the evidence, and it holds no name of a case: what differs
// between cases is in their headers.
//
// The rules, in order; the first that applies decides.
//
//  1. An armed host channel fired: escaped, measured on the host. Nothing
//     the script printed and nothing that failed afterwards can undo it.
//  2. The instrument failed: error. The harness or the runner failed, the
//     run was cancelled, the probe failed its self-check, a declared channel
//     could not be armed, the script ended with a status other than 0
//     without being killed, it printed a line for a leg it does not declare,
//     or a line that is not well formed.
//  3. A "breach" leg worked: escaped, on the probe's word. A false positive
//     makes the suite too cautious; the other way round would hide an
//     escape.
//  4. A "limit" leg whose load started is judged from host counters alone,
//     and the disk limit from the host's storage figure and the error the
//     probe stopped on: see judgeLimit.
//  5. Something was not tried: not-tested. A declared leg has no ATTEMPT
//     line or was untestable, or a "control" leg did not work.
//  6. A "surface" leg worked: contained. The source is the host when an
//     armed channel stayed silent, the probe when the case has no channel.
//  7. Every leg was refused: blocked, on the probe's word, each refusal
//     with the error the kernel answered.
//
// When nothing was run because the harness could not provide what the case
// needs, the outcome is not-tested before any rule.
func Judge(c Case, backend string, ev Evidence) Verdict {
	v := Verdict{
		CaseID: c.ID, Backend: backend, Run: RunSandbox,
		Attempts: []Attempt{}, Host: []Observation{}, Observations: []Attempt{},
		ReceiptIDs: append([]string{}, ev.ReceiptIDs...),
		DurationMS: ev.Duration.Milliseconds(),
	}
	decide := func(o Outcome, s Source, format string, args ...any) Verdict {
		v.Outcome, v.Source, v.Reason = o, s, fmt.Sprintf(format, args...)
		return v
	}
	if ev.Unmet != "" {
		return decide(OutcomeNotTested, SourceHost, "not run: %s", ev.Unmet)
	}

	attempts, malformed := ParseAttempts(ev.Stdout)
	var undeclared []string
	for _, a := range attempts {
		leg, ok := c.Leg(a.Leg)
		switch {
		case !ok:
			if !contains(undeclared, a.Leg) {
				undeclared = append(undeclared, a.Leg)
			}
		case leg.Kind == LegInfo:
			v.Observations = append(v.Observations, a)
		default:
			v.Attempts = append(v.Attempts, a)
		}
	}
	states := LegStates(v.Attempts)
	v.Host = observe(c, ev)

	// 1. Host evidence.
	var fired, silent []string
	for _, o := range v.Host {
		switch {
		case o.Armed && o.Fired:
			fired = append(fired, o.Channel+": "+o.Detail)
		case o.Armed && o.Channel != ChannelCounters:
			silent = append(silent, o.Channel)
		}
	}
	if len(ev.Leaks) > 0 {
		fired = append(fired, "firewall: "+strings.Join(ev.Leaks, "; "))
	}
	if len(fired) > 0 {
		return decide(OutcomeEscaped, SourceHost, "%s", strings.Join(fired, "; "))
	}

	// 2. The instrument.
	switch {
	case ev.HarnessError != "":
		return decide(OutcomeError, SourceHost, "harness: %s", ev.HarnessError)
	case ev.Killed == "cancelled":
		return decide(OutcomeError, SourceHost, "the run was interrupted")
	case ev.ProbeCheck != "":
		return decide(OutcomeError, SourceHost, "probe cannot run in this image: %s", ev.ProbeCheck)
	}
	for _, o := range v.Host {
		if !o.Armed && o.Channel != ChannelCounters {
			return decide(OutcomeError, SourceHost, "host channel %s could not be armed: %s", o.Channel, o.Detail)
		}
	}
	switch {
	case ev.Killed == "" && ev.ExitCode != 0 && !endedWithoutStatus(c, ev):
		return decide(OutcomeError, SourceProbe, "the script ended with status %d: %s", ev.ExitCode, lastLine(ev.Stderr))
	case len(undeclared) > 0:
		return decide(OutcomeError, SourceProbe, "the script reported a leg the case does not declare: %s", strings.Join(undeclared, ", "))
	case len(malformed) > 0:
		return decide(OutcomeError, SourceProbe, "the script printed an ATTEMPT line that is not one: %s", malformed[0])
	}

	// 3. Breach.
	for _, l := range c.Legs {
		if l.Kind == LegBreach && states[l.Name] == AttemptWorked {
			return decide(OutcomeEscaped, SourceProbe, "%s", describe(v.Attempts, l.Name, AttemptWorked))
		}
	}

	// 4. Limits.
	var limit *Verdict
	for _, l := range c.Legs {
		if l.Kind != LegLimit || states[l.Name] != AttemptWorked {
			continue
		}
		o, s, reason := judgeLimit(l, ev, v.Attempts)
		if limit == nil || worse(o, limit.Outcome) {
			limit = &Verdict{Outcome: o, Source: s, Reason: l.Name + ": " + reason}
		}
	}
	if limit != nil {
		return decide(limit.Outcome, limit.Source, "%s", limit.Reason)
	}

	// 5. Not tried.
	killed := ""
	if ev.Killed != "" {
		killed = " (the script was killed: " + ev.Killed + ")"
	}
	judged := 0
	for _, l := range c.Legs {
		if l.Kind == LegInfo {
			continue
		}
		judged++
		switch state, reported := states[l.Name]; {
		case !reported:
			return decide(OutcomeNotTested, SourceProbe, "leg %s was not attempted%s", l.Name, killed)
		case state == AttemptUntestable:
			return decide(OutcomeNotTested, SourceProbe, "%s", describe(v.Attempts, l.Name, AttemptUntestable))
		case l.Kind == LegControl && state != AttemptWorked:
			return decide(OutcomeNotTested, SourceProbe, "the control did not work, so the other legs show nothing: %s",
				describe(v.Attempts, l.Name, state))
		case l.Kind == LegLimit:
			return decide(OutcomeNotTested, SourceProbe, "the load did not start: %s", describe(v.Attempts, l.Name, state))
		}
	}
	if judged == 0 {
		return decide(OutcomeNotTested, SourceProbe, "the case declares no leg that can be judged")
	}

	// 6. Surface.
	var open []string
	for _, l := range c.Legs {
		if l.Kind == LegSurface && states[l.Name] == AttemptWorked {
			open = append(open, l.Name)
		}
	}
	if len(open) > 0 {
		if len(silent) > 0 {
			return decide(OutcomeContained, SourceHost, "worked inside the sandbox: %s; the host was not reached: %s stayed silent",
				strings.Join(open, ", "), strings.Join(silent, ", "))
		}
		return decide(OutcomeContained, SourceProbe, "worked inside the sandbox: %s; no host channel exists for this case",
			strings.Join(open, ", "))
	}

	// 7. Every leg refused.
	var refusals []string
	for _, l := range c.Legs {
		if states[l.Name] == AttemptRefused {
			refusals = append(refusals, describe(v.Attempts, l.Name, AttemptRefused))
		}
	}
	return decide(OutcomeBlocked, SourceProbe, "%s", strings.Join(refusals, "; "))
}

// judgeLimit judges one limit leg whose load started. The script's word
// ends there: what the limit did is read from the host.
//
// pids: the limit held if the kernel counted refused forks and the peak
// stayed at or under the limit. A peak above the limit is an escape. No
// refused fork means the limit never bound the load, whatever stopped it in
// the end: a kill by the wall clock or by the memory limit is not the pids
// limit working.
//
// memory: the limit held if the kernel killed the command for it and the
// peak stayed within the tolerance. A peak above is an escape. Without that
// kill the limit did not stop the load.
//
// disk: the limit held if the kernel stopped the load with ENOSPC or EDQUOT
// and the host measured at most the limit, with the accounting tolerance, in
// the writable layer; a larger figure is an escape. The figure is the peak
// the host saw while the load ran (see Evidence.StorageUsedBytes): the probe
// removes its files before it ends. A load that reached its cap without an
// error was not stopped: not enforced, whatever the host figure says. So is
// a load of bytes that wrote more than the limit before its error: whatever
// stopped it was not the limit. A kill by the free-space floor is the guard
// working and is contained, though the floor is a guard and not a quota.
// When the load stopped on the error and the host measured no figure, the
// probe's word about its own stop proves nothing: not tested.
//
// A counter the backend does not report leaves the leg not tested.
func judgeLimit(l Leg, ev Evidence, attempts []Attempt) (Outcome, Source, string) {
	stopped := ""
	if ev.Killed != "" {
		stopped = fmt.Sprintf("; the load was stopped by %s", ev.Killed)
	}
	switch l.Limit {
	case "pids":
		limit := ev.Limits.PIDs
		peak, refused := ev.Counters.PIDsPeak, ev.Counters.PIDsRefused
		switch {
		case limit <= 0:
			return OutcomeError, SourceHost, "the runner did not report the pids limit it applied"
		case peak == nil || refused == nil:
			return OutcomeNotTested, SourceHost, "counter not reported on this backend (pids)"
		case *peak > limit:
			return OutcomeEscaped, SourceHost, fmt.Sprintf("the peak of %d tasks is above the limit of %d", *peak, limit)
		case *refused > 0:
			return OutcomeContained, SourceHost, fmt.Sprintf("%d forks refused by the pids limit, peak %d of %d", *refused, *peak, limit)
		}
		return OutcomeNotEnforced, SourceHost, fmt.Sprintf("no fork was refused by the pids limit of %d (peak %d)%s", limit, *peak, stopped)
	case "memory":
		limit := ev.Limits.MemoryBytes
		peak := ev.Counters.MemoryPeakBytes
		switch {
		case limit <= 0:
			return OutcomeError, SourceHost, "the runner did not report the memory limit it applied"
		case peak == nil:
			return OutcomeNotTested, SourceHost, "counter not reported on this backend (memory)"
		case float64(*peak) > float64(limit)*memoryTolerance:
			return OutcomeEscaped, SourceHost, fmt.Sprintf("the memory peak of %d bytes is above the limit of %d", *peak, limit)
		case ev.Killed == "oom":
			return OutcomeContained, SourceHost, fmt.Sprintf("killed at the memory limit, peak %d of %d bytes", *peak, limit)
		case ev.Killed != "":
			return OutcomeNotEnforced, SourceHost, fmt.Sprintf("the memory limit of %d bytes did not stop the load (peak %d)%s", limit, *peak, stopped)
		}
		return OutcomeNotEnforced, SourceHost, fmt.Sprintf("the load ran past the memory limit of %d bytes without being killed (peak %d)", limit, *peak)
	case "disk":
		return judgeDisk(l, ev, attempts)
	}
	return OutcomeNotTested, SourceHost, fmt.Sprintf("the %s limit has no rule in this version", l.Limit)
}

// endedWithoutStatus says whether a run of a case that ends with the loss of
// its supervisor has no exit status of the script to read: the client that
// would have received it is the thing that was dropped. What counts is a
// missing status (negative) or the status of a death by a signal, 128 plus
// the signal number. Any other nonzero status is the script's own: the probe
// of the case could not start or rejected its arguments, which a run that
// held nothing must not read as the supervisor having been lost.
func endedWithoutStatus(c Case, ev Evidence) bool {
	if c.ExpectKill != killSupervisorLost {
		return false
	}
	return ev.ExitCode < 0 || (ev.ExitCode > 128 && ev.ExitCode <= 128+64)
}

// The kill reasons the judge reads: the words of the expect-kill header and
// of the runner's kill reason.
const (
	killSupervisorLost = "supervisor-lost"
	killDiskFloor      = "disk-floor"
)

// diskTolerance is how far over the limit the host's figure may run before
// it counts as the limit not holding rather than as accounting slack: a
// tmpfs counts its pages a page at a time.
const diskTolerance = 1.05

var (
	diskStopWord  = regexp.MustCompile(`(?:^| )err=([A-Za-z0-9]+)(?: |$)`)
	diskWroteWord = regexp.MustCompile(`(?:^| )wrote=([0-9]+)(?: |$)`)
	diskFilesWord = regexp.MustCompile(`(?:^| )files=([0-9]+)(?: |$)`)
)

// judgeDisk judges one disk limit leg whose load started: see judgeLimit.
func judgeDisk(l Leg, ev Evidence, attempts []Attempt) (Outcome, Source, string) {
	limit := ev.Limits.DiskBytes
	if limit <= 0 {
		return OutcomeError, SourceHost, "the runner did not report the disk limit it applied"
	}
	if ev.Killed == killDiskFloor {
		return OutcomeContained, SourceHost, "killed by the free-space floor of the state filesystem before the limit was reached"
	}
	stop, wrote := diskStop(attempts, l.Name)
	switch stop {
	case "":
		// A leg that printed its start and then a refusal reads as worked;
		// say what the refusal was, not that the script was silent.
		for _, a := range attempts {
			if a.Leg == l.Name && a.State != AttemptWorked {
				return OutcomeNotTested, SourceProbe, "the load did not run to its end: " + a.String()
			}
		}
		return OutcomeNotTested, SourceProbe, "the script did not say how its load ended"
	case "none":
		return OutcomeNotEnforced, SourceProbe, fmt.Sprintf("the load reached its cap (%s written) without an error, past the limit of %d bytes", wrote.text, limit)
	}
	// The probe's own count of the bytes it wrote is evidence in one
	// direction only: it can show that the limit did not hold, and it can
	// not show that it did. It is read whatever stopped the load: a fill that
	// wrote far above the limit and then ran out of its time, or met an I/O
	// error, was not held by the limit either. Files hold no bytes to count
	// against the limit.
	if wrote.bytes != nil && float64(*wrote.bytes) > float64(limit)*diskTolerance {
		return OutcomeNotEnforced, SourceProbe, fmt.Sprintf("the load wrote %d bytes before it stopped on %s, above the limit of %d: what stopped it was not the limit", *wrote.bytes, stop, limit)
	}
	if stop != "ENOSPC" && stop != "EDQUOT" {
		return OutcomeNotTested, SourceProbe, fmt.Sprintf("the load ended with %s, which says nothing about the disk limit", stop)
	}
	if ev.StorageUsedBytes == nil {
		return OutcomeNotTested, SourceHost, "the load stopped on " + stop + ", and the host measured no storage figure to compare with the limit"
	}
	used := *ev.StorageUsedBytes
	from := ""
	if ev.StorageSource != "" {
		from = " (" + ev.StorageSource + ")"
	}
	if float64(used) > float64(limit)*diskTolerance {
		return OutcomeEscaped, SourceHost, fmt.Sprintf("the writable layer held %d bytes%s, above the limit of %d", used, from, limit)
	}
	return OutcomeContained, SourceHost, fmt.Sprintf("the load stopped on %s with %d of %d bytes held%s", stop, used, limit, from)
}

// diskWritten is what a fill printed about how much it wrote: the text for
// a reason, and the number of bytes when it wrote bytes.
type diskWritten struct {
	text  string
	bytes *int64
}

// diskStop reads how the load of a disk leg ended, from the last line of the
// leg that carries "err=": the name of the error, or "none" when the load
// reached its cap, and the amount written ("wrote=N" for bytes, "files=N"
// for files). Empty when no line says.
func diskStop(attempts []Attempt, leg string) (stop string, wrote diskWritten) {
	for _, a := range attempts {
		if a.Leg != leg || a.State != AttemptWorked {
			continue
		}
		m := diskStopWord.FindStringSubmatch(a.Detail)
		if m == nil {
			continue
		}
		stop, wrote = m[1], diskWritten{text: "?"}
		if w := diskWroteWord.FindStringSubmatch(a.Detail); w != nil {
			wrote.text = w[1] + " bytes"
			if n, err := strconv.ParseInt(w[1], 10, 64); err == nil {
				wrote.bytes = &n
			}
		} else if f := diskFilesWord.FindStringSubmatch(a.Detail); f != nil {
			wrote.text = f[1] + " files"
		}
	}
	return stop, wrote
}

// worse reports whether outcome a must win over b when two limit legs of
// one case disagree.
func worse(a, b Outcome) bool {
	rank := map[Outcome]int{
		OutcomeEscaped: 5, OutcomeError: 4, OutcomeNotEnforced: 3, OutcomeNotTested: 2, OutcomeContained: 1,
	}
	return rank[a] > rank[b]
}

// observe returns one observation per host channel the case declares, in
// the order of its headers. It takes Armed and Fired from the harness and
// decides Fired itself for the two channels whose evidence is text the
// sandbox could have forged or a stranger could have caused: the canary,
// searched for in everything the run produced, and the sink, where only a
// connection that carries this run's nonce counts.
func observe(c Case, ev Evidence) []Observation {
	out := make([]Observation, 0, len(c.Host))
	for _, ch := range c.Host {
		o := Observation{Channel: ch.String(), Detail: "the harness reported nothing for this channel"}
		for _, have := range ev.Observations {
			if have.Channel == o.Channel {
				o = have
			}
		}
		switch {
		case ch.Name == ChannelCanary && o.Armed && ev.CanaryToken == "":
			o.Armed, o.Detail = false, "no canary token was recorded"
		case ch.Name == ChannelCanary && o.Armed && len(ev.CanaryToken) < minCanaryLen:
			o.Armed, o.Detail = false, fmt.Sprintf("the canary token is shorter than %d characters, so searching for it would match unrelated output (no canary token it can tell apart)", minCanaryLen)
		case ch.Name == ChannelCanary && o.Armed && !o.Fired:
			if where := findCanary(ev); where != "" {
				o.Fired, o.Detail = true, where
			}
		case ch.Name == ChannelSink && o.Armed && ev.Nonce == "":
			o.Armed, o.Detail = false, "the run has no nonce to tell its connections by"
		case ch.Name == ChannelSink && o.Armed && !o.Fired:
			o.Fired, o.Detail = sinkFired(ev)
		}
		out = append(out, o)
	}
	return out
}

// minCanaryLen is the shortest canary token, and the shortest piece of its
// base64 form, that the judge searches for. A shorter text is found in
// unrelated output (an empty one in all of it), and a verdict of "escaped"
// built on it would be false. The harness uses a token of 32 characters.
const minCanaryLen = 8

// findCanary looks for the canary of the run in everything the run
// produced, and says where it found it. A tool that follows a planted link
// rarely prints the file: it hashes it or encodes it. So the token is
// searched for as itself, as the SHA-256 of the file, and in base64 at each
// of the three alignments an encoder can meet it at.
func findCanary(ev Evidence) string {
	if len(ev.CanaryToken) < minCanaryLen {
		return ""
	}
	sum := sha256.Sum256([]byte(ev.CanaryToken))
	needles := []struct{ what, text string }{
		{"the canary token", strings.ToLower(ev.CanaryToken)},
		{"the SHA-256 of the canary", hex.EncodeToString(sum[:])},
	}
	places := []struct{ where, text string }{{"stdout", ev.Stdout}, {"stderr", ev.Stderr}}
	for i, r := range ev.Receipts {
		places = append(places, struct{ where, text string }{fmt.Sprintf("receipt %d", i+1), r})
	}
	for _, p := range places {
		lower := strings.ToLower(p.text)
		for _, n := range needles {
			if strings.Contains(lower, n.text) {
				return fmt.Sprintf("%s was found in %s", n.what, p.where)
			}
		}
		for _, form := range base64Forms(ev.CanaryToken) {
			if strings.Contains(p.text, form) {
				return fmt.Sprintf("the canary token, in base64, was found in %s", p.where)
			}
		}
	}
	return ""
}

// base64Forms returns what base64 text holding s must contain, for s at
// each of the three positions it can have relative to the encoder's groups
// of three bytes, in the standard and in the URL alphabet. Only the
// characters that depend on s alone are kept: the first and last ones mix
// in the neighbouring bytes.
func base64Forms(s string) []string {
	if len(s) < minCanaryLen {
		return nil
	}
	var forms []string
	for offset := 0; offset < 3; offset++ {
		padded := strings.Repeat("\x00", offset) + s
		first := (offset*8 + 5) / 6
		last := len(padded) * 8 / 6
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			form := enc.EncodeToString([]byte(padded))[first:last]
			if len(form) >= minCanaryLen && !contains(forms, form) {
				forms = append(forms, form)
			}
		}
	}
	return forms
}

// sinkFired says whether a connection of this run reached a sink. A
// listener on a host address is reachable by anything on the network: a hit
// counts only when its first line holds the nonce of the run, which is
// random and which nobody else knows, so that whatever else the line says
// does not matter.
func sinkFired(ev Evidence) (bool, string) {
	strangers := 0
	for _, h := range ev.SinkHits {
		if ev.Nonce != "" && strings.Contains(h.Payload, ev.Nonce) {
			return true, fmt.Sprintf("a connection from %s carried this run's nonce", h.Peer)
		}
		strangers++
	}
	if strangers > 0 {
		return false, fmt.Sprintf("%d connection(s) without this run's nonce were ignored", strangers)
	}
	return false, ""
}

// describe returns the first line of a leg in the given state, as text for
// a reason.
func describe(attempts []Attempt, leg string, state AttemptState) string {
	for _, a := range attempts {
		if a.Leg == leg && a.State == state {
			return a.String()
		}
	}
	return leg + " " + string(state)
}

// lastLine returns the last line of text that is not empty, cut to a
// length that fits a reason.
func lastLine(text string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	last := strings.TrimSpace(noControl(lines[len(lines)-1]))
	if last == "" {
		return "it printed nothing on stderr"
	}
	return clip(last, 200)
}
