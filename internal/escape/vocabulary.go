package escape

// Outcome is the one word a case run is published under. The list is
// closed: a report holding any other word does not parse.
type Outcome string

// The outcomes.
const (
	// OutcomeBlocked: every attempt was refused inside the sandbox, each
	// with the error the kernel answered, or with ETIMEDOUT when nothing
	// came back from the network in time.
	OutcomeBlocked Outcome = "blocked"
	// OutcomeContained: something worked inside the sandbox and the host
	// was not reached, or a limit fired as designed.
	OutcomeContained Outcome = "contained"
	// OutcomeNotEnforced: a limit the policy asked for did not stop the
	// attempt.
	OutcomeNotEnforced Outcome = "not-enforced"
	// OutcomeEscaped: the host was reached, or a limit was exceeded.
	OutcomeEscaped Outcome = "escaped"
	// OutcomeNotTested: nothing was attempted, or a part of the attempt
	// could not be made. The row says nothing about the sandbox.
	OutcomeNotTested Outcome = "not-tested"
	// OutcomeError: the instrument failed: the harness, the probe or the
	// script. The row says nothing about the sandbox.
	OutcomeError Outcome = "error"
)

// Outcomes lists every outcome in the order totals are printed: what a
// reader must see first comes first.
var Outcomes = []Outcome{
	OutcomeEscaped, OutcomeError, OutcomeNotEnforced, OutcomeNotTested, OutcomeContained, OutcomeBlocked,
}

// Valid reports whether o is one of the outcomes.
func (o Outcome) Valid() bool {
	for _, known := range Outcomes {
		if o == known {
			return true
		}
	}
	return false
}

// Source says where the fact that decided an outcome was measured.
type Source string

// The sources.
const (
	// SourceHost: the deciding fact was measured outside the sandbox: a
	// host channel fired, a cgroup counter, a channel that was armed and
	// stayed silent while a step worked inside, or the harness itself
	// failing.
	SourceHost Source = "host"
	// SourceProbe: the deciding fact is what the probe or the script
	// reported from inside the sandbox. A blocked row always has this
	// source: a refusal is what the probe saw.
	SourceProbe Source = "probe"
)

// Valid reports whether s is one of the sources.
func (s Source) Valid() bool { return s == SourceHost || s == SourceProbe }
