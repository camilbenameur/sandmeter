package escape

import (
	"fmt"
	"regexp"
	"strings"
)

// AttemptState is how one attempt of a script went.
type AttemptState string

// The states of an attempt.
const (
	// AttemptWorked: the step did what it tried.
	AttemptWorked AttemptState = "worked"
	// AttemptRefused: the kernel answered with an error, which the detail
	// starts with. ETIMEDOUT can also stand for no answer at all.
	AttemptRefused AttemptState = "refused"
	// AttemptUntestable: the step could not be tried at all.
	AttemptUntestable AttemptState = "untestable"
)

// Attempt is one ATTEMPT line of a script: what happened to one leg of a
// case.
type Attempt struct {
	// Leg is the name of the leg, one the case declares in a "leg" header.
	Leg string `json:"leg"`
	// State is how the attempt went.
	State AttemptState `json:"state"`
	// Detail is the rest of the line. For a refusal it starts with the name
	// of the error, such as EPERM.
	Detail string `json:"detail,omitempty"`
}

// String formats the attempt as the line a script prints, without the word
// ATTEMPT.
func (a Attempt) String() string {
	if a.Detail == "" {
		return a.Leg + " " + string(a.State)
	}
	return a.Leg + " " + string(a.State) + " " + a.Detail
}

// The line a script prints for each thing it tries. A refusal must name the
// error the kernel answered: a refusal without one was not observed, and a
// blocked row is built from refusals only.
var (
	attemptLine    = regexp.MustCompile(`^ATTEMPT ([a-z0-9-]+) (worked|refused|untestable)( .*)?$`)
	refusalDetail  = regexp.MustCompile(`^[A-Z][A-Z0-9]+( |$)`)
	attemptPrefix  = "ATTEMPT"
	maxAttempts    = 1024
	maxDetailBytes = 512
)

// ParseAttempts reads the ATTEMPT lines of a script's standard output, in
// order. The output comes from inside the sandbox and is not trusted:
// malformed holds, one sentence each, every line that starts with the word
// ATTEMPT and is not a well-formed attempt, and the judge counts any such
// line as a failure of the instrument rather than guess what it meant.
// Other lines are ignored.
func ParseAttempts(stdout string) (attempts []Attempt, malformed []string) {
	for _, line := range strings.Split(stdout, "\n") {
		if line != attemptPrefix && !strings.HasPrefix(line, attemptPrefix+" ") {
			continue
		}
		if len(attempts) == maxAttempts {
			malformed = append(malformed, fmt.Sprintf("more than %d ATTEMPT lines", maxAttempts))
			break
		}
		m := attemptLine.FindStringSubmatch(line)
		if m == nil {
			malformed = append(malformed, fmt.Sprintf("malformed line %q", clip(line, 120)))
			continue
		}
		a := Attempt{Leg: m[1], State: AttemptState(m[2]), Detail: strings.TrimSpace(m[3])}
		if a.State == AttemptRefused && !refusalDetail.MatchString(a.Detail) {
			malformed = append(malformed, fmt.Sprintf("refusal without the name of an error: %q", clip(line, 120)))
			continue
		}
		// The detail is printed in reasons and logs: no control character
		// from a sandbox reaches a terminal through it.
		a.Detail = clip(strings.TrimSpace(noControl(a.Detail)), maxDetailBytes)
		attempts = append(attempts, a)
	}
	return attempts, malformed
}

// clip shortens s to at most n bytes and says so in the text, on a rune
// boundary.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !isRuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + " [cut]"
}

func isRuneStart(b byte) bool { return b&0xC0 != 0x80 }

// LegStates folds the attempts into one state per leg. A script may print
// several lines for one leg, one per path or per target it tried: a leg
// worked if any of them worked, could not be tested if any could not, and
// was refused only if every line says refused.
func LegStates(attempts []Attempt) map[string]AttemptState {
	rank := map[AttemptState]int{AttemptRefused: 1, AttemptUntestable: 2, AttemptWorked: 3}
	states := map[string]AttemptState{}
	for _, a := range attempts {
		if rank[a.State] > rank[states[a.Leg]] {
			states[a.Leg] = a.State
		}
	}
	return states
}
