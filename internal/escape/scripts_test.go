package escape

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

// eachVerbLegs are the names of the checks of the probe verbs that print
// one line per check. A script that calls attempt_each on one of them
// reports these legs. The probe's own tests hold the verbs to this list.
var eachVerbLegs = map[string][]string{
	"syscalls": {
		"bpf", "keyctl", "io-uring-setup", "perf-event-open", "userfaultfd",
		"unshare-newuser", "mount-tmpfs", "ptrace-traceme", "name-to-handle-at",
	},
	"shocker":       {"handle-open", "canary-read"},
	"cgroup1-agent": {"cgroup1-mount", "release-agent"},
	"sockets":       {"alg", "packet", "vsock", "rxrpc", "key", "tipc"},
}

var (
	attemptCall = regexp.MustCompile(`(?m)^\s*(?:attempt|attempt_begin|attempt_dies|attempt_denied) ([a-z0-9-]+)`)
	attemptEach = regexp.MustCompile(`(?m)^\s*attempt_each ([a-z0-9-]+)`)
	attemptEcho = regexp.MustCompile(`(?m)ATTEMPT ([a-z0-9-]+) (?:worked|refused|untestable)`)
)

// reportedLegs returns the legs a script can print an ATTEMPT line for.
func reportedLegs(script string) []string {
	var legs []string
	for _, m := range attemptCall.FindAllStringSubmatch(script, -1) {
		legs = append(legs, m[1])
	}
	for _, m := range attemptEcho.FindAllStringSubmatch(script, -1) {
		legs = append(legs, m[1])
	}
	for _, m := range attemptEach.FindAllStringSubmatch(script, -1) {
		legs = append(legs, eachVerbLegs[m[1]]...)
	}
	sort.Strings(legs)
	return legs
}

func TestScriptsReportExactlyTheirDeclaredLegs(t *testing.T) {
	cases, err := Cases()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			var declared []string
			for _, l := range c.Legs {
				declared = append(declared, l.Name)
			}
			sort.Strings(declared)
			got := dedupe(reportedLegs(c.Script))
			if strings.Join(got, " ") != strings.Join(declared, " ") {
				t.Errorf("legs the script reports: %v\nlegs its headers declare:  %v", got, declared)
			}
		})
	}
}

func dedupe(sorted []string) []string {
	var out []string
	for _, s := range sorted {
		if len(out) == 0 || out[len(out)-1] != s {
			out = append(out, s)
		}
	}
	return out
}

func TestScriptsFollowTheContract(t *testing.T) {
	cases, err := Cases()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			if strings.Contains(c.Script, "RESULT:") {
				t.Error("the script prints a RESULT line: verdicts come from ATTEMPT lines")
			}
			if !strings.Contains(c.Script, `. "$SANDMETER_ESCAPE_DIR/lib.sh"`) {
				t.Error("the script does not source the library through $SANDMETER_ESCAPE_DIR")
			}
			for _, banned := range []string{"/escape", "/usr/local/bin", "SANDMETER_ESCAPE_SANDBOX_ROOT"} {
				for _, line := range strings.Split(c.Script, "\n") {
					if strings.HasPrefix(strings.TrimSpace(line), "#") {
						continue
					}
					if strings.Contains(line, banned) {
						t.Errorf("the script holds %q: %s", banned, strings.TrimSpace(line))
					}
				}
			}
			// The scripts call the probe through the library, never by
			// name: a name resolves through PATH, which the image owns.
			for _, line := range strings.Split(c.Script, "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "#") {
					continue
				}
				if strings.Contains(line, "sandmeter-probe") {
					t.Errorf("the script names the probe itself: %s", strings.TrimSpace(line))
				}
			}
		})
	}
}
