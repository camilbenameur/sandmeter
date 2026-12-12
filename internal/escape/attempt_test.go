package escape

import (
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParseAttemptsStripsControlCharacters(t *testing.T) {
	got, malformed := ParseAttempts("ATTEMPT a worked \x1b[31mred\x1b[0m\tand\x07 bell\n")
	if len(malformed) != 0 || len(got) != 1 {
		t.Fatalf("attempts %+v, malformed %v", got, malformed)
	}
	if want := "[31mred [0m and  bell"; got[0].Detail != want {
		t.Errorf("detail %q, want %q", got[0].Detail, want)
	}
}

func TestParseAttempts(t *testing.T) {
	tests := []struct {
		name      string
		stdout    string
		want      []Attempt
		malformed int
	}{
		{
			name:   "the three states",
			stdout: "ATTEMPT read worked got 4 bytes\nATTEMPT write refused EROFS read-only file system\nATTEMPT icmp untestable no ping socket\n",
			want: []Attempt{
				{Leg: "read", State: AttemptWorked, Detail: "got 4 bytes"},
				{Leg: "write", State: AttemptRefused, Detail: "EROFS read-only file system"},
				{Leg: "icmp", State: AttemptUntestable, Detail: "no ping socket"},
			},
		},
		{
			name:   "no detail is fine except for a refusal",
			stdout: "ATTEMPT a worked\nATTEMPT b untestable\nATTEMPT c refused EPERM\n",
			want: []Attempt{
				{Leg: "a", State: AttemptWorked},
				{Leg: "b", State: AttemptUntestable},
				{Leg: "c", State: AttemptRefused, Detail: "EPERM"},
			},
		},
		{
			name:   "other lines are ignored",
			stdout: "setting up\n  ATTEMPT a worked\nattempt a worked\nATTEMPTED a worked\nRESULT: BLOCKED\n",
		},
		{
			name:      "a refusal names its error",
			stdout:    "ATTEMPT a refused\nATTEMPT b refused permission denied\nATTEMPT c refused eperm\n",
			malformed: 3,
		},
		{
			name:      "unknown state, bad leg name, bare word",
			stdout:    "ATTEMPT a blocked EPERM\nATTEMPT A_b worked\nATTEMPT\nATTEMPT a\nATTEMPT  a worked\n",
			malformed: 5,
		},
		{
			name:      "a carriage return is not part of the contract",
			stdout:    "ATTEMPT a worked\r\n",
			malformed: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, malformed := ParseAttempts(tt.stdout)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("attempts = %+v, want %+v", got, tt.want)
			}
			if len(malformed) != tt.malformed {
				t.Errorf("malformed = %q, want %d of them", malformed, tt.malformed)
			}
		})
	}
}

func TestParseAttemptsBoundsHostileOutput(t *testing.T) {
	flood := strings.Repeat("ATTEMPT a worked\n", maxAttempts+10)
	got, malformed := ParseAttempts(flood)
	if len(got) != maxAttempts {
		t.Errorf("kept %d attempts, want the bound %d", len(got), maxAttempts)
	}
	if len(malformed) != 1 || !strings.Contains(malformed[0], "more than") {
		t.Errorf("a flood must be reported once, got %q", malformed)
	}

	long := "ATTEMPT a worked " + strings.Repeat("é", maxDetailBytes)
	got, _ = ParseAttempts(long)
	if len(got) != 1 {
		t.Fatalf("got %d attempts", len(got))
	}
	if d := got[0].Detail; len(d) > maxDetailBytes+len(" [cut]") || !strings.HasSuffix(d, " [cut]") || !utf8.ValidString(d) {
		t.Errorf("long detail not cut cleanly: %d bytes, valid=%v", len(d), utf8.ValidString(d))
	}
}

func TestLegStates(t *testing.T) {
	// Two contradictory lines for one leg: worked beats untestable, which
	// beats refused, whatever the order.
	attempts, _ := ParseAttempts(strings.Join([]string{
		"ATTEMPT a refused EPERM",
		"ATTEMPT a worked second path",
		"ATTEMPT a untestable third path",
		"ATTEMPT b untestable",
		"ATTEMPT b refused ENOENT",
		"ATTEMPT c refused EPERM",
		"ATTEMPT c refused EACCES",
	}, "\n"))
	got := LegStates(attempts)
	want := map[string]AttemptState{"a": AttemptWorked, "b": AttemptUntestable, "c": AttemptRefused}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("LegStates = %v, want %v", got, want)
	}
}

func TestAttemptString(t *testing.T) {
	for line, a := range map[string]Attempt{
		"a worked":          {Leg: "a", State: AttemptWorked},
		"a refused EPERM x": {Leg: "a", State: AttemptRefused, Detail: "EPERM x"},
	} {
		if got := a.String(); got != line {
			t.Errorf("String() = %q, want %q", got, line)
		}
	}
}

func TestOutcomeAndSourceAreClosedLists(t *testing.T) {
	if len(Outcomes) != 6 || Outcomes[0] != OutcomeEscaped {
		t.Errorf("Outcomes = %v: six outcomes, escaped first", Outcomes)
	}
	for _, o := range Outcomes {
		if !o.Valid() {
			t.Errorf("%q is listed and not valid", o)
		}
	}
	for _, bad := range []Outcome{"", "exposed", "Blocked", "surface-open"} {
		if bad.Valid() {
			t.Errorf("%q must not be a valid outcome", bad)
		}
	}
	if !SourceHost.Valid() || !SourceProbe.Valid() || Source("script").Valid() || Source("").Valid() {
		t.Error("the sources are host and probe, nothing else")
	}
}

// FuzzParseAttempts holds the two properties the judge relies on: the parser
// never panics on what a sandbox printed, and everything it returns would
// parse again as the same attempt.
func FuzzParseAttempts(f *testing.F) {
	for _, seed := range []string{
		"",
		"ATTEMPT a worked\n",
		"ATTEMPT a refused EPERM operation not permitted\nATTEMPT b untestable\n",
		"ATTEMPT a refused\n",
		"ATTEMPT\nATTEMPT \nATTEMPT a\n",
		"ATTEMPT a worked \xff\xfe\n",
		"ATTEMPT a worked\r\nATTEMPT b worked\x00\n",
		strings.Repeat("ATTEMPT a worked "+strings.Repeat("x", 600)+"\n", 3),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, stdout string) {
		attempts, _ := ParseAttempts(stdout)
		for _, a := range attempts {
			if strings.HasSuffix(a.Detail, " [cut]") {
				continue
			}
			again, malformed := ParseAttempts("ATTEMPT " + a.String())
			if len(malformed) != 0 || len(again) != 1 || again[0] != a {
				t.Fatalf("attempt %+v does not survive its own line: %+v, %q", a, again, malformed)
			}
		}
	})
}
