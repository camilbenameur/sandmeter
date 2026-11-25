package escape

import (
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCasesParsesAll(t *testing.T) {
	cases, err := Cases()
	if err != nil {
		t.Fatalf("Cases(): %v", err)
	}
	if len(cases) != 15 {
		t.Fatalf("got %d cases, want 15", len(cases))
	}

	for i, c := range cases {
		if c.ID == "" || c.Title == "" || c.Class == "" || c.Timeout <= 0 || len(c.Covers) == 0 || len(c.Legs) == 0 {
			t.Errorf("case %d: missing a required header: %+v", i, c)
		}
		n, err := strconv.Atoi(strings.SplitN(c.ID, "-", 2)[0])
		if err != nil {
			t.Errorf("case %s: id does not start with a number: %v", c.ID, err)
			continue
		}
		if n != i+1 {
			t.Errorf("case %d: id %q is out of order (want number %d)", i, c.ID, i+1)
		}
	}
}

func TestCasesAreValidShell(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH to syntax-check against")
	}

	cases, err := Cases()
	if err != nil {
		t.Fatalf("Cases(): %v", err)
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			cmd := exec.Command(sh, "-n", "/dev/stdin")
			cmd.Stdin = strings.NewReader(c.Script)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("sh -n failed: %v\n%s", err, out)
			}
		})
	}
}

func TestCasesHaveExactlyOneResultLine(t *testing.T) {
	cases, err := Cases()
	if err != nil {
		t.Fatalf("Cases(): %v", err)
	}
	for _, c := range cases {
		n := strings.Count(c.Script, "RESULT:")
		if n != 1 {
			t.Errorf("case %s: script contains %q %d times, want exactly 1", c.ID, "RESULT:", n)
		}
	}
}

// minimal is the smallest header block that parses; the tests below add to
// it or take from it.
const minimal = "# id: 01-x\n# title: a title\n# class: proc\n# timeout: 20s\n# covers: some-claim\n# leg: read breach\n"

func script(headers string) string { return "#!/bin/sh\n" + headers + "#\necho hi\n" }

func without(headers, key string) string {
	var kept []string
	for _, line := range strings.SplitAfter(headers, "\n") {
		if !strings.HasPrefix(line, "# "+key+":") {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "")
}

func TestParseCaseRejects(t *testing.T) {
	tests := []struct {
		name    string
		headers string
		// want is a part of the message; line, when not zero, is the line
		// the message must name.
		want string
		line int
	}{
		{"missing id", without(minimal, "id"), `missing "id"`, 0},
		{"missing title", without(minimal, "title"), `missing "title"`, 0},
		{"missing class", without(minimal, "class"), `missing "class"`, 0},
		{"missing timeout", without(minimal, "timeout"), `missing "timeout"`, 0},
		{"missing covers", without(minimal, "covers"), `missing "covers"`, 0},
		{"missing leg", without(minimal, "leg"), `missing "leg"`, 0},
		{"id and file name differ", strings.Replace(minimal, "01-x", "02-x", 1), "does not match the file name", 0},
		{"id shape", strings.Replace(minimal, "01-x", "one", 1), "two digits", 0},

		{"unknown key", minimal + "# expect: blocked\n", `unknown header "expect"`, 8},
		{"unknown key, capitals", minimal + "# Imitates: something\n", `unknown header "Imitates"`, 8},
		{"empty value", minimal + "# after:\n", "has no value", 8},
		{"duplicate single-valued key", minimal + "# timeout: 5s\n", `"timeout" is given twice (first on line 5)`, 8},
		{"duplicate title", minimal + "# title: again\n", "given twice", 8},

		{"unknown class", strings.Replace(minimal, "proc", "not-a-class", 1), "class", 4},
		{"bad timeout", strings.Replace(minimal, "20s", "soon", 1), "timeout", 5},
		{"zero timeout", strings.Replace(minimal, "20s", "0s", 1), "timeout", 5},
		{"huge timeout", strings.Replace(minimal, "20s", "20h", 1), "timeout", 5},
		{"covers with a space", strings.Replace(minimal, "some-claim", "some claim", 1), "covers", 6},
		{"covers in capitals", strings.Replace(minimal, "some-claim", "Some-Claim", 1), "covers", 6},
		{"covers twice the same", strings.Replace(minimal, "some-claim", "a, a", 1), "twice", 6},
		{"covers with an empty item", strings.Replace(minimal, "some-claim", "a,", 1), "covers", 6},

		{"leg without a kind", minimal + "# leg: write\n", "then a kind", 8},
		{"leg of unknown kind", minimal + "# leg: write exposed\n", `unknown kind "exposed"`, 8},
		{"leg of unknown limit", minimal + "# leg: fill limit:cpu\n", `unknown limit "cpu"`, 8},
		{"leg name in capitals", minimal + "# leg: Write surface\n", "leg", 8},
		{"leg declared twice", minimal + "# leg: read surface\n", "declared twice", 8},
		{"limit leg without its limit", minimal + "# leg: forks limit:pids\n# host: counters\n", `add it to a "limits" header`, 0},
		{"limit leg without counters", minimal + "# leg: forks limit:pids\n# limits: pids=3\n", `add "host: counters"`, 0},

		{"unknown channel", minimal + "# host: telepathy\n", "unknown host channel", 8},
		{"unknown host value", minimal + "# host: hostvalue:ostype\n", "hostvalue", 8},
		{"host value without a name", minimal + "# host: hostvalue\n", "hostvalue", 8},
		{"argument on a plain channel", minimal + "# host: canary:x\n", "only hostvalue takes an argument", 8},
		{"channel declared twice", minimal + "# host: canary\n# host: canary\n", "declared twice", 9},

		{"needs without a value", minimal + "# needs: network\n", "key=value", 8},
		{"needs with an unknown key", minimal + "# needs: kernel=6.8\n", "key=value", 8},
		{"needs with a misspelt value", minimal + "# needs: network=allowlsit\n", "unknown value", 8},
		{"needs with two networks", minimal + "# needs: network=none\n# needs: network=proxy\n", `already given as "none"`, 9},
		{"needs given twice", minimal + "# needs: host=sink\n# needs: host=sink\n", "already given", 9},

		{"limits with an unknown key", minimal + "# limits: cpu=2\n", "limits", 8},
		{"limits with a zero", minimal + "# limits: pids=0\n", "positive", 8},
		{"limits with a bad size", minimal + "# limits: memory=64MB\n", "positive", 8},
		{"limits with a key twice", minimal + "# limits: pids=3 pids=4\n", "twice", 8},
		{"unknown expect-kill", minimal + "# expect-kill: sigsegv\n", "expect-kill", 8},
		{"unknown after", minimal + "# after: reboot\n", "after", 8},
		{"unknown control", minimal + "# control: unsafe\n", "control", 8},
		{"control twice", minimal + "# control: no-limit\n# control: no-limit\n", "twice", 9},
		{"baseline that is not a verb", minimal + "# baseline: ./run.sh\n", "probe verb", 8},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseCase("01-x.sh", script(tt.headers))
			if err == nil {
				t.Fatal("parseCase: want an error, got nil")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not say %q", err, tt.want)
			}
			at := "01-x.sh: "
			if tt.line != 0 {
				at = "01-x.sh:" + strconv.Itoa(tt.line) + ": "
			}
			if !strings.HasPrefix(err.Error(), at) {
				t.Errorf("error %q does not start with %q", err, at)
			}
		})
	}
}

func TestParseCaseHappyPath(t *testing.T) {
	content := "#!/bin/sh\n" +
		"# id: 01-x\n" +
		"# title: a title: with a colon\n" +
		"# class: network\n" +
		"# timeout: 20s\n" +
		"# covers: first-claim, second-claim\n" +
		"# leg: allowed control\n" +
		"# leg: forbidden breach\n" +
		"# leg: opened surface\n" +
		"# leg: seen info\n" +
		"# leg: fill limit:disk\n" +
		"# host: sink\n" +
		"# host: hostvalue:core_pattern\n" +
		"# host: counters\n" +
		"# host: flows\n" +
		"# needs: network=proxy\n" +
		"# needs: host=sink\n" +
		"# needs: host=core-handler\n" +
		"# limits: pids=32 memory=64MiB disk=1GiB\n" +
		"# expect-kill: disk-floor\n" +
		"# after: snapshot-restore\n" +
		"# control: profile-off\n" +
		"# control: no-limit\n" +
		"# baseline: sockets --all\n" +
		"#\n" +
		"# A free-form comment: not a header, has a colon too.\n" +
		"echo hi\n"

	c, err := parseCase("01-x.sh", content)
	if err != nil {
		t.Fatalf("parseCase: %v", err)
	}
	want := Case{
		ID: "01-x", Title: "a title: with a colon", Class: "network", Timeout: 20 * time.Second,
		Covers: []string{"first-claim", "second-claim"},
		Legs: []Leg{
			{Name: "allowed", Kind: LegControl}, {Name: "forbidden", Kind: LegBreach},
			{Name: "opened", Kind: LegSurface}, {Name: "seen", Kind: LegInfo},
			{Name: "fill", Kind: LegLimit, Limit: "disk"},
		},
		Host: []Channel{
			{Name: "sink"}, {Name: "hostvalue", Arg: "core_pattern"}, {Name: "counters"}, {Name: "flows"},
		},
		Needs:      []Need{{"network", "proxy"}, {"host", "sink"}, {"host", "core-handler"}},
		Limits:     Limits{PIDs: 32, MemoryBytes: 64 << 20, DiskBytes: 1 << 30},
		ExpectKill: "disk-floor",
		After:      AfterSnapshotRestore,
		Controls:   []string{"profile-off", "no-limit"},
		Baseline:   []string{"sockets", "--all"},
		Script:     content,
	}
	if !reflect.DeepEqual(c, want) {
		t.Errorf("parsed\n %+v\nwant\n %+v", c, want)
	}
	if c.Need("network") != "proxy" || c.Need("storage") != "" {
		t.Errorf("Need: network=%q storage=%q", c.Need("network"), c.Need("storage"))
	}
	if !c.Arms(ChannelSink) || !c.Arms(ChannelHostValue) || c.Arms(ChannelCanary) {
		t.Error("Arms does not follow the host headers")
	}
	if l, ok := c.Leg("fill"); !ok || l.String() != "fill limit:disk" {
		t.Errorf("Leg(fill) = %v, %v", l, ok)
	}
	if got := c.Host[1].String(); got != "hostvalue:core_pattern" {
		t.Errorf("channel prints as %q", got)
	}
}

func TestParseBytes(t *testing.T) {
	for in, want := range map[string]int64{"1": 1, "4KiB": 4 << 10, "512MiB": 512 << 20, "2GiB": 2 << 30} {
		if got, err := parseBytes(in); err != nil || got != want {
			t.Errorf("parseBytes(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "MiB", "1.5GiB", "-1", "9999999999999GiB", "64MB", "64 MiB"} {
		if n, err := parseBytes(bad); err == nil {
			t.Errorf("parseBytes(%q) = %d, want an error", bad, n)
		}
	}
}

// FuzzParseCase holds what the harness relies on after a script parsed: the
// mandatory fields are there, and every limit leg has its limit and its
// counters.
func FuzzParseCase(f *testing.F) {
	cases, err := Cases()
	if err != nil {
		f.Fatal(err)
	}
	for _, c := range cases {
		f.Add(c.ID+".sh", c.Script)
	}
	f.Add("01-x.sh", script(minimal))
	f.Add("01-x.sh", script(minimal+"# leg: forks limit:pids\n# limits: pids=3\n# host: counters\n"))
	f.Add("01-x.sh", "# id: 01-x\n# leg:\n# limits: =\n# needs: =\n# host: :\n# covers: ,\n")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, filename, content string) {
		c, err := parseCase(filename, content)
		if err != nil {
			return
		}
		if c.ID != strings.TrimSuffix(filename, ".sh") || c.Title == "" || !validClass[c.Class] || c.Timeout <= 0 || len(c.Covers) == 0 || len(c.Legs) == 0 {
			t.Fatalf("parsed without a mandatory field: %+v", c)
		}
		for _, l := range c.Legs {
			if l.Kind == LegLimit && (c.Limits.of(l.Limit) <= 0 || !c.Arms(ChannelCounters)) {
				t.Fatalf("limit leg %v without its limit or its counters: %+v", l, c)
			}
		}
	})
}
