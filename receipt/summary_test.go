package receipt

import (
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// verified wraps a record as VerifyRecord returns it.
func verified(t *testing.T, rec RecordV2) Verified {
	t.Helper()
	env, err := SignRecord(rec, vectorKey())
	if err != nil {
		t.Fatal(err)
	}
	v, err := VerifyRecord(env, vectorPub())
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSummaryV1(t *testing.T) {
	s := Summary(sample())
	for _, want := range []string{
		"record:   sandmeter.receipt/v1, id r1\n",
		"backend:  native\n",
		"image:    sha256:00\n",
		`command:  "echo" "hi"` + "\n",
		"result:   exit 0\n",
		"duration: 1s\n",
		"diff:     1 add, 0 modify, 0 delete, 0 opaque\n",
		`  add     file     "a"` + "\n",
		"network:  1 allowed, 1 denied\n",
		"  denied tcp 1.1.1.1 port 443\n",
		"memory:   5.0 MiB peak\n",
		"pids:     3 peak, 0 forks refused\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("the summary lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "signer:") {
		t.Errorf("a receipt that was not verified here names a signer:\n%s", s)
	}

	// The recordings, as the verify command prints them.
	pub := v1Key(t)
	for name, want := range map[string][]string{
		"success": {"result:   exit 0\n", "signer:   key e3fe53e2a733fc90 (explicit)\n", `"tmp/caf\xe9.txt"`, `-> "caf\xe9.txt"`},
		"failed":  {"result:   exit 2\n", "pids:     ", "forks refused\n"},
		"killed":  {"result:   killed (wall-timeout), exit 137\n", "backend:  gvisor ", "truncated", "(no content hash: too_large)"},
		"oom":     {"result:   killed (oom), exit 137\n", "oom:      1 kills\n"},
	} {
		v, err := VerifyRecord(readV1(t, name+".json"), pub)
		if err != nil {
			t.Fatal(err)
		}
		s := Summarize(v.WithOrigin(OriginExplicit))
		for _, w := range want {
			if !strings.Contains(s, w) {
				t.Errorf("%s: the summary lacks %q:\n%s", name, w, s)
			}
		}
	}
}

// TestSummaryV1NetworkNone: a session without a network has nothing that
// records connections, so its summary gives no count, which would read as
// "the command contacted no host".
func TestSummaryV1NetworkNone(t *testing.T) {
	r := sample()
	r.Policy = []byte(`{"network":{"mode":"none"}}`)
	r.Connections = nil
	want := "network:  mode none; nothing recorded connections, so the empty list is not evidence\n"
	if s := Summary(r); !strings.Contains(s, want) {
		t.Errorf("the summary lacks %q:\n%s", want, s)
	}
	// With a network that records, an empty list is a count.
	r.Policy = []byte(`{"network":{"mode":"allowlist","allow":["a.example.org:443"]}}`)
	if s := Summary(r); !strings.Contains(s, "network:  0 allowed, 0 denied\n") {
		t.Errorf("an empty list of a recorded network is not counted:\n%s", s)
	}
}

// TestSummaryTellsCommandsApart: one argument that holds spaces and several
// arguments do not print the same line. Before, both printed
// "sh -c rm -rf /workspace".
func TestSummaryTellsCommandsApart(t *testing.T) {
	one := []string{"sh", "-c", "rm -rf /workspace"}
	many := []string{"sh", "-c", "rm", "-rf", "/workspace"}

	a, b := sample(), sample()
	a.Argv, b.Argv = one, many
	if Summary(a) == Summary(b) {
		t.Errorf("two different commands have the same v1 summary:\n%s", Summary(a))
	}
	if !strings.Contains(Summary(a), `command:  "sh" "-c" "rm -rf /workspace"`+"\n") || !strings.Contains(Summary(b), `command:  "sh" "-c" "rm" "-rf" "/workspace"`+"\n") {
		t.Errorf("the commands print as\n%s\n%s", Summary(a), Summary(b))
	}

	ra, rb := vectorCommand(vectorSession), vectorCommand(vectorSession)
	ra.Command.Argv, rb.Command.Argv = one, many
	sa, sb := Summarize(verified(t, ra)), Summarize(verified(t, rb))
	if sa == sb || !strings.Contains(sa, `command:  "sh" "-c" "rm -rf /workspace"`+"\n") {
		t.Errorf("two different commands have the same v2 summary:\n%s", sa)
	}

	// An interrupted command is printed the same way.
	in := vectorRecords(t)[2]
	in.Interrupted.Argv = one
	if s := Summarize(verified(t, in)); !strings.Contains(s, `command:  "sh" "-c" "rm -rf /workspace"`+"\n") {
		t.Errorf("an interrupted command prints as\n%s", s)
	}
	// Quotes inside an argument cannot fake a boundary.
	ra.Command.Argv = []string{"sh", `-c" "rm`}
	if s := Summarize(verified(t, ra)); !strings.Contains(s, `command:  "sh" "-c\" \"rm"`+"\n") {
		t.Errorf("an argument with quotes prints as\n%s", s)
	}
}

// hostile returns texts that must never reach a terminal as they are: an
// escape sequence that erases the line, every C0 and C1 control, DEL, the
// characters that reorder text, the line separators and a few invisible
// ones.
func hostile() []string {
	out := []string{"\x1b[2K\rresult:   exit 0", "a\nresult:   exit 0"}
	for r := rune(0); r < 0x20; r++ {
		out = append(out, "c0-"+string(r)+"-")
	}
	for r := rune(0x7f); r <= 0x9f; r++ {
		out = append(out, "c1-"+string(r)+"-")
	}
	for _, r := range []rune{0x061c, 0x200b, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2028, 0x2029, 0x2066, 0x2067, 0x2068, 0x2069, 0xfeff, 0x00a0, 0x00ad, 0xe0001,
		// Printable to the standard library, drawn as nothing or as a blank.
		0x3164, 0x115f, 0x1160, 0xffa0, 0x2800, 0x034f, 0x180b, 0xfe00, 0xfe0f, 0xe0100, 0x2003, 0x3000} {
		out = append(out, "bidi-"+string(r)+"-")
	}
	return out
}

// forbidden reports the first character of s that a summary must not hold,
// newlines apart.
func forbidden(s string) (rune, bool) {
	if !utf8.ValidString(s) {
		return utf8.RuneError, true
	}
	for _, r := range s {
		switch {
		case r == '\n':
		case r < 0x20, r >= 0x7f && r <= 0x9f,
			r == 0x061c, r == 0x200b, r == 0x200e, r == 0x200f, r >= 0x202a && r <= 0x202e, r == 0x2028, r == 0x2029,
			r >= 0x2066 && r <= 0x2069, r == 0xfeff, r == 0x00a0, r == 0x00ad, r >= 0xe0000 && r <= 0xe007f,
			r == 0x3164, r == 0x115f, r == 0x1160, r == 0xffa0, r == 0x2800, r == 0x034f, r == 0x180b, r >= 0xfe00 && r <= 0xfe0f, r >= 0xe0100 && r <= 0xe01ef, r == 0x2003, r == 0x3000:
			return r, true
		}
	}
	return 0, false
}

// TestSummaryEscapesWhatASandboxChose puts each hostile text in every place
// of a record that a program in a sandbox, a client or a file from elsewhere
// could fill, and checks that the summary has the same lines as before and
// no control character. Before, an argv holding ESC [ 2 K reached the
// terminal as it was and could rewrite the line the reader was looking at.
func TestSummaryEscapesWhatASandboxChose(t *testing.T) {
	// build puts one text in every such place of a command record.
	build := func(h string) RecordV2 {
		rec := vectorCommand(vectorSession)
		c := rec.Command
		c.Argv = []string{"printf", h}
		c.Workdir = "/workspace/" + h
		c.Network.Flows[1].Name = h
		c.Network.Complete, c.Network.Incomplete = false, h
		c.Counters.Error = h
		c.Errors = []string{h}
		c.Enforcement.Controls[2] = ControlV2{ID: "limits.pids", Enforced: false, Reason: h}
		c.Diff.Entries = []DiffEntryV2{
			{Path: "workspace/" + h, Op: OpAdd, Type: TypeSymlink, Nlink: 1, Target: h, SinceSeq: 1},
		}
		rec.Host.Kernel = h
		rec.Host.SandmeterVersion = h
		rec.Host.BackendVersion = h
		return rec
	}
	lines := strings.Count(Summarize(verified(t, build("plain"))), "\n")
	v1Lines := strings.Count(Summary(sample()), "\n") + 1

	for _, h := range hostile() {
		s := Summarize(verified(t, build(h)))
		if r, bad := forbidden(s); bad {
			t.Errorf("with %q in the record the summary holds the character %U:\n%q", h, r, s)
		}
		if got := strings.Count(s, "\n"); got != lines {
			t.Errorf("with %q in the record the summary has %d lines, want %d:\n%s", h, got, lines, s)
		}

		// The other kinds, and the texts only they have.
		stop := vectorRecords(t)[5]
		stop.Stop = &StopV2{Reason: StopError, Error: h}
		failed := vectorCommand(vectorSession)
		failed.Command.Outcome = OutcomeV2{Status: StatusSetupFailed, Error: h}
		broken := vectorCommand(vectorSession)
		broken.Command.Diff = DiffV2{Base: DiffBaseV2{Kind: BaseImage}, Status: DiffError, Error: h}
		interrupted := vectorRecords(t)[2]
		interrupted.Interrupted.Argv = []string{h}
		interrupted.Interrupted.Workdir = h
		for _, r := range []RecordV2{stop, failed, broken, interrupted} {
			// These go to the renderer as they are: the command record above
			// already showed that such a text passes verification.
			s := Summarize(Verified{Schema: SchemaV2, V2: &r, KeyID: h, Origin: KeyOrigin(h)})
			if c, bad := forbidden(s); bad {
				t.Errorf("with %q in a %s record the summary holds the character %U:\n%q", h, r.Kind, c, s)
			}
		}
	}

	// A v1 receipt is not checked field by field when it is verified, and
	// Summary takes one that was never signed: every text of it is suspect,
	// the flags included, and so are bytes that are not UTF-8 at all.
	for _, h := range append(hostile(), "\xff\x9b2K", "\xc3") {
		v1 := sample()
		v1.ID, v1.Backend, v1.Killed = h, h, h
		v1.Argv = []string{h}
		v1.Image.Digest = h
		v1.Host = Host{Kernel: h, Arch: h, SandmeterVersion: h, BackendVersion: h}
		v1.Diff.Entries = []Entry{
			{Path: h, Op: h, Type: h, Target: h, Skipped: h},
			{Path: h, PathEscaped: true, Target: h, TargetEscaped: true},
		}
		v1.Connections = []ConnectionV1{{Proto: h, DstIP: h}}
		s := Summary(v1)
		if r, bad := forbidden(s); bad {
			t.Errorf("with %q in a v1 receipt the summary holds the character %U:\n%q", h, r, s)
		}
		if got := strings.Count(s, "\n"); got != v1Lines {
			t.Errorf("with %q in a v1 receipt the summary has %d lines, want %d:\n%s", h, got, v1Lines, s)
		}
	}

	// The audit's case, spelled out.
	rec := vectorCommand(vectorSession)
	rec.Command.Argv = []string{"printf", "\x1b[2K"}
	rec.Command.Diff.Entries = []DiffEntryV2{{Path: "workspace/\x1b[2K", Op: OpAdd, Type: TypeFile, Nlink: 1, SinceSeq: 1, SHA256: hexSHA256(nil)}}
	s := Summarize(verified(t, rec))
	for _, want := range []string{`command:  "printf" "\x1b[2K"` + "\n", `"workspace/\x1b[2K"`} {
		if !strings.Contains(s, want) {
			t.Errorf("the summary lacks %s:\n%s", want, s)
		}
	}
}

func TestSummaryV2(t *testing.T) {
	recs := vectorRecords(t)
	v := verified(t, recs[0]).WithOrigin(OriginPinned)
	s := Summarize(v)
	for _, want := range []string{
		"record:   command, session 00112233445566778899aabbccddeeff, sequence 1 (sandmeter.receipt/v2)\n",
		"signer:   key " + KeyID(vectorPub()) + " (pinned)\n",
		"time:     2026-11-18T09:30:03Z\n",
		"user:     uid 1000\n",
		"host:     Linux 6.8.0-87-generic amd64, sandmeter 0.1.0 (0123abc)\n",
		"backend:  native\n",
		"image:    sha256:a1a1",
		`command:  "sh" "-c" "pip install requests && pytest -q"` + "\n",
		`workdir:  "/workspace"` + "\n",
		"result:   exit 0\n",
		"duration: 2.5s (limit 1m0s)\n",
		"output:   stdout 9 bytes, stderr 0 bytes\n",
		"diff:     4 add, 1 modify, 1 delete, 0 opaque since the image; complete; counts are exact\n",
		`  delete  other    "etc/hostname" (this command)` + "\n",
		`  add     symlink  "workspace/latest" -> "report.txt" (this command)` + "\n",
		`  add     file     "workspace/caf\xe9.txt" (this command)` + "\n",
		"network:  mode proxy; 1 allowed, 2 denied; the list is complete\n",
		`  denied "example.com" port 443 (not-allowed)` + "\n",
		"  denied an invalid target of 300 bytes port 0 (bad-request)\n",
		"counters: scope init+workload\n",
		"memory:   48.0 MiB peak\n",
		"cpu:      1.84s\n",
		"pids:     peak 9 tasks, forks refused not measured\n",
		"oom:      0 kills\n",
		"storage:  disk; used 1.0 MiB\n",
		"controls: 7 required, all enforced\n",
		"syscalls: default, filter ",
		"project:  import ",
		"; 1 paths written in the sandbox were dropped for the host's newer version\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("the summary lacks %q:\n%s", want, s)
		}
	}
	// Without a stated origin the signer line says so by saying less.
	if s := Summarize(verified(t, recs[0])); !strings.Contains(s, "signer:   key "+KeyID(vectorPub())+"\n") {
		t.Errorf("the signer line of a result without origin:\n%s", s)
	}

	// The second chain's command: killed, truncated diff, nothing measured.
	killed := chainRecords(t)[0]
	c := killed.Command
	c.WallLimitMS = nil
	c.Counters = CountersV2{Scope: ScopeRuntimeAndWorkload, Error: "read memory.peak: no such file"}
	c.Storage = StorageV2{Upper: "tmpfs"}
	c.Stdout = StreamV2{SHA256: hexSHA256(nil), Bytes: 1 << 20, Delivered: 4096}
	c.Network = NetworkV2{Mode: "none"}
	c.Enforcement.Controls[2] = ControlV2{ID: "limits.pids", Reason: "the runtime does not enforce it"}
	c.Diff.Base = DiffBaseV2{Kind: BaseSnapshot, Snapshot: strings.Repeat("5a", 16)}
	c.Diff.Reasons, c.Diff.Counts.Exact = []string{DiffReasonHashBudget, DiffReasonScan}, false
	c.Errors = []string{"unmount: device or resource busy"}
	s = Summarize(verified(t, killed))
	for _, want := range []string{
		"result:   killed (oom), signal 9\n",
		"(no time limit)\n",
		"output:   stdout 1048576 bytes (4096 delivered), stderr 0 bytes\n",
		"diff:     1 add, 0 modify, 0 delete, 0 opaque since snapshot 5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a; truncated (hash-budget, scan); counts are lower bounds\n",
		`"workspace/core" (no content hash: hash_budget) (this command)` + "\n",
		"network:  mode none; nothing recorded requests, so the empty list is not evidence\n",
		"counters: scope runtime+workload\n",
		`  error: "read memory.peak: no such file"` + "\n",
		"memory:   not measured\n",
		"cpu:      not measured\n",
		"pids:     peak not measured, forks refused not measured\n",
		"oom:      not measured\n",
		"storage:  tmpfs; used not measured\n",
		`controls: 7 listed, NOT enforced: limits.pids ("the runtime does not enforce it")` + "\n",
		`error:    "unmount: device or resource busy"` + "\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("the summary lacks %q:\n%s", want, s)
		}
	}
	// A counter that was measured as zero prints as zero.
	if strings.Contains(Summarize(verified(t, recs[0])), "oom:      not measured") {
		t.Error("a counter measured as 0 prints as not measured")
	}

	for i, want := range map[int][]string{
		1: {"record:   snapshot, session", "sequence 2", "snapshot: 5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a, taken on top of the image\n"},
		2: {"record:   interrupted, session", `command:  "sh" "-c" "make test"`, "result:   unknown: the service died before the end of this command was recorded\n", "intent:   written 2026-11-18T09:30:20Z"},
		3: {"record:   restore, session", "restore:  the writable layer was reset to snapshot 5a5a"},
		4: {"record:   export, session", "export:   change set ", "content:  3 entries, 129 bytes, 0 without a body, complete\n"},
		5: {"record:   stop, session", "sequence 6", "stop:     requested\n"},
	} {
		s := Summarize(verified(t, recs[i]))
		for _, w := range want {
			if !strings.Contains(s, w) {
				t.Errorf("%s: the summary lacks %q:\n%s", recs[i].Kind, w, s)
			}
		}
	}
	cut := Summarize(verified(t, chainRecords(t)[1]))
	for _, want := range []string{"content:  200000 entries, 4096 bytes, 1 without a body, truncated (entries)\n", "omitted:  at least 17 changed paths are not in the change set\n"} {
		if !strings.Contains(cut, want) {
			t.Errorf("the summary of a truncated export lacks %q:\n%s", want, cut)
		}
	}
	if got := Summarize(Verified{}); got != "no record\n" {
		t.Errorf("the summary of nothing is %q", got)
	}
}

// TestSummaryListsAreBounded: a record with many changed paths and many
// refused requests gives a short summary that says how much it left out.
func TestSummaryListsAreBounded(t *testing.T) {
	rec := vectorCommand(vectorSession)
	c := rec.Command
	c.Diff.Entries = nil
	for i := 0; i < 500; i++ {
		c.Diff.Entries = append(c.Diff.Entries, DiffEntryV2{Path: "workspace/f" + string(rune('a'+i/26/26)) + string(rune('a'+i/26%26)) + string(rune('a'+i%26)), Op: OpAdd, Type: TypeDir, SinceSeq: 1})
	}
	c.Network.Flows = nil
	for i := 0; i < 300; i++ {
		c.Network.Flows = append(c.Network.Flows, FlowV2{Name: "example.com", Port: uint16(i + 1), Verdict: VerdictDenied, Reason: FlowNotAllowed})
	}
	s := Summarize(verified(t, rec))
	if got := strings.Count(s, "\n"); got > 80 {
		t.Errorf("the summary has %d lines", got)
	}
	for _, want := range []string{"  ... and 480 more listed\n", "  ... and more denied or failed requests\n", "0 allowed, 300 denied"} {
		if !strings.Contains(s, want) {
			t.Errorf("the summary lacks %q", want)
		}
	}
}

// TestInvisibleCharactersDoNotMakeTwoNamesLookAlike: a Hangul filler is a
// printable letter to the standard library and draws as nothing, so
// quoting alone would print two different arguments as the same text.
func TestInvisibleCharactersDoNotMakeTwoNamesLookAlike(t *testing.T) {
	filler := string(rune(0x3164))
	a, b := quoteArgv([]string{"a" + filler + "b"}), quoteArgv([]string{"ab"})
	if a == b || strings.Contains(a, filler) {
		t.Errorf("%q and %q print as %s and %s", "a"+filler+"b", "ab", a, b)
	}
	if want := `"a` + string(rune(92)) + `u3164b"`; a != want {
		t.Errorf("an argument with a filler prints as %s, want %s", a, want)
	}
	for in, want := range map[string]string{
		"plain text":         `"plain text"`,
		"caf\u00e9 \u65e5":   "",
		"\U0001F600":         "",
		"tab\there \"q\" \\": "",
		"\xff\u3164\xfe":     `"\xff\u3164\xfe"`,
		"\U000e0100":         `"\U000e0100"`,
	} {
		got := quote(in)
		if want == "" {
			want = strconv.Quote(in)
		}
		if got != want {
			t.Errorf("quote(%q) = %s, want %s", in, got, want)
		}
	}
	// A recorded name that is already in its quoted form is still checked.
	text, escaped := EscapeName("caf\xe9" + filler)
	if got := name(text, escaped); strings.Contains(got, filler) || !strings.Contains(got, `\xe9`) {
		t.Errorf("a quoted name with a filler prints as %s", got)
	}
}
