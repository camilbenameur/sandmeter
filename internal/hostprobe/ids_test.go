package hostprobe

import (
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/policy"
)

func TestIDRange(t *testing.T) {
	if layout.DefaultIDBase != 1879048192 || layout.ReservedIDs != 65538 {
		t.Fatalf("the cases below are written for the base 1879048192 and 65538 ids, and the layout says %d and %d", layout.DefaultIDBase, layout.ReservedIDs)
	}
	for _, tc := range []struct {
		name    string
		file    string // which file gets the content
		content string
		outcome Outcome
		says    []string
	}{
		{
			name: "the usual first user", file: "etc/subuid",
			content: "alice:100000:65536\n",
			outcome: Yes, says: []string{"1879048192 to 1879113727", "directory services are not consulted"},
		},
		{
			name: "an entry at the base", file: "etc/subuid",
			content: "alice:100000:65536\nsvc:1879048192:65536\n",
			outcome: No, says: []string{"/etc/subuid line 2 (svc:1879048192:65536)"},
		},
		{
			name: "an entry that ends one id inside the range", file: "etc/subgid",
			content: "big:1878982657:65536\n", // last id: 1879048192
			outcome: No, says: []string{"/etc/subgid line 1 (big:1878982657:65536)"},
		},
		{
			name: "an entry that ends just under the range", file: "etc/subgid",
			content: "big:1878982656:65536\n", // last id: 1879048191
			outcome: Yes,
		},
		{
			name: "an entry on the two service ids", file: "etc/subuid",
			content: "helper:1879113728:2\n",
			outcome: No, says: []string{"/etc/subuid line 1 (helper:1879113728:2)"},
		},
		{
			name: "an entry on the last service id", file: "etc/subuid",
			content: "helper:1879113729:1000\n",
			outcome: No, says: []string{"helper:1879113729:1000"},
		},
		{
			name: "an entry just above the service ids", file: "etc/subuid",
			content: "helper:1879113730:65536\n",
			outcome: Yes,
		},
		{
			name: "an account inside the range", file: "etc/passwd",
			content: "root:x:0:0:root:/root:/bin/bash\nbuild:x:1879050000:1000:Build Robot,,,:/home/build:/bin/sh\n",
			outcome: No, says: []string{"/etc/passwd line 2 (build with id 1879050000)"},
		},
		{
			name: "a group inside the range", file: "etc/group",
			content: "root:x:0:\nbuilders:x:1879113729:alice\n",
			outcome: No, says: []string{"/etc/group line 2 (builders with id 1879113729)"},
		},
		{
			name: "a malformed line beside a good one", file: "etc/subuid",
			content: "this line is not an entry\nalice:100000:65536\n",
			outcome: Yes, says: []string{"1 line in /etc/subuid could not be read as an entry", "first: line 1"},
		},
		{
			name: "a malformed line beside an overlap", file: "etc/subuid",
			content: "alice:100000\nbob:abc:10\nsvc:1879048192:65536\n",
			outcome: No, says: []string{"/etc/subuid line 3 (svc:1879048192:65536)", "2 lines in /etc/subuid could not be read"},
		},
		{
			name: "comments, blank lines and directory-service lines", file: "etc/passwd",
			content: "# local accounts\n\nroot:x:0:0::/root:/bin/sh\n+@netgroup\n+\n",
			outcome: Yes,
		},
		{
			name: "an empty range overlaps nothing", file: "etc/subuid",
			content: "ghost:1879048192:0\n",
			outcome: Yes,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			f.files[tc.file] = file(tc.content)
			r := f.run(t)
			c := want(t, r, CheckIDRange, tc.outcome, tc.says...)
			if tc.outcome == No {
				if !strings.Contains(c.Fix, "ids.base") {
					t.Errorf("the fix line does not name the key to change: %q", c.Fix)
				}
				// The overlap stops every backend, before anything runs.
				for _, backend := range []string{policy.BackendNative, policy.BackendGVisor} {
					ps := r.Problems(backend)
					if len(ps) == 0 || ps[0].ID != string(CheckIDRange) {
						t.Errorf("problems of %s: %+v", backend, ps)
					}
				}
			}
			// The other fields of an account line stay out of the report.
			if strings.Contains(c.Detail, "Build Robot") || strings.Contains(c.Detail, "/home/build") {
				t.Errorf("the detail quotes an account line whole: %s", c.Detail)
			}
		})
	}
}

func TestIDRangeOfAnotherBase(t *testing.T) {
	// The first user's block overlaps the base that the first release used.
	f := newFake()
	o := f.options()
	o.IDBase = 100000
	want(t, runOptions(t, o), CheckIDRange, No, "/etc/subuid line 1 (alice:100000:65536)", "100000 to 165535")

	// A base whose ids would pass the last id a host has.
	o.IDBase = 4294901760 // 2^32 - 65536: the two service ids do not fit
	want(t, runOptions(t, o), CheckIDRange, No, "beyond the last id")
	o.IDBase = 4294901757 // the last service id is 2^32-2, the last valid id
	want(t, runOptions(t, o), CheckIDRange, Yes)
	o.IDBase = 4294901758
	want(t, runOptions(t, o), CheckIDRange, No, "beyond the last id")
}

func TestIDRangeFilesMissing(t *testing.T) {
	// A host without subordinate ids has nothing to overlap there.
	f := newFake().without("etc/subuid", "etc/subgid")
	want(t, f.run(t), CheckIDRange, Yes)

	// Without the account files nothing is known about the accounts.
	f = newFake().without("etc/passwd")
	want(t, f.run(t), CheckIDRange, Unknown, "/etc/passwd")

	// A file that is there and cannot be read is not a file without
	// entries.
	f = newFake()
	f.files["etc/subuid"] = &fstest.MapFile{Mode: fs.ModeDir}
	want(t, f.run(t), CheckIDRange, Unknown, "/etc/subuid")

	// An overlap that was seen counts even when another file was not.
	f = newFake().without("etc/group")
	f.files["etc/subuid"] = file("svc:1879048192:65536\n")
	want(t, f.run(t), CheckIDRange, No, "svc:1879048192:65536")
}

func TestScanIDs(t *testing.T) {
	taken := idRange{1000, 10} // 1000 to 1009
	for _, tc := range []struct {
		line     string
		overlaps bool
		bad      bool
	}{
		{"a:990:10", false, false}, // 990 to 999
		{"a:990:11", true, false},  // 990 to 1000
		{"a:1009:1", true, false},  // the last id
		{"a:1010:5", false, false}, // just above
		{"a:0:4294967296", true, false},
		{"a:0:4294967297", false, true}, // more ids than exist
		{"a:-1:5", false, true},
		{"a:1000", false, true},
		{"a::5", false, true},
		{"a:18446744073709551615:2", false, true}, // not an id: it would wrap around
	} {
		f := scanIDs(tc.line+"\n", "/etc/subuid", 1, true, taken)
		if got := len(f.overlaps) == 1; got != tc.overlaps {
			t.Errorf("%q: overlaps %v, want %v", tc.line, f.overlaps, tc.overlaps)
		}
		if got := f.malformed == 1; got != tc.bad {
			t.Errorf("%q: %d malformed, want malformed: %v", tc.line, f.malformed, tc.bad)
		}
	}
	// A name that would write to a terminal is shown quoted.
	f := scanIDs("a\x1b[31m:1000:1\n", "/etc/subuid", 1, true, taken)
	if len(f.overlaps) != 1 || strings.Contains(f.overlaps[0], "\x1b") {
		t.Errorf("an escape sequence reaches the report: %q", f.overlaps)
	}
}
