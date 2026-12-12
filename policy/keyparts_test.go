package policy

import (
	"strings"
	"testing"
)

// dotted returns a key of n parts, each of them "a".
func dotted(n int) string { return strings.Repeat("a.", n-1) + "a" }

func TestCheckNestingCountsTheParts(t *testing.T) {
	for _, tc := range []struct {
		name string
		doc  string
		ok   bool
	}{
		{"a dotted key", "policy.allow.name = 1\n", true},
		{"the longest key allowed", dotted(MaxKeyParts) + " = 1\n", true},
		{"one part more", dotted(MaxKeyParts+1) + " = 1\n", false},
		{"a long key with spaces around its dots", strings.Repeat("a . ", MaxKeyParts) + "a = 1\n", false},
		{"a long key of quoted parts", strings.Repeat(`"a".`, MaxKeyParts) + `"a" = 1` + "\n", false},
		{"a long header", "[" + dotted(MaxKeyParts+1) + "]\n", false},
		{"the longest header allowed", "[" + dotted(MaxKeyParts) + "]\n", true},
		{"a long header of an array of tables", "[[" + dotted(MaxKeyParts+1) + "]]\n", false},
		{"the longest header of an array of tables allowed", "[[" + dotted(MaxKeyParts) + "]]\n", true},
		{"a long key in an inline table", "x = {" + dotted(MaxKeyParts+1) + " = 1}\n", false},
		{"a long key after the first of an inline table", "x = {b = 1, " + dotted(MaxKeyParts+1) + " = 1}\n", false},
		{"a long key in an inline table in an array", "x = [{" + dotted(MaxKeyParts+1) + " = 1}]\n", false},
		{"dots in a quoted key are one part", "\"" + strings.Repeat("a.", 100) + "\" = 1\n", true},
		{"dots in a literal key are one part", "'" + strings.Repeat("a.", 100) + "' = 1\n", true},
		{"dots in a quoted part of a header", "[\"" + strings.Repeat("a.", 100) + "\"]\n", true},
		{"dots in a value string", "x = \"" + strings.Repeat("a.", 100) + "\"\n", true},
		{"dots in a multi-line string", "x = \"\"\"\n" + strings.Repeat("a.", 100) + "\n\"\"\"\n", true},
		{"dots in a comment", "# " + strings.Repeat("a.", 100) + "\nx = 1\n", true},
		{"dots in a comment after a value", "x = 1 # " + strings.Repeat("a.", 100) + "\n", true},
		{"many short keys", strings.Repeat("a.b.c = 1\n", 1000), true},
		{"many numbers with a dot in an array", "x = [" + strings.Repeat("1.5, ", 1000) + "2.5]\n", true},
		{"a long key after many short ones", strings.Repeat("a.b = 1\n", 10) + dotted(MaxKeyParts+1) + " = 1\n", false},
	} {
		err := CheckNesting([]byte(tc.doc))
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
	err := CheckNesting([]byte("a = 1\nb = 2\n" + dotted(MaxKeyParts+1) + " = 1\n"))
	if err == nil || !strings.Contains(err.Error(), "line 3 ") || !strings.Contains(err.Error(), "parts") {
		t.Errorf("the line is not named: %v", err)
	}
}

// TestParseOfLongKeysIsBounded: the TOML decoder costs memory quadratic in the
// number of parts of a dotted key or of the name of a table, and keeps it. A
// key of 2000 parts is 4 KB long and took 160 MB to decode, and the longest
// file that is read took gigabytes; none of them may take more than a few
// megabytes, as they are refused before they are decoded.
func TestParseOfLongKeysIsBounded(t *testing.T) {
	const bound = 4 << 20
	for name, doc := range map[string]string{
		"a dotted key":                    dotted(2000) + " = 1\n",
		"the longest dotted key":          dotted((MaxFileBytes-8)/2) + " = 1\n",
		"a header":                        "[" + dotted(2000) + "]\n",
		"the longest header":              "[" + dotted((MaxFileBytes-8)/2) + "]\n",
		"a header of an array of tables":  "[[" + dotted(2000) + "]]\n",
		"a dotted key in an inline table": "x = {" + dotted(2000) + " = 1}\n",
		"a dotted key under a header":     "[policy]\n" + dotted(2000) + " = 1\n",
	} {
		for what, parse := range map[string]func([]byte) error{
			"Parse":        func(d []byte) error { _, err := Parse(d); return err },
			"ParseCeiling": func(d []byte) error { _, err := ParseCeiling(d); return err },
		} {
			var err error
			used := allocated(func() { err = parse([]byte(doc)) })
			if err == nil || !strings.Contains(err.Error(), "parts") {
				t.Errorf("%s of %s: %v, want a refusal for the parts of a key", what, name, err)
			}
			if used > bound {
				t.Errorf("%s of %s allocated %d bytes: more than %d", what, name, used, bound)
			}
		}
	}
}
