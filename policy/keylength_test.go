package policy

import (
	"strings"
	"testing"
)

// The decoder keeps the whole name of every key, the name of its table in
// front, so one long name times many short keys exhausts a host.
func TestCheckNestingCapsTheLengthOfAName(t *testing.T) {
	long := strings.Repeat("k", 100)
	part := strings.Repeat("k", 40)
	for _, tc := range []struct {
		name string
		doc  string
		ok   bool
	}{
		{"a long header", "[" + long + "]\n0=1\n1=1\n", false},
		{"a long header of an array of tables", "[[" + long + "]]\n", false},
		{"a long quoted header", "[\"" + long + "\"]\n", false},
		{"a long header after a byte order mark", "\ufeff[" + long + "]\n", false},
		{"a long header after blanks", "x = 1\r\n \t[" + long + "]\r\n", false},
		{"a long header after a comment", "# [\n[" + long + "]\n", false},
		{"a long dotted header", "[" + part + "." + part + "]\n", false},
		{"a long bare key", long + " = 1\n", false},
		{"a long quoted key", "'" + long + "' = 1\n", false},
		{"a long dotted key", part + "." + part + " = 1\n", false},
		{"a long key in an inline table", "x = {a = 1, " + long + " = 1}\n", false},
		{"a long string value", "x = \"" + long + "\"\n", true},
		{"long strings in an array", "x = [\"" + long + "\", \"" + long + "\"]\n", true},
		{"a long string on its own line of an array", "x = [\n  \"" + long + "\"\n]\n", true},
		{"a long array on its own line of an array", "x = [\n  [\"" + long + "\"]\n]\n", true},
		{"a long comment before a key", "# " + long + "\nx = 1\n", true},
		{"a long comment after a header", "[a] # " + long + "]\n", true},
		{"a schema name", "[ceiling.filesystem]\nread_only_root = true\n", true},
	} {
		err := CheckNesting([]byte(tc.doc))
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}
