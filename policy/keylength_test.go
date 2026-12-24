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
	huge := strings.Repeat("k", MaxScalarKeyBytes+1)
	env := strings.Repeat("E", MaxEnvNameBytes)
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
		{"a long key of an inline table", long + " = {0=1}\n", false},
		{"a long quoted key of an inline table", "'" + long + "' =\t{0=1}\n", false},
		{"a long dotted key of an inline table", part + "." + part + " = {0=1}\n", false},
		{"a long key of an array", long + " = [{0=1}]\n", false},
		{"a long key of an inline table in an inline table", "x = {a = 1, " + long + " = {0=1}}\n", false},
		{"a huge bare key", huge + " = 1\n", false},
		{"a huge key in an inline table", "x = {a = 1, " + huge + " = 1}\n", false},
		{"the longest environment name", "[process.env]\n" + env + " = \"v\"\n", true},
		{"the longest environment name, dotted and quoted", "process.env.\"" + env + "\" = \"v\"\n", true},
		{"the longest environment name, inline", "[process]\nenv = {" + env + " = \"v\"}\n", true},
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

// The schema takes environment names of MaxEnvNameBytes, so the guard must.
func TestParseTakesTheLongestEnvironmentName(t *testing.T) {
	name := strings.Repeat("E", MaxEnvNameBytes)
	p, err := Parse([]byte("version = 2\n[process.env]\n" + name + " = \"v\"\n"))
	if err != nil || p.Process.Env[name] != "v" {
		t.Errorf("an environment name of %d bytes: %v", MaxEnvNameBytes, err)
	}
}
