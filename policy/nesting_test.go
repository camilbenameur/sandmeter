package policy

import (
	"runtime"
	"strings"
	"testing"
)

func TestCheckNesting(t *testing.T) {
	deep := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	for _, tc := range []struct {
		name string
		doc  string
		ok   bool
	}{
		{"empty", "", true},
		{"a policy", "version = 2\n[limits]\ncpu = 2\n[network]\nallow = [\"a.example.com\", \"b.example.com:443\"]\n", true},
		{"an array of tables", "[[a]]\nb = [ [1, 2], [3] ]\n", true},
		{"an inline table in an array", "x = [ { a = [1] } ]\n", true},
		{"the deepest allowed", "x = " + deep(MaxNesting) + "\n", true},
		{"one more", "x = " + deep(MaxNesting+1) + "\n", false},
		{"deep inline tables", "x = " + strings.Repeat("{a=", MaxNesting+1) + "1" + strings.Repeat("}", MaxNesting+1) + "\n", false},
		{"never closed", "x = " + strings.Repeat("[", 100000), false},
		{"in a basic string", "x = \"" + deep(100) + "\"\n", true},
		{"in a basic string after an escaped quote", "x = \"\\\"" + deep(100) + "\"\n", true},
		{"in a literal string", "x = '" + deep(100) + "'\n", true},
		{"a backslash ends nothing in a literal string", "x = '\\'\ny = " + deep(2) + "\n", true},
		{"in a multi-line basic string", "x = \"\"\"\n" + deep(100) + "\n\"\"\"\n", true},
		{"in a multi-line string with quotes before its end", "x = \"\"\"\n\"\"" + deep(100) + "\"\"\"\"\ny = 1\n", true},
		{"in a multi-line literal string", "x = '''\n" + deep(100) + "\n'''\n", true},
		{"in a comment", "# " + deep(100) + "\nx = 1\n", true},
		{"in a comment after a value", "x = 1 # " + deep(100) + "\n", true},
		{"after a comment", "# a\nx = " + deep(MaxNesting+1) + "\n", false},
		{"after a string", "x = \"a\"\ny = " + deep(MaxNesting+1) + "\n", false},
		{"after a multi-line string", "x = \"\"\"a\"\"\"\ny = " + deep(MaxNesting+1) + "\n", false},
		{"after a multi-line string that is not closed by two quotes", "x = \"\"\"a\"\"b\"\"\"\ny = " + deep(MaxNesting+1) + "\n", false},
		{"after a quoted key", "\"a[\" = 1\ny = " + deep(MaxNesting+1) + "\n", false},
		{"after a string that its line ends", "x = \"never closed\ny = " + deep(MaxNesting+1) + "\n", false},
		{"in a quoted key of a header", "[\"" + deep(100) + "\"]\nx = 1\n", true},
	} {
		err := CheckNesting([]byte(tc.doc))
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
	err := CheckNesting([]byte("a = 1\nb = 2\nc = " + strings.Repeat("[", MaxNesting+1)))
	if err == nil || !strings.Contains(err.Error(), "line 3 ") {
		t.Errorf("the line is not named: %v", err)
	}
}

// allocated returns the bytes allocated while f runs.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// TestParseOfDeepNestingIsBounded: the TOML decoder costs memory quadratic
// in the depth of a document, so a document of the longest size that is read
// must be refused before it is decoded.
func TestParseOfDeepNestingIsBounded(t *testing.T) {
	const bound = 16 << 20
	for name, doc := range map[string]string{
		"arrays":        "x = " + strings.Repeat("[", MaxFileBytes-8),
		"inline tables": "x = " + strings.Repeat("{a=", (MaxFileBytes-8)/3),
		"balanced":      "x = " + strings.Repeat("[", 4000) + strings.Repeat("]", 4000) + "\n",
		"nested tables": "[a]\nb = " + strings.Repeat("{c=", 8000) + "1" + strings.Repeat("}", 8000) + "\n",
	} {
		for what, parse := range map[string]func([]byte) error{
			"Parse":        func(d []byte) error { _, err := Parse(d); return err },
			"ParseCeiling": func(d []byte) error { _, err := ParseCeiling(d); return err },
		} {
			var err error
			used := allocated(func() { err = parse([]byte(doc)) })
			if err == nil || !strings.Contains(err.Error(), "levels deep") {
				t.Errorf("%s of %s: %v, want a refusal for its depth", what, name, err)
			}
			if used > bound {
				t.Errorf("%s of %s allocated %d bytes: more than %d", what, name, used, bound)
			}
		}
	}
}
