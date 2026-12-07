package policy

import (
	"bytes"
	"fmt"
)

// MaxNesting is the deepest nesting of arrays and inline tables, headers of
// tables included, that a policy file or an operator file may have. A real
// file needs three: the header of an array of tables, an array, and one
// inline table in it.
const MaxNesting = 8

// CheckNesting reports a document whose arrays and inline tables nest more
// than MaxNesting deep. It is made to be called before the document is given
// to the TOML decoder, which costs memory quadratic in the depth: measured, a
// 24 KB document of nested inline tables took 2.4 GB, and one a little
// longer exhausts a host. A document longer than MaxFileBytes is refused
// before this check, so what is spent here and in the decoder is bounded by
// the length and the depth together.
//
// Invariant: the scan understands strings (basic, literal, and the
// multi-line forms of both) and comments, so that a bracket inside them is
// not counted, and a document that hides depth in a string is not let through
// by it. It does not otherwise validate the document: a document that passes
// may still not be TOML.
func CheckNesting(data []byte) error {
	depth := 0
	for i := 0; i < len(data); {
		switch c := data[i]; c {
		case '#':
			i = skipLine(data, i)
		case '"', '\'':
			i = skipString(data, i)
		case '[', '{':
			depth++
			if depth > MaxNesting {
				line := 1 + bytes.Count(data[:i], []byte{'\n'})
				return fmt.Errorf("line %d nests arrays or tables more than %d levels deep: a policy needs three at most, so the file is refused before it is read", line, MaxNesting)
			}
			i++
		case ']', '}':
			if depth > 0 {
				depth--
			}
			i++
		default:
			i++
		}
	}
	return nil
}

// skipLine returns the index of the end of the line that i is on.
func skipLine(data []byte, i int) int {
	if end := bytes.IndexByte(data[i:], '\n'); end >= 0 {
		return i + end
	}
	return len(data)
}

// skipString returns the index after the string that starts at i, or, for a
// string that is not closed, after the line (a single-line string ends with
// its line) or the document.
func skipString(data []byte, i int) int {
	quote := data[i]
	multi := i+2 < len(data) && data[i+1] == quote && data[i+2] == quote
	if multi {
		i += 3
	} else {
		i++
	}
	for i < len(data) {
		c := data[i]
		switch {
		case c == '\\' && quote == '"':
			// An escape: the character after it is not examined.
			i += 2
		case c == quote && !multi:
			return i + 1
		case c == quote:
			if i+2 < len(data) && data[i+1] == quote && data[i+2] == quote {
				i += 3
				// Up to two more quotes belong to the string.
				for extra := 0; extra < 2 && i < len(data) && data[i] == quote; extra++ {
					i++
				}
				return i
			}
			i++
		case c == '\n' && !multi:
			return i
		default:
			i++
		}
	}
	return len(data)
}
