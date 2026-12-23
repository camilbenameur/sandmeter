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

// MaxKeyParts is the most parts that a dotted key, or the name in the header
// of a table, may have. A real file needs three at most, as a path of the
// schema is that long.
const MaxKeyParts = 16

// MaxKeyBytes is the longest that the name in the header of a table, or a key
// whose value is a table or an array, may be written, its dots and quotes
// included. Every key under such a name is kept with it. The longest of the
// schema is about thirty bytes.
const MaxKeyBytes = 64

// MaxScalarKeyBytes is the longest that any other key may be written. It
// names one value and costs its own length only, and it can be the name of an
// environment variable of MaxEnvNameBytes with its quotes and "process.env."
// in front.
const MaxScalarKeyBytes = MaxEnvNameBytes + 32

// CheckNesting reports a document whose arrays and inline tables nest more
// than MaxNesting deep, or that has a dotted key or a table header of more
// than MaxKeyParts parts, or a table name longer than MaxKeyBytes, or a key
// longer than MaxScalarKeyBytes. The decoder keeps the whole name of every
// key, the name of its table in front, so that one long name times many short
// keys exhausts a host. It is made to be called before the document is given
// to the TOML decoder, which costs memory quadratic in the depth and in the
// number of parts of a key: measured, a 24 KB document of nested inline
// tables took 2.4 GB, a 16 KB key of the form a.a.a. ... took 2.5 GB, and a
// little more of either exhausts a host. A document longer than MaxFileBytes
// is refused before this check, so what is spent here and in the decoder is
// bounded by the length, the depth and the parts together.
//
// Invariant: the scan understands strings (basic, literal, and the
// multi-line forms of both) and comments, so that a bracket or a dot inside
// them is not counted, and a document that hides depth in a string is not let
// through by it. A quoted key is one part, whatever dots it holds. A dot
// outside a string is counted until the key it may belong to ends, at the end
// of the line, at "=" or "," or at a bracket or a brace; a dot in a number is
// counted as well, which is harmless as a number does not have sixteen. The
// scan does not otherwise validate the document: a document that passes may
// still not be TOML.
func CheckNesting(data []byte) error {
	depth, dots := 0, 0
	// What may be a key or a table name starts at name: it is one when "="
	// follows, or "]" on a line that is the header of a table.
	name, header := 0, false
	tooLong := func(end, limit int) error {
		if len(bytes.TrimSpace(data[name:end])) <= limit {
			return nil
		}
		line := 1 + bytes.Count(data[:end], []byte{'\n'})
		return fmt.Errorf("line %d has a key or a table name of more than %d bytes: a policy needs far less, so the file is refused before it is read", line, limit)
	}
	for i := 0; i < len(data); {
		switch c := data[i]; c {
		case '#':
			i = skipLine(data, i)
		case '"', '\'':
			i = skipString(data, i)
		case '.':
			dots++
			if dots >= MaxKeyParts {
				line := 1 + bytes.Count(data[:i], []byte{'\n'})
				return fmt.Errorf("line %d has a key or a table name of more than %d parts: a policy needs three at most, so the file is refused before it is read", line, MaxKeyParts)
			}
			i++
		case '\n', '=', ',':
			if c == '=' {
				limit := MaxScalarKeyBytes
				if opensCollection(data, i+1) {
					limit = MaxKeyBytes
				}
				if err := tooLong(i, limit); err != nil {
					return err
				}
			}
			dots, name = 0, i+1
			header = header && c != '\n'
			i++
		case '[', '{':
			header = header || c == '[' && depth == 0 && opensLine(data, i)
			dots, name = 0, i+1
			depth++
			if depth > MaxNesting {
				line := 1 + bytes.Count(data[:i], []byte{'\n'})
				return fmt.Errorf("line %d nests arrays or tables more than %d levels deep: a policy needs three at most, so the file is refused before it is read", line, MaxNesting)
			}
			i++
		case ']', '}':
			if c == ']' && header {
				if err := tooLong(i, MaxKeyBytes); err != nil {
					return err
				}
				header = false
			}
			dots, name = 0, i+1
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

// opensCollection reports whether the value that follows the "=" before i is a
// table or an array. A value starts on the line of its "=".
func opensCollection(data []byte, i int) bool {
	for i < len(data) && (data[i] == ' ' || data[i] == '\t') {
		i++
	}
	return i < len(data) && (data[i] == '{' || data[i] == '[')
}

// opensLine reports whether only blanks come before i on its line, or only
// the byte order mark that the decoder skips.
func opensLine(data []byte, i int) bool {
	for i > 0 && (data[i-1] == ' ' || data[i-1] == '\t') {
		i--
	}
	if i == 0 || data[i-1] == '\n' {
		return true
	}
	if i > 3 {
		return false
	}
	switch string(data[:i]) {
	case "\ufeff", "\xff\xfe", "\xfe\xff":
		return true
	}
	return false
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
