package receipt

import (
	"errors"
	"fmt"
)

// Bounds on the shape of a payload, applied before any of it is decoded into
// a Go value.
//
// Invariant: the memory a verifier spends on a payload is a function of the
// bounds below and of the payload's size, never of what the payload claims. A
// JSON list of three-byte elements ("{}") decodes to a struct of a few hundred
// bytes each, so a payload of a few megabytes would otherwise cost gigabytes
// and seconds before the first member is found to be wrong. The key a payload
// was signed with is whatever key the verifier was handed, so a project tree
// that ships receipts and its own key reaches this code. The scan below
// allocates nothing and refuses first.
const (
	// maxJSONDepth is the deepest nesting of lists and objects a payload may
	// have. Records of both schemas nest to about eight levels; an embedded
	// policy adds a few.
	maxJSONDepth = 32
	// maxJSONListLen is the largest number of elements of one list, or of
	// members of one object. It is the bound the export manifest puts on a
	// listing, and so the most that a diff of one session can hold.
	maxJSONListLen = 200_000
	// maxJSONValues is the largest total number of list elements, object
	// members and nested lists and objects in one payload: sixteen members
	// for each of the most entries a list may hold, with room to spare.
	maxJSONValues = 4_000_000
)

// errShape is the error of a payload that exceeds the bounds on its shape.
// It is always wrapped with ErrMalformed.
var errShape = errors.New("the payload exceeds the bounds on its shape")

// checkPayloadBounds scans a payload for the bounds above: the depth of nesting, the
// number of elements of any one list or members of any one object, and the
// total number of values. It does not validate the JSON: a payload it passes
// can still be refused by the decoder. It reads the bytes once, keeps a stack
// of fixed size and stops at the first bound that is crossed.
func checkPayloadBounds(p []byte) error {
	var (
		commas [maxJSONDepth + 1]int // commas seen inside each open container
		depth  int
		total  int
	)
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '"':
			// Skip the string. A backslash takes the next byte whatever it
			// is, so that an escaped quote does not end the string.
			for i++; i < len(p) && p[i] != '"'; i++ {
				if p[i] == '\\' {
					i++
				}
			}
		case '{', '[':
			if depth++; depth > maxJSONDepth {
				return fmt.Errorf("%w: lists and objects are nested more than %d deep", errShape, maxJSONDepth)
			}
			commas[depth] = 0
			if total++; total > maxJSONValues {
				return errTooManyValues()
			}
		case '}', ']':
			if depth == 0 {
				// Not JSON. The decoder says so, with a better message.
				return nil
			}
			depth--
		case ',':
			// n commas separate n+1 elements.
			if commas[depth]++; commas[depth] >= maxJSONListLen {
				return fmt.Errorf("%w: a list or an object has more than %d elements", errShape, maxJSONListLen)
			}
			if total++; total > maxJSONValues {
				return errTooManyValues()
			}
		}
	}
	return nil
}

func errTooManyValues() error {
	return fmt.Errorf("%w: more than %d values in all", errShape, maxJSONValues)
}
