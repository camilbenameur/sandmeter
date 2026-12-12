package policy

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/BurntSushi/toml"
)

// document collects what is wrong with a TOML document while its tables are
// read, so that one pass reports every fault and not the first.
type document struct {
	faults  Violations
	unknown []string
	// unread holds the lists that were dropped because one of their
	// elements has the wrong type. Nothing more is said about such a list:
	// what is left of it is not what the file wrote.
	unread map[string]bool
}

// judged returns the violations of vs that are not about a list that could
// not be read.
func (d *document) judged(vs Violations) Violations {
	var out Violations
	for _, v := range vs {
		key := v.Key
		if open := strings.IndexByte(key, '['); open > 0 {
			key = key[:open]
		}
		if !d.unread[key] {
			out = append(out, v)
		}
	}
	return out
}

// table is one table of a document, read key by key against the keys the
// schema gives it. Whatever was not asked for when close is called is an
// unknown key.
//
// The readers below report a value of the wrong type, and leave the field
// as if the key were absent. They do not judge a value of the right type:
// that is for Policy.read and Ceiling.read, which also judge a policy that
// did not come from a file.
type table struct {
	doc  *document
	path string
	keys map[string]any
	used map[string]bool
}

// decodeTOML decodes a whole document into its generic form.
func decodeTOML(data []byte) (map[string]any, error) {
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("the file is %d bytes long: the most that is read is %d", len(data), MaxFileBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("the file is not valid TOML: it is not UTF-8 text")
	}
	if err := CheckNesting(data); err != nil {
		return nil, fmt.Errorf("the file is not read: %w", err)
	}
	var keys map[string]any
	if _, err := toml.Decode(string(data), &keys); err != nil {
		return nil, fmt.Errorf("the file is not valid TOML: %w", err)
	}
	return keys, nil
}

func (d *document) top(keys map[string]any) *table {
	return &table{doc: d, keys: keys, used: map[string]bool{}}
}

func (d *document) bad(key, reason string) {
	d.faults = append(d.faults, Violation{Key: key, Reason: reason})
}

// key returns the dotted name of a key of t.
func (t *table) key(name string) string {
	if t.path == "" {
		return name
	}
	return t.path + "." + name
}

func (t *table) take(name string) (any, bool) {
	t.used[name] = true
	v, ok := t.keys[name]
	return v, ok
}

// wrong reports a value of the wrong type.
func (t *table) wrong(name, want string, got any) {
	t.doc.bad(t.key(name), "must be "+want+", not "+kindOf(got))
}

func kindOf(v any) string {
	switch v.(type) {
	case string:
		return "a string"
	case int64:
		return "an integer"
	case float64:
		return "a float"
	case bool:
		return "a boolean"
	case []any, []map[string]any:
		return "an array"
	case map[string]any:
		return "a table"
	}
	return "a date or a time"
}

// sub returns the table under name: an empty one when the key is absent or
// holds something else, which is reported.
func (t *table) sub(name string) *table {
	child := &table{doc: t.doc, path: t.key(name), used: map[string]bool{}}
	if v, ok := t.take(name); ok {
		if keys, isTable := v.(map[string]any); isTable {
			child.keys = keys
		} else {
			t.wrong(name, "a table", v)
		}
	}
	return child
}

// number reads a limit that is a number: an integer, a float or the word
// "unlimited".
//
// Invariant: NaN and the infinities, which TOML writes nan and inf, never
// become a Number. They compare false with every bound, so a limit that
// held one would pass every check and limit nothing.
func (t *table) number(name string) Number {
	v, ok := t.take(name)
	if !ok {
		return Number{}
	}
	switch v := v.(type) {
	case int64:
		return Num(float64(v))
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			// Shown as TOML writes it.
			shown := "nan"
			if math.IsInf(v, 1) {
				shown = "inf"
			} else if math.IsInf(v, -1) {
				shown = "-inf"
			}
			t.doc.bad(t.key(name), shown+" is not a finite number"+notALimit)
			return Number{}
		}
		return Num(v)
	case string:
		if v == Unlimited {
			return NoLimit()
		}
		t.doc.bad(t.key(name), quote(v)+" is neither a number nor \""+Unlimited+"\"")
		return Number{}
	}
	t.wrong(name, "a number or \""+Unlimited+"\"", v)
	return Number{}
}

// text reads a string. set is false when the key is absent or of another
// type.
func (t *table) text(name string) (s string, set bool) {
	v, ok := t.take(name)
	if !ok {
		return "", false
	}
	if s, isString := v.(string); isString {
		return s, true
	}
	t.wrong(name, "a string", v)
	return "", false
}

// size reads a size: a string such as "512MiB", or a whole number of bytes,
// which is returned in decimal as if it had been written in quotes.
func (t *table) size(name string) (s string, set bool) {
	v, ok := t.take(name)
	if !ok {
		return "", false
	}
	switch v := v.(type) {
	case string:
		return v, true
	case int64:
		if v < 0 {
			t.doc.bad(t.key(name), strconv.FormatInt(v, 10)+" is not a size"+notALimit)
			return "", false
		}
		return strconv.FormatInt(v, 10), true
	}
	t.wrong(name, "a size in quotes such as \"512MiB\", or a whole number of bytes", v)
	return "", false
}

// filled is text, or size, for a key whose value must say something: an
// empty string is reported and read as absent. In the structs of this
// package an empty string is how a key that was left out looks, and what a
// file wrote must never be taken for that.
func (t *table) filled(name, s string, set bool, example string) string {
	if set && s == "" {
		t.doc.bad(t.key(name), "the value is empty: write "+example+", or leave the key out")
		return ""
	}
	return s
}

func (t *table) flag(name string) *bool {
	v, ok := t.take(name)
	if !ok {
		return nil
	}
	if b, isBool := v.(bool); isBool {
		return &b
	}
	t.wrong(name, "true or false", v)
	return nil
}

// list reads an array of strings. An empty array reads as an absent key,
// and so does an array with an element that is not a string, once that
// element is reported: the positions of the others would no longer be those
// of the file.
func (t *table) list(name string) []string {
	v, ok := t.take(name)
	if !ok {
		return nil
	}
	items, isArray := v.([]any)
	if !isArray {
		t.wrong(name, "an array of strings", v)
		return nil
	}
	var out []string
	whole := true
	for i, item := range items {
		s, isString := item.(string)
		if !isString {
			t.doc.bad(indexed(t.key(name), i), "must be a string, not "+kindOf(item))
			whole = false
			continue
		}
		out = append(out, s)
	}
	if !whole {
		if t.doc.unread == nil {
			t.doc.unread = map[string]bool{}
		}
		t.doc.unread[t.key(name)] = true
		return nil
	}
	return out
}

// pairs reads a table of strings. An empty table reads as an absent key.
func (t *table) pairs(name string) map[string]string {
	v, ok := t.take(name)
	if !ok {
		return nil
	}
	keys, isTable := v.(map[string]any)
	if !isTable {
		t.wrong(name, "a table of strings", v)
		return nil
	}
	var out map[string]string
	for _, k := range sortedKeys(keys) {
		s, isString := keys[k].(string)
		if !isString {
			t.doc.bad(t.key(name), "the value of "+quote(k)+" must be a string, not "+kindOf(keys[k]))
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[k] = s
	}
	return out
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// close records every key of t that the schema did not ask for. hint may
// return a few words for a key that would be right elsewhere.
//
// Invariant: no key is ignored. A key that is not in the schema is a
// mistake in the name of a key that is, and ignoring it would leave the
// protection it was meant to set at its default without a word.
func (t *table) close(hint func(key string) string) {
	for _, name := range sortedKeys(t.keys) {
		if t.used[name] {
			continue
		}
		key := t.key(name)
		shown := key
		if !bareKey(key) {
			shown = quote(key)
		}
		if hint != nil {
			if h := hint(key); h != "" {
				shown += " (" + h + ")"
			}
		}
		t.doc.unknown = append(t.doc.unknown, shown)
	}
}

// bareKey reports whether a dotted key can be printed as it is.
func bareKey(key string) bool {
	if len(key) > 80 {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return key != ""
}

// unknownKeys returns the one line that lists every unknown key, or nothing.
func (d *document) unknownKeys(key string) Violations {
	if len(d.unknown) == 0 {
		return nil
	}
	const most = 20
	shown := d.unknown
	more := ""
	if len(shown) > most {
		more = fmt.Sprintf(", and %d more", len(shown)-most)
		shown = shown[:most]
	}
	word := "unknown keys: "
	if len(d.unknown) == 1 {
		word = "unknown key: "
	}
	return Violations{{Key: key, Reason: word + strings.Join(shown, ", ") + more}}
}
