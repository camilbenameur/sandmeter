package receipt

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestStringEscapesAreThoseOfTheFormatPage: section 5.1 of the format page
// lists the escapes a writer must produce, and a verifier written from the
// page refuses a signed payload that differs by one of them. The list is
// compared here with what the encoder of this build writes, one string that
// holds every class, so that a change of encoding/json in a later Go release
// shows up as a failing test and not as receipts that other verifiers refuse.
func TestStringEscapesAreThoseOfTheFormatPage(t *testing.T) {
	// Every class of the page, in this order: the quote and the backslash;
	// the controls with a short escape (backspace, form feed, line feed,
	// carriage return, tab); controls with none (0x00, 0x01, 0x0b, 0x1f);
	// the three characters of HTML; the two line separators; and the
	// characters that are written as themselves: DEL, the slash, a letter
	// with an accent, a character outside the Basic Multilingual Plane.
	const value = "\"\\" + "\b\f\n\r\t" + "\x00\x01\x0b\x1f" + "<>&" + "\u2028\u2029" + "\x7f/\u00e9\U0001F600"
	const bs = "\\" // one backslash
	const written = `"` + bs + `"` + bs + bs + bs + `b` + bs + `f` + bs + `n` + bs + `r` + bs + `t` +
		bs + "u0000" + bs + "u0001" + bs + "u000b" + bs + "u001f" +
		bs + "u003c" + bs + "u003e" + bs + "u0026" +
		bs + "u2028" + bs + "u2029" + "\x7f/\u00e9\U0001F600" + `"`

	got, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != written {
		t.Errorf("encoding/json writes\n %q\nand the format page lists\n %q", got, written)
	}

	// The record writer uses the same encoder: the string appears in a
	// payload as the page says.
	rec := vectorCommand(vectorSession)
	rec.Command.Argv = []string{value}
	payload, err := EncodeV2(rec)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(payload, []byte(`"argv":[`+written+`]`)) {
		t.Errorf("the payload does not hold the argument as the page writes it:\n%s", payload)
	}
	if _, err := DecodeV2(payload); err != nil {
		t.Errorf("the payload that holds every class does not verify: %v", err)
	}

	// The page names each of the escapes of the list.
	raw, err := os.ReadFile(formatDoc)
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{bs + `"`, bs + bs, bs + "b", bs + "f", bs + "n", bs + "r", bs + "t", bs + "u00XX", bs + "u003c", bs + "u003e", bs + "u0026", bs + "u2028", bs + "u2029"} {
		if !strings.Contains(string(raw), "`"+tok+"`") {
			t.Errorf("the format page does not list the escape %s", tok)
		}
	}
}

// TestPolicyInAnotherFormIsRefusedWithTheReason: the policy goes into the
// payload compact and with <, > and & escaped, and its hash is the hash of
// those bytes. A caller that hashed another form is told so, not only that
// a hash is wrong.
func TestPolicyInAnotherFormIsRefusedWithTheReason(t *testing.T) {
	compact := vectorPolicy
	for name, policy := range map[string]string{
		"indented":   "{\n  \"version\": 2\n}",
		"spaced":     strings.Replace(compact, `{`, `{ `, 1),
		"html raw":   `{"note":"a<b>&c"}`,
		"all quiet":  compact + "\n",
		"unchanged?": compact,
	} {
		rec := vectorCommand(vectorSession)
		rec.Command.Policy = []byte(policy)
		rec.Command.PolicySHA256 = hexSHA256([]byte(policy))
		_, err := EncodeV2(rec)
		if name == "unchanged?" {
			if err != nil {
				t.Errorf("%s: a policy in the form the payload carries was refused: %v", name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "must already be in the compact form of encoding/json") {
			t.Errorf("%s: err = %v", name, err)
		}
		if _, err := SignRecord(rec, vectorKey()); err == nil || !strings.Contains(err.Error(), "compact form") {
			t.Errorf("%s: SignRecord: %v", name, err)
		}
	}
}
