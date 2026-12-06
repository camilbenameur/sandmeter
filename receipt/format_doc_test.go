package receipt

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The format page is a specification: a verifier is to be written from it.
// These tests hold it to the code, so that it cannot describe a member that
// does not exist, leave one out, or show an example that does not verify.

const formatDoc = "../docs/receipt-format.md"

// docTables returns the member tables of the format page: for each table
// that follows a "<!-- members: Name -->" line, the names in its first
// column, in order.
func docTables(t *testing.T, doc string) map[string][]string {
	t.Helper()
	marker := regexp.MustCompile(`^<!-- members: ([A-Za-z0-9]+) -->$`)
	row := regexp.MustCompile("^\\| `([a-zA-Z0-9_]+)` \\|")
	tables := map[string][]string{}
	lines := strings.Split(doc, "\n")
	for i := 0; i < len(lines); i++ {
		m := marker.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		name := m[1]
		if _, dup := tables[name]; dup {
			t.Errorf("the format page has two tables for %s", name)
		}
		if i+2 >= len(lines) || !strings.HasPrefix(lines[i+1], "| Member |") || !strings.HasPrefix(lines[i+2], "|---") {
			t.Errorf("the marker of %s is not followed by a table", name)
			continue
		}
		tables[name] = []string{}
		for j := i + 3; j < len(lines) && strings.HasPrefix(lines[j], "|"); j++ {
			r := row.FindStringSubmatch(lines[j])
			if r == nil {
				t.Errorf("the table of %s has a row that does not begin with a member name: %s", name, lines[j])
				continue
			}
			tables[name] = append(tables[name], r[1])
		}
	}
	return tables
}

// TestFormatPageListsEveryMember: the page has one table per struct of both
// schemas and of the envelope, and each table names the members of its
// struct, all of them, in their order.
func TestFormatPageListsEveryMember(t *testing.T) {
	raw, err := os.ReadFile(formatDoc)
	if err != nil {
		t.Fatal(err)
	}
	tables := docTables(t, string(raw))

	structs := structsOf(reflect.TypeFor[Envelope]())
	structs = append(structs, v2Structs()...)
	structs = append(structs, structsOf(reflect.TypeFor[ReceiptV1](), reflect.TypeFor[PolicyV1]())...)
	want := map[string]bool{}
	for _, s := range structs {
		want[s.Name()] = true
		var keys []string
		for i := range s.NumField() {
			key, _, _ := strings.Cut(s.Field(i).Tag.Get("json"), ",")
			keys = append(keys, key)
		}
		got, ok := tables[s.Name()]
		if !ok {
			t.Errorf("the format page has no table for %s (members %v)", s.Name(), keys)
			continue
		}
		if !slices.Equal(got, keys) {
			t.Errorf("the table of %s lists\n %v\nand the struct has\n %v", s.Name(), got, keys)
		}
	}
	for name := range tables {
		if !want[name] {
			t.Errorf("the format page has a table for %s, which is no struct of the format", name)
		}
	}
}

// TestFormatPageNamesEveryValue: every value a member may take is on the
// page, in code style.
func TestFormatPageNamesEveryValue(t *testing.T) {
	raw, err := os.ReadFile(formatDoc)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	for group, values := range map[string][]string{
		"kinds": kindsV2, "statuses": statusesV2, "kill reasons": killReasonsV2, "scopes": scopesV2, "verdicts": verdictsV2,
		"flow reasons": flowReasonsV2, "operations": opsV2, "entry types": supersededTypesV2, "diff statuses": diffStatusesV2,
		"budgets": diffReasonsV2, "skip reasons": skipsV2, "base kinds": baseKindsV2, "export statuses": exportStatusesV2,
		"stop reasons":  stopReasonsV2,
		"origins":       {string(OriginPinned), string(OriginExplicit), string(OriginUnpinned)},
		"chain results": {string(ChainComplete), string(ChainOpen), string(ChainBroken)},
		"constants":     {SchemaV1, SchemaV2, IntentSchemaV2, PayloadType, KeyFileName},
	} {
		for _, v := range values {
			if !strings.Contains(doc, "`"+v+"`") {
				t.Errorf("the format page does not name the value %q (%s)", v, group)
			}
		}
	}
	// The bounds it states are the bounds of the code.
	// A phrase may be wrapped over two lines of the page.
	flat := strings.Join(strings.Fields(doc), " ")
	for what, text := range map[string]string{
		"the envelope size":      fmt.Sprintf("larger than %d MiB", MaxEnvelopeBytes>>20),
		"the signature count":    fmt.Sprintf("more than %d signatures", MaxSignatures),
		"the superseded entries": "At most 10,000 entries",
		"the attribute names":    fmt.Sprintf("At most %d, sorted", MaxXattrNames),
		"the superseded bytes":   fmt.Sprintf("at most %d MiB (%s bytes) once encoded", MaxSupersededBytes>>20, grouped(MaxSupersededBytes)),
		"the nesting depth":      fmt.Sprintf("nested more than %d deep", maxJSONDepth),
		"the elements of a list": fmt.Sprintf("more than %s elements, or with more than %s elements", grouped(maxJSONListLen), grouped(maxJSONValues)),
	} {
		if !strings.Contains(flat, text) {
			t.Errorf("the format page does not state %s as %q", what, text)
		}
	}
	if MaxSupersededEntries != 10_000 {
		t.Error("the bound on superseded entries changed and the format page states 10,000")
	}
}

// TestFormatPageExampleIsTheVector: the worked example of the page is the
// committed stop vector, figure for figure, and the page gives the commands
// that verify it.
func TestFormatPageExampleIsTheVector(t *testing.T) {
	raw, err := os.ReadFile(formatDoc)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(v2Dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	payload := read("stop.payload.json")
	var env Envelope
	if err := json.Unmarshal(read("stop.json"), &env); err != nil {
		t.Fatal(err)
	}
	pub, err := LoadPublicKey(filepath.Join(v2Dir, "key.pub.pem"))
	if err != nil {
		t.Fatal(err)
	}
	v, err := VerifyRecord(read("stop.json"), pub)
	if err != nil || !bytes.Equal(v.Payload, payload) {
		t.Fatalf("the stop vector does not verify: %v", err)
	}
	pae := PAE(PayloadType, payload)
	header := fmt.Sprintf("DSSEv1 %d %s %d ", len(PayloadType), PayloadType, len(payload))

	for what, text := range map[string]string{
		"the payload":                     "\n" + string(payload) + "\n",
		"the head of the signed bytes":    "\n" + header + "\n",
		"the command that builds them":    "printf '" + header + "' > pae.bin\n",
		"the size of the payload":         fmt.Sprintf("these %d bytes", len(payload)),
		"the size of the header":          fmt.Sprintf("the %d bytes\n", len(header)),
		"the size of the payload type":    fmt.Sprintf("payload type is %d bytes long", len(PayloadType)),
		"the size of the signed bytes":    fmt.Sprintf("%d bytes in all", len(pae)),
		"the signature":                   "\n" + env.Signatures[0].Sig + "\n",
		"the key identifier":              "its identifier is `" + KeyID(pub) + "`",
		"the key identifier, again":       "begins with `" + KeyID(pub) + "`",
		"the digest of the record before": "`" + hexSHA256(read("export.payload.json")) + "`, which is the `prev_sha256` of the stop",
		"the verification command":        "openssl pkeyutl -verify -pubin -inkey key.pub.pem -rawin -in pae.bin -sigfile sig.bin\n",
	} {
		if !strings.Contains(doc, text) {
			t.Errorf("the format page does not hold %s as the vector has it: %q", what, text)
		}
	}
	if !bytes.HasPrefix(pae, []byte(header)) || v.V2.Chain.PrevSHA256 != hexSHA256(read("export.payload.json")) {
		t.Error("the vector is not what the page describes")
	}
}

// grouped writes n in decimal with a comma between groups of three digits,
// as the format page does.
func grouped(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
