package receipt

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// The JSON Schema files under docs/schema are written by this file from the
// declarations of the structs, plus the table below that says which values a
// member may take. They are committed, and TestSchemaFiles fails when a
// change to a struct or to the vocabulary would write other files. A second
// part of this file is a small JSON Schema validator, enough for the
// keywords the two schemas use, with which the test vectors and the v1
// recordings are checked against the committed files.

const schemaDir = "../docs/schema"

// Patterns of the schemas. They stay inside what ECMA 262 and RE2 read
// alike.
const (
	patID            = `^[0-9a-f]{32}$`
	patDigest        = `^[0-9a-f]{64}$`
	patDigestOrEmpty = `^([0-9a-f]{64})?$`
	patUTC           = `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`
	patAnyZone       = `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$`
)

// object is a JSON object whose members keep the order they were given in.
type object []member

type member struct {
	key   string
	value any
}

func (o object) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, m := range o {
		if i > 0 {
			b.WriteByte(',')
		}
		k, err := json.Marshal(m.key)
		if err != nil {
			return nil, err
		}
		v, err := json.Marshal(m.value)
		if err != nil {
			return nil, err
		}
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// rule is what the schema says about one member beyond its type.
type rule struct {
	enum      []string // the values a string may take
	orEmpty   bool     // with enum: the empty string too
	pattern   string
	minimum   string // of an integer, as a decimal
	maxItems  int
	itemEnum  []string // the values an element of a list may take
	anyObject bool     // raw JSON: an object this format does not look into
}

// rulesV2 says which values the members of schema v2 may take, by struct
// and JSON key. It repeats, in the words of JSON Schema, the part of
// check.go that JSON Schema can say.
var rulesV2 = map[string]rule{
	"RecordV2.id":                        {pattern: patID},
	"ChainV2.session":                    {pattern: patID},
	"ChainV2.seq":                        {minimum: "1"},
	"ChainV2.prev_sha256":                {pattern: patDigestOrEmpty},
	"CommandV2.policy":                   {anyObject: true},
	"CommandV2.policy_sha256":            {pattern: patDigest},
	"CommandV2.ceiling_sha256":           {pattern: patDigestOrEmpty},
	"CommandV2.wall_limit_ms":            {minimum: "1"},
	"OutcomeV2.status":                   {enum: statusesV2},
	"OutcomeV2.kill_reason":              {enum: killReasonsV2, orEmpty: true},
	"StreamV2.sha256":                    {pattern: patDigestOrEmpty},
	"CountersV2.scope":                   {enum: scopesV2},
	"FlowV2.invalid_sha256":              {pattern: patDigestOrEmpty},
	"FlowV2.verdict":                     {enum: verdictsV2},
	"FlowV2.reason":                      {enum: flowReasonsV2, orEmpty: true},
	"EnforcementV2.seccomp_sha256":       {pattern: patDigestOrEmpty},
	"WorkspaceV2.manifest_sha256":        {pattern: patDigestOrEmpty},
	"WorkspaceV2.superseded":             {maxItems: MaxSupersededEntries},
	"SupersededV2.type":                  {enum: supersededTypesV2},
	"SupersededV2.sha256":                {pattern: patDigestOrEmpty},
	"DiffV2.status":                      {enum: diffStatusesV2},
	"DiffV2.reasons":                     {itemEnum: diffReasonsV2, maxItems: len(diffReasonsV2)},
	"DiffBaseV2.kind":                    {enum: baseKindsV2},
	"DiffEntryV2.op":                     {enum: opsV2},
	"DiffEntryV2.type":                   {enum: entryTypesV2},
	"DiffEntryV2.xattrs":                 {maxItems: MaxXattrNames},
	"DiffEntryV2.sha256":                 {pattern: patDigestOrEmpty},
	"DiffEntryV2.skipped":                {enum: skipsV2, orEmpty: true},
	"ExportV2.manifest_sha256":           {pattern: patDigestOrEmpty},
	"ExportV2.workspace_manifest_sha256": {pattern: patDigestOrEmpty},
	"ExportV2.status":                    {enum: exportStatusesV2},
	"ExportV2.reasons":                   {itemEnum: diffReasonsV2, maxItems: len(diffReasonsV2)},
	"StopV2.reason":                      {enum: stopReasonsV2},
	"InterruptedV2.policy_sha256":        {pattern: patDigestOrEmpty},
	"IntentV2.policy_sha256":             {pattern: patDigestOrEmpty},
}

// rulesV1 does the same for schema v1, which had no vocabulary of its own:
// only the hashes have a form.
var rulesV1 = map[string]rule{}

// generator writes the schema of one version.
type generator struct {
	rules map[string]rule
	// utc: times are written in UTC and lists are never null (v2). Without
	// it a time may carry any offset and a list may be null (v1).
	utc  bool
	used map[string]bool
}

func strs(list []string, orEmpty bool) []any {
	var out []any
	for _, s := range list {
		out = append(out, s)
	}
	if orEmpty {
		out = append(out, "")
	}
	return out
}

func intRange(minimum, maximum string) object {
	return object{{"type", "integer"}, {"minimum", json.Number(minimum)}, {"maximum", json.Number(maximum)}}
}

// typeSchema returns the schema of a value of Go type t that is the member
// key of the struct owner.
func (g *generator) typeSchema(owner, key string, t reflect.Type) object {
	r, hasRule := g.rules[owner+"."+key]
	if hasRule {
		g.used[owner+"."+key] = true
	}
	switch {
	case t == reflect.TypeFor[time.Time]():
		if g.utc {
			return object{{"type", "string"}, {"pattern", patUTC}}
		}
		return object{{"type", "string"}, {"pattern", patAnyZone}}
	case t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8:
		if r.anyObject {
			return object{{"type", "object"}}
		}
		// The policy of a v1 receipt, as the builds that wrote v1 wrote it.
		return object{{"$ref", "#/$defs/PolicyV1"}}
	case t.Kind() == reflect.Pointer:
		inner := g.typeSchema(owner, key, t.Elem())
		if ref, ok := inner.get("$ref"); ok {
			return object{{"oneOf", []any{object{{"$ref", ref}}, object{{"type", "null"}}}}}
		}
		typ, _ := inner.get("type")
		out := object{{"type", []any{typ, "null"}}}
		return append(out, inner[1:]...)
	case t.Kind() == reflect.Struct:
		return object{{"$ref", "#/$defs/" + t.Name()}}
	case t.Kind() == reflect.Slice:
		items := g.typeSchema(owner, key+"[]", t.Elem())
		if r.itemEnum != nil {
			items = append(items, member{"enum", strs(r.itemEnum, false)})
		}
		out := object{{"type", "array"}}
		if !g.utc {
			out = object{{"type", []any{"array", "null"}}}
		}
		out = append(out, member{"items", items})
		if r.maxItems > 0 {
			out = append(out, member{"maxItems", r.maxItems})
		}
		return out
	case t.Kind() == reflect.String:
		out := object{{"type", "string"}}
		if r.enum != nil {
			out = append(out, member{"enum", strs(r.enum, r.orEmpty)})
		}
		if r.pattern != "" {
			out = append(out, member{"pattern", r.pattern})
		}
		return out
	case t.Kind() == reflect.Bool:
		return object{{"type", "boolean"}}
	case t.Kind() == reflect.Float64:
		return object{{"type", "number"}}
	}
	minimum := r.minimum
	switch t.Kind() {
	case reflect.Uint16:
		return intRange(orDefault(minimum, "0"), "65535")
	case reflect.Uint32:
		return intRange(orDefault(minimum, "0"), "4294967295")
	case reflect.Uint64:
		return intRange(orDefault(minimum, "0"), "18446744073709551615")
	case reflect.Int, reflect.Int64:
		return intRange(orDefault(minimum, "-9223372036854775808"), "9223372036854775807")
	}
	panic("schema: no rule for the Go type " + t.String())
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func (o object) get(key string) (any, bool) {
	for _, m := range o {
		if m.key == key {
			return m.value, true
		}
	}
	return nil, false
}

// structSchema returns the schema of a struct: every member, every member
// required unless its tag says it may be left out, and nothing else allowed.
func (g *generator) structSchema(t reflect.Type) object {
	props := object{}
	var required []any
	for i := range t.NumField() {
		f := t.Field(i)
		key, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		props = append(props, member{key, g.typeSchema(t.Name(), key, f.Type)})
		if opts == "" {
			required = append(required, key)
		}
	}
	out := object{{"type", "object"}, {"additionalProperties", false}}
	if len(required) > 0 {
		// A struct whose every member may be left out requires none, and
		// "required" must then be absent: it cannot be an empty value.
		out = append(out, member{"required", required})
	}
	return append(out, member{"properties", props})
}

func (g *generator) checkRulesUsed() error {
	for key := range g.rules {
		if !g.used[key] {
			return fmt.Errorf("the rule for %s names no member of the schema", key)
		}
	}
	return nil
}

func indent(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := json.Indent(&out, raw, "", "  "); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	// The encoder writes < and > as escapes; none of the patterns has them.
	return out.Bytes(), nil
}

// schemaV2 returns the JSON Schema of a v2 payload: one of six shapes, by
// kind, each with exactly its own block.
func schemaV2() ([]byte, error) {
	g := &generator{rules: rulesV2, utc: true, used: map[string]bool{}}
	rec := reflect.TypeFor[RecordV2]()
	defs := object{}
	var variants []any
	for _, kind := range kindsV2 {
		props := object{}
		var required []any
		for i := range rec.NumField() {
			f := rec.Field(i)
			key, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
			var s object
			switch {
			case opts != "" && key != kind:
				continue // the block of another kind
			case opts != "":
				s = object{{"$ref", "#/$defs/" + f.Type.Elem().Name()}}
			case key == "schema":
				s = object{{"const", SchemaV2}}
			case key == "kind":
				s = object{{"const", kind}}
			default:
				s = g.typeSchema(rec.Name(), key, f.Type)
			}
			props = append(props, member{key, s})
			required = append(required, key)
		}
		name := "record_" + kind
		defs = append(defs, member{name, object{{"type", "object"}, {"additionalProperties", false}, {"required", required}, {"properties", props}}})
		variants = append(variants, object{{"$ref", "#/$defs/" + name}})
	}
	for _, s := range v2Structs() {
		if s == rec {
			continue
		}
		schema := g.structSchema(s)
		if s == reflect.TypeFor[IntentV2]() {
			// The intent is not a record and is never signed; its schema is
			// here because the same file defines it.
			props, _ := schema.get("properties")
			props.(object)[0].value = object{{"const", IntentSchemaV2}}
		}
		defs = append(defs, member{s.Name(), schema})
	}
	if err := g.checkRulesUsed(); err != nil {
		return nil, err
	}
	return indent(object{
		{"$schema", "https://json-schema.org/draft/2020-12/schema"},
		{"$id", "urn:sandmeter:schema:receipt-v2"},
		{"title", "sandmeter receipt, schema v2: the payload of one signed record"},
		{"description", "Structure of the JSON payload of a DSSE envelope whose payload type is " + PayloadType + " and whose schema member is " + SchemaV2 + ". A payload that a verifier accepts matches this schema; the converse does not hold. docs/receipt-format.md states the rules a schema cannot: the exact encoding, the chain, the policy hash, which members hold a value under which status, the order of lists, the size of the list of superseded paths, the bounds on the shape of a payload and the one form of an escaped name. The policy member is the only object left open: its keys belong to the policy format, and a verifier hashes its bytes without reading them."},
		{"oneOf", variants},
		{"$defs", defs},
	})
}

// schemaV1 returns the JSON Schema of a v1 payload as the builds that wrote
// v1 wrote it.
func schemaV1() ([]byte, error) {
	g := &generator{rules: rulesV1, used: map[string]bool{}}
	defs := object{}
	for _, s := range structsOf(reflect.TypeFor[ReceiptV1](), reflect.TypeFor[PolicyV1]()) {
		schema := g.structSchema(s)
		if s == reflect.TypeFor[ReceiptV1]() {
			props, _ := schema.get("properties")
			props.(object)[0].value = object{{"const", SchemaV1}}
		}
		defs = append(defs, member{s.Name(), schema})
	}
	if err := g.checkRulesUsed(); err != nil {
		return nil, err
	}
	return indent(object{
		{"$schema", "https://json-schema.org/draft/2020-12/schema"},
		{"$id", "urn:sandmeter:schema:receipt-v1"},
		{"title", "sandmeter receipt, schema v1: the payload of one signed receipt"},
		{"description", "Structure of the JSON payload of a DSSE envelope whose payload type is " + PayloadType + " and whose schema member is " + SchemaV1 + ", as the builds that wrote this schema wrote it. The schema is frozen. A verifier does not read the policy member to verify a receipt: it hashes its bytes as signed and compares them with policy_sha256."},
		{"$ref", "#/$defs/ReceiptV1"},
		{"$defs", defs},
	})
}

// TestSchemaFiles compares the committed schemas with what the structs and
// the vocabulary give today.
func TestSchemaFiles(t *testing.T) {
	for name, build := range map[string]func() ([]byte, error){
		"receipt-v1.schema.json": schemaV1,
		"receipt-v2.schema.json": schemaV2,
	} {
		want, err := build()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(schemaDir, name)
		if *update {
			if err := os.MkdirAll(schemaDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, want, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%v (run the test with -update to write the schemas)", err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s is not what the structs of this build give. For v1, and for v2 once it is published, that is a change to a published format; otherwise run the test with -update", path)
		}
	}
}

// loadSchema reads a committed schema file.
func loadSchema(t testing.TB, name string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(schemaDir, name))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// validator checks a JSON value against a schema, for the keywords the two
// schemas use. A keyword it does not know is an error, so that a schema can
// not come to say something no test evaluates.
type validator struct {
	defs map[string]any
}

func (v validator) check(schema map[string]any, value any, path string) error {
	for key, arg := range schema {
		var err error
		switch key {
		case "$schema", "$id", "title", "description", "$defs":
		case "$ref":
			name := strings.TrimPrefix(arg.(string), "#/$defs/")
			def, ok := v.defs[name].(map[string]any)
			if !ok {
				return fmt.Errorf("%s: the schema refers to %q, which it does not define", path, arg)
			}
			err = v.check(def, value, path)
		case "type":
			err = checkType(arg, value, path)
		case "const":
			if s, ok := value.(string); !ok || s != arg {
				err = fmt.Errorf("%s: %v is not %v", path, value, arg)
			}
		case "enum":
			if s, ok := value.(string); !ok || !slices.Contains(arg.([]any), any(s)) {
				err = fmt.Errorf("%s: %v is not one of %v", path, value, arg)
			}
		case "pattern":
			if s, ok := value.(string); ok && !regexp.MustCompile(arg.(string)).MatchString(s) {
				err = fmt.Errorf("%s: %q does not match %s", path, s, arg)
			}
		case "minimum", "maximum":
			n, ok := value.(json.Number)
			if !ok {
				break
			}
			got, okGot := new(big.Int).SetString(n.String(), 10)
			bound, okBound := new(big.Int).SetString(arg.(json.Number).String(), 10)
			if !okGot || !okBound {
				return fmt.Errorf("%s: cannot compare %v with %v", path, n, arg)
			}
			if (key == "minimum" && got.Cmp(bound) < 0) || (key == "maximum" && got.Cmp(bound) > 0) {
				err = fmt.Errorf("%s: %v is beyond the %s %v", path, n, key, arg)
			}
		case "maxItems":
			limit, _ := arg.(json.Number).Int64()
			if list, ok := value.([]any); ok && int64(len(list)) > limit {
				err = fmt.Errorf("%s: %d items, more than %d", path, len(list), limit)
			}
		case "items":
			list, _ := value.([]any)
			for i, item := range list {
				if err := v.check(arg.(map[string]any), item, fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		case "properties", "required", "additionalProperties":
			err = v.checkObject(schema, value, path)
		case "oneOf":
			matches := 0
			var last error
			for _, alt := range arg.([]any) {
				if e := v.check(alt.(map[string]any), value, path); e == nil {
					matches++
				} else {
					last = e
				}
			}
			if matches != 1 {
				err = fmt.Errorf("%s: matches %d of the %d shapes (%v)", path, matches, len(arg.([]any)), last)
			}
		default:
			return fmt.Errorf("the schema uses the keyword %q, which this validator does not evaluate", key)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func checkType(arg, value any, path string) error {
	names, ok := arg.([]any)
	if !ok {
		names = []any{arg}
	}
	for _, name := range names {
		switch name {
		case "object":
			if _, ok := value.(map[string]any); ok {
				return nil
			}
		case "array":
			if _, ok := value.([]any); ok {
				return nil
			}
		case "string":
			if _, ok := value.(string); ok {
				return nil
			}
		case "boolean":
			if _, ok := value.(bool); ok {
				return nil
			}
		case "null":
			if value == nil {
				return nil
			}
		case "integer":
			if n, ok := value.(json.Number); ok && !strings.ContainsAny(n.String(), ".eE") {
				return nil
			}
		case "number":
			if _, ok := value.(json.Number); ok {
				return nil
			}
		default:
			return fmt.Errorf("the schema names the type %q", name)
		}
	}
	return fmt.Errorf("%s: %v is not of type %v", path, value, arg)
}

func (v validator) checkObject(schema map[string]any, value any, path string) error {
	obj, ok := value.(map[string]any)
	if !ok {
		return nil
	}
	props, _ := schema["properties"].(map[string]any)
	if extra, isSet := schema["additionalProperties"]; isSet {
		if extra != false {
			return fmt.Errorf("the schema allows additional properties at %s", path)
		}
		for key := range obj {
			if _, known := props[key]; !known {
				return fmt.Errorf("%s: unknown member %q", path, key)
			}
		}
	}
	if required, ok := schema["required"].([]any); ok {
		for _, key := range required {
			if _, present := obj[key.(string)]; !present {
				return fmt.Errorf("%s: the member %q is missing", path, key)
			}
		}
	}
	for key, sub := range props {
		if val, present := obj[key]; present {
			if err := v.check(sub.(map[string]any), val, path+"."+key); err != nil {
				return err
			}
		}
	}
	return nil
}

// validate checks a payload against a committed schema.
func validate(t testing.TB, schema map[string]any, payload []byte) error {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return err
	}
	defs, _ := schema["$defs"].(map[string]any)
	return validator{defs: defs}.check(schema, value, "$")
}

// TestSchemaAcceptsWhatTheVerifierAccepts: every payload this package signs
// in its tests matches the committed schema of its version, and the payloads
// the verifier refuses for a reason a schema can state are refused by the
// schema too.
func TestSchemaAcceptsWhatTheVerifierAccepts(t *testing.T) {
	v2 := loadSchema(t, "receipt-v2.schema.json")
	var good [][]byte
	for _, rec := range append(vectorRecords(t), chainRecords(t)...) {
		payload, err := EncodeV2(rec)
		if err != nil {
			t.Fatal(err)
		}
		good = append(good, payload)
		if err := validate(t, v2, payload); err != nil {
			t.Errorf("the %s record of the vectors does not match the schema: %v", rec.Kind, err)
		}
	}
	// The committed vector files themselves, as a third party would check
	// them.
	for _, kind := range kindsV2 {
		payload, err := os.ReadFile(filepath.Join(v2Dir, kind+".payload.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := validate(t, v2, payload); err != nil {
			t.Errorf("testdata/v2/%s.payload.json does not match the schema: %v", kind, err)
		}
	}

	command, stop := good[0], good[5]
	sub := func(payload []byte, old, new string) []byte {
		t.Helper()
		if !bytes.Contains(payload, []byte(old)) {
			t.Fatalf("the payload does not hold %s", old)
		}
		return bytes.Replace(payload, []byte(old), []byte(new), 1)
	}
	for name, payload := range map[string][]byte{
		"an unknown member":         sub(stop, `{"schema"`, `{"extra":1,"schema"`),
		"an unknown nested member":  sub(command, `"counts":{`, `"counts":{"renamed":0,`),
		"a missing member":          sub(stop, `"uid":1000,`, ``),
		"a missing nested member":   sub(command, `"exact":true,`, ``),
		"schema v3":                 sub(stop, SchemaV2, "sandmeter.receipt/v3"),
		"an unknown kind":           sub(stop, `"kind":"stop"`, `"kind":"session.end"`),
		"the block of another kind": sub(stop, `"kind":"stop"`, `"kind":"restore"`),
		"two blocks":                sub(stop, `"stop":{`, `"restore":{"to":{"kind":"image","snapshot":""}},"stop":{`),
		"no block":                  sub(stop, `,"stop":{"reason":"requested","error":""}`, ``),
		"null for a number":         sub(stop, `"uid":1000`, `"uid":null`),
		"a negative uid":            sub(stop, `"uid":1000`, `"uid":-1`),
		"sequence 0":                sub(stop, `"seq":6`, `"seq":0`),
		"a session in upper case":   sub(stop, vectorSession, strings.ToUpper(vectorSession)),
		"null for a list":           sub(command, `"errors":[]`, `"errors":null`),
		"a time with an offset":     sub(stop, `09:38:00Z`, `10:38:00+01:00`),
		"an unknown status":         sub(command, `"status":"exited"`, `"status":"ok"`),
		"an unknown stop reason":    sub(stop, `"reason":"requested"`, `"reason":"idle-timeout"`),
		"an unknown budget":         sub(command, `"reasons":[]`, `"reasons":["inodes"]`),
		"a hash in upper case":      sub(command, `"policy_sha256":"a`, `"policy_sha256":"A`),
		"a policy that is a string": sub(command, `"policy":`+vectorPolicy, `"policy":"x"`),
		"a time limit of zero":      sub(command, `"wall_limit_ms":60000`, `"wall_limit_ms":0`),
		"a port above 65535":        sub(command, `"port":443`, `"port":65536`),
	} {
		if err := validate(t, v2, payload); err == nil {
			t.Errorf("%s: the schema accepts it", name)
		}
		if _, err := DecodeV2(payload); err == nil {
			t.Errorf("%s: the verifier accepts it", name)
		}
	}

	// The intent has its definition in the same file.
	intent, err := EncodeIntent(vectorIntent())
	if err != nil {
		t.Fatal(err)
	}
	defs := v2["$defs"].(map[string]any)
	asIntent := map[string]any{"$ref": "#/$defs/IntentV2", "$defs": defs}
	if err := validate(t, asIntent, intent); err != nil {
		t.Errorf("the intent does not match its definition: %v", err)
	}
	if err := validate(t, asIntent, stop); err == nil {
		t.Error("a record matches the definition of an intent")
	}

	// Schema v1: the recordings match, and a v2 record does not.
	v1 := loadSchema(t, "receipt-v1.schema.json")
	eachV1(t, func(t *testing.T, _ v1Recording, _, payload []byte) {
		if err := validate(t, v1, payload); err != nil {
			t.Errorf("the recording does not match the v1 schema: %v", err)
		}
		if err := validate(t, v2, payload); err == nil {
			t.Error("a v1 recording matches the v2 schema")
		}
		if err := validate(t, v1, sub(payload, `"exit_code":`, `"exit_status":`)); err == nil {
			t.Error("the v1 schema accepts a renamed member")
		}
	})
	if err := validate(t, v1, stop); err == nil {
		t.Error("a v2 record matches the v1 schema")
	}
}

// TestSchemaPropertiesAreTheStructs reads the committed schemas the way a
// third party does and compares the members they define with the members of
// the structs: the same definitions, each with the same keys, all required
// unless the struct leaves them out, and nothing open but the v2 policy.
func TestSchemaPropertiesAreTheStructs(t *testing.T) {
	keysOf := func(s reflect.Type) (all, required []string) {
		for i := range s.NumField() {
			key, opts, _ := strings.Cut(s.Field(i).Tag.Get("json"), ",")
			all = append(all, key)
			if opts == "" {
				required = append(required, key)
			}
		}
		sort.Strings(all)
		sort.Strings(required)
		return all, required
	}
	fromSchema := func(def map[string]any) (all, required []string) {
		for key := range def["properties"].(map[string]any) {
			all = append(all, key)
		}
		list, _ := def["required"].([]any)
		for _, key := range list {
			required = append(required, key.(string))
		}
		sort.Strings(all)
		sort.Strings(required)
		return all, required
	}

	for file, structs := range map[string][]reflect.Type{
		"receipt-v1.schema.json": structsOf(reflect.TypeFor[ReceiptV1](), reflect.TypeFor[PolicyV1]()),
		"receipt-v2.schema.json": v2Structs(),
	} {
		defs := loadSchema(t, file)["$defs"].(map[string]any)
		want := map[string]bool{}
		for _, s := range structs {
			if s == reflect.TypeFor[RecordV2]() {
				// A record is six definitions: the header and one block.
				header, _ := keysOf(s)
				for _, kind := range kindsV2 {
					name := "record_" + kind
					want[name] = true
					def, ok := defs[name].(map[string]any)
					if !ok {
						t.Errorf("%s does not define %s", file, name)
						continue
					}
					var wantKeys []string
					for _, key := range header {
						if !slices.Contains(kindsV2, key) || key == kind {
							wantKeys = append(wantKeys, key)
						}
					}
					all, required := fromSchema(def)
					if !slices.Equal(all, wantKeys) || !slices.Equal(required, wantKeys) {
						t.Errorf("%s, %s: members %v, required %v; the struct gives %v", file, name, all, required, wantKeys)
					}
				}
				continue
			}
			want[s.Name()] = true
			def, ok := defs[s.Name()].(map[string]any)
			if !ok {
				t.Errorf("%s does not define %s", file, s.Name())
				continue
			}
			wantAll, wantRequired := keysOf(s)
			all, required := fromSchema(def)
			if !slices.Equal(all, wantAll) || !slices.Equal(required, wantRequired) {
				t.Errorf("%s, %s: members %v, required %v; the struct has %v, required %v", file, s.Name(), all, required, wantAll, wantRequired)
			}
		}
		for name, def := range defs {
			if !want[name] {
				t.Errorf("%s defines %s, which is no struct of the schema", file, name)
			}
			if def.(map[string]any)["additionalProperties"] != false {
				t.Errorf("%s, %s: additional members are not refused", file, name)
			}
		}
		// Every object the file describes anywhere refuses members it does
		// not name. The policy of a v2 record is the one exception, and is
		// declared as such.
		open := 0
		var walk func(node any)
		walk = func(node any) {
			switch n := node.(type) {
			case map[string]any:
				types, _ := n["type"].([]any)
				if n["type"] == "object" || slices.Contains(types, any("object")) {
					if n["additionalProperties"] != false {
						open++
					}
				}
				for _, v := range n {
					walk(v)
				}
			case []any:
				for _, v := range n {
					walk(v)
				}
			}
		}
		walk(defs)
		if wantOpen := map[string]int{"receipt-v1.schema.json": 0, "receipt-v2.schema.json": 1}[file]; open != wantOpen {
			t.Errorf("%s leaves %d objects open to unnamed members, want %d", file, open, wantOpen)
		}
	}
}
