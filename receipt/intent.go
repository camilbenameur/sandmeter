package receipt

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"time"
	"unicode/utf8"
)

// The helpers in this file are pure: they turn an intent into bytes and back,
// and into the record that stands for a command nobody saw end. Writing the
// intent to disk and syncing it before the command starts, finding one that
// no record followed, and signing its "interrupted" record are the service's
// business.

// EncodeIntent returns the bytes of an intent as the service writes them to
// its disk: the encoding/json form without indentation, followed by a
// newline. Like a record, an intent is encoded in one form only: its time is
// converted to UTC, a nil list becomes an empty one, and a string that is not
// valid UTF-8 is refused.
func EncodeIntent(in IntentV2) ([]byte, error) {
	in.Time = in.Time.UTC()
	in.Argv = notNil(in.Argv)
	in.EnvNames = notNil(in.EnvNames)
	for _, s := range slices.Concat([]string{in.Schema, in.Chain.Session, in.Chain.PrevSHA256, in.Workdir, in.PolicySHA256}, in.Argv, in.EnvNames) {
		if !utf8.ValidString(s) {
			return nil, errors.New("encode intent: a text of the intent is not valid UTF-8")
		}
	}
	b, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("encode intent: %w", err)
	}
	b = append(b, '\n')
	// Invariant: what is written can be read back. An intent that could not
	// would leave a command without a trace exactly when one is needed.
	if _, err := DecodeIntent(b); err != nil {
		return nil, err
	}
	return b, nil
}

// DecodeIntent reads back what EncodeIntent wrote. It is strict in the way
// DecodeV2 is: the bytes must be exactly the encoding of the intent they
// decode to, so a file that was cut short, or that something else wrote, is
// an error and never a shorter command.
func DecodeIntent(data []byte) (IntentV2, error) {
	body, ok := bytes.CutSuffix(data, []byte("\n"))
	if !ok {
		return IntentV2{}, errors.New("decode intent: the intent does not end with a newline: it was cut short")
	}
	var in IntentV2
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return IntentV2{}, fmt.Errorf("decode intent: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return IntentV2{}, errors.New("decode intent: trailing data after the intent")
	}
	if err := checkIntent(&in); err != nil {
		return IntentV2{}, fmt.Errorf("invalid intent: %w", err)
	}
	again, err := json.Marshal(in)
	if err != nil {
		return IntentV2{}, fmt.Errorf("decode intent: %w", err)
	}
	if !utf8.Valid(body) || !bytes.Equal(again, body) {
		return IntentV2{}, fmt.Errorf("decode intent: the bytes are not the encoding of an intent: they differ from it at byte %d", firstDifference(again, body))
	}
	return in, nil
}

// NewInterrupted returns the record that takes the place of a command whose
// intent was written and whose end nobody recorded. The record takes the
// place in the chain that the intent reserved (session, sequence number,
// digest of the previous record), and carries the argv, the names of the
// environment variables, the working directory, the policy hash and the time
// of the intent.
//
// The caller supplies what the intent does not hold: the identifier of the
// new record, the user the session belongs to, the time the record is built
// and the host block. The record says nothing about why the command has no
// end, because nobody knows: the kind itself is the statement.
func NewInterrupted(in IntentV2, id string, uid uint32, now time.Time, host HostV2) RecordV2 {
	return RecordV2{
		Schema: SchemaV2,
		Kind:   KindInterrupted,
		ID:     id,
		Chain:  in.Chain,
		UID:    uid,
		Time:   now.UTC(),
		Host:   host,
		Interrupted: &InterruptedV2{
			Argv:         slices.Clone(notNil(in.Argv)),
			EnvNames:     slices.Clone(notNil(in.EnvNames)),
			Workdir:      in.Workdir,
			PolicySHA256: in.PolicySHA256,
			IntentTime:   in.Time.UTC(),
		},
	}
}

// notNil returns s, or an empty list when s is nil.
func notNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// checkIntent applies to an intent the rules a record is under.
func checkIntent(in *IntentV2) error {
	if in.Schema != IntentSchemaV2 {
		return bad("the schema is %q, want %q", clip(in.Schema), IntentSchemaV2)
	}
	if err := checkChain(in.Chain); err != nil {
		return at(err, "chain")
	}
	if err := checkShape(reflect.ValueOf(in).Elem()); err != nil {
		return err
	}
	return at(checkDigest(in.PolicySHA256, true), "policy_sha256")
}
