package receipt

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
)

// ChainStatus is the result of verifying the records of one session.
type ChainStatus string

// The three results of VerifyChain.
const (
	// ChainComplete: the records run from sequence number 1 to a record of
	// kind "stop" without a gap, each carries the digest of the one before
	// it, all belong to one session and all were signed by the key.
	ChainComplete ChainStatus = "complete"
	// ChainOpen: the same holds, except that the last record is not a
	// "stop". Records may be missing after it: a chain cannot show that its
	// tail is there, and only the "stop" record says that the session ended.
	ChainOpen ChainStatus = "open"
	// ChainBroken: a record is missing, repeated, out of place, linked to
	// another record than the one before it, of another session, or not
	// signed by the key. FirstBad and Reason say where and why.
	ChainBroken ChainStatus = "broken"
)

// ChainReport is what VerifyChain found.
type ChainReport struct {
	// Status is the result. See Clean before reading "complete" as "nothing
	// to report".
	Status ChainStatus
	// Session is the session the chain belongs to: the one its first record
	// names. Empty when no first record could be read.
	Session string
	// Records is the number of records that were verified in order before
	// the chain ended or broke.
	Records int
	// HeadSeq and HeadSHA256 are the sequence number of the last of those
	// records and the SHA-256 of its payload: the one value that commits to
	// every record before it. Publishing it somewhere the host cannot rewrite
	// is what makes a later truncation visible.
	HeadSeq    uint64
	HeadSHA256 string
	// FirstBad is the sequence number at which a broken chain broke: the
	// first position that does not hold the record it should. 0 otherwise.
	FirstBad uint64
	// Reason says why the chain is broken, or why it is only open. Empty
	// with ChainComplete.
	Reason string
	// Interrupted lists the commands that were about to start and whose end
	// nobody recorded, in the order of the chain. Whether such a command ran,
	// and what it did, is unknown.
	Interrupted []InterruptedCommand
	// KeyID identifies the key the signatures were checked with.
	KeyID string
	// Origin says where that key came from, when the caller states it with
	// WithOrigin.
	Origin KeyOrigin
}

// InterruptedCommand is one "interrupted" record of a chain.
type InterruptedCommand struct {
	// Seq is the sequence number the command's record would have had.
	Seq uint64
	// Argv is the command as it was about to be started.
	Argv []string
}

// Clean reports whether the chain is complete and holds no interrupted
// command: the only result under which the records account for everything
// the session ran. A chain can be complete in the sense of ChainComplete and
// still hold a command that left no record of its end; a caller that gates on
// a chain uses Clean, or reads Interrupted itself.
func (r ChainReport) Clean() bool {
	return r.Status == ChainComplete && len(r.Interrupted) == 0
}

// WithOrigin returns r with the origin of its key stated.
func (r ChainReport) WithOrigin(o KeyOrigin) ChainReport {
	r.Origin = o
	return r
}

// VerifyChain verifies the records of one session against pub. envelopes
// holds one envelope per record in the order of the chain: the record with
// sequence number 1 first.
//
// The order is part of what is checked. A caller that reads the envelopes
// from files presents them in the order of their names and lets this function
// find a record that is not where it should be; it does not sort them by the
// sequence numbers they claim.
//
// The error is for a call that cannot be answered (a key that is not an
// Ed25519 key). Everything found in the envelopes is in the report.
func VerifyChain(envelopes [][]byte, pub ed25519.PublicKey) (ChainReport, error) {
	if len(pub) != ed25519.PublicKeySize {
		return ChainReport{}, errors.New("verify chain: the public key is not an Ed25519 key")
	}
	rep := ChainReport{KeyID: KeyID(pub)}
	broken := func(seq uint64, format string, args ...any) (ChainReport, error) {
		rep.Status = ChainBroken
		rep.FirstBad = seq
		rep.Reason = fmt.Sprintf(format, args...)
		return rep, nil
	}
	if len(envelopes) == 0 {
		return broken(1, "there is no record")
	}
	stopped := false
	for i, env := range envelopes {
		want := uint64(i) + 1
		v, err := VerifyRecord(env, pub)
		if err != nil {
			return broken(want, "the record in position %d does not verify: %v", want, err)
		}
		if v.V2 == nil {
			return broken(want, "the record in position %d is of schema %s, which has no chain", want, v.Schema)
		}
		c := v.V2.Chain
		switch {
		case stopped:
			return broken(want, "a record follows the one that stopped the session")
		case i == 0:
			rep.Session = c.Session
		case c.Session != rep.Session:
			return broken(want, "the record in position %d belongs to session %s, not %s", want, c.Session, rep.Session)
		}
		switch {
		case c.Seq > want:
			return broken(want, "the record with sequence number %d is missing: its place holds number %d", want, c.Seq)
		case c.Seq < want:
			return broken(want, "the record in position %d has sequence number %d: it is repeated or out of order", want, c.Seq)
		}
		// Invariant: record n carries the SHA-256 of the payload bytes of
		// record n-1 exactly as they were signed. This is what ties the
		// records together: a record replaced by another one that the same
		// key signed, with the same sequence number, does not fit here.
		if c.PrevSHA256 != rep.HeadSHA256 {
			return broken(want, "the record with sequence number %d does not follow the one before it: it carries the digest %s and the previous payload hashes to %s", want, c.PrevSHA256, rep.HeadSHA256)
		}
		rep.Records = i + 1
		rep.HeadSeq = c.Seq
		rep.HeadSHA256 = v.PayloadSHA256
		switch v.V2.Kind {
		case KindStop:
			stopped = true
		case KindInterrupted:
			rep.Interrupted = append(rep.Interrupted, InterruptedCommand{Seq: c.Seq, Argv: slices.Clone(v.V2.Interrupted.Argv)})
		}
	}
	if stopped {
		rep.Status = ChainComplete
		return rep, nil
	}
	rep.Status = ChainOpen
	rep.Reason = fmt.Sprintf("the last record, number %d, is not a %q record: the session did not end in an orderly way, or records are missing after it", rep.HeadSeq, KindStop)
	return rep, nil
}
