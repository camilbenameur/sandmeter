package egress

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/policy"
)

// The bounds of the account one proxy keeps of its requests.
const (
	// MaxFlowRecords is how many requests one proxy records in full. Past
	// it the proxy keeps serving and keeps counting, and its account says
	// that it is incomplete and by how much.
	//
	// The bound is shared by the two verdicts in halves: at most
	// MaxFlowRecords/2 allowed requests and as many denied ones. A program
	// in the sandbox chooses how many requests it makes and how many of
	// them are refused, so a single bound would let it use up the account
	// with cheap refusals and then move data through an allowed host
	// without leaving a record.
	MaxFlowRecords = 4096
	// maxRecordsPerVerdict is the half of MaxFlowRecords that each verdict
	// has.
	maxRecordsPerVerdict = MaxFlowRecords / 2
	// maxDrain is how much ReadFlows reads of a stream after it found it
	// damaged: a bit more than the largest account a proxy writes. A
	// proxy that has been taken over can write for ever.
	maxDrain = 8 << 20
	// MaxFlowLine is the longest line of the account, newline included.
	MaxFlowLine = 1024
)

// Sink receives the record of each request the proxy served or refused,
// once, when the request ends. Record is called from several goroutines.
type Sink interface {
	Record(sandbox.Flow)
}

// The account travels from the proxy process to its supervisor as lines of
// JSON, one object per line: a record of one request,
//
//	{"flow":{"name":"example.org","port":443,"address":"203.0.113.9","verdict":"allowed","up":517,"down":4096}}
//
// and, last, one closing line with the exact number of requests received,
// by verdict, and the number of them the account holds:
//
//	{"end":{"allowed":1,"denied":0,"recorded":1}}
//
// A record may carry "seq", the number the request was given when the
// proxy received it, from 1 up; ReadFlows returns the records in that
// order. An account without its closing line was cut short. The format is private
// to this package: FlowWriter writes it and ReadFlows reads it, and both
// ends come from one build.
type wireLine struct {
	Flow *wireFlow `json:"flow,omitempty"`
	End  *wireEnd  `json:"end,omitempty"`
}

type wireFlow struct {
	Seq           uint64 `json:"seq,omitempty"`
	Name          string `json:"name,omitempty"`
	Port          uint16 `json:"port,omitempty"`
	InvalidBytes  int64  `json:"invalid_bytes,omitempty"`
	InvalidSHA256 string `json:"invalid_sha256,omitempty"`
	Address       string `json:"address,omitempty"`
	Verdict       string `json:"verdict"`
	Reason        string `json:"reason,omitempty"`
	Up            int64  `json:"up,omitempty"`
	Down          int64  `json:"down,omitempty"`
}

type wireEnd struct {
	Allowed  int64 `json:"allowed"`
	Denied   int64 `json:"denied"`
	Recorded int64 `json:"recorded"`
}

// FlowWriter is the Sink of a proxy process: it writes the account on a
// stream, for ReadFlows at the other end.
//
// It writes at most MaxFlowRecords records, half of them for each verdict,
// and counts every request, so that an account that leaves requests out
// says exactly how many. Close writes the closing line; without it the
// reader takes the account for cut short, which is the truth when the
// process dies before it.
type FlowWriter struct {
	mu         sync.Mutex
	w          io.Writer
	perVerdict int
	recorded   int64
	// keptAllowed and keptDenied are the records written, by verdict.
	keptAllowed int
	keptDenied  int
	allowed     int64
	denied      int64
	closed      bool
	err         error
	onError     func(error)
}

// NewFlowWriter returns a FlowWriter on w. The reader of the stream must
// consume it while the proxy runs: a record is written when its request
// ends, and a stream nobody reads ends up blocking the requests.
func NewFlowWriter(w io.Writer) *FlowWriter {
	return &FlowWriter{w: w, perVerdict: maxRecordsPerVerdict}
}

// OnError sets a function that is called once, with the error, the first
// time the stream refuses a write. A proxy that can no longer record must
// stop serving: Main passes the function that ends it. Call it before the
// first Record.
func (fw *FlowWriter) OnError(f func(error)) {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	fw.onError = f
}

// Record implements Sink. The record carries no sequence number: the
// reader keeps it where it came in the stream.
func (fw *FlowWriter) Record(f sandbox.Flow) { fw.RecordSeq(0, f) }

// sequencedSink is a Sink that is also given the number a request received
// when it arrived. A proxy writes a record when its request ends, which
// is not the order the requests came in: a tunnel opened first and held
// for a minute ends after a request that came later and ended at once. The
// number lets the reader of the account put them back in order.
type sequencedSink interface {
	Sink
	RecordSeq(seq uint64, f sandbox.Flow)
}

// RecordSeq records a request and the number it was given on arrival, 1 or
// more. It implements the sequenced form of Sink.
func (fw *FlowWriter) RecordSeq(seq uint64, f sandbox.Flow) {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if fw.closed {
		return
	}
	kept := &fw.keptDenied
	if f.Verdict == sandbox.VerdictAllowed {
		fw.allowed++
		kept = &fw.keptAllowed
	} else {
		fw.denied++
	}
	// Invariant: each verdict has a budget of its own. What the sandbox
	// does with one cannot use up the other.
	if fw.err != nil || *kept >= fw.perVerdict {
		return
	}
	wf := wireFlow{
		Seq:           seq,
		Name:          f.Name,
		Port:          f.Port,
		InvalidBytes:  f.InvalidBytes,
		InvalidSHA256: f.InvalidSHA256,
		Verdict:       string(f.Verdict),
		Reason:        string(f.Reason),
		Up:            f.BytesUp,
		Down:          f.BytesDown,
	}
	if f.Address.IsValid() {
		wf.Address = f.Address.String()
	}
	line, err := json.Marshal(wireLine{Flow: &wf})
	if err != nil || len(line)+1 > MaxFlowLine {
		// Counted and not written: the closing line then shows the gap.
		return
	}
	fw.write(append(line, '\n'))
	if fw.err == nil {
		fw.recorded++
		*kept++
	}
}

// Close writes the closing line and returns the first error the stream
// gave. It does not close the stream. Records that arrive later are
// dropped.
func (fw *FlowWriter) Close() error {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if fw.closed {
		return fw.err
	}
	fw.closed = true
	if fw.err != nil {
		return fw.err
	}
	line, err := json.Marshal(wireLine{End: &wireEnd{Allowed: fw.allowed, Denied: fw.denied, Recorded: fw.recorded}})
	if err != nil {
		fw.err = err
		return err
	}
	fw.write(append(line, '\n'))
	return fw.err
}

// write writes one whole line, with the lock held.
func (fw *FlowWriter) write(line []byte) {
	if _, err := fw.w.Write(line); err != nil {
		fw.err = fmt.Errorf("write the account of the proxy: %w", err)
		if fw.onError != nil {
			fw.onError(fw.err)
		}
	}
}

// ReadFlows is the supervisor's side of the account: it reads what a
// FlowWriter wrote on r, until the end of the stream, and returns the
// network record of the command. Recorded is always true. The records are
// in the order the proxy received the requests, whatever order they ended
// in.
//
// Complete is true only when every line was a valid record, the closing
// line was there and it says that no request was left out. In every other
// case Complete is false and Incomplete says why, in a sentence that holds
// counts and nothing a sandbox chose: the proxy reached its bound on
// records, it ended before its closing line, or its stream was damaged. The
// records read before the damage are kept; nothing after it is. The error
// is nil unless the stream was damaged or could not be read, and then says
// how, for a log.
//
// The proxy process reads bytes that a sandbox sends, so its account is
// decoded as the text of a stranger: lines longer than MaxFlowLine, unknown
// fields, values outside the closed lists and names that are not what
// policy.ParseDest returns are damage, and at most MaxFlowRecords records
// are kept, at most half of them for each verdict. After damage ReadFlows
// goes on reading, so that the writer is not left blocked on a full
// stream, but only for maxDrain bytes: a writer that never stops is a proxy
// that has been taken over, and the caller, who gets the damage, closes the
// stream and ends the process.
func ReadFlows(r io.Reader) (sandbox.Flows, error) {
	flows := sandbox.Flows{Recorded: true}
	br := bufio.NewReaderSize(r, MaxFlowLine)
	var (
		end                     *wireEnd
		seqs                    []uint64
		keptAllowed, keptDenied int
	)
	damage := func(format string, args ...any) (sandbox.Flows, error) {
		flows.Incomplete = fmt.Sprintf(format, args...)
		if n, _ := io.Copy(io.Discard, io.LimitReader(br, maxDrain)); n == maxDrain {
			flows.Incomplete += "; the stream was not read to its end: it goes on for more than the largest account a proxy writes"
		}
		sortBySeq(flows.Records, seqs)
		return flows, errors.New("account of the egress proxy: " + flows.Incomplete)
	}
	for n := 1; ; n++ {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			return damage("line %d is longer than %d bytes; %d records were read before it", n, MaxFlowLine, len(flows.Records))
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return damage("the stream could not be read after %d records", len(flows.Records))
		}
		if errors.Is(err, io.EOF) {
			if len(line) != 0 {
				return damage("line %d stops before its end; %d records were read before it", n, len(flows.Records))
			}
			break
		}
		if end != nil {
			return damage("line %d comes after the closing line", n)
		}
		var wl wireLine
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&wl); err != nil || dec.More() || (wl.Flow == nil) == (wl.End == nil) {
			return damage("line %d is not a record; %d records were read before it", n, len(flows.Records))
		}
		if wl.End != nil {
			end = wl.End
			continue
		}
		f, ok := wl.Flow.flow()
		if !ok {
			return damage("line %d is not a valid record; %d records were read before it", n, len(flows.Records))
		}
		kept := &keptDenied
		if f.Verdict == sandbox.VerdictAllowed {
			kept = &keptAllowed
		}
		if *kept >= maxRecordsPerVerdict {
			return damage("the stream holds more than %d %s records", maxRecordsPerVerdict, f.Verdict)
		}
		*kept++
		flows.Records = append(flows.Records, f)
		seqs = append(seqs, wl.Flow.Seq)
	}
	sortBySeq(flows.Records, seqs)
	switch got := int64(len(flows.Records)); {
	case end == nil:
		flows.Incomplete = fmt.Sprintf("the account of the proxy stops after %d records without its closing line: the proxy was stopped or died before it finished", got)
	case end.Allowed < 0 || end.Denied < 0 || end.Recorded != got || end.Allowed > 1<<62 || end.Denied > 1<<62 || end.Allowed+end.Denied < got:
		flows.Incomplete = fmt.Sprintf("the closing line of the account does not agree with the %d records before it", got)
		return flows, errors.New("account of the egress proxy: " + flows.Incomplete)
	case end.Allowed+end.Denied > got:
		flows.Incomplete = fmt.Sprintf("the proxy received %d requests (%d allowed, %d denied) and its account holds %d of them (%d allowed, %d denied): the records of one verdict stop at %d", end.Allowed+end.Denied, end.Allowed, end.Denied, got, keptAllowed, keptDenied, maxRecordsPerVerdict)
	default:
		flows.Complete = true
	}
	return flows, nil
}

// sortBySeq puts records in the order of their sequence numbers, keeping
// the order of the stream among equal ones. The two slices are parallel.
func sortBySeq(records []sandbox.Flow, seqs []uint64) {
	if len(records) != len(seqs) || sort.SliceIsSorted(records, func(i, j int) bool { return seqs[i] < seqs[j] }) {
		return
	}
	idx := make([]int, len(records))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return seqs[idx[a]] < seqs[idx[b]] })
	sorted := make([]sandbox.Flow, len(records))
	for i, from := range idx {
		sorted[i] = records[from]
	}
	copy(records, sorted)
}

// flow checks one record of the wire and returns it as the contract's type.
func (w *wireFlow) flow() (sandbox.Flow, bool) {
	f := sandbox.Flow{
		Port:          w.Port,
		InvalidBytes:  w.InvalidBytes,
		InvalidSHA256: w.InvalidSHA256,
		Verdict:       sandbox.Verdict(w.Verdict),
		Reason:        sandbox.FlowReason(w.Reason),
		BytesUp:       w.Up,
		BytesDown:     w.Down,
	}
	if w.Up < 0 || w.Down < 0 || w.InvalidBytes < 0 {
		return f, false
	}
	switch f.Verdict {
	case sandbox.VerdictAllowed, sandbox.VerdictDenied:
	default:
		return f, false
	}
	switch f.Reason {
	case "", sandbox.FlowNotAllowed, sandbox.FlowSpecialAddress, sandbox.FlowSNIMismatch, sandbox.FlowNotTLS,
		sandbox.FlowBadRequest, sandbox.FlowResolveFailed, sandbox.FlowDialFailed, sandbox.FlowLimit:
	default:
		return f, false
	}
	// A reason goes with one verdict or the other; only a bound of the proxy
	// can end a request on either side of the decision.
	switch f.Reason {
	case "", sandbox.FlowResolveFailed, sandbox.FlowDialFailed:
		if f.Verdict != sandbox.VerdictAllowed {
			return f, false
		}
	case sandbox.FlowLimit:
	default:
		if f.Verdict != sandbox.VerdictDenied {
			return f, false
		}
	}
	switch {
	case w.Name != "":
		// Invariant: a name in a record is a name the one parser of
		// destinations returns, byte for byte. Anything else a sandbox sent
		// is known by its length and hash only, so that a record never
		// carries text of the sandbox's choosing beyond a valid host name.
		d, err := policy.ParseDest(net.JoinHostPort(w.Name, strconv.Itoa(int(w.Port))))
		if err != nil || d.Wildcard || d.Transport != policy.TransportAuto || d.Host != w.Name || d.Port != w.Port {
			return f, false
		}
		if w.InvalidBytes != 0 || w.InvalidSHA256 != "" {
			return f, false
		}
		f.Name = w.Name
	case w.InvalidSHA256 != "":
		// A target that is not a destination: only a refusal has one.
		if w.Port != 0 || !lowerHex(w.InvalidSHA256, 64) || f.Verdict != sandbox.VerdictDenied {
			return f, false
		}
	default:
		// No target at all: the request ended before a request line was
		// read. Only a refusal looks like that.
		if w.Port != 0 || w.InvalidBytes != 0 || f.Verdict != sandbox.VerdictDenied {
			return f, false
		}
	}
	if w.Address != "" {
		a, err := netip.ParseAddr(w.Address)
		if err != nil || !a.Is4() || a.String() != w.Address {
			return f, false
		}
		f.Address = a
	}
	return f, true
}

// lowerHex reports whether s is exactly n lower-case hexadecimal digits.
func lowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
