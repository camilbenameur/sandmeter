package receipt

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// This file holds what makes a v2 record valid beyond its shape: the rules
// DecodeV2 applies to what it decoded, and the normalisation EncodeV2 applies
// to what it is about to encode. docs/receipt-format.md states each rule in
// words; a verifier written from that document applies the same ones.

// The vocabulary of schema v2: every value the members below may take. A
// value outside its list is refused, by the writer and by the reader. A new
// value is therefore a new schema version, exactly as a new member is: a
// reader that met a kill reason it had never heard of could not say what the
// record means.
var (
	kindsV2       = []string{KindCommand, KindSnapshot, KindRestore, KindExport, KindStop, KindInterrupted}
	statusesV2    = []string{StatusExited, StatusSignalled, StatusKilled, StatusExecFailed, StatusSetupFailed}
	killReasonsV2 = []string{KillWallTimeout, KillOOM, KillCancelled, KillStopped, KillDiskFloor, KillSupervisorLost, KillInitLost}
	scopesV2      = []string{ScopeWorkload, ScopeInitAndWorkload, ScopeRuntimeAndWorkload}
	verdictsV2    = []string{VerdictAllowed, VerdictDenied}
	flowReasonsV2 = []string{FlowNotAllowed, FlowSpecialAddress, FlowSNIMismatch, FlowNotTLS, FlowBadRequest, FlowResolveFailed, FlowDialFailed, FlowLimit}
	opsV2         = []string{OpAdd, OpModify, OpDelete, OpOpaque}
	entryTypesV2  = []string{TypeFile, TypeDir, TypeSymlink, TypeOther}
	// A superseded entry can also be one of the two marks of the overlay.
	supersededTypesV2 = []string{TypeFile, TypeDir, TypeSymlink, TypeOther, TypeWhiteout, TypeOpaque}
	diffStatusesV2    = []string{DiffComplete, DiffTruncated, DiffError}
	// diffReasonsV2 is in the order of declaration, which is the order a
	// record lists them in.
	diffReasonsV2    = []string{DiffReasonEntries, DiffReasonBytes, DiffReasonDepth, DiffReasonPath, DiffReasonHashBudget, DiffReasonScan, DiffReasonCancelled}
	skipsV2          = []string{SkipUnreadable, SkipTooLarge, SkipHashBudget, SkipTooDeep, SkipPathTooLong}
	baseKindsV2      = []string{BaseImage, BaseSnapshot}
	exportStatusesV2 = []string{ExportComplete, ExportTruncated}
	stopReasonsV2    = []string{StopRequested, StopClientGone, StopShutdown, StopServiceLost, StopError}
)

var (
	timeType = reflect.TypeFor[time.Time]()
	// needsWalk remembers, per type, whether a value of it can hold a list
	// or a time at any depth: the two things normalize rewrites and
	// checkShape reads.
	needsWalk sync.Map // reflect.Type -> bool
)

// holdsListOrTime reports whether a value of type t can hold a list (other
// than raw bytes), a pointer or a time.
func holdsListOrTime(t reflect.Type) bool {
	if v, ok := needsWalk.Load(t); ok {
		return v.(bool)
	}
	var out bool
	switch t.Kind() {
	case reflect.Pointer:
		out = true
	case reflect.Slice:
		out = t.Elem().Kind() != reflect.Uint8
	case reflect.Struct:
		if t == timeType {
			out = true
			break
		}
		for i := range t.NumField() {
			if holdsListOrTime(t.Field(i).Type) {
				out = true
				break
			}
		}
	}
	needsWalk.Store(t, out)
	return out
}

// fieldError is an error about one member of a record. The path is built
// only when there is an error, on the way back up, so that walking a hundred
// thousand diff entries allocates nothing.
type fieldError struct {
	path []string
	msg  string
}

func (e *fieldError) Error() string {
	var b strings.Builder
	for i := len(e.path) - 1; i >= 0; i-- {
		p := e.path[i]
		if b.Len() > 0 && !strings.HasPrefix(p, "[") {
			b.WriteByte('.')
		}
		b.WriteString(p)
	}
	if b.Len() == 0 {
		return e.msg
	}
	return b.String() + ": " + e.msg
}

// at returns err with one more path element in front. err is nil or a
// *fieldError.
func at(err error, elem string) error {
	if err == nil {
		return nil
	}
	var fe *fieldError
	if !errors.As(err, &fe) {
		fe = &fieldError{msg: err.Error()}
	}
	fe.path = append(fe.path, elem)
	return fe
}

func atIndex(err error, name string, i int) error {
	return at(at(err, "["+strconv.Itoa(i)+"]"), name)
}

func bad(format string, args ...any) error {
	return &fieldError{msg: fmt.Sprintf(format, args...)}
}

// jsonName returns the key a struct field is encoded under.
func jsonName(f reflect.StructField) string {
	name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
	return name
}

// normalize puts a record in the one form that is signed, in place: times in
// UTC and no nil list. It refuses a string that is not valid UTF-8. rec is
// the caller's copy of the record struct; what it points to and the lists
// that must be written to are copied before they are, so nothing the caller
// still holds is modified.
func normalize(rec *RecordV2) error {
	return fix(reflect.ValueOf(rec).Elem())
}

func fix(v reflect.Value) error {
	switch v.Kind() {
	case reflect.String:
		if !utf8.ValidString(v.String()) {
			return bad("the text is not valid UTF-8 and would be signed with its bad bytes replaced: escape it first (EscapeName, EscapeXattr), or refuse it")
		}
	case reflect.Pointer:
		if v.IsNil() {
			return nil
		}
		c := reflect.New(v.Type().Elem())
		c.Elem().Set(v.Elem())
		v.Set(c)
		return fix(c.Elem())
	case reflect.Struct:
		if v.Type() == timeType {
			v.Set(reflect.ValueOf(v.Interface().(time.Time).UTC()))
			return nil
		}
		for i := range v.NumField() {
			if err := fix(v.Field(i)); err != nil {
				return at(err, jsonName(v.Type().Field(i)))
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			// Raw JSON: the policy. The encoder copies its bytes.
			if !utf8.Valid(v.Bytes()) {
				return bad("the raw JSON is not valid UTF-8")
			}
			return nil
		}
		if v.IsNil() {
			v.Set(reflect.MakeSlice(v.Type(), 0, 0))
			return nil
		}
		if holdsListOrTime(v.Type().Elem()) {
			c := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
			reflect.Copy(c, v)
			v.Set(c)
		}
		for i := range v.Len() {
			if err := fix(v.Index(i)); err != nil {
				return at(err, "["+strconv.Itoa(i)+"]")
			}
		}
	}
	return nil
}

// checkShape refuses what the encoding alone lets through and the schema
// does not have: a list that is null, a time that is not in UTC.
func checkShape(v reflect.Value) error {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return nil
		}
		return checkShape(v.Elem())
	case reflect.Struct:
		if v.Type() == timeType {
			if _, offset := v.Interface().(time.Time).Zone(); offset != 0 {
				return bad("the time is not in UTC")
			}
			return nil
		}
		for i := range v.NumField() {
			if !holdsListOrTime(v.Type().Field(i).Type) {
				continue
			}
			if err := checkShape(v.Field(i)); err != nil {
				return at(err, jsonName(v.Type().Field(i)))
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return nil
		}
		if v.IsNil() {
			return bad("the list is null: a list is empty, never null")
		}
		if !holdsListOrTime(v.Type().Elem()) {
			return nil
		}
		for i := range v.Len() {
			if err := checkShape(v.Index(i)); err != nil {
				return at(err, "["+strconv.Itoa(i)+"]")
			}
		}
	}
	return nil
}

// checkRecord applies the rules of schema v2 to a decoded record.
func checkRecord(r *RecordV2) error {
	if !slices.Contains(kindsV2, r.Kind) {
		return at(bad("%q is not a record kind of %s", clip(r.Kind), SchemaV2), "kind")
	}
	if !isID(r.ID) {
		return at(bad("want 32 lower-case hexadecimal digits"), "id")
	}
	if err := checkChain(r.Chain); err != nil {
		return at(err, "chain")
	}
	// Exactly one block, the one the kind names.
	blocks := map[string]bool{
		KindCommand:     r.Command != nil,
		KindSnapshot:    r.Snapshot != nil,
		KindRestore:     r.Restore != nil,
		KindExport:      r.Export != nil,
		KindStop:        r.Stop != nil,
		KindInterrupted: r.Interrupted != nil,
	}
	for _, kind := range kindsV2 {
		switch {
		case kind == r.Kind && !blocks[kind]:
			return at(bad("the block of a %q record is missing", kind), kind)
		case kind != r.Kind && blocks[kind]:
			return at(bad("a %q record holds the block of another kind", r.Kind), kind)
		}
	}
	if err := checkShape(reflect.ValueOf(r).Elem()); err != nil {
		return err
	}
	switch r.Kind {
	case KindCommand:
		return at(checkCommand(r.Command), KindCommand)
	case KindSnapshot:
		if r.Snapshot.Snapshot == "" {
			return at(at(bad("the identifier of the snapshot is empty"), "snapshot"), KindSnapshot)
		}
		return at(at(checkBase(r.Snapshot.Parent), "parent"), KindSnapshot)
	case KindRestore:
		return at(at(checkBase(r.Restore.To), "to"), KindRestore)
	case KindExport:
		return at(checkExport(r.Export), KindExport)
	case KindStop:
		if !slices.Contains(stopReasonsV2, r.Stop.Reason) {
			return at(at(bad("%q is not a stop reason", clip(r.Stop.Reason)), "reason"), KindStop)
		}
	case KindInterrupted:
		return at(at(checkDigest(r.Interrupted.PolicySHA256, true), "policy_sha256"), KindInterrupted)
	}
	return nil
}

// checkChain checks the place of a record in its session as far as one
// record can show it. VerifyChain checks the links.
func checkChain(c ChainV2) error {
	if !isID(c.Session) {
		return at(bad("want 32 lower-case hexadecimal digits"), "session")
	}
	switch {
	case c.Seq == 0:
		return at(bad("sequence numbers start at 1"), "seq")
	case c.Seq == 1 && c.PrevSHA256 != "":
		return at(bad("the first record of a session has no previous record"), "prev_sha256")
	case c.Seq > 1:
		return at(checkDigest(c.PrevSHA256, false), "prev_sha256")
	}
	return nil
}

// checkPolicyEncoding checks that a policy is in the encoding of a record. It
// is embedded as raw bytes, which decoding and encoding again leaves nearly as
// they are: a key given twice, or a letter written as an escape, would pass
// the comparison in decodeV2, and two verifiers could read two policies in one
// signed record. The names of the keys, their order and the spelling of the
// numbers belong to the policy format and are left alone.
func checkPolicyEncoding(policy []byte) error {
	form := jsontext.Value(bytes.Clone(policy))
	if err := form.Format(jsontext.EscapeForHTML(true), jsontext.EscapeForJS(true)); err != nil {
		return bad("the policy is not in the encoding of a record: %s", clip(err.Error()))
	}
	if !bytes.Equal(form, policy) {
		return bad("the policy is not in the encoding of a record: it differs from that encoding at its byte %d", firstDifference(form, policy))
	}
	return nil
}

func checkCommand(c *CommandV2) error {
	// Invariant: the hash is taken on the policy bytes exactly as they
	// stand in the signed payload. Nothing here decodes the policy into a Go
	// type: its keys belong to the policy format, which changes on its own
	// schedule, and a receipt must keep verifying after it has.
	policy := bytes.TrimSpace(c.Policy)
	if len(policy) == 0 || policy[0] != '{' {
		return at(bad("a command record embeds its policy as a JSON object"), "policy")
	}
	if err := checkPolicyEncoding(c.Policy); err != nil {
		return at(err, "policy")
	}
	sum := sha256.Sum256(c.Policy)
	if got := hex.EncodeToString(sum[:]); got != c.PolicySHA256 {
		return at(bad("the policy in the record hashes to %s and the record says %q", got, clip(c.PolicySHA256)), "policy_sha256")
	}
	if err := checkDigest(c.CeilingSHA256, true); err != nil {
		return at(err, "ceiling_sha256")
	}
	if err := checkOutcome(c.Outcome); err != nil {
		return at(err, "outcome")
	}
	if c.WallLimitMS != nil && *c.WallLimitMS <= 0 {
		return at(bad("a time limit that was in force is a positive number of milliseconds; none is null"), "wall_limit_ms")
	}
	for _, s := range []struct {
		name   string
		stream StreamV2
	}{{"stdout", c.Stdout}, {"stderr", c.Stderr}} {
		if err := checkDigest(s.stream.SHA256, true); err != nil {
			return at(at(err, "sha256"), s.name)
		}
		if s.stream.Bytes < 0 || s.stream.Delivered < 0 || s.stream.Delivered > s.stream.Bytes {
			return at(bad("%d bytes delivered of %d written", s.stream.Delivered, s.stream.Bytes), s.name)
		}
	}
	if !slices.Contains(scopesV2, c.Counters.Scope) {
		return at(at(bad("%q is not a counter scope", clip(c.Counters.Scope)), "scope"), "counters")
	}
	if err := checkNetwork(c.Network); err != nil {
		return at(err, "network")
	}
	if err := checkDigest(c.Enforcement.SeccompSHA256, true); err != nil {
		return at(at(err, "seccomp_sha256"), "enforcement")
	}
	if c.Workspace != nil {
		if err := checkWorkspace(c.Workspace); err != nil {
			return at(err, "workspace")
		}
	}
	return at(checkDiff(c.Diff), "diff")
}

// checkOutcome holds the rule that makes an outcome readable without
// guessing: the status decides which of the other members hold a value.
func checkOutcome(o OutcomeV2) error {
	var wantExit, wantSignal, mayExit, maySignal, wantKill, wantError bool
	switch o.Status {
	case StatusExited:
		wantExit, mayExit = true, true
	case StatusSignalled:
		wantSignal, maySignal = true, true
	case StatusKilled:
		wantKill, maySignal = true, true
	case StatusExecFailed:
		wantExit, mayExit, wantError = true, true, true
	case StatusSetupFailed:
		wantError = true
	default:
		return at(bad("%q is not an outcome status", clip(o.Status)), "status")
	}
	switch {
	case wantExit && o.ExitCode == nil:
		return at(bad("status %q has an exit code", o.Status), "exit_code")
	case !mayExit && o.ExitCode != nil:
		return at(bad("status %q has no exit code: it is null", o.Status), "exit_code")
	case wantSignal && o.Signal == nil:
		return at(bad("status %q has a signal number", o.Status), "signal")
	case !maySignal && o.Signal != nil:
		return at(bad("status %q has no signal: it is null", o.Status), "signal")
	case wantKill && !slices.Contains(killReasonsV2, o.KillReason):
		return at(bad("%q is not a kill reason", clip(o.KillReason)), "kill_reason")
	case !wantKill && o.KillReason != "":
		return at(bad("status %q has no kill reason: it is empty", o.Status), "kill_reason")
	case wantError && o.Error == "":
		return at(bad("status %q says why in this member", o.Status), "error")
	case !wantError && o.Error != "":
		return at(bad("status %q has no error: it is empty", o.Status), "error")
	}
	if o.Status == StatusExecFailed && *o.ExitCode != 126 && *o.ExitCode != 127 {
		return at(bad("a command that could not be started has exit code 126 or 127, not %d", *o.ExitCode), "exit_code")
	}
	return nil
}

func checkNetwork(n NetworkV2) error {
	if !n.Recorded && len(n.Flows) > 0 {
		return at(bad("flows are listed although nothing recorded them"), "flows")
	}
	if n.Complete && n.Incomplete != "" {
		return at(bad("the list is said to be complete and a reason says why it is not"), "incomplete")
	}
	for i, f := range n.Flows {
		if !slices.Contains(verdictsV2, f.Verdict) {
			return atIndex(at(bad("%q is not a verdict", clip(f.Verdict)), "verdict"), "flows", i)
		}
		if f.Reason != "" && !slices.Contains(flowReasonsV2, f.Reason) {
			return atIndex(at(bad("%q is not a flow reason", clip(f.Reason)), "reason"), "flows", i)
		}
		if err := checkDigest(f.InvalidSHA256, true); err != nil {
			return atIndex(at(err, "invalid_sha256"), "flows", i)
		}
	}
	return nil
}

func checkWorkspace(w *WorkspaceV2) error {
	if err := checkDigest(w.ManifestSHA256, false); err != nil {
		return at(err, "manifest_sha256")
	}
	if len(w.Superseded) > MaxSupersededEntries {
		return at(bad("%d entries, more than the %d a record lists", len(w.Superseded), MaxSupersededEntries), "superseded")
	}
	// Invariant: the list is no larger than MaxSupersededBytes once encoded,
	// as the constant says. The count alone leaves room for ten thousand
	// paths of any length. The list is measured in the form the record
	// carries it in: the bytes from the opening to the closing bracket.
	if encoded, err := json.Marshal(w.Superseded); err != nil {
		return at(bad("the list cannot be encoded: %v", err), "superseded")
	} else if len(encoded) > MaxSupersededBytes {
		return at(bad("the list is %d bytes encoded, more than the %d a record lists", len(encoded), MaxSupersededBytes), "superseded")
	}
	// Invariant: a list that was cut says so. The total is exact, so a list
	// shorter than it is a truncated list and nothing else.
	if w.SupersededTotal < int64(len(w.Superseded)) {
		return at(bad("the total is %d and the list holds %d entries", w.SupersededTotal, len(w.Superseded)), "superseded_total")
	}
	if w.SupersededTruncated != (w.SupersededTotal > int64(len(w.Superseded))) {
		return at(bad("the list holds %d of %d entries and the flag is %v", len(w.Superseded), w.SupersededTotal, w.SupersededTruncated), "superseded_truncated")
	}
	for i, s := range w.Superseded {
		if err := checkName(s.Path, s.PathEscaped); err != nil {
			return atIndex(at(err, "path"), "superseded", i)
		}
		if !slices.Contains(supersededTypesV2, s.Type) {
			return atIndex(at(bad("%q is not an entry type", clip(s.Type)), "type"), "superseded", i)
		}
		if err := checkDigest(s.SHA256, true); err != nil {
			return atIndex(at(err, "sha256"), "superseded", i)
		}
		// Invariant: one valid order, so one valid byte sequence for the
		// same content: ascending by name, then by layer, and no pair
		// (name, layer) twice.
		if i > 0 && !SupersededLess(w.Superseded[i-1], s) {
			return atIndex(bad("the list is not sorted by path and then layer, or holds the same path of the same layer twice: this entry does not come after the previous one"), "superseded", i)
		}
	}
	return nil
}

// SupersededLess reports whether a is listed before b in
// WorkspaceV2.Superseded: by name as NameLess orders names, and, for the same
// name, by Layer compared as bytes. The layer is part of the order because
// the same path can be listed once for the writable layer and once for each
// snapshot, and two writers must then produce the same bytes. A list is
// strictly ascending under this order: a path appears at most once for a
// layer.
func SupersededLess(a, b SupersededV2) bool {
	if NameLess(a.Path, a.PathEscaped, b.Path, b.PathEscaped) {
		return true
	}
	if NameLess(b.Path, b.PathEscaped, a.Path, a.PathEscaped) {
		return false
	}
	return a.Layer < b.Layer
}

func checkBase(b DiffBaseV2) error {
	switch b.Kind {
	case BaseImage:
		if b.Snapshot != "" {
			return at(bad("a base of kind %q names no snapshot", BaseImage), "snapshot")
		}
	case BaseSnapshot:
		if b.Snapshot == "" {
			return at(bad("a base of kind %q names its snapshot", BaseSnapshot), "snapshot")
		}
	default:
		return at(bad("%q is not a base kind", clip(b.Kind)), "kind")
	}
	return nil
}

// checkReasons checks a list of budgets against the declared ones: each at
// most once, in the order of declaration, and present exactly when the
// status says something was cut.
func checkReasons(reasons []string, truncated bool) error {
	next := 0
	for i, r := range reasons {
		j := slices.Index(diffReasonsV2[next:], r)
		if j < 0 {
			if slices.Contains(diffReasonsV2, r) {
				return at(bad("%q is listed twice or out of the order of declaration", r), "["+strconv.Itoa(i)+"]")
			}
			return at(bad("%q is not a budget", clip(r)), "["+strconv.Itoa(i)+"]")
		}
		next += j + 1
	}
	if truncated && len(reasons) == 0 {
		return bad("a truncated list names the budgets that cut it")
	}
	if !truncated && len(reasons) > 0 {
		return bad("budgets are named although nothing is said to be truncated")
	}
	return nil
}

func checkDiff(d DiffV2) error {
	if err := checkBase(d.Base); err != nil {
		return at(err, "base")
	}
	if !slices.Contains(diffStatusesV2, d.Status) {
		return at(bad("%q is not a diff status", clip(d.Status)), "status")
	}
	if err := checkReasons(d.Reasons, d.Status == DiffTruncated); err != nil {
		return at(err, "reasons")
	}
	if (d.Status == DiffError) != (d.Error != "") {
		return at(bad("an error is given exactly when the status is %q", DiffError), "error")
	}
	// Invariant: counts are called exact only when the whole layer was
	// walked. A reader that sees "exact" may take the numbers as the truth
	// whatever the list holds.
	stoppedEarly := d.Status == DiffError || slices.Contains(d.Reasons, DiffReasonScan) || slices.Contains(d.Reasons, DiffReasonCancelled)
	if stoppedEarly && d.Counts.Exact {
		return at(at(bad("the walk stopped early, so the counts are lower bounds"), "exact"), "counts")
	}
	// The budget of depth is only ever met at a directory, which is then not
	// entered. The budget of path length says less: a file, or the deletion of
	// a directory, with too long a path is counted like any other. What tells
	// is the entry, below.
	if d.Counts.Exact && slices.Contains(d.Reasons, DiffReasonDepth) {
		return at(at(bad("a directory was not entered, so the counts are lower bounds"), "exact"), "counts")
	}
	for i := range d.Entries {
		e := &d.Entries[i]
		if err := checkEntry(e); err != nil {
			return atIndex(err, "entries", i)
		}
		if d.Counts.Exact && e.Type == TypeDir && e.Op != OpDelete && e.Skipped != "" {
			return at(at(bad("entry %d is a directory that was not entered, so the counts are lower bounds", i), "exact"), "counts")
		}
		// Invariant: each name is listed once. Strictly ascending order is
		// what shows it, and what lets a reader look a path up.
		if i > 0 && !NameLess(d.Entries[i-1].Path, d.Entries[i-1].PathEscaped, e.Path, e.PathEscaped) {
			return atIndex(bad("the list is not sorted, or holds a name twice: this entry does not come after the previous one"), "entries", i)
		}
	}
	return nil
}

func checkEntry(e *DiffEntryV2) error {
	if err := checkName(e.Path, e.PathEscaped); err != nil {
		return at(err, "path")
	}
	if err := checkName(e.Target, e.TargetEscaped); err != nil {
		return at(err, "target")
	}
	if !slices.Contains(opsV2, e.Op) {
		return at(bad("%q is not an operation", clip(e.Op)), "op")
	}
	if !slices.Contains(entryTypesV2, e.Type) {
		return at(bad("%q is not an entry type", clip(e.Type)), "type")
	}
	if e.Skipped != "" && !slices.Contains(skipsV2, e.Skipped) {
		return at(bad("%q is not a reason to skip an entry", clip(e.Skipped)), "skipped")
	}
	if err := checkDigest(e.SHA256, true); err != nil {
		return at(err, "sha256")
	}
	if len(e.Xattrs) > MaxXattrNames {
		return at(bad("%d names, more than the %d an entry lists", len(e.Xattrs), MaxXattrNames), "xattrs")
	}
	quoted := false
	for i, x := range e.Xattrs {
		if strings.HasPrefix(x, `"`) {
			quoted = true
			raw, err := strconv.Unquote(x)
			if err != nil {
				return atIndex(bad("the name begins with a double quote and is not a quoted string"), "xattrs", i)
			}
			if again, _ := EscapeXattr(raw); again != x {
				return atIndex(bad("the name is not written in its one form"), "xattrs", i)
			}
		}
		if i > 0 && e.Xattrs[i-1] >= x {
			return atIndex(bad("the list is not sorted, or holds a name twice"), "xattrs", i)
		}
	}
	if quoted != e.XattrsEscaped {
		holds := "holds no quoted name"
		if quoted {
			holds = "holds a quoted name"
		}
		return at(bad("the flag is %v and the list %s", e.XattrsEscaped, holds), "xattrs_escaped")
	}
	return nil
}

// checkName holds the rule that gives every name one recorded form: a name
// that is valid UTF-8 is recorded as itself, and only a name that is not is
// recorded quoted, in the form EscapeName writes.
func checkName(text string, escaped bool) error {
	if !escaped {
		return nil
	}
	raw, err := strconv.Unquote(text)
	if err != nil {
		return bad("the name is marked as escaped and is not a quoted string")
	}
	if again, isEscaped := EscapeName(raw); !isEscaped || again != text {
		return bad("the name is marked as escaped and is not written in its one form")
	}
	return nil
}

func checkExport(e *ExportV2) error {
	if err := checkDigest(e.ManifestSHA256, false); err != nil {
		return at(err, "manifest_sha256")
	}
	if err := checkDigest(e.WorkspaceManifestSHA256, false); err != nil {
		return at(err, "workspace_manifest_sha256")
	}
	if !slices.Contains(exportStatusesV2, e.Status) {
		return at(bad("%q is not an export status", clip(e.Status)), "status")
	}
	if err := checkReasons(e.Reasons, e.Status == ExportTruncated); err != nil {
		return at(err, "reasons")
	}
	if e.Status == ExportComplete && e.Omitted != 0 {
		return at(bad("a complete change set omits nothing"), "omitted")
	}
	return nil
}

// isID reports whether s is 32 lower-case hexadecimal digits.
func isID(s string) bool { return isLowerHex(s, 32) }

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// checkDigest checks a member that holds a SHA-256: 64 lower-case
// hexadecimal digits, or nothing where the schema allows the hash to be
// absent.
func checkDigest(s string, mayBeEmpty bool) error {
	if s == "" && mayBeEmpty {
		return nil
	}
	if !isLowerHex(s, sha256.Size*2) {
		return bad("want 64 lower-case hexadecimal digits")
	}
	return nil
}
