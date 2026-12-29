package receipt

import (
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// normalized returns the record as a verifier decodes it: lists empty
// instead of nil, times in UTC.
func normalized(t *testing.T, rec RecordV2) RecordV2 {
	t.Helper()
	payload, err := EncodeV2(rec)
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecodeV2(payload)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestV2Rules changes one thing in a valid record and checks that the writer
// refuses to sign the result and that the reader refuses it when someone
// signed it all the same, both with the member and the reason.
func TestV2Rules(t *testing.T) {
	recs := vectorRecords(t)
	byKind := map[string]RecordV2{}
	for _, r := range recs {
		byKind[r.Kind] = r
	}
	short := chainRecords(t)
	truncated, cutExport := short[0], short[1]

	type change func(r *RecordV2)
	cmd := func(f func(c *CommandV2)) change { return func(r *RecordV2) { f(r.Command) } }
	diff := func(f func(d *DiffV2)) change { return func(r *RecordV2) { f(&r.Command.Diff) } }
	entryAt := func(i int, f func(e *DiffEntryV2)) change {
		return func(r *RecordV2) { f(&r.Command.Diff.Entries[i]) }
	}
	outcome := func(o OutcomeV2) change { return func(r *RecordV2) { r.Command.Outcome = o } }
	xattrs := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = "user.a" + strconv.Itoa(1000+i)
		}
		return out
	}
	many := make([]SupersededV2, MaxSupersededEntries+1)
	for i := range many {
		many[i] = SupersededV2{Path: "f" + strconv.Itoa(100000+i), Type: TypeFile, Layer: "upper"}
	}

	for name, c := range map[string]struct {
		base   RecordV2
		change change
		want   string
	}{
		"kind":                      {byKind[KindStop], func(r *RecordV2) { r.Kind = "session.end" }, `kind: "session.end" is not a record kind`},
		"id":                        {byKind[KindStop], func(r *RecordV2) { r.ID = strings.ToUpper(strings.Repeat("ab", 16)) }, "id: want 32 lower-case hexadecimal digits"},
		"session":                   {byKind[KindStop], func(r *RecordV2) { r.Chain.Session = "../../etc" }, "chain.session: want 32"},
		"sequence 0":                {byKind[KindStop], func(r *RecordV2) { r.Chain.Seq = 0 }, "chain.seq: sequence numbers start at 1"},
		"first record with a link":  {byKind[KindCommand], func(r *RecordV2) { r.Chain.PrevSHA256 = strings.Repeat("0", 64) }, "chain.prev_sha256: the first record"},
		"later record, no link":     {byKind[KindStop], func(r *RecordV2) { r.Chain.PrevSHA256 = "" }, "chain.prev_sha256: want 64"},
		"link in upper case":        {byKind[KindStop], func(r *RecordV2) { r.Chain.PrevSHA256 = strings.Repeat("AB", 32) }, "chain.prev_sha256: want 64"},
		"no block":                  {byKind[KindStop], func(r *RecordV2) { r.Stop = nil }, `stop: the block of a "stop" record is missing`},
		"two blocks":                {byKind[KindStop], func(r *RecordV2) { r.Snapshot = byKind[KindSnapshot].Snapshot }, `snapshot: a "stop" record holds the block of another kind`},
		"stop reason":               {byKind[KindStop], func(r *RecordV2) { r.Stop.Reason = "idle-timeout" }, `stop.reason: "idle-timeout" is not a stop reason`},
		"snapshot without id":       {byKind[KindSnapshot], func(r *RecordV2) { r.Snapshot.Snapshot = "" }, "snapshot.snapshot: the identifier"},
		"snapshot parent kind":      {byKind[KindSnapshot], func(r *RecordV2) { r.Snapshot.Parent.Kind = "layer" }, `snapshot.parent.kind: "layer" is not a base kind`},
		"restore to nothing":        {byKind[KindRestore], func(r *RecordV2) { r.Restore.To.Snapshot = "" }, "restore.to.snapshot: a base of kind"},
		"restore to image and id":   {byKind[KindRestore], func(r *RecordV2) { r.Restore.To.Kind = BaseImage }, "restore.to.snapshot: a base of kind"},
		"interrupted policy hash":   {byKind[KindInterrupted], func(r *RecordV2) { r.Interrupted.PolicySHA256 = "abc" }, "interrupted.policy_sha256: want 64"},
		"export status":             {byKind[KindExport], func(r *RecordV2) { r.Export.Status = "partial" }, `export.status: "partial" is not an export status`},
		"export complete, omitted":  {byKind[KindExport], func(r *RecordV2) { r.Export.Omitted = 3 }, "export.omitted: a complete change set omits nothing"},
		"export complete, reasons":  {byKind[KindExport], func(r *RecordV2) { r.Export.Reasons = []string{DiffReasonEntries} }, "export.reasons: budgets are named"},
		"export truncated, silent":  {cutExport, func(r *RecordV2) { r.Export.Reasons = []string{} }, "export.reasons: a truncated list names the budgets"},
		"export manifest hash":      {byKind[KindExport], func(r *RecordV2) { r.Export.ManifestSHA256 = "sha256:" + strings.Repeat("a", 64) }, "export.manifest_sha256: want 64"},
		"export without a manifest": {byKind[KindExport], func(r *RecordV2) { r.Export.ManifestSHA256 = "" }, "export.manifest_sha256: want 64"},
		"export without an import":  {byKind[KindExport], func(r *RecordV2) { r.Export.WorkspaceManifestSHA256 = "" }, "export.workspace_manifest_sha256: want 64"},
		"workspace, no manifest":    {byKind[KindCommand], cmd(func(c *CommandV2) { c.Workspace.ManifestSHA256 = "" }), "command.workspace.manifest_sha256: want 64"},
		"policy hash":               {byKind[KindCommand], cmd(func(c *CommandV2) { c.PolicySHA256 = strings.Repeat("0", 64) }), "command.policy_sha256: the policy in the record hashes to"},
		"policy not an object":      {byKind[KindCommand], cmd(func(c *CommandV2) { c.Policy = json.RawMessage(`"x"`); c.PolicySHA256 = hexSHA256(c.Policy) }), "command.policy: a command record embeds its policy"},
		"ceiling hash":              {byKind[KindCommand], cmd(func(c *CommandV2) { c.CeilingSHA256 = "none" }), "command.ceiling_sha256: want 64"},
		"outcome status":            {byKind[KindCommand], outcome(OutcomeV2{Status: "ok", ExitCode: intp(0)}), `command.outcome.status: "ok" is not an outcome status`},
		"exited without a code":     {byKind[KindCommand], outcome(OutcomeV2{Status: StatusExited}), `command.outcome.exit_code: status "exited" has an exit code`},
		"exited with a signal":      {byKind[KindCommand], outcome(OutcomeV2{Status: StatusExited, ExitCode: intp(0), Signal: intp(9)}), "command.outcome.signal: status \"exited\" has no signal"},
		"exited with a kill reason": {byKind[KindCommand], outcome(OutcomeV2{Status: StatusExited, ExitCode: intp(1), KillReason: KillOOM}), "command.outcome.kill_reason: status \"exited\" has no kill reason"},
		"exited with an error":      {byKind[KindCommand], outcome(OutcomeV2{Status: StatusExited, ExitCode: intp(1), Error: "x"}), "command.outcome.error: status \"exited\" has no error"},
		"signalled without signal":  {byKind[KindCommand], outcome(OutcomeV2{Status: StatusSignalled}), "command.outcome.signal: status \"signalled\" has a signal number"},
		"signalled with a code":     {byKind[KindCommand], outcome(OutcomeV2{Status: StatusSignalled, Signal: intp(11), ExitCode: intp(139)}), "command.outcome.exit_code: status \"signalled\" has no exit code"},
		"killed with a code":        {byKind[KindCommand], outcome(OutcomeV2{Status: StatusKilled, ExitCode: intp(137), KillReason: KillOOM}), "command.outcome.exit_code: status \"killed\" has no exit code"},
		"killed, no reason":         {byKind[KindCommand], outcome(OutcomeV2{Status: StatusKilled, Signal: intp(9)}), `command.outcome.kill_reason: "" is not a kill reason`},
		"killed, unknown reason":    {byKind[KindCommand], outcome(OutcomeV2{Status: StatusKilled, KillReason: "enforcement-mismatch"}), `is not a kill reason`},
		"exec failed, code 1":       {byKind[KindCommand], outcome(OutcomeV2{Status: StatusExecFailed, ExitCode: intp(1), Error: "x"}), "command.outcome.exit_code: a command that could not be started has exit code 126 or 127"},
		"exec failed, no error":     {byKind[KindCommand], outcome(OutcomeV2{Status: StatusExecFailed, ExitCode: intp(127)}), "command.outcome.error: status \"exec-failed\" says why"},
		"setup failed with a code":  {byKind[KindCommand], outcome(OutcomeV2{Status: StatusSetupFailed, ExitCode: intp(1), Error: "x"}), "command.outcome.exit_code: status \"setup-failed\" has no exit code"},
		"a time limit of zero":      {byKind[KindCommand], cmd(func(c *CommandV2) { c.WallLimitMS = int64p(0) }), "command.wall_limit_ms: a time limit"},
		"more delivered than made":  {byKind[KindCommand], cmd(func(c *CommandV2) { c.Stdout.Delivered = 10 }), "command.stdout: 10 bytes delivered of 9 written"},
		"stream hash":               {byKind[KindCommand], cmd(func(c *CommandV2) { c.Stderr.SHA256 = "e3b0" }), "command.stderr.sha256: want 64"},
		"counter scope":             {byKind[KindCommand], cmd(func(c *CommandV2) { c.Counters.Scope = "host" }), `command.counters.scope: "host" is not a counter scope`},
		"flows nobody recorded":     {byKind[KindCommand], cmd(func(c *CommandV2) { c.Network.Recorded = false }), "command.network.flows: flows are listed although nothing recorded them"},
		"complete and incomplete":   {byKind[KindCommand], cmd(func(c *CommandV2) { c.Network.Incomplete = "the proxy died" }), "command.network.incomplete: the list is said to be complete"},
		"verdict":                   {byKind[KindCommand], cmd(func(c *CommandV2) { c.Network.Flows[0].Verdict = "ok" }), `command.network.flows[0].verdict: "ok" is not a verdict`},
		"flow reason":               {byKind[KindCommand], cmd(func(c *CommandV2) { c.Network.Flows[1].Reason = "blocked" }), `command.network.flows[1].reason: "blocked" is not a flow reason`},
		"seccomp hash":              {byKind[KindCommand], cmd(func(c *CommandV2) { c.Enforcement.SeccompSHA256 = "off" }), "command.enforcement.seccomp_sha256: want 64"},
		"superseded total":          {byKind[KindCommand], cmd(func(c *CommandV2) { c.Workspace.SupersededTotal = 0 }), "command.workspace.superseded_total: the total is 0 and the list holds 1"},
		"superseded cut, silent":    {byKind[KindCommand], cmd(func(c *CommandV2) { c.Workspace.SupersededTotal = 5 }), "command.workspace.superseded_truncated: the list holds 1 of 5 entries and the flag is false"},
		"superseded whole, flagged": {byKind[KindCommand], cmd(func(c *CommandV2) { c.Workspace.SupersededTruncated = true }), "command.workspace.superseded_truncated: the list holds 1 of 1 entries and the flag is true"},
		"superseded over the bound": {byKind[KindCommand], cmd(func(c *CommandV2) { c.Workspace.Superseded, c.Workspace.SupersededTotal = many, int64(len(many)) }), "command.workspace.superseded: 10001 entries, more than the 10000"},
		"superseded type":           {byKind[KindCommand], cmd(func(c *CommandV2) { c.Workspace.Superseded[0].Type = "socket" }), `command.workspace.superseded[0].type: "socket" is not an entry type`},
		"superseded out of order": {byKind[KindCommand], cmd(func(c *CommandV2) {
			c.Workspace.Superseded = []SupersededV2{{Path: "b", Type: TypeFile, Layer: "upper"}, {Path: "a", Type: TypeFile, Layer: "upper"}}
			c.Workspace.SupersededTotal = 2
		}), "command.workspace.superseded[1]: the list is not sorted"},
		"superseded layers swapped": {byKind[KindCommand], cmd(func(c *CommandV2) {
			c.Workspace.Superseded = []SupersededV2{{Path: "a", Type: TypeFile, Layer: "upper"}, {Path: "a", Type: TypeFile, Layer: strings.Repeat("5a", 16)}}
			c.Workspace.SupersededTotal = 2
		}), "command.workspace.superseded[1]: the list is not sorted by path and then layer"},
		"superseded the same twice": {byKind[KindCommand], cmd(func(c *CommandV2) {
			c.Workspace.Superseded = []SupersededV2{{Path: "a", Type: TypeFile, Layer: "upper"}, {Path: "a", Type: TypeDir, Layer: "upper"}}
			c.Workspace.SupersededTotal = 2
		}), "command.workspace.superseded[1]: the list is not sorted by path and then layer, or holds the same path of the same layer twice"},
		"superseded over the bytes": {byKind[KindCommand], cmd(func(c *CommandV2) {
			// 5,000 entries, under the bound on their number, and each with
			// a path of a kilobyte: about 5 MiB encoded.
			long := make([]SupersededV2, 5000)
			for i := range long {
				long[i] = SupersededV2{Path: strconv.Itoa(100000+i) + strings.Repeat("x", 1024), Type: TypeFile, Layer: "upper"}
			}
			c.Workspace.Superseded, c.Workspace.SupersededTotal = long, int64(len(long))
		}), "command.workspace.superseded: the list is "},
		"diff base":                {byKind[KindCommand], diff(func(d *DiffV2) { d.Base = DiffBaseV2{Kind: BaseSnapshot} }), "command.diff.base.snapshot: a base of kind"},
		"diff status":              {byKind[KindCommand], diff(func(d *DiffV2) { d.Status = "partial" }), `command.diff.status: "partial" is not a diff status`},
		"complete with a budget":   {byKind[KindCommand], diff(func(d *DiffV2) { d.Reasons = []string{DiffReasonEntries} }), "command.diff.reasons: budgets are named although nothing is said to be truncated"},
		"truncated, no budget":     {truncated, diff(func(d *DiffV2) { d.Reasons = []string{} }), "command.diff.reasons: a truncated list names the budgets"},
		"budgets out of order":     {truncated, diff(func(d *DiffV2) { d.Reasons = []string{DiffReasonHashBudget, DiffReasonEntries} }), `command.diff.reasons[1]: "entries" is listed twice or out of the order`},
		"a budget twice":           {truncated, diff(func(d *DiffV2) { d.Reasons = []string{DiffReasonBytes, DiffReasonBytes} }), `command.diff.reasons[1]: "bytes" is listed twice`},
		"an unknown budget":        {truncated, diff(func(d *DiffV2) { d.Reasons = []string{"inodes"} }), `command.diff.reasons[0]: "inodes" is not a budget`},
		"error without the status": {byKind[KindCommand], diff(func(d *DiffV2) { d.Error = "walk failed" }), "command.diff.error: an error is given exactly when"},
		"status error, no error":   {byKind[KindCommand], diff(func(d *DiffV2) { d.Status = DiffError; d.Counts.Exact = false }), "command.diff.error: an error is given exactly when"},
		"exact after an error":     {byKind[KindCommand], diff(func(d *DiffV2) { d.Status = DiffError; d.Error = "walk failed" }), "command.diff.counts.exact: the walk stopped early"},
		"exact after a cut walk":   {truncated, diff(func(d *DiffV2) { d.Reasons = []string{DiffReasonScan} }), "command.diff.counts.exact: the walk stopped early"},
		"exact, too deep a layer":  {truncated, diff(func(d *DiffV2) { d.Reasons = []string{DiffReasonDepth} }), "command.diff.counts.exact: a directory was not entered"},
		"exact, a dir not entered": {byKind[KindCommand], entryAt(1, func(e *DiffEntryV2) { e.Skipped = SkipTooDeep }), "command.diff.counts.exact: entry 1 is a directory that was not entered"},
		"exact, too long a path": {truncated, diff(func(d *DiffV2) {
			d.Reasons = []string{DiffReasonPath}
			d.Entries = []DiffEntryV2{{Path: "a", Op: OpModify, Type: TypeDir, SinceSeq: 1, Skipped: SkipPathTooLong, Xattrs: []string{}}}
		}), "command.diff.counts.exact: entry 0 is a directory that was not entered"},
		"entries out of order":     {byKind[KindCommand], diff(func(d *DiffV2) { d.Entries[0], d.Entries[1] = d.Entries[1], d.Entries[0] }), "command.diff.entries[1]: the list is not sorted"},
		"a name twice":             {byKind[KindCommand], diff(func(d *DiffV2) { d.Entries[1] = d.Entries[0] }), "command.diff.entries[1]: the list is not sorted, or holds a name twice"},
		"escaped before plain":     {byKind[KindCommand], diff(func(d *DiffV2) { d.Entries[0], d.Entries[5] = d.Entries[5], d.Entries[0] }), "command.diff.entries[1]: the list is not sorted"},
		"op":                       {byKind[KindCommand], entryAt(0, func(e *DiffEntryV2) { e.Op = "remove" }), `command.diff.entries[0].op: "remove" is not an operation`},
		"type":                     {byKind[KindCommand], entryAt(0, func(e *DiffEntryV2) { e.Type = TypeWhiteout }), `command.diff.entries[0].type: "whiteout" is not an entry type`},
		"skip reason":              {byKind[KindCommand], entryAt(3, func(e *DiffEntryV2) { e.Skipped = "busy" }), `command.diff.entries[3].skipped: "busy" is not a reason`},
		"content hash":             {byKind[KindCommand], entryAt(3, func(e *DiffEntryV2) { e.SHA256 = strings.Repeat("g", 64) }), "command.diff.entries[3].sha256: want 64"},
		"escaped, plain text":      {byKind[KindCommand], entryAt(5, func(e *DiffEntryV2) { e.Path = "workspace/zz" }), "command.diff.entries[5].path: the name is marked as escaped and is not a quoted string"},
		"escaped, valid UTF-8":     {byKind[KindCommand], entryAt(5, func(e *DiffEntryV2) { e.Path = `"workspace/zz"` }), "command.diff.entries[5].path: the name is marked as escaped and is not written in its one form"},
		"escaped, another quoting": {byKind[KindCommand], entryAt(5, func(e *DiffEntryV2) { e.Path = `"workspace/caf\351.txt"` }), "command.diff.entries[5].path: the name is marked as escaped and is not written in its one form"},
		"escaped target":           {byKind[KindCommand], entryAt(2, func(e *DiffEntryV2) { e.TargetEscaped = true }), "command.diff.entries[2].target: the name is marked as escaped"},
		"xattrs out of order":      {byKind[KindCommand], entryAt(3, func(e *DiffEntryV2) { e.Xattrs = []string{"user.b", "user.a"} }), "command.diff.entries[3].xattrs[1]: the list is not sorted"},
		"an xattr twice":           {byKind[KindCommand], entryAt(3, func(e *DiffEntryV2) { e.Xattrs = []string{"user.a", "user.a"} }), "command.diff.entries[3].xattrs[1]: the list is not sorted, or holds a name twice"},
		"too many xattrs":          {byKind[KindCommand], entryAt(3, func(e *DiffEntryV2) { e.Xattrs = xattrs(MaxXattrNames + 1) }), "command.diff.entries[3].xattrs: 65 names, more than the 64"},
		"quoted xattr, no flag":    {byKind[KindCommand], entryAt(3, func(e *DiffEntryV2) { e.Xattrs = []string{`"user.\xff"`} }), "command.diff.entries[3].xattrs_escaped: the flag is false and the list holds a quoted name"},
		"flag, no quoted xattr":    {byKind[KindCommand], entryAt(3, func(e *DiffEntryV2) { e.XattrsEscaped = true }), "command.diff.entries[3].xattrs_escaped: the flag is true and the list holds no quoted name"},
		"xattr quoted needlessly":  {byKind[KindCommand], entryAt(3, func(e *DiffEntryV2) { e.Xattrs, e.XattrsEscaped = []string{`"user.a"`}, true }), "command.diff.entries[3].xattrs[0]: the name is not written in its one form"},
		"xattr with an open quote": {byKind[KindCommand], entryAt(3, func(e *DiffEntryV2) { e.Xattrs, e.XattrsEscaped = []string{`"user.a`}, true }), "command.diff.entries[3].xattrs[0]: the name begins with a double quote and is not a quoted string"},
	} {
		rec := normalized(t, c.base)
		c.change(&rec)

		if _, err := EncodeV2(rec); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: EncodeV2: err = %v\n\twant %q", name, err, c.want)
		}
		payload, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		_, err = VerifyRecord(signPayload(t, payload), vectorPub())
		if !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: VerifyRecord: err = %v\n\twant %q", name, err, c.want)
		}
	}
}

// TestV2RulesAccept holds the other side: records at the edge of each rule
// that must be signed and read.
func TestV2RulesAccept(t *testing.T) {
	base := vectorRecords(t)[0]
	short := chainRecords(t)[0]
	quoted, _ := EscapeName("abc\xff")
	for name, c := range map[string]struct {
		base   RecordV2
		change func(c *CommandV2)
	}{
		"signalled":               {base, func(c *CommandV2) { c.Outcome = OutcomeV2{Status: StatusSignalled, Signal: intp(11)} }},
		"killed without a signal": {base, func(c *CommandV2) { c.Outcome = OutcomeV2{Status: StatusKilled, KillReason: KillDiskFloor} }},
		"exec failed": {base, func(c *CommandV2) {
			c.Outcome = OutcomeV2{Status: StatusExecFailed, ExitCode: intp(127), Error: "not found"}
		}},
		"setup failed":            {base, func(c *CommandV2) { c.Outcome = OutcomeV2{Status: StatusSetupFailed, Error: "no space left on device"} }},
		"no time limit":           {base, func(c *CommandV2) { c.WallLimitMS = nil }},
		"no workspace":            {base, func(c *CommandV2) { c.Workspace = nil }},
		"no stream hash":          {base, func(c *CommandV2) { c.Stdout, c.Stderr = StreamV2{}, StreamV2{} }},
		"nothing recorded flows":  {base, func(c *CommandV2) { c.Network = NetworkV2{Mode: "none"} }},
		"an incomplete flow list": {base, func(c *CommandV2) { c.Network.Complete, c.Network.Incomplete = false, "the proxy was killed" }},
		"an allowed flow, failed": {base, func(c *CommandV2) { c.Network.Flows[0].Reason = FlowDialFailed }},
		"every budget": {short, func(c *CommandV2) {
			c.Diff.Reasons, c.Diff.Counts.Exact = append([]string(nil), diffReasonsV2...), false
		}},
		// Too long a path leaves the counts exact, unless it is the path of a
		// directory that is still there to be entered.
		"a file with too long a path": {short, func(c *CommandV2) {
			c.Diff.Reasons, c.Diff.Entries[0].Skipped = []string{DiffReasonPath}, SkipPathTooLong
		}},
		"a deleted directory with too long a path": {short, func(c *CommandV2) {
			c.Diff.Reasons = []string{DiffReasonPath}
			c.Diff.Entries = []DiffEntryV2{{Path: "a", Op: OpDelete, Type: TypeDir, SinceSeq: 1, Skipped: SkipPathTooLong}}
		}},
		"a directory not entered": {short, func(c *CommandV2) {
			c.Diff.Reasons, c.Diff.Counts.Exact = []string{DiffReasonDepth}, false
			c.Diff.Entries = []DiffEntryV2{{Path: "a", Op: OpAdd, Type: TypeDir, SinceSeq: 1, Skipped: SkipTooDeep}}
		}},
		"diff error":            {base, func(c *CommandV2) { c.Diff = DiffV2{Base: c.Diff.Base, Status: DiffError, Error: "upper layer gone"} }},
		"diff since a snapshot": {base, func(c *CommandV2) { c.Diff.Base = DiffBaseV2{Kind: BaseSnapshot, Snapshot: strings.Repeat("5a", 16)} }},
		"superseded cut":        {base, func(c *CommandV2) { c.Workspace.SupersededTotal, c.Workspace.SupersededTruncated = 12000, true }},
		"superseded marks":      {base, func(c *CommandV2) { c.Workspace.Superseded[0].Type = TypeWhiteout }},
		"the same path, two layers": {base, func(c *CommandV2) {
			// "5a5a..." sorts before "upper": the layer is the tie-break.
			c.Workspace.Superseded = append([]SupersededV2{{Path: "src/app.py", Type: TypeFile, Layer: strings.Repeat("5a", 16)}}, c.Workspace.Superseded...)
			c.Workspace.SupersededTotal = 2
		}},
		"64 xattrs": {base, func(c *CommandV2) {
			names := make([]string, MaxXattrNames)
			for i := range names {
				names[i] = "user.a" + strconv.Itoa(1000+i)
			}
			c.Diff.Entries[3].Xattrs = names
		}},
		"quoted xattrs": {base, func(c *CommandV2) {
			c.Diff.Entries[3].Xattrs, c.Diff.Entries[3].XattrsEscaped = []string{`"\"user.x\""`, `"user.\xff"`, "user.a"}, true
		}},
		// A name that is valid UTF-8 and reads like the quoted form of
		// another name, next to that other name: two entries, told apart by
		// the flag and by nothing else.
		"a name and its lookalike": {base, func(c *CommandV2) {
			c.Diff.Entries = []DiffEntryV2{
				{Path: quoted, Op: OpAdd, Type: TypeFile, Nlink: 1, SinceSeq: 1, SHA256: hexSHA256(nil)},
				{Path: quoted, PathEscaped: true, Op: OpAdd, Type: TypeFile, Nlink: 1, SinceSeq: 1, SHA256: hexSHA256(nil)},
			}
		}},
	} {
		rec := normalized(t, c.base)
		c.change(rec.Command)
		env, err := SignRecord(rec, vectorKey())
		if err != nil {
			t.Errorf("%s: SignRecord: %v", name, err)
			continue
		}
		if _, err := VerifyRecord(env, vectorPub()); err != nil {
			t.Errorf("%s: VerifyRecord: %v", name, err)
		}
	}
}

// TestV2TimesAreListed keeps the walk that converts times honest: it finds
// every time of a record by itself, and this test says how many there are.
func TestV2TimesAreListed(t *testing.T) {
	zone := time.FixedZone("west", -8*3600)
	for _, rec := range vectorRecords(t) {
		n := 0
		var move func(v reflect.Value)
		move = func(v reflect.Value) {
			switch v.Kind() {
			case reflect.Pointer:
				if !v.IsNil() {
					move(v.Elem())
				}
			case reflect.Struct:
				if v.Type() == reflect.TypeFor[time.Time]() {
					v.Set(reflect.ValueOf(v.Interface().(time.Time).In(zone)))
					n++
					return
				}
				for i := range v.NumField() {
					move(v.Field(i))
				}
			case reflect.Slice:
				for i := range v.Len() {
					move(v.Index(i))
				}
			}
		}
		rec := normalized(t, rec)
		want, err := EncodeV2(rec)
		if err != nil {
			t.Fatal(err)
		}
		move(reflect.ValueOf(&rec).Elem())
		if wantN := map[string]int{KindCommand: 3, KindInterrupted: 2}[rec.Kind]; n != max(wantN, 1) {
			t.Errorf("%s: %d times found", rec.Kind, n)
		}
		got, err := EncodeV2(rec)
		if err != nil || string(got) != string(want) {
			t.Errorf("%s: with every time in another zone the payload is\n %s\nwant\n %s (%v)", rec.Kind, got, want, err)
		}
		// Signed without the conversion, a time with an offset is refused.
		raw, _ := json.Marshal(rec)
		if _, err := DecodeV2(raw); err == nil || !strings.Contains(err.Error(), "not in UTC") {
			t.Errorf("%s: a payload with times in another zone: %v", rec.Kind, err)
		}
	}
}
