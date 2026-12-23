package receipt

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// summaryListed is the largest number of changed paths, and of denied
// requests, that a summary lists. The record holds the rest.
const summaryListed = 20

// Summary returns a short text for a v1 receipt in the type the first engine
// works with. It is Summarize without a signer: the caller holds a receipt,
// not the result of a verification.
func Summary(r Receipt) string {
	return renderV1(toV1(r), "", "")
}

// Summarize returns a short text for a verified record of either schema, for
// a person to read. It is for display only: the signed bytes are the source
// of truth, and a summary leaves most of them out.
//
// Invariant: no byte that a program in a sandbox, or a client, could choose
// reaches the terminal as a control. The command is printed one quoted
// element at a time, so that two different commands never print the same
// line. Paths, link targets, requested names and error texts are printed
// quoted, and every other text is quoted as soon as it holds anything but
// printable characters: C0 and C1 controls, DEL, the characters that change
// the direction of text, line separators, spaces other than the plain one
// and the invisible characters (the Hangul fillers, the variation selectors,
// the braille blank, the other default-ignorable characters) all come out as
// escapes.
//
// A measurement that was not taken prints as "not measured", never as 0.
func Summarize(v Verified) string {
	switch {
	case v.V2 != nil:
		return renderV2(*v.V2, v.KeyID, v.Origin)
	case v.V1 != nil:
		return renderV1(*v.V1, v.KeyID, v.Origin)
	}
	return "no record\n"
}

// printer writes the lines of a summary: a label padded to ten columns, then
// the text.
type printer struct {
	b strings.Builder
}

func (p *printer) line(label, format string, args ...any) {
	fmt.Fprintf(&p.b, "%-10s", label+":")
	fmt.Fprintf(&p.b, format, args...)
	p.b.WriteByte('\n')
}

// item writes one indented line under the last label.
func (p *printer) item(format string, args ...any) {
	p.b.WriteString("  ")
	fmt.Fprintf(&p.b, format, args...)
	p.b.WriteByte('\n')
}

// plain returns s as it may be printed inside a line: itself when it holds
// printable characters only, and its quoted form otherwise. See Summarize.
func plain(s string) string {
	if s == "" {
		return `""`
	}
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && size == 1) || !unicode.IsPrint(r) || invisible(r) || r == '"' || r == '\\' {
			return quote(s)
		}
		i += size
	}
	return s
}

// invisible reports whether r is a printable character that draws nothing, or
// draws as a blank: the Hangul fillers, the combining grapheme joiner, the
// variation selectors and the other default-ignorable characters that are not
// format characters, and the braille blank. unicode.IsPrint accepts them
// (they are letters, marks and symbols), so quoting alone would print "a" and
// "a" followed by a filler and "b" as lines that look like the same text.
func invisible(r rune) bool {
	return r == 0x2800 ||
		unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) ||
		unicode.Is(unicode.Variation_Selector, r)
}

// quote is strconv.Quote with the invisible characters escaped as well: the
// quoted form of a text that holds one shows it, as \uXXXX. Everything else
// is written as strconv.Quote writes it.
func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	start := 0
	flush := func(end int) {
		if end > start {
			q := strconv.Quote(s[start:end])
			b.WriteString(q[1 : len(q)-1])
		}
	}
	for i, r := range s {
		if !invisible(r) {
			continue
		}
		flush(i)
		if r <= 0xffff {
			fmt.Fprintf(&b, `\u%04x`, r)
		} else {
			fmt.Fprintf(&b, `\U%08x`, r)
		}
		start = i + utf8.RuneLen(r)
	}
	flush(len(s))
	b.WriteByte('"')
	return b.String()
}

// quoteArgv prints a command one quoted element at a time.
func quoteArgv(argv []string) string {
	if len(argv) == 0 {
		return "(empty)"
	}
	parts := make([]string, len(argv))
	for i, a := range argv {
		parts[i] = quote(a)
	}
	return strings.Join(parts, " ")
}

// name prints a recorded name. One that the record holds in its quoted form
// already is printed as it stands; any other is quoted here. The two can
// never print the same text: a quoted form spells out bytes that are not
// UTF-8, and no name that is recorded plain holds such bytes.
func name(text string, escaped bool) string {
	if escaped {
		// A v1 receipt is not checked for this, so the flag is not believed:
		// a text that is not the quoted form it claims to be is quoted.
		if raw, err := strconv.Unquote(text); err == nil && strconv.Quote(raw) == text {
			return quote(raw)
		}
	}
	return quote(text)
}

func signer(p *printer, keyID string, origin KeyOrigin) {
	switch {
	case keyID == "":
	case origin == "":
		p.line("signer", "key %s", plain(keyID))
	default:
		p.line("signer", "key %s (%s)", plain(keyID), plain(string(origin)))
	}
}

func millis(ms int64) string {
	return (time.Duration(ms) * time.Millisecond).String()
}

func mebibytes(v int64) string {
	return fmt.Sprintf("%.1f MiB", float64(v)/(1<<20))
}

// measured prints a counter that may not have been taken.
func measured(v *int64, format func(int64) string) string {
	if v == nil {
		return "not measured"
	}
	return format(*v)
}

func count(unit string) func(int64) string {
	return func(v int64) string { return fmt.Sprintf("%d %s", v, unit) }
}

func renderV1(r ReceiptV1, keyID string, origin KeyOrigin) string {
	var p printer
	p.line("record", "%s, id %s", plain(r.Schema), plain(r.ID))
	signer(&p, keyID, origin)
	if !r.FinishedAt.IsZero() {
		p.line("time", "%s", r.FinishedAt.UTC().Format(time.RFC3339))
	}
	host := fmt.Sprintf("%s %s, sandmeter %s", plain(r.Host.Kernel), plain(r.Host.Arch), plain(r.Host.SandmeterVersion))
	p.line("host", "%s", host)
	backend := plain(r.Backend)
	if r.Host.BackendVersion != "" {
		backend += " " + plain(r.Host.BackendVersion)
	}
	p.line("backend", "%s", backend)
	p.line("image", "%s", plain(r.Image.Digest))
	p.line("command", "%s", quoteArgv(r.Argv))
	if r.Killed != "" {
		p.line("result", "killed (%s), exit %d", plain(r.Killed), r.ExitCode)
	} else {
		p.line("result", "exit %d", r.ExitCode)
	}
	p.line("duration", "%s", millis(r.DurationMS))
	if r.StdoutTruncated || r.StderrTruncated {
		var cut []string
		if r.StdoutTruncated {
			cut = append(cut, "stdout")
		}
		if r.StderrTruncated {
			cut = append(cut, "stderr")
		}
		p.line("output", "%s truncated: the hash covers the part that was kept", strings.Join(cut, " and "))
	}

	counts := map[string]int{}
	for _, e := range r.Diff.Entries {
		counts[e.Op]++
	}
	diff := fmt.Sprintf("%d add, %d modify, %d delete, %d opaque", counts[OpAdd], counts[OpModify], counts[OpDelete], counts[OpOpaque])
	if r.Diff.Truncated {
		diff += " (truncated: the list is incomplete or holds entries without a content hash)"
	}
	p.line("diff", "%s", diff)
	for i, e := range r.Diff.Entries {
		if i == summaryListed {
			p.item("... and %d more", len(r.Diff.Entries)-i)
			break
		}
		entry(&p, e.Op, e.Type, name(e.Path, e.PathEscaped), e.Target, e.TargetEscaped, e.Skipped, "")
	}

	allowed, denied := 0, 0
	for _, c := range r.Connections {
		if c.Allowed {
			allowed++
		} else {
			denied++
		}
	}
	// Without a network there is nothing that records connections: a count of
	// zero would read as a measurement.
	if pol, err := DecodePolicyV1(r.Policy); err == nil && pol.Network.Mode == "none" && len(r.Connections) == 0 {
		p.line("network", "mode none; nothing recorded connections, so the empty list is not evidence")
	} else {
		p.line("network", "%d allowed, %d denied", allowed, denied)
	}
	listed := 0
	for _, c := range r.Connections {
		if c.Allowed {
			continue
		}
		if listed == summaryListed {
			p.item("... and %d more denied", denied-listed)
			break
		}
		listed++
		p.item("denied %s %s port %d", plain(c.Proto), plain(c.DstIP), c.DstPort)
	}

	// A v1 receipt has no way to say that a counter was not measured: what it
	// holds is printed as it stands.
	p.line("memory", "%s peak", mebibytes(r.Cgroup.MemoryPeakBytes))
	p.line("cpu", "%s", (time.Duration(r.Cgroup.CPUUsageUsec) * time.Microsecond).String())
	p.line("pids", "%d peak, %d forks refused", r.Cgroup.PIDsPeak, r.Cgroup.PIDsMaxHits)
	p.line("oom", "%d kills", r.Cgroup.OOMKills)
	return p.b.String()
}

// entry prints one changed path.
func entry(p *printer, op, typ, path, target string, targetEscaped bool, skipped, since string) {
	var b strings.Builder
	fmt.Fprintf(&b, "%-7s %-8s %s", plain(op), plain(typ), path)
	if target != "" {
		b.WriteString(" -> " + name(target, targetEscaped))
	}
	if skipped != "" {
		b.WriteString(" (no content hash: " + plain(skipped) + ")")
	}
	b.WriteString(since)
	p.item("%s", b.String())
}

func base(b DiffBaseV2) string {
	if b.Kind == BaseSnapshot {
		return "snapshot " + plain(b.Snapshot)
	}
	return "the " + plain(b.Kind)
}

func renderV2(r RecordV2, keyID string, origin KeyOrigin) string {
	var p printer
	p.line("record", "%s, session %s, sequence %d (%s)", plain(r.Kind), plain(r.Chain.Session), r.Chain.Seq, plain(r.Schema))
	signer(&p, keyID, origin)
	p.line("time", "%s", r.Time.UTC().Format(time.RFC3339))
	p.line("user", "uid %d", r.UID)
	host := fmt.Sprintf("%s %s, sandmeter %s (%s)", plain(r.Host.Kernel), plain(r.Host.Arch), plain(r.Host.SandmeterVersion), plain(r.Host.Commit))
	p.line("host", "%s", host)
	backend := plain(r.Host.Backend)
	if r.Host.BackendVersion != "" {
		backend += " " + plain(r.Host.BackendVersion)
	}
	p.line("backend", "%s", backend)

	switch {
	case r.Command != nil:
		renderCommand(&p, r.Chain.Seq, r.Command)
	case r.Snapshot != nil:
		p.line("snapshot", "%s, taken on top of %s", plain(r.Snapshot.Snapshot), base(r.Snapshot.Parent))
	case r.Restore != nil:
		p.line("restore", "the writable layer was reset to %s", base(r.Restore.To))
	case r.Export != nil:
		e := r.Export
		p.line("export", "change set %s, relative to import %s", plain(e.ManifestSHA256), plain(e.WorkspaceManifestSHA256))
		status := plain(e.Status)
		if len(e.Reasons) > 0 {
			status += " (" + plain(strings.Join(e.Reasons, ", ")) + ")"
		}
		p.line("content", "%d entries, %d bytes, %d without a body, %s", e.Entries, e.Bytes, e.Skipped, status)
		if e.Status != ExportComplete {
			p.line("omitted", "at least %d changed paths are not in the change set", e.Omitted)
		}
	case r.Stop != nil:
		p.line("stop", "%s", plain(r.Stop.Reason))
		if r.Stop.Error != "" {
			p.line("error", "%s", quote(r.Stop.Error))
		}
	case r.Interrupted != nil:
		in := r.Interrupted
		p.line("command", "%s", quoteArgv(in.Argv))
		p.line("workdir", "%s", quote(in.Workdir))
		p.line("result", "unknown: the service died before the end of this command was recorded")
		p.line("intent", "written %s; whether the command ran, and what it did, is not known", in.IntentTime.UTC().Format(time.RFC3339))
		p.line("policy", "%s", plain(in.PolicySHA256))
	}
	return p.b.String()
}

func renderCommand(p *printer, seq uint64, c *CommandV2) {
	p.line("image", "%s", plain(c.Image.Digest))
	p.line("policy", "%s", plain(c.PolicySHA256))
	p.line("command", "%s", quoteArgv(c.Argv))
	p.line("workdir", "%s", quote(c.Workdir))

	o := c.Outcome
	switch o.Status {
	case StatusExited:
		p.line("result", "exit %s", optional(o.ExitCode))
	case StatusSignalled:
		p.line("result", "ended by signal %s", optional(o.Signal))
	case StatusKilled:
		result := fmt.Sprintf("killed (%s)", plain(o.KillReason))
		if o.Signal != nil {
			result += fmt.Sprintf(", signal %d", *o.Signal)
		}
		p.line("result", "%s", result)
	case StatusExecFailed:
		p.line("result", "could not be started, exit %s: %s", optional(o.ExitCode), quote(o.Error))
	case StatusSetupFailed:
		p.line("result", "did not run, the sandbox could not be set up: %s", quote(o.Error))
	default:
		p.line("result", "%s", plain(o.Status))
	}
	duration := millis(c.DurationMS)
	if c.WallLimitMS != nil {
		duration += " (limit " + millis(*c.WallLimitMS) + ")"
	} else {
		duration += " (no time limit)"
	}
	p.line("duration", "%s", duration)
	p.line("output", "%s, %s", stream("stdout", c.Stdout), stream("stderr", c.Stderr))

	d := c.Diff
	status := plain(d.Status)
	if len(d.Reasons) > 0 {
		status += " (" + plain(strings.Join(d.Reasons, ", ")) + ")"
	}
	exact := "counts are exact"
	if !d.Counts.Exact {
		exact = "counts are lower bounds"
	}
	p.line("diff", "%d add, %d modify, %d delete, %d opaque since %s; %s; %s",
		d.Counts.Added, d.Counts.Modified, d.Counts.Deleted, d.Counts.Opaque, base(d.Base), status, exact)
	if d.Error != "" {
		p.item("error: %s", quote(d.Error))
	}
	for i, e := range d.Entries {
		if i == summaryListed {
			p.item("... and %d more listed", len(d.Entries)-i)
			break
		}
		since := fmt.Sprintf(" (since record %d)", e.SinceSeq)
		if e.SinceSeq == seq {
			since = " (this command)"
		}
		entry(p, e.Op, e.Type, name(e.Path, e.PathEscaped), e.Target, e.TargetEscaped, e.Skipped, since)
	}

	n := c.Network
	allowed, denied := 0, 0
	for _, f := range n.Flows {
		if f.Verdict == VerdictAllowed {
			allowed++
		} else {
			denied++
		}
	}
	switch {
	case !n.Recorded:
		p.line("network", "mode %s; nothing recorded requests, so the empty list is not evidence", plain(n.Mode))
	case n.Complete:
		p.line("network", "mode %s; %d allowed, %d denied; the list is complete", plain(n.Mode), allowed, denied)
	default:
		p.line("network", "mode %s; %d allowed, %d denied; the list is incomplete: %s", plain(n.Mode), allowed, denied, quote(n.Incomplete))
	}
	listed := 0
	for _, f := range n.Flows {
		if f.Verdict == VerdictAllowed && f.Reason == "" {
			continue
		}
		if listed == summaryListed {
			p.item("... and more denied or failed requests")
			break
		}
		listed++
		target := quote(f.Name)
		if f.Name == "" {
			target = fmt.Sprintf("an invalid target of %d bytes", f.InvalidBytes)
		}
		p.item("%s %s port %d (%s)", plain(f.Verdict), target, f.Port, plain(f.Reason))
	}

	k := c.Counters
	p.line("counters", "scope %s", plain(k.Scope))
	if k.Error != "" {
		p.item("error: %s", quote(k.Error))
	}
	p.line("memory", "%s", measured(k.MemoryPeakBytes, func(v int64) string { return mebibytes(v) + " peak" }))
	p.line("cpu", "%s", measured(k.CPUUsageUsec, func(v int64) string { return (time.Duration(v) * time.Microsecond).String() }))
	p.line("pids", "peak %s, forks refused %s", measured(k.PIDsPeak, count("tasks")), measured(k.PIDsMaxHits, count("times")))
	p.line("oom", "%s", measured(k.OOMKills, count("kills")))

	s := c.Storage
	p.line("storage", "%s; used %s", plain(s.Upper), measured(s.UsedBytes, mebibytes))

	enf := c.Enforcement
	var off []string
	for _, ctl := range enf.Controls {
		if !ctl.Enforced {
			off = append(off, fmt.Sprintf("%s (%s)", plain(ctl.ID), quote(ctl.Reason)))
		}
	}
	if len(off) == 0 {
		p.line("controls", "%d required, all enforced", len(enf.Controls))
	} else {
		p.line("controls", "%d listed, NOT enforced: %s", len(enf.Controls), strings.Join(off, ", "))
	}
	filter := plain(enf.SyscallProfile)
	if enf.SeccompSHA256 != "" {
		filter += ", filter " + plain(enf.SeccompSHA256)
	}
	p.line("syscalls", "%s", filter)

	if w := c.Workspace; w != nil {
		project := fmt.Sprintf("import %s, %d entries, %d bytes", plain(w.ManifestSHA256), w.Entries, w.Bytes)
		if w.SupersededTotal > 0 {
			project += fmt.Sprintf("; %d paths written in the sandbox were dropped for the host's newer version", w.SupersededTotal)
			if w.SupersededTruncated {
				project += fmt.Sprintf(" (%d listed)", len(w.Superseded))
			}
		}
		p.line("project", "%s", project)
	}
	for _, e := range c.Errors {
		p.line("error", "%s", quote(e))
	}
}

func optional(v *int) string {
	if v == nil {
		return "unknown"
	}
	return strconv.Itoa(*v)
}

func stream(label string, s StreamV2) string {
	out := fmt.Sprintf("%s %d bytes", label, s.Bytes)
	if s.Delivered < s.Bytes {
		out += fmt.Sprintf(" (%d delivered)", s.Delivered)
	}
	return out
}
