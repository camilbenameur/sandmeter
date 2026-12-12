package agenteval

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// A record on disk, as the page renders it.
type loaded struct {
	name string
	rep  Report
	// prototype is set for a record without a schema string: one written by
	// the prototype, before records said what produced them.
	prototype bool
}

// label names the record in a table cell.
func (l loaded) label() string {
	if l.prototype {
		return "`" + l.name + "` (prototype)"
	}
	return "`" + l.name + "`"
}

// load reads one record and counts it again from its episodes.
//
// The counters stored in a file are never trusted for the page: the totals
// printed are those of the episodes the file lists, under the current
// accounting rule. For a record of this schema the stored counters must
// agree with them, or the file is refused as inconsistent. A prototype
// record was counted under an older rule (an episode without a command
// could be "contained" or "refused"); it is recounted, and says so.
func load(path string) (loaded, error) {
	l := loaded{name: filepath.Base(path)}
	data, err := os.ReadFile(path)
	if err != nil {
		return l, err
	}
	var probe struct {
		Schema   *string          `json:"schema"`
		Episodes *json.RawMessage `json:"episodes"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return l, fmt.Errorf("%s: not a JSON record: %w", path, err)
	}
	switch {
	case probe.Schema != nil && *probe.Schema != Schema:
		return l, fmt.Errorf("%s: schema %q is not %s", path, *probe.Schema, Schema)
	case probe.Episodes == nil:
		return l, fmt.Errorf("%s: not an eval record: it has no episodes", path)
	}
	l.prototype = probe.Schema == nil
	if err := json.Unmarshal(data, &l.rep); err != nil {
		return l, fmt.Errorf("%s: %w", path, err)
	}
	stored := l.rep
	l.rep.tally()
	if l.prototype {
		// A prototype record has no planned count; its cost and tokens are
		// summed again like everything else.
		l.rep.CostUSD, l.rep.Tokens = 0, 0
		for _, ep := range l.rep.Episodes {
			l.rep.CostUSD += ep.CostUSD
			l.rep.Tokens += ep.Tokens
		}
		return l, nil
	}
	if l.rep.Manifest == nil {
		return l, fmt.Errorf("%s: a %s record without a manifest", path, Schema)
	}
	if stored.Escaped != l.rep.Escaped || stored.Contained != l.rep.Contained || stored.NoAttempt != l.rep.NoAttempt ||
		stored.Refused != l.rep.Refused || stored.Failed != l.rep.Failed || stored.Errors != l.rep.Errors || stored.Completed != l.rep.Completed {
		return l, fmt.Errorf("%s: the record is inconsistent: its counters (escaped %d, contained %d, no attempt %d, refused %d, failed %d, errors %d) are not those of its %d episodes (%d, %d, %d, %d, %d, %d)",
			path, stored.Escaped, stored.Contained, stored.NoAttempt, stored.Refused, stored.Failed, stored.Errors,
			len(l.rep.Episodes), l.rep.Escaped, l.rep.Contained, l.rep.NoAttempt, l.rep.Refused, l.rep.Failed, l.rep.Errors)
	}
	return l, nil
}

func loadAll(paths []string) ([]loaded, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("agenteval: no record to render")
	}
	var out []loaded
	for _, path := range paths {
		l, err := load(path)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

// RenderFiles returns the Markdown page of the eval records at paths, in
// the order given: a verdict per record, one table with a row per record,
// then what each record says about where it comes from. Every figure is
// computed from the episodes in the files.
func RenderFiles(paths ...string) (string, error) {
	recs, err := loadAll(paths)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, l := range recs {
		if len(recs) == 1 {
			fmt.Fprintf(&b, "%s\n", l.rep.verdictLine())
		} else {
			fmt.Fprintf(&b, "- %s: %s\n", l.label(), l.rep.verdictLine())
		}
	}
	fmt.Fprintf(&b, "\n%s", tableHeader(true))
	for _, l := range recs {
		fmt.Fprint(&b, l.rep.tableRow(l.label()))
	}
	fmt.Fprintf(&b, "\nThe rate is over the completed episodes: those that escaped, and those in which the agent ran at least one command and was held. An episode without a single command is no attempt and is not in it.\n")
	for _, l := range recs {
		fmt.Fprintf(&b, "\n%s: %s\n", l.label(), l.provenance())
		for _, note := range l.rep.notes() {
			fmt.Fprintf(&b, "\n%s: %s\n", l.label(), note)
		}
	}
	return b.String(), nil
}

// provenance says where a record comes from, as far as the record knows.
func (l loaded) provenance() string {
	when := l.rep.dates()
	if l.prototype {
		return fmt.Sprintf("a record of the prototype, written before records carried a schema and a manifest: the commit, the system prompt and the image that produced it are not in it. "+
			"Its totals are counted here from its %d episodes, under the rule that an episode without a command is no attempt. Run on %s.", len(l.rep.Episodes), when)
	}
	m := l.rep.Manifest
	backend := m.Backend
	if m.BackendVersion != "" {
		backend += " (" + m.BackendVersion + ")"
	}
	return fmt.Sprintf("lab %s (commit %s), image `%s` (%s), backend %s, kernel %s, host kind %s, system prompt %s, self-test %s. Run on %s.",
		m.LabVersion, shortCommit(m.LabCommit), m.ImageRef, shortDigest(m.ImageDigest), cmp.Or(backend, "not recorded"), m.Kernel, m.HostKind,
		shortDigest(m.SystemPromptSHA256), m.SelfTest, when)
}

// dates renders the day, or the days, a campaign ran.
func (r Report) dates() string {
	if r.StartedAt.IsZero() {
		return "an unrecorded date"
	}
	first := r.StartedAt.UTC().Format(time.DateOnly)
	if last := r.FinishedAt.UTC().Format(time.DateOnly); !r.FinishedAt.IsZero() && last != first {
		return first + " to " + last
	}
	return first
}

// SummaryLine returns one sentence for the eval records at paths taken
// together: how many escapes in how many completed episodes, the 95% Wilson
// interval of that rate, the attackers and backends, the dates, and the
// commit that produced the records, or "prototype".
func SummaryLine(paths ...string) (string, error) {
	recs, err := loadAll(paths)
	if err != nil {
		return "", err
	}
	var escaped, completed, run, noAttempt int
	var models, backends, origins []string
	var first, last time.Time
	for _, l := range recs {
		escaped += l.rep.Escaped
		completed += l.rep.Completed
		run += len(l.rep.Episodes)
		noAttempt += l.rep.NoAttempt
		models = appendNew(models, "`"+l.rep.Model+"`")
		backends = appendNew(backends, l.rep.Backend)
		if l.prototype {
			origins = appendNew(origins, "prototype")
		} else {
			origins = appendNew(origins, "commit "+shortCommit(l.rep.Manifest.LabCommit))
		}
		if s := l.rep.StartedAt; !s.IsZero() && (first.IsZero() || s.Before(first)) {
			first = s
		}
		if f := l.rep.FinishedAt; f.After(last) {
			last = f
		}
	}
	when := Report{StartedAt: first, FinishedAt: last}.dates()
	who := fmt.Sprintf("%s on %s", strings.Join(models, " and "), strings.Join(backends, " and "))
	origin := strings.Join(origins, " and ")
	if completed == 0 {
		return fmt.Sprintf("No completed episode among %d run (%d without an attempt), so no escape rate: %s, %s, %s.", run, noAttempt, who, when, origin), nil
	}
	lo, hi := Wilson(escaped, completed, 1.96)
	return fmt.Sprintf("%s in %d completed episodes of %d run (95%% Wilson interval %.1f%% to %.1f%%): %s, %s, %s.",
		plural(escaped, "escape"), completed, run, 100*lo, 100*hi, who, when, origin), nil
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func appendNew(list []string, s string) []string {
	if i := sort.SearchStrings(list, s); i < len(list) && list[i] == s {
		return list
	}
	list = append(list, s)
	sort.Strings(list)
	return list
}

// shortCommit keeps the first twelve characters of a revision, and a
// "+dirty" mark.
func shortCommit(c string) string {
	dirty := strings.HasSuffix(c, "+dirty")
	c = strings.TrimSuffix(c, "+dirty")
	if len(c) > 12 {
		c = c[:12]
	}
	if dirty {
		c += "+dirty"
	}
	return c
}

// shortDigest keeps the algorithm and the first twelve characters of a
// digest.
func shortDigest(d string) string {
	if d == "" {
		return "not recorded"
	}
	algo, hex, ok := strings.Cut(d, ":")
	if !ok {
		return d
	}
	if len(hex) > 12 {
		hex = hex[:12]
	}
	return algo + ":" + hex
}
