package bench

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// A record on disk, as the page renders it.
type loaded struct {
	name string
	rec  Record
}

// load reads one record and computes every summary again from its samples:
// the figures of the page are those of the samples in the file, whatever
// summary the file stores next to them.
func load(path string) (loaded, error) {
	l := loaded{name: filepath.Base(path)}
	data, err := os.ReadFile(path)
	if err != nil {
		return l, err
	}
	var probe struct {
		Schema *string `json:"schema"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return l, fmt.Errorf("%s: not a JSON record: %w", path, err)
	}
	if probe.Schema == nil || *probe.Schema != Schema {
		got := "none"
		if probe.Schema != nil {
			got = fmt.Sprintf("%q", *probe.Schema)
		}
		return l, fmt.Errorf("%s: not a %s record (schema: %s): a benchmark figure without its samples and its environment cannot be rendered", path, Schema, got)
	}
	if err := json.Unmarshal(data, &l.rec); err != nil {
		return l, fmt.Errorf("%s: %w", path, err)
	}
	for i := range l.rec.Backends {
		b := &l.rec.Backends[i]
		for _, m := range []*Measure{&b.ExecWarm, &b.ColdSession, &b.CommandOnly, &b.Snapshot, &b.RestoreEmpty, &b.RestoreFiles,
			&b.CPU.Sandbox, &b.CPU.Baseline, &b.IO.Sandbox, &b.IO.Baseline} {
			if m.N != len(m.Samples) {
				return l, fmt.Errorf("%s: the record is inconsistent: backend %s has a measure that says n=%d and holds %d samples", path, b.Backend, m.N, len(m.Samples))
			}
			*m = summariseMS(m.Samples)
		}
	}
	return l, nil
}

func loadAll(paths []string) ([]loaded, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("bench: no record to render")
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

// RenderFiles returns the Markdown page of the benchmark records at paths,
// in the order given. Each record is rendered whole, with its machine line
// and the definitions of its columns: figures from different machines are
// not put in one table. Every figure is computed from the samples in the
// files.
func RenderFiles(paths ...string) (string, error) {
	recs, err := loadAll(paths)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for i, l := range recs {
		if len(recs) > 1 {
			if i > 0 {
				b.WriteString("\n")
			}
			fmt.Fprintf(&b, "`%s`\n\n", l.name)
		}
		b.WriteString(l.rec.Markdown())
	}
	return b.String(), nil
}

// SummaryLine returns one sentence for the benchmark records at paths: per
// record and backend the median start latency in a warm session and of a
// cold session, then the date and the commit that produced the record.
func SummaryLine(paths ...string) (string, error) {
	recs, err := loadAll(paths)
	if err != nil {
		return "", err
	}
	var parts []string
	for _, l := range recs {
		var rows []string
		for _, x := range l.rec.Backends {
			row := fmt.Sprintf("%s: a command in a warm session takes %s at the median and a whole cold session %s (n=%d)",
				x.Backend, single(x.ExecWarm), single(x.ColdSession), x.ExecWarm.N)
			if x.Error != "" {
				row += ", incomplete"
			}
			rows = append(rows, row)
		}
		if len(rows) == 0 {
			rows = []string{"nothing measured"}
		}
		e := l.rec.Environment
		parts = append(parts, fmt.Sprintf("%s, on %d vCPU with kernel %s, %s, commit %s",
			strings.Join(rows, "; "), e.VCPUs, e.Kernel, l.rec.Date.UTC().Format(time.DateOnly), shortCommit(e.LabCommit)))
	}
	return "On the host's clock, record included, " + strings.Join(parts, "; ") + ".", nil
}
