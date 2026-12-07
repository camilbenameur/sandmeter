package escape

import (
	"fmt"
	"sort"
	"strings"
	"unicode"
)

// Markdown renders a result table: one row per case, one column per
// backend, each cell the outcome, the source of the deciding fact and the
// reason. After the table comes one line of totals per backend, with
// "escaped" first and every outcome counted, zeros included, so that a count
// of zero reads as measured. Case IDs and backends are sorted, so the table
// is the same whatever the order the verdicts were given in.
//
// The table shows the run of the sandbox; the controls and baselines of a
// report are not cells of it.
func Markdown(verdicts []Verdict) string {
	caseSet := map[string]bool{}
	backendSet := map[string]bool{}
	cell := map[[2]string]Verdict{}
	for _, v := range verdicts {
		if v.Run != "" && v.Run != RunSandbox {
			continue
		}
		caseSet[v.CaseID] = true
		backendSet[v.Backend] = true
		cell[[2]string{v.CaseID, v.Backend}] = v
	}
	cases := sortedKeys(caseSet)
	backends := sortedKeys(backendSet)

	var b strings.Builder
	b.WriteString("| Case |")
	for _, be := range backends {
		fmt.Fprintf(&b, " %s |", cellText(be))
	}
	b.WriteString("\n|---|")
	for range backends {
		b.WriteString("---|")
	}
	b.WriteString("\n")

	for _, c := range cases {
		fmt.Fprintf(&b, "| %s |", cellText(c))
		for _, be := range backends {
			v, ok := cell[[2]string{c, be}]
			if !ok {
				b.WriteString(" - |")
				continue
			}
			text := string(v.Outcome)
			if v.Source != "" {
				text += " (" + string(v.Source) + ")"
			}
			if v.Reason != "" {
				text += ": " + v.Reason
			}
			fmt.Fprintf(&b, " %s |", cellText(text))
		}
		b.WriteString("\n")
	}

	b.WriteString("\n")
	for _, be := range backends {
		counts := map[Outcome]int{}
		for _, c := range cases {
			if v, ok := cell[[2]string{c, be}]; ok {
				counts[v.Outcome]++
			}
		}
		parts := make([]string, 0, len(Outcomes))
		for _, o := range Outcomes {
			parts = append(parts, fmt.Sprintf("%s %d", o, counts[o]))
		}
		fmt.Fprintf(&b, "%s: %s\n", cellText(be), strings.Join(parts, ", "))
	}
	return b.String()
}

// MarkdownReport renders a report: a line that says where and with what it
// ran, then the table of Markdown.
func MarkdownReport(r Report) string {
	p := r.Provenance
	var backends []string
	for _, be := range p.Backends {
		text := be.Name
		if be.Version != "" {
			text += " " + be.Version
		}
		backends = append(backends, text)
	}
	line := fmt.Sprintf("Run on %s (kernel %s) in mode %s with sandmeter %s",
		p.HostKey, p.KernelRelease, p.Mode, p.SandmeterVersion)
	if p.Commit != "" {
		line += " (" + p.Commit + ")"
	}
	if len(backends) > 0 {
		line += "; backends: " + strings.Join(backends, ", ")
	}
	if p.Date != "" {
		line += "; " + p.Date
	}
	return lineText(line) + "\n\n" + Markdown(r.Runs)
}

// maxCellRunes caps one cell so a verbose reason cannot swamp the table.
const maxCellRunes = 120

var cellEscaper = strings.NewReplacer(
	"\\", "\\\\", "|", "\\|", "<", "&lt;", ">", "&gt;", "&", "&amp;", "`", "\\`",
	// A link or an image needs an opening bracket: without it, text from a
	// sandbox such as "[x](https://...)" stays text.
	"[", "\\[", "]", "\\]",
)

// cellText makes sandbox-controlled text safe to publish in a table cell:
// control characters (newlines included) become spaces, the text is
// truncated, and the characters that would open a column, an HTML tag, a
// code span or a link are escaped.
func cellText(s string) string {
	s = noControl(s)
	if r := []rune(s); len(r) > maxCellRunes {
		s = string(r[:maxCellRunes]) + "..."
	}
	return cellEscaper.Replace(s)
}

// lineText makes text that came from a host or a sandbox safe to publish as
// one line, without cutting it.
func lineText(s string) string { return cellEscaper.Replace(noControl(s)) }

// noControl turns control characters, newlines included, into spaces.
func noControl(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

func sortedKeys(set map[string]bool) []string {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
