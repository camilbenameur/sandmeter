package hostprobe

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"

	"github.com/camilbenameur/sandmeter/internal/layout"
)

// The check of the id range: the host ids of sandboxes, and the two service
// ids above them, must belong to nobody else on this host.

// maxID is the largest id an account or a map may hold: 2^32-1 is the value
// that means "no id" in the kernel's interfaces.
const maxID = 1<<32 - 2

// idRange is a run of host ids: first, and how many.
type idRange struct{ first, count uint64 }

func (r idRange) last() uint64 { return r.first + r.count - 1 }

func (r idRange) overlaps(o idRange) bool {
	return r.count > 0 && o.count > 0 && r.first <= o.last() && o.first <= r.last()
}

func (r idRange) String() string { return fmt.Sprintf("%d to %d", r.first, r.last()) }

// idFinding is what one file said about the range.
type idFinding struct {
	// overlaps names the entries of the file that overlap the range.
	overlaps []string
	// malformed counts the lines that could not be read as an entry, and
	// firstBad is the number of the first.
	malformed, firstBad int
}

// scanIDs reads one of the four files. field is the index of the
// colon-separated field that holds an id; counted is true for the
// subordinate-id files, where the next field holds how many ids follow it,
// and false for the account files, where the entry is that one id.
func scanIDs(content, file string, field int, counted bool, taken idRange) idFinding {
	var f idFinding
	for n, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		// A leading "+" or "-" is an old way to pull in a directory service;
		// such a line names no id.
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") {
			continue
		}
		bad := func() {
			if f.malformed == 0 {
				f.firstBad = n + 1
			}
			f.malformed++
		}
		parts := strings.Split(line, ":")
		need := field + 1
		if counted {
			need++
		}
		if len(parts) < need {
			bad()
			continue
		}
		// An id has 32 bits: a larger number is not one, and is kept out of
		// the arithmetic below.
		first, err := strconv.ParseUint(parts[field], 10, 32)
		if err != nil {
			bad()
			continue
		}
		entry := idRange{first, 1}
		if counted {
			if entry.count, err = strconv.ParseUint(parts[field+1], 10, 64); err != nil || entry.count > 1<<32 {
				bad()
				continue
			}
		}
		if entry.overlaps(taken) {
			// The entry is named by its name and its ids only: the other
			// fields of an account line are nobody's business in a report.
			shown := parts[0] + " with id " + parts[field]
			if counted {
				shown = strings.Join(parts[:field+2], ":")
			}
			f.overlaps = append(f.overlaps, fmt.Sprintf("%s line %d (%s)", file, n+1, printable(shown)))
		}
	}
	return f
}

func (p *probe) checkIDRange(context.Context) Check {
	const fix = "set ids.base in the operator file to a base whose 65,538 ids nobody else uses, or remove the entry that overlaps"
	taken := idRange{uint64(p.opts.IDBase), layout.ReservedIDs}
	what := fmt.Sprintf("the sandbox ids %d to %d and the two service ids above them", taken.first, taken.first+layout.IDCount-1)
	if taken.last() > maxID {
		return no(fix, "%s end at %d, beyond the last id a host has (%d)", what, taken.last(), uint64(maxID))
	}

	files := []struct {
		name    string
		field   int
		counted bool
		// optional is true for the files a host may do without.
		optional bool
	}{
		{"etc/subuid", 1, true, true},
		{"etc/subgid", 1, true, true},
		{"etc/passwd", 2, false, false},
		{"etc/group", 2, false, false},
	}
	var overlaps, notes, unread []string
	for _, file := range files {
		content, err := p.read(file.name)
		if errors.Is(err, fs.ErrNotExist) && file.optional {
			continue
		}
		if err != nil {
			unread = append(unread, fmt.Sprintf("/%s (%s)", file.name, why(err)))
			continue
		}
		f := scanIDs(content, "/"+file.name, file.field, file.counted, taken)
		overlaps = append(overlaps, f.overlaps...)
		if f.malformed > 0 {
			notes = append(notes, fmt.Sprintf("%s in /%s could not be read as an entry and was left out (first: line %d)",
				count(f.malformed, "line", "lines"), file.name, f.firstBad))
		}
	}
	tail := ""
	if len(notes) > 0 {
		tail = "; " + strings.Join(notes, "; ")
	}
	switch {
	case len(overlaps) > 0:
		const show = 3
		list := strings.Join(overlaps[:min(len(overlaps), show)], ", ")
		if len(overlaps) > show {
			list += fmt.Sprintf(" and %d more", len(overlaps)-show)
		}
		return no(fix, "%s are not free: they overlap %s%s", what, list, tail)
	case len(unread) > 0:
		return unknown("", "%s could not be compared with %s%s", what, strings.Join(unread, " and "), tail)
	}
	return yes("%s overlap no entry of /etc/subuid or /etc/subgid and no account of /etc/passwd or /etc/group (directory services are not consulted)%s", what, tail)
}

// printable returns s as it is when it holds nothing but visible ASCII, and
// quoted otherwise: a name read from a file of the host goes into a report
// that is printed on a terminal.
func printable(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return strconv.Quote(s)
		}
	}
	return s
}
