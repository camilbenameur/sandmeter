//go:build linux

package native

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// The posture of the processes of a sandbox is read from the kernel, from
// the host side, before the command is allowed to run: what the receipt says
// was in force is what /proc said, never what the code meant to do.
//
// The reading is a function of an fs.FS that holds the files of one process
// (status, cgroup, uid_map, gid_map and a task directory with a status file
// per task), so that it is tested on recorded trees. The supervisor hands it
// a directory descriptor opened on /proc/<pid>, so that the process it asks
// about is the one it opened even if the number is reused.

// taskStatus is the fields of one task's status file that matter. A field
// the kernel did not print is not set, and the checks refuse the task for it.
type taskStatus struct {
	Tid        string
	Seccomp    int
	NoNewPrivs int
	PPid       int
	Inh, Prm   uint64
	Eff, Bnd   uint64
	Amb        uint64

	// The capability sets as the kernel printed them, for the receipt.
	rawInh, rawPrm, rawEff, rawBnd, rawAmb string

	hasSeccomp, hasNNP, hasPPid, hasAmbient bool
}

func (t taskStatus) hasCaps() bool {
	return t.rawInh != "" && t.rawPrm != "" && t.rawEff != "" && t.rawBnd != ""
}

// procRead is what was read from one process.
type procRead struct {
	// Cgroup is the path of the "0::" line of the cgroup file.
	Cgroup string
	// UIDMap and GIDMap are the lines of the id maps, fields separated by
	// one space and lines by a newline, without a trailing newline.
	UIDMap, GIDMap string
	// PPid is the parent of the main task.
	PPid int
	// Tasks are the status of every task of the process.
	Tasks []taskStatus
}

// readProc reads one process from its files.
func readProc(fsys fs.FS) (procRead, error) {
	var p procRead
	read := func(name string) (string, error) {
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			return "", fmt.Errorf("read %s: %w", name, err)
		}
		return string(b), nil
	}
	cg, err := read("cgroup")
	if err != nil {
		return p, err
	}
	if p.Cgroup, err = unifiedCgroup(cg); err != nil {
		return p, err
	}
	for _, f := range []struct {
		name string
		dst  *string
	}{{"uid_map", &p.UIDMap}, {"gid_map", &p.GIDMap}} {
		text, err := read(f.name)
		if err != nil {
			return p, err
		}
		*f.dst = normalizeIDMap(text)
	}
	status, err := read("status")
	if err != nil {
		return p, err
	}
	main, err := parseStatus(status)
	if err != nil {
		return p, fmt.Errorf("status: %w", err)
	}
	if !main.hasPPid {
		return p, errors.New("status: no PPid line")
	}
	p.PPid = main.PPid
	entries, err := fs.ReadDir(fsys, "task")
	if err != nil {
		return p, fmt.Errorf("list the tasks: %w", err)
	}
	for _, e := range entries {
		text, err := read("task/" + e.Name() + "/status")
		if err != nil {
			return p, err
		}
		ts, err := parseStatus(text)
		if err != nil {
			return p, fmt.Errorf("task %s: %w", e.Name(), err)
		}
		ts.Tid = e.Name()
		p.Tasks = append(p.Tasks, ts)
	}
	if len(p.Tasks) == 0 {
		return p, errors.New("the process has no task")
	}
	return p, nil
}

// unifiedCgroup returns the path of the "0::" line: the cgroup v2 membership.
func unifiedCgroup(text string) (string, error) {
	var found []string
	for _, line := range strings.Split(text, "\n") {
		if p, ok := strings.CutPrefix(line, "0::"); ok {
			found = append(found, p)
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("the cgroup file has %d lines of the unified hierarchy, want 1", len(found))
	}
	return found[0], nil
}

// normalizeIDMap writes the lines of an id map with their fields separated
// by one space, the way a receipt records them.
func normalizeIDMap(text string) string {
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			lines = append(lines, strings.Join(f, " "))
		}
	}
	return strings.Join(lines, "\n")
}

// parseStatus reads the fields of a status file. A field that is present but
// malformed is an error; one that is missing is left unset.
func parseStatus(text string) (taskStatus, error) {
	var t taskStatus
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		key, val, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		hex := func(raw *string, dst *uint64) error {
			v, err := strconv.ParseUint(val, 16, 64)
			if err != nil || len(val) != 16 {
				return fmt.Errorf("%s is %q, not 16 hexadecimal digits", key, val)
			}
			*raw, *dst = val, v
			return nil
		}
		var err error
		switch key {
		case "Seccomp":
			t.Seccomp, err = strconv.Atoi(val)
			t.hasSeccomp = err == nil
		case "NoNewPrivs":
			t.NoNewPrivs, err = strconv.Atoi(val)
			t.hasNNP = err == nil
		case "PPid":
			t.PPid, err = strconv.Atoi(val)
			t.hasPPid = err == nil
		case "CapInh":
			err = hex(&t.rawInh, &t.Inh)
		case "CapPrm":
			err = hex(&t.rawPrm, &t.Prm)
		case "CapEff":
			err = hex(&t.rawEff, &t.Eff)
		case "CapBnd":
			err = hex(&t.rawBnd, &t.Bnd)
		case "CapAmb":
			err = hex(&t.rawAmb, &t.Amb)
			t.hasAmbient = err == nil
		}
		if err != nil {
			return t, fmt.Errorf("%s: %w", key, err)
		}
	}
	return t, sc.Err()
}

// posture summarizes the tasks of a process as the contract's Posture does:
// each field holds a value only if every task agreed on it.
func (p procRead) posture() sandbox.Posture {
	n := len(p.Tasks)
	out := sandbox.Posture{Tasks: &n}
	if n == 0 {
		return out
	}
	agree := func(get func(taskStatus) (string, bool)) (string, bool) {
		first, ok := get(p.Tasks[0])
		if !ok {
			return "", false
		}
		for _, t := range p.Tasks[1:] {
			if v, ok := get(t); !ok || v != first {
				return "", false
			}
		}
		return first, true
	}
	if s, ok := agree(func(t taskStatus) (string, bool) { return strconv.Itoa(t.Seccomp), t.hasSeccomp }); ok {
		v, _ := strconv.Atoi(s)
		out.SeccompMode = &v
	}
	if s, ok := agree(func(t taskStatus) (string, bool) { return strconv.Itoa(t.NoNewPrivs), t.hasNNP }); ok {
		v := s != "0"
		out.NoNewPrivs = &v
	}
	out.CapEff, _ = agree(func(t taskStatus) (string, bool) { return t.rawEff, t.rawEff != "" })
	out.CapPrm, _ = agree(func(t taskStatus) (string, bool) { return t.rawPrm, t.rawPrm != "" })
	out.CapInh, _ = agree(func(t taskStatus) (string, bool) { return t.rawInh, t.rawInh != "" })
	out.CapBnd, _ = agree(func(t taskStatus) (string, bool) { return t.rawBnd, t.rawBnd != "" })
	out.CapAmb, _ = agree(func(t taskStatus) (string, bool) { return t.rawAmb, t.rawAmb != "" })
	return out
}

// expectation is the posture one process of the sandbox must have.
type expectation struct {
	// Who names the process in messages: "the init" or "the command".
	Who string
	// Caps is the mask of the bounding, permitted and effective sets. The
	// inheritable and ambient sets are always empty.
	Caps uint64
	// Seccomp is the mode of every task: 0 for none, 2 for a filter.
	Seccomp int
	// Parent is the parent the process must have, in the reader's pid
	// namespace; 0 for no check.
	Parent int
}

// check compares the reading with the expectation and returns every
// difference, as one error, or nil. A task that lacks a field the kernel
// always prints is a difference too: a missing line is never read as zero.
func (p procRead) check(want expectation) error {
	var bad []string
	for _, t := range p.Tasks {
		who := fmt.Sprintf("task %s of %s", t.Tid, want.Who)
		switch {
		case !t.hasSeccomp:
			bad = append(bad, who+" does not report its seccomp mode")
		case t.Seccomp != want.Seccomp:
			bad = append(bad, fmt.Sprintf("%s has seccomp mode %d, want %d", who, t.Seccomp, want.Seccomp))
		}
		switch {
		case !t.hasNNP:
			bad = append(bad, who+" does not report no_new_privs")
		case t.NoNewPrivs != 1:
			bad = append(bad, fmt.Sprintf("%s has no_new_privs %d, want 1", who, t.NoNewPrivs))
		}
		if !t.hasCaps() {
			bad = append(bad, who+" does not report its capabilities")
			continue
		}
		for _, c := range []struct {
			name      string
			got, want uint64
		}{
			{"CapEff", t.Eff, want.Caps}, {"CapPrm", t.Prm, want.Caps}, {"CapBnd", t.Bnd, want.Caps},
			{"CapInh", t.Inh, 0},
		} {
			if c.got != c.want {
				bad = append(bad, fmt.Sprintf("%s has %s %016x, want %016x", who, c.name, c.got, c.want))
			}
		}
		// Every kernel the backend supports has ambient capabilities: a task
		// that does not print the line is refused like any other missing one.
		switch {
		case !t.hasAmbient:
			bad = append(bad, who+" does not report its ambient capabilities")
		case t.Amb != 0:
			bad = append(bad, fmt.Sprintf("%s has CapAmb %016x, want 0", who, t.Amb))
		}
	}
	if want.Parent != 0 && p.PPid != want.Parent {
		bad = append(bad, fmt.Sprintf("%s has parent %d, want %d", want.Who, p.PPid, want.Parent))
	}
	if len(bad) == 0 {
		return nil
	}
	sort.Strings(bad)
	return errors.New(strings.Join(bad, "; "))
}

// checkPlacement verifies where the process is: in the cgroup leaf and in the
// user namespace the supervisor mapped.
func (p procRead) checkPlacement(who, leaf string, idBase uint32) error {
	var bad []string
	if p.Cgroup != leaf {
		bad = append(bad, fmt.Sprintf("%s is in cgroup %q, want %q", who, p.Cgroup, leaf))
	}
	want := fmt.Sprintf("0 %d %d", idBase, sandbox.IDCount)
	if p.UIDMap != want {
		bad = append(bad, fmt.Sprintf("%s has uid_map %q, want %q", who, p.UIDMap, want))
	}
	if p.GIDMap != want {
		bad = append(bad, fmt.Sprintf("%s has gid_map %q, want %q", who, p.GIDMap, want))
	}
	if len(bad) == 0 {
		return nil
	}
	return errors.New(strings.Join(bad, "; "))
}
