package escape

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"runtime"
	"strings"
)

// ReportSchema names the format of a report. A reader refuses a report of
// another schema rather than guess at its fields.
const ReportSchema = "sandmeter.escape-report/v1"

// The modes a report can say the suite ran in.
const (
	// ModeLegacyRoot: the first engine, in the process of the harness, as
	// root.
	ModeLegacyRoot = "legacy-root"
	// ModeDirect: the engine in the process of the harness, as root, through
	// the client interface.
	ModeDirect = "direct"
	// ModeService: through the service, as the unprivileged user.
	ModeService = "service"
)

// Modes lists the modes.
var Modes = []string{ModeLegacyRoot, ModeDirect, ModeService}

// RunBaseline names the run of a case that shows what the kernel alone
// refuses, and RunControlPrefix starts the name of a control run.
const (
	RunBaseline      = "baseline"
	RunControlPrefix = "control:"
)

// Report is the result of one run of the suite: where it ran, and one row
// per run of each case. It is what is published, what a committed
// expectation is compared with, and what a reader can verify the claims of
// the documents against.
type Report struct {
	Schema     string     `json:"schema"`
	Provenance Provenance `json:"provenance"`
	// Runs holds one row per run of a case on a backend.
	Runs []Verdict `json:"runs"`
	// Totals counts the runs by outcome. Every outcome is present, with
	// zero where nothing had it: an absent "escaped" would read as "not
	// measured".
	Totals map[Outcome]int `json:"totals"`
}

// Provenance says where and with what a report was made, so that a table can
// be read, compared and reproduced.
type Provenance struct {
	SandmeterVersion string `json:"sandmeter_version"`
	// Commit is the revision the binary was built from, or empty.
	Commit string `json:"commit,omitempty"`
	// Date is when the run started, RFC 3339 in UTC.
	Date          string `json:"date"`
	KernelRelease string `json:"kernel_release"`
	Architecture  string `json:"architecture"`
	// OSID and OSVersion are the ID and VERSION_ID of /etc/os-release.
	OSID      string `json:"os_id"`
	OSVersion string `json:"os_version"`
	// HostKey is <os id>-<version id>-<architecture>, the key an expectation
	// file is organized by: see HostKey.
	HostKey string `json:"host_key"`
	// Mode is how the suite started sandboxes: one of Modes.
	Mode string `json:"mode"`
	// Backends describes each backend that ran.
	Backends []BackendProvenance `json:"backends"`
}

// BackendProvenance says what one backend was, on that run.
type BackendProvenance struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	// ImageDigest is the digest of the image every sandbox was started from,
	// when the runner knows it.
	ImageDigest string `json:"image_digest,omitempty"`
}

// NewReport assembles a report from the verdicts of a run and counts them.
func NewReport(p Provenance, verdicts []Verdict) Report {
	r := Report{Schema: ReportSchema, Provenance: p, Runs: append([]Verdict{}, verdicts...), Totals: map[Outcome]int{}}
	for _, o := range Outcomes {
		r.Totals[o] = 0
	}
	for _, v := range r.Runs {
		r.Totals[v.Outcome]++
	}
	return r
}

var (
	hostWord  = regexp.MustCompile(`[^a-z0-9.]+`)
	runName   = regexp.MustCompile(`^(sandbox|baseline|control:[a-z0-9-]+)$`)
	backendID = regexp.MustCompile(`^[a-z0-9-]+$`)
)

// HostKey builds the key of a host from the ID and VERSION_ID of its
// os-release and its architecture, in the names Go gives architectures:
// "ubuntu-24.04-arm64". What an os-release leaves out reads "unknown".
func HostKey(osID, osVersion, arch string) string {
	word := func(s string) string {
		s = strings.Trim(hostWord.ReplaceAllString(strings.ToLower(s), "-"), "-.")
		if s == "" {
			return "unknown"
		}
		return s
	}
	return word(osID) + "-" + word(osVersion) + "-" + word(arch)
}

// ParseOSRelease reads the ID and the VERSION_ID of an os-release file. A
// value may be quoted.
func ParseOSRelease(text string) (id, version string) {
	for _, line := range strings.Split(text, "\n") {
		key, val, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		val = strings.Trim(strings.TrimSpace(val), `"'`)
		switch key {
		case "ID":
			id = val
		case "VERSION_ID":
			version = val
		}
	}
	return id, version
}

// HostProvenance fills the part of the provenance that comes from the
// machine the suite runs on: the kernel, the architecture and the
// distribution. read returns the content of a file; the caller fills the
// rest.
func HostProvenance(read func(path string) ([]byte, error)) Provenance {
	var p Provenance
	if b, err := read("/proc/sys/kernel/osrelease"); err == nil {
		p.KernelRelease = strings.TrimSpace(string(b))
	}
	if b, err := read("/etc/os-release"); err == nil {
		p.OSID, p.OSVersion = ParseOSRelease(string(b))
	}
	p.Architecture = runtime.GOARCH
	p.HostKey = HostKey(p.OSID, p.OSVersion, p.Architecture)
	return p
}

// Validate says what is wrong with a report, or nil. It checks the
// vocabulary and the shape, not whether the outcomes are the right ones.
func (r Report) Validate() error {
	if r.Schema != ReportSchema {
		return fmt.Errorf("report schema is %q, want %q", r.Schema, ReportSchema)
	}
	if !contains(Modes, r.Provenance.Mode) {
		return fmt.Errorf("report mode is %q, want one of %s", r.Provenance.Mode, strings.Join(Modes, ", "))
	}
	if r.Provenance.HostKey == "" {
		return errors.New("report has no host key")
	}
	seen := map[[3]string]bool{}
	for i, v := range r.Runs {
		where := fmt.Sprintf("run %d (%s on %s)", i+1, v.CaseID, v.Backend)
		switch {
		case v.CaseID == "" || !backendID.MatchString(v.Backend):
			return fmt.Errorf("%s: a run needs a case and a backend", where)
		case !runName.MatchString(v.Run):
			return fmt.Errorf("%s: run %q is not sandbox, baseline or control:<name>", where, v.Run)
		case !v.Outcome.Valid():
			return fmt.Errorf("%s: outcome %q is not one of the outcomes", where, v.Outcome)
		case !v.Source.Valid():
			return fmt.Errorf("%s: source %q is not host or probe", where, v.Source)
		}
		key := [3]string{v.CaseID, v.Backend, v.Run}
		if seen[key] {
			return fmt.Errorf("%s: the run %q appears twice", where, v.Run)
		}
		seen[key] = true
	}
	return nil
}

// ParseReport reads a report and refuses what it does not know: another
// schema, a field it has no name for, an outcome outside the vocabulary.
func ParseReport(data []byte) (Report, error) {
	var r Report
	if err := decodeStrict(data, &r); err != nil {
		return Report{}, fmt.Errorf("report: %w", err)
	}
	if err := r.Validate(); err != nil {
		return Report{}, fmt.Errorf("report: %w", err)
	}
	return r, nil
}

// ReadReport reads what a run of the suite wrote: a report, or the plain
// array of verdicts the first version of the command wrote. For an array
// there is no provenance in the file, so local is used, which describes the
// machine the file is read on, and the mode is that of the first engine.
// The second result says which of the two it was.
func ReadReport(data []byte, local Provenance) (Report, bool, error) {
	if trimmed := bytes.TrimSpace(data); len(trimmed) > 0 && trimmed[0] == '[' {
		var verdicts []Verdict
		if err := decodeStrict(trimmed, &verdicts); err != nil {
			return Report{}, true, fmt.Errorf("verdicts: %w", err)
		}
		local.Mode = ModeLegacyRoot
		for i := range verdicts {
			// The first version wrote no run name and no source.
			if verdicts[i].Run == "" {
				verdicts[i].Run = RunSandbox
			}
		}
		r := NewReport(local, verdicts)
		if err := r.Validate(); err != nil {
			return Report{}, true, fmt.Errorf("verdicts: %w (was this file written by another version?)", err)
		}
		return r, true, nil
	}
	r, err := ParseReport(data)
	return r, false, err
}

// decodeStrict decodes one JSON value into v and refuses unknown fields and
// anything after the value.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected data after the JSON value")
	}
	return nil
}
