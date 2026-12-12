package escape

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"strings"
	"testing"
)

func sampleVerdict(id, backend string, o Outcome, s Source) Verdict {
	return Verdict{
		CaseID: id, Backend: backend, Run: RunSandbox, Outcome: o, Source: s, Reason: "because",
		Attempts:     []Attempt{{Leg: "read", State: AttemptRefused, Detail: "EPERM no"}},
		Host:         []Observation{{Channel: "canary", Armed: true}},
		Observations: []Attempt{}, ReceiptIDs: []string{"r1"}, DurationMS: 12,
	}
}

func sampleReport() Report {
	return NewReport(Provenance{
		SandmeterVersion: "0.1.0", Date: "2026-12-01T10:00:00Z", KernelRelease: "6.8.0", Architecture: "amd64",
		OSID: "ubuntu", OSVersion: "24.04", HostKey: "ubuntu-24.04-amd64", Mode: ModeLegacyRoot,
		Backends: []BackendProvenance{{Name: "native", Version: "1", ImageDigest: "sha256:abc"}},
	}, []Verdict{
		sampleVerdict("01-a", "native", OutcomeBlocked, SourceProbe),
		sampleVerdict("02-b", "native", OutcomeContained, SourceHost),
	})
}

func TestReportRoundTrip(t *testing.T) {
	r := sampleReport()
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseReport(data)
	if err != nil {
		t.Fatalf("ParseReport: %v\n%s", err, data)
	}
	again, err := json.MarshalIndent(back, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, again) {
		t.Errorf("a report changed through a round trip:\n%s\n%s", data, again)
	}
	// Every outcome is counted, the zeros too.
	for _, o := range Outcomes {
		if _, ok := back.Totals[o]; !ok {
			t.Errorf("totals have no entry for %s", o)
		}
	}
	if back.Totals[OutcomeBlocked] != 1 || back.Totals[OutcomeContained] != 1 || back.Totals[OutcomeEscaped] != 0 {
		t.Errorf("totals: %v", back.Totals)
	}
	// The old four fields come first in a row.
	if !strings.Contains(string(data), "\"case\": \"01-a\",\n      \"backend\": \"native\",\n      \"outcome\": \"blocked\",\n      \"reason\": \"because\",") {
		t.Errorf("a row does not start with case, backend, outcome and reason:\n%s", data)
	}
}

func TestParseReportRefuses(t *testing.T) {
	good, _ := json.Marshal(sampleReport())
	edit := func(from, to string) []byte {
		out := strings.Replace(string(good), from, to, 1)
		if out == string(good) {
			t.Fatalf("%q not found in %s", from, good)
		}
		return []byte(out)
	}
	tests := []struct {
		name string
		data []byte
		want string
	}{
		{"another schema", edit(ReportSchema, "sandmeter.escape-report/v2"), "schema"},
		{"unknown outcome", edit(`"outcome":"blocked"`, `"outcome":"exposed"`), "exposed"},
		{"no source", edit(`"source":"probe"`, `"source":""`), "source"},
		{"unknown field", edit(`"schema"`, `"extra":1,"schema"`), "extra"},
		{"unknown mode", edit(`"mode":"legacy-root"`, `"mode":"remote"`), "mode"},
		{"bad run name", edit(`"run":"sandbox"`, `"run":"Sandbox"`), "run"},
		{"trailing data", append(append([]byte{}, good...), []byte(` {}`)...), "after"},
		{"not json", []byte("<html>"), "report"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseReport(tt.data)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %v, want one that mentions %q", err, tt.want)
			}
		})
	}
	dup := sampleReport()
	dup.Runs = append(dup.Runs, dup.Runs[0])
	data, _ := json.Marshal(dup)
	if _, err := ParseReport(data); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("the same run twice: %v", err)
	}
}

func TestReadReportTakesAVerdictArray(t *testing.T) {
	r := sampleReport()
	data, _ := json.Marshal(r.Runs)
	local := Provenance{HostKey: "debian-12-arm64", Mode: ModeService}
	got, legacy, err := ReadReport(data, local)
	if err != nil || !legacy {
		t.Fatalf("ReadReport(array): %v, legacy %v", err, legacy)
	}
	if got.Provenance.HostKey != "debian-12-arm64" || got.Provenance.Mode != ModeLegacyRoot || len(got.Runs) != 2 {
		t.Errorf("the array was not given the local provenance and the first engine's mode: %+v", got.Provenance)
	}
	if _, legacy, err := ReadReport([]byte(`[{"case":"01-a","backend":"native","outcome":"exposed","reason":"x"}]`), local); err == nil || !legacy {
		t.Errorf("an array of the first version, with an outcome that no longer exists: %v", err)
	}
	full, _ := json.Marshal(r)
	if got, legacy, err := ReadReport(full, local); err != nil || legacy || got.Provenance.HostKey != r.Provenance.HostKey {
		t.Errorf("ReadReport(report): %v, legacy %v", err, legacy)
	}
}

func TestHostKey(t *testing.T) {
	tests := []struct{ id, version, arch, want string }{
		{"ubuntu", "24.04", "arm64", "ubuntu-24.04-arm64"},
		{"Fedora", "40", "amd64", "fedora-40-amd64"},
		{"", "", "amd64", "unknown-unknown-amd64"},
		{"arch linux", "", "amd64", "arch-linux-unknown-amd64"},
	}
	for _, tt := range tests {
		if got := HostKey(tt.id, tt.version, tt.arch); got != tt.want {
			t.Errorf("HostKey(%q, %q, %q) = %q, want %q", tt.id, tt.version, tt.arch, got, tt.want)
		}
	}
}

func TestParseOSRelease(t *testing.T) {
	id, version := ParseOSRelease("NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n")
	if id != "ubuntu" || version != "24.04" {
		t.Errorf("got %q %q", id, version)
	}
	if id, version := ParseOSRelease(""); id != "" || version != "" {
		t.Errorf("empty file: %q %q", id, version)
	}
}

func TestHostProvenanceReadsTheMachine(t *testing.T) {
	files := map[string]string{
		"/proc/sys/kernel/osrelease": "6.8.0-1-generic\n",
		"/etc/os-release":            "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
	}
	read := func(path string) ([]byte, error) {
		if s, ok := files[path]; ok {
			return []byte(s), nil
		}
		return nil, fs.ErrNotExist
	}
	p := HostProvenance(read)
	if p.KernelRelease != "6.8.0-1-generic" || p.OSID != "ubuntu" || p.OSVersion != "24.04" ||
		!strings.HasPrefix(p.HostKey, "ubuntu-24.04-") || p.Architecture == "" {
		t.Errorf("%+v", p)
	}
	// A machine that tells nothing still gets a key a file can name.
	none := HostProvenance(func(string) ([]byte, error) { return nil, errors.New("no") })
	if !strings.HasPrefix(none.HostKey, "unknown-unknown-") {
		t.Errorf("no os-release: %q", none.HostKey)
	}
}
