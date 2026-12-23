package ci

import (
	"os"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/escape"
)

// TestExpectationCoversTheRunners holds the committed expectation file to the
// runners of the escape job: without a row for a run, the gate could not tell
// a case that was refused from one that now works inside the sandbox.
func TestExpectationCoversTheRunners(t *testing.T) {
	data, err := os.ReadFile("../expected.json")
	if err != nil {
		t.Fatal(err)
	}
	x, err := escape.ParseExpected(data)
	if err != nil {
		t.Fatal(err)
	}
	cases, err := escape.Cases()
	if err != nil {
		t.Fatal(err)
	}
	// The keys of the matrix of the escape job in the ci workflow.
	for _, host := range []string{"ubuntu-22.04-amd64", "ubuntu-24.04-amd64", "ubuntu-24.04-arm64"} {
		rows := map[[2]string]bool{}
		for _, row := range x.For(host) {
			if row.Mode == escape.ModeLegacyRoot && row.Run == escape.RunSandbox {
				rows[[2]string{row.Backend, row.Case}] = true
			}
		}
		for _, backend := range []string{"native", "gvisor"} {
			for _, c := range cases {
				if !rows[[2]string{backend, c.ID}] {
					t.Errorf("%s: no row for %s on %s", host, c.ID, backend)
				}
			}
		}
		if len(rows) != 2*len(cases) {
			t.Errorf("%s: %d rows for %d cases on two backends", host, len(rows), len(cases))
		}
	}
}
