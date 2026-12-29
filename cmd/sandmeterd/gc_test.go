package main

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/exit"
	"github.com/camilbenameur/sandmeter/internal/reclaim"
)

func TestCommandLine(t *testing.T) {
	type want struct {
		code   int
		stderr string
	}
	cases := map[string]want{
		"gc now":  {exit.Usage, `unexpected argument "now"`},
		"collect": {exit.Usage, `unknown command "collect"`},
		"serve":   {exit.Failure, "not built in this version"},
		"":        {exit.Failure, "not built in this version"},
	}
	if os.Geteuid() != 0 {
		cases["gc"] = want{exit.Failed, "run it as root"}
	}
	for line, want := range cases {
		var stdout, stderr strings.Builder
		code := run(strings.Fields(line), &stdout, &stderr)
		if code != want.code || !strings.Contains(stderr.String(), want.stderr) || stdout.Len() != 0 {
			t.Errorf("%q: exit %d, stdout %q, stderr %q; want %d and %q", line, code, stdout.String(), stderr.String(), want.code, want.stderr)
		}
	}
}

func TestReportOfGC(t *testing.T) {
	var stdout, stderr strings.Builder
	report := reclaim.Report{Sandboxes: []string{"0123456789ab"}, Networks: []int{0, 3}, Unknown: []string{"/run/sandmeter/net/1"}}
	if code := printReport(report, nil, &stdout, &stderr); code != exit.OK {
		t.Errorf("exit %d, want %d: what is left alone is no failure", code, exit.OK)
	}
	if want := "removed sandbox 0123456789ab\nremoved network 0\nremoved network 3\n"; stdout.String() != want {
		t.Errorf("stdout %q, want %q", stdout.String(), want)
	}
	if !strings.Contains(stderr.String(), "/run/sandmeter/net/1") {
		t.Errorf("stderr %q does not name what is left", stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	code := printReport(reclaim.Report{Sandboxes: []string{"0123456789ab"}}, errors.New("sandbox ba9876543210: device busy"), &stdout, &stderr)
	if code != exit.Failed || !strings.Contains(stderr.String(), "ba9876543210") || !strings.Contains(stdout.String(), "0123456789ab") {
		t.Errorf("a partial sweep: exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
}
