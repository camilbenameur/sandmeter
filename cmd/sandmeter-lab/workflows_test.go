package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The two workflows that run the lab are not run by anything that fails a
// change: one runs on a push to the main branch and the other by hand. So a
// flag renamed here would break them silently until their next run. This
// test reads the workflows and holds them to the command line the binary
// accepts, and to the rules every workflow of the repository follows.

var (
	pinnedUse    = regexp.MustCompile(`^\s*-?\s*uses:\s+\S+@[0-9a-f]{40}\s+#\s+v\d\S*\s*$`)
	anyUse       = regexp.MustCompile(`^\s*-?\s*uses:`)
	labCommand   = regexp.MustCompile(`sandmeter-lab\s+(bench|eval-agent|report)\b`)
	flagArgument = regexp.MustCompile(`^-[a-z][a-z0-9-]*$`)
	helpedFlag   = regexp.MustCompile(`(?m)^\s+-([a-z][a-z0-9-]*)\b`)
)

// flagsOf returns the flags that "sandmeter-lab <command> -h" lists.
func flagsOf(t *testing.T, command string) map[string]bool {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{command, "-h"}, &stdout, &stderr); code != 0 {
		t.Fatalf("%s -h exited %d: %s", command, code, stderr.String())
	}
	flags := map[string]bool{"h": true, "help": true}
	// A command without flags has no section for them.
	_, list, ok := strings.Cut(stderr.String(), "\nflags:\n")
	if !ok && command != "report" {
		t.Fatalf("%s -h has no flags section:\n%s", command, stderr.String())
	}
	for _, m := range helpedFlag.FindAllStringSubmatch(list, -1) {
		flags[m[1]] = true
	}
	return flags
}

// labFlags returns, for each invocation of the lab in a workflow, the
// command it runs and the flags it passes. A shell command may continue on
// the next line after a backslash and may be piped on.
func labFlags(script string) (found []struct {
	command string
	flags   []string
}) {
	script = strings.ReplaceAll(script, "\\\n", " ")
	for _, line := range strings.Split(script, "\n") {
		m := labCommand.FindStringSubmatchIndex(line)
		if m == nil {
			continue
		}
		call := struct {
			command string
			flags   []string
		}{command: line[m[2]:m[3]]}
		rest, _, _ := strings.Cut(line[m[3]:], "|")
		for _, word := range strings.Fields(rest) {
			if flagArgument.MatchString(word) {
				call.flags = append(call.flags, strings.TrimPrefix(word, "-"))
			}
		}
		found = append(found, call)
	}
	return found
}

func TestLabWorkflowsPassOnlyFlagsTheBinaryHas(t *testing.T) {
	known := map[string]map[string]bool{}
	for _, name := range []string{"bench", "eval-agent", "report"} {
		known[name] = flagsOf(t, name)
	}
	for _, name := range []string{"measure.yml", "eval-agent.yml"} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", name))
			if err != nil {
				t.Fatal(err)
			}
			calls := labFlags(string(data))
			if len(calls) == 0 {
				t.Fatalf("%s does not run the lab", name)
			}
			for _, call := range calls {
				for _, flag := range call.flags {
					if !known[call.command][flag] {
						t.Errorf("%s runs \"sandmeter-lab %s\" with -%s, which the command does not have", name, call.command, flag)
					}
				}
			}
		})
	}
}

func TestLabWorkflowsFollowTheRulesOfEveryWorkflow(t *testing.T) {
	for _, name := range []string{"measure.yml", "eval-agent.yml"} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", name))
			if err != nil {
				t.Fatal(err)
			}
			text := string(data)
			uses := 0
			for _, line := range strings.Split(text, "\n") {
				if !anyUse.MatchString(line) {
					continue
				}
				uses++
				if !pinnedUse.MatchString(line) {
					t.Errorf("%s: %q is not pinned to a full commit with its version as a comment", name, strings.TrimSpace(line))
				}
			}
			if uses == 0 {
				t.Errorf("%s uses no action: the test would pass on a file it does not read", name)
			}
			if !strings.Contains(text, "runs-on: ubuntu-24.04\n") || strings.Contains(text, "ubuntu-latest") {
				t.Errorf("%s: the runner must be named ubuntu-24.04", name)
			}
			if !strings.Contains(text, "set -o pipefail") {
				t.Errorf("%s: a pipeline that tees the run must fail when the run fails (set -o pipefail)", name)
			}
			if !strings.Contains(text, "retention-days: 90") {
				t.Errorf("%s: artifacts are kept 90 days", name)
			}
		})
	}
}
