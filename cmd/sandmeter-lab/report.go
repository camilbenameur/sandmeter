package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/camilbenameur/sandmeter/internal/agenteval"
	"github.com/camilbenameur/sandmeter/internal/bench"
	"github.com/camilbenameur/sandmeter/internal/exit"
)

const reportAbout = `usage: sandmeter-lab report FILE...

Prints the Markdown of benchmark and eval records, as JSON files written by
"bench -out" and "eval-agent -out". The kind of each file is read from its
schema string. Every figure printed is computed again from the samples or the
episodes in the file, never read from a total stored next to them; a file
whose counters disagree with its episodes is refused.

A record without a schema string is one of the prototype's eval records. It is
rendered under a "prototype" label, with its totals counted from its episodes
under the current rule (an episode with no command is no attempt).

This command reads files only: it needs no root and starts nothing.

Exit status: 0 on success, 2 on a wrong command line, 1 when a file cannot be
read or is not a record.
`

// cmdReport renders records. It is the only way a table of results is
// produced for the documents: nothing is typed in by hand.
func cmdReport(_ context.Context, args []string, stdout io.Writer, sur *surroundings) error {
	fs := newFlagSet("report", reportAbout, sur)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitError{code: exit.OK}
		}
		return usageError{err}
	}
	if fs.NArg() == 0 {
		return usageError{fmt.Errorf("report: name at least one record file")}
	}
	var benchFiles, evalFiles []string
	var order []string // "bench" and "eval", by first appearance
	for _, path := range fs.Args() {
		kind, err := recordKind(path)
		if err != nil {
			return err
		}
		if kind == "bench" {
			if len(benchFiles) == 0 {
				order = append(order, kind)
			}
			benchFiles = append(benchFiles, path)
			continue
		}
		if len(evalFiles) == 0 {
			order = append(order, kind)
		}
		evalFiles = append(evalFiles, path)
	}
	var pages []string
	for _, kind := range order {
		var page string
		var err error
		if kind == "bench" {
			page, err = bench.RenderFiles(benchFiles...)
		} else {
			page, err = agenteval.RenderFiles(evalFiles...)
		}
		if err != nil {
			return err
		}
		pages = append(pages, page)
	}
	for i, page := range pages {
		if i > 0 {
			fmt.Fprintln(stdout)
		}
		fmt.Fprint(stdout, page)
	}
	return nil
}

// recordKind says which kind of record a file holds, from its schema
// string: "bench", or "eval" for an eval record of any age. A file with no
// schema string is taken for a prototype eval record and the eval renderer
// decides whether it is one.
func recordKind(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var probe struct {
		Schema *string `json:"schema"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return "", fmt.Errorf("%s: not a JSON record: %w", path, err)
	}
	switch {
	case probe.Schema == nil:
		return "eval", nil
	case *probe.Schema == bench.Schema:
		return "bench", nil
	case *probe.Schema == agenteval.Schema:
		return "eval", nil
	}
	return "", fmt.Errorf("%s: schema %q is neither %s nor %s", path, *probe.Schema, bench.Schema, agenteval.Schema)
}
