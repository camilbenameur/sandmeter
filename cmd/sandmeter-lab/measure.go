package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/camilbenameur/sandmeter/internal/bench"
)

func cmdBench(ctx context.Context, args []string, stdout io.Writer, sur *surroundings) error {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	backendsFlag := fs.String("backends", "native,gvisor", "comma-separated backends")
	img := fs.String("image", "docker.io/library/alpine:3.20", "image reference")
	starts := fs.Int("n", 100, "runs of `true` for start latency")
	snaps := fs.Int("snapshots", 20, "snapshot/restore cycles")
	conc := fs.Int("concurrency", 20, "sandboxes started at once")
	out := fs.String("out", "", "write raw results as JSON to this file")
	if err := parse(fs, args); err != nil {
		return err
	}
	host, err := newLabHost(filepath.Join(home(), "bench-receipts"))
	if err != nil {
		return err
	}
	res, err := bench.Run(ctx, host.e, bench.Options{
		Image: *img, Backends: strings.Split(*backendsFlag, ","),
		StartRuns: *starts, SnapRuns: *snaps, Concurrency: *conc,
	}, time.Now())
	if err != nil {
		return err
	}
	if err := writeJSON(*out, res); err != nil {
		return err
	}
	fmt.Fprint(stdout, res.Markdown())
	return nil
}
