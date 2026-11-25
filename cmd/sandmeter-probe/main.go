// Command sandmeter-probe is the static helper the escape harness installs
// in a sandbox beside the case scripts, which call it for what a shell
// cannot do or cannot report. All of its code, and the contract of its
// verbs and exit statuses, is in internal/escape/probe.
//
// Build it without cgo, so that the one file runs in any image:
//
//	CGO_ENABLED=0 go build ./cmd/sandmeter-probe
package main

import "github.com/camilbenameur/sandmeter/internal/escape/probe"

func main() {
	probe.Main()
}
