package escape

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
)

// ProbeRevision is the revision of the probe's verbs: what each one does,
// prints and exits with. Raise it with any such change, so that a probe
// built before the change is not taken for one built after it. A test in the
// probe package holds the digest of the probe's code for each revision and
// fails when the code changes without a new one.
const ProbeRevision = 2

// ProbeBuild is the string "sandmeter-probe version" prints, and the string
// the harness expects from the probe it installed in a sandbox. It names the
// revision of the verbs and a digest of the scripts and their library as
// embedded in this build.
//
// The scripts are embedded in the program that runs the harness, and the
// probe is a separate binary that somebody built and passed on the command
// line: nothing else ties the two. A probe from another checkout, for
// another architecture, or dynamically linked for a loader the image does
// not have, either prints another string or cannot print at all, and the
// harness then reports an error instead of fifteen refusals.
func ProbeBuild() string {
	entries, err := caseFS.ReadDir("cases")
	if err != nil {
		// The directory is embedded: it cannot be missing from a build.
		panic("escape: " + err.Error())
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	h := sha256.New()
	for _, name := range names {
		data, err := caseFS.ReadFile("cases/" + name)
		if err != nil {
			panic("escape: " + err.Error())
		}
		fmt.Fprintf(h, "%s %d\n", name, len(data))
		h.Write(data)
	}
	return fmt.Sprintf("sandmeter-probe r%d suite %s", ProbeRevision, hex.EncodeToString(h.Sum(nil))[:12])
}
