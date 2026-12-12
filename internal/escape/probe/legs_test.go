package probe

import (
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/escape"
)

// A verb that makes several checks names them after the legs of the case
// that calls it. A name the case does not declare stops the case as an
// instrument failure, and a leg the verb never names is never attempted.
func TestEveryCheckingVerbPrintsTheLegsOfItsCase(t *testing.T) {
	var shocker []string
	for _, c := range shockerChecks(handleTrial{}, false) {
		shocker = append(shocker, c.name)
	}
	verbChecks := map[string][]string{
		"shocker": shocker,
		// The names are in runCgroup1Agent, which mounts a filesystem and so
		// cannot be called here; TestClassifyCgroupMount covers its states.
		"cgroup1-agent": {"cgroup1-mount", "release-agent"},
	}
	cases, err := escape.Cases()
	if err != nil {
		t.Fatal(err)
	}
	for verb, checks := range verbChecks {
		found := false
		for _, c := range cases {
			if !strings.Contains(c.Script, "attempt_each "+verb) {
				continue
			}
			found = true
			var legs []string
			for _, l := range c.Legs {
				legs = append(legs, l.Name)
			}
			if strings.Join(legs, " ") != strings.Join(checks, " ") {
				t.Errorf("case %s declares legs %v, verb %s prints %v", c.ID, legs, verb, checks)
			}
		}
		if !found {
			t.Errorf("no case calls attempt_each %s", verb)
		}
	}
}
