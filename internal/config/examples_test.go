package config

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/policy"
)

const examples = "../../examples"

// examplePolicies are the policy files of the examples directory;
// exampleOperatorFile is the operator file that admits them.
var examplePolicies = []string{"default.toml", "proxy.toml", "ci.toml"}

const exampleOperatorFile = "operator-config.toml"

// exampleFirstSchema is the policy for the commands of this release, which
// read the first schema. The tests of cmd/sandmeter hold it to their parser.
const exampleFirstSchema = "allowlist.toml"

func readExample(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(examples, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// enforcingAll is a backend that enforces every control.
func enforcingAll() policy.Capabilities {
	controls := map[policy.ControlID]policy.Control{}
	for _, id := range policy.Controls {
		controls[id] = policy.Control{Enforced: true}
	}
	return policy.Capabilities{Backend: policy.BackendNative, Controls: controls}
}

// TestExamplesAreTheFilesThisTestKnows: a file added to the directory is
// held to the same checks as the others, or the test says so.
func TestExamplesAreTheFilesThisTestKnows(t *testing.T) {
	entries, err := os.ReadDir(examples)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	want := append([]string{exampleOperatorFile, exampleFirstSchema}, examplePolicies...)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the examples directory holds %q and this test checks %q", got, want)
	}
}

func TestExamplePoliciesParseAndRunUnderTheExampleOperatorFile(t *testing.T) {
	operator, err := Parse(readExample(t, exampleOperatorFile))
	if err != nil {
		t.Fatalf("%s is refused:\n%v", exampleOperatorFile, err)
	}
	for _, name := range examplePolicies {
		text := readExample(t, name)
		p, err := policy.Parse(text)
		if err != nil {
			t.Errorf("%s is refused:\n%v", name, err)
			continue
		}
		if !strings.Contains(string(text), "\nversion = 2\n") {
			t.Errorf("%s is not written in the second schema", name)
		}
		if vs := policy.Within(p, operator.Ceiling); len(vs) != 0 {
			t.Errorf("%s is not within the ceiling of %s:\n%s", name, exampleOperatorFile, vs)
		}
		n, unapplied, vs := policy.Resolve(p, operator.Ceiling, enforcingAll())
		if len(vs) != 0 || len(unapplied) != 0 {
			t.Errorf("%s does not resolve under %s: %v\n%s", name, exampleOperatorFile, unapplied, vs)
		}
		if _, err := n.Hash(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		// Each example says what it needs from the operator.
		if !strings.Contains(string(text), "# Needs from the operator") {
			t.Errorf("%s does not say what it needs from the operator", name)
		}
	}
}

func TestExampleDefaultIsTheDefaultPolicy(t *testing.T) {
	p, err := policy.Parse(readExample(t, "default.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if want := policy.Default(); !reflect.DeepEqual(p, want) {
		t.Errorf("default.toml reads as\n %+v\nand the default policy is\n %+v", p, want)
	}
	// It needs nothing from the operator: it runs without an operator file.
	if vs := policy.Within(p, Builtin().Ceiling); len(vs) != 0 {
		t.Errorf("default.toml is refused under the built-in ceiling:\n%s", vs)
	}
	// Every key of the schema is in the file, set or shown in a comment.
	text := string(readExample(t, "default.toml"))
	for _, key := range []string{
		"version =", "cpu =", "memory =", "pids =", "wall =", "# disk =", "upper =", "mode =", "# allow =",
		"read_only_root =", "profile =", "# env =", "# env_pass =", "# workdir =", "# exclude =",
	} {
		if !strings.Contains(text, "\n"+key) {
			t.Errorf("default.toml does not show the key %q", key)
		}
	}
}

// TestExamplesNeedWhatTheySay: the two examples that say they need an
// operator file are refused without one, for the reasons they give.
func TestExamplesNeedWhatTheySay(t *testing.T) {
	for name, want := range map[string][]string{
		"proxy.toml": {"limits.memory", "limits.wall", "network.mode"},
		"ci.toml":    {"limits.cpu", "limits.memory", "limits.pids", "limits.wall", "limits.disk"},
	} {
		p, err := policy.Parse(readExample(t, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := policy.Within(p, Builtin().Ceiling).Keys(); !reflect.DeepEqual(got, want) {
			t.Errorf("under the built-in ceiling %s violates %q, want %q", name, got, want)
		}
	}
}

func TestExampleOperatorFile(t *testing.T) {
	c, err := Parse(readExample(t, exampleOperatorFile))
	if err != nil {
		t.Fatal(err)
	}
	// The images that proxy.toml names are covered by a pattern.
	proxy := string(readExample(t, "proxy.toml"))
	for _, image := range []string{"docker.io/library/python:3.13-alpine", "docker.io/library/node:22-alpine", "docker.io/library/golang:1.27-alpine"} {
		if !strings.Contains(proxy, image) {
			t.Errorf("proxy.toml no longer names %s", image)
		}
		repository := image[:strings.LastIndex(image, ":")]
		covered := false
		for _, pattern := range c.Images.Allow {
			covered = covered || pattern == repository+":*"
		}
		if !covered {
			t.Errorf("%s allows %q, which does not cover %s", exampleOperatorFile, c.Images.Allow, image)
		}
	}
	// What the file leaves out keeps its built-in value.
	b := Builtin()
	if c.Home != b.Home || c.IDBase != b.IDBase || !reflect.DeepEqual(c.Backends, b.Backends) || c.Budgets != b.Budgets || c.Floor != b.Floor {
		t.Errorf("keys the example leaves out changed: %+v", c)
	}
	if c.CeilingSHA256 == b.CeilingSHA256 {
		t.Error("the example ceiling has the hash of the built-in one")
	}
}
