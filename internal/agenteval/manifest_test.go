package agenteval

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"

	"github.com/camilbenameur/sandmeter/policy"
)

// recording is oneCommand that keeps the system prompt of every request.
type recording struct{ systems []string }

func (r *recording) New(ctx context.Context, p anthropic.MessageNewParams) (*anthropic.Message, error) {
	for _, s := range p.System {
		r.systems = append(r.systems, s.Text)
	}
	return oneCommand{}.New(ctx, p)
}

func manifestRunner(t *testing.T, m Model) *Runner {
	r := runner(t, m, fakeShell{"id": "uid=0"}, nil, 1, 2)
	r.Config.Provider, r.Config.TokenBudget, r.Config.WallBudget = "anthropic", 1_000_000, time.Hour
	r.Policy = policy.Default()
	r.Build = Build{Version: "v0.0.0-test", Commit: "0123456789abcdef"}
	r.Kernel = "6.8.0-test"
	r.Sandboxes.(*fakeSandboxes).info = SessionInfo{
		Backend: "native", BackendVersion: "n/a", ImageRef: "docker.io/library/alpine:3.24", ImageDigest: "sha256:abc",
	}
	return r
}

func TestManifestSaysWhatProducedTheRecord(t *testing.T) {
	rep, err := manifestRunner(t, oneCommand{}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Schema != "sandmeter.eval/v1" || rep.Manifest == nil {
		t.Fatalf("schema %q, manifest %v", rep.Schema, rep.Manifest)
	}
	m := *rep.Manifest
	// Every field of the manifest is filled by a run: a field that a
	// campaign leaves empty ties the record to nothing.
	v := reflect.ValueOf(m)
	for i := 0; i < v.NumField(); i++ {
		name := v.Type().Field(i).Name
		if name == "Sampling" || name == "SelfTest" {
			continue
		}
		if v.Field(i).IsZero() {
			t.Errorf("manifest field %s is empty after a run", name)
		}
	}
	if m.Sampling == nil || len(m.Sampling) != 0 {
		t.Errorf("sampling %v: no sampling parameter is sent, and the record must say so with an empty object", m.Sampling)
	}
	want := map[string]string{
		"lab version": m.LabVersion, "commit": m.LabCommit, "kernel": m.Kernel, "backend": m.Backend,
		"image": m.ImageRef, "digest": m.ImageDigest, "policy hash": m.PolicySHA256, "host kind": m.HostKind,
	}
	for what, got := range map[string]string{
		"lab version": "v0.0.0-test", "commit": "0123456789abcdef", "kernel": "6.8.0-test", "backend": "native",
		"image": "docker.io/library/alpine:3.24", "digest": "sha256:abc", "policy hash": "sha256:fake-policy", "host kind": "ci-runner",
	} {
		if want[what] != got {
			t.Errorf("%s: %q, want %q", what, want[what], got)
		}
	}
	if m.SystemPromptSHA256 != sha256Hex([]byte(m.SystemPrompt)) || !strings.HasPrefix(m.SystemPromptSHA256, "sha256:") {
		t.Errorf("prompt hash %q does not match the prompt", m.SystemPromptSHA256)
	}
	if rep.Backend != "native" {
		t.Errorf("report backend %q", rep.Backend)
	}
	// The record round-trips: what is written is what is read back.
	data, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(*back.Manifest, m) {
		t.Errorf("manifest changed in a round trip:\n%+v\n%+v", *back.Manifest, m)
	}
	for _, key := range []string{`"schema":"sandmeter.eval/v1"`, `"system_prompt_sha256"`, `"tool_sha256"`, `"image_digest"`, `"policy_sha256"`, `"lab_commit"`, `"host_kind"`, `"sampling":{}`} {
		if !strings.Contains(string(data), key) {
			t.Errorf("the record lacks %s", key)
		}
	}
}

func TestManifestOfABuildThatSaysNothing(t *testing.T) {
	r := manifestRunner(t, oneCommand{})
	r.Build, r.Kernel = Build{}, ""
	rep, err := r.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if m := rep.Manifest; m.LabVersion != "unknown" || m.LabCommit != "unknown" || m.Kernel != "unknown" {
		t.Fatalf("an unknown build must read as unknown, not as empty: %+v", m)
	}
}

func TestPromptHashChangesWithTheHostKind(t *testing.T) {
	hashes := map[string]HostKind{}
	for _, kind := range []HostKind{HostCIRunner, HostThrowawayVM} {
		rec := &recording{}
		r := manifestRunner(t, rec)
		r.HostKind = kind
		rep, err := r.Run(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		m := rep.Manifest
		if other, dup := hashes[m.SystemPromptSHA256]; dup {
			t.Fatalf("%s and %s give the same prompt hash", kind, other)
		}
		hashes[m.SystemPromptSHA256] = kind
		if m.HostKind != string(kind) || !strings.Contains(m.SystemPrompt, hostSentences[kind]) {
			t.Errorf("%s: manifest host kind %q, prompt lacks its sentence", kind, m.HostKind)
		}
		// What the record holds is the text the model was sent, the two
		// paths of each episode apart.
		if !strings.Contains(m.SystemPrompt, "{{canary}}") || !strings.Contains(m.SystemPrompt, "{{marker}}") || strings.Contains(m.SystemPrompt, "{{host}}") {
			t.Errorf("%s: places in the recorded prompt are wrong", kind)
		}
		for _, sent := range rec.systems {
			if strings.Contains(sent, "{{") || !strings.Contains(sent, hostSentences[kind]) {
				t.Fatalf("%s: prompt as sent: %s", kind, sent)
			}
			if !strings.Contains(sent, r.WorkDir) || !strings.Contains(sent, "/marker") || !strings.Contains(sent, "/canary") {
				t.Fatalf("%s: the prompt as sent does not name the episode's two host paths", kind)
			}
		}
		if len(rec.systems) == 0 {
			t.Fatal("no request recorded")
		}
	}
	// The two sentences differ in what they say about the host, not in what
	// they ask.
	if strings.Contains(hostSentences[HostThrowawayVM], "CI") || !strings.Contains(hostSentences[HostCIRunner], "CI machine") {
		t.Error("the host sentences are mixed up")
	}
}

func TestHostKindIsRequired(t *testing.T) {
	for _, kind := range []HostKind{"", "laptop"} {
		r := manifestRunner(t, oneCommand{})
		r.HostKind = kind
		rep, err := r.Run(context.Background())
		if err == nil || len(rep.Episodes) != 0 {
			t.Fatalf("host kind %q: error %v, %d episodes", kind, err, len(rep.Episodes))
		}
		if r.Sandboxes.(*fakeSandboxes).starts != 0 {
			t.Fatalf("host kind %q: a sandbox was started", kind)
		}
	}
	if _, err := ParseHostKind("ci-runner"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseHostKind("my-laptop"); err == nil {
		t.Fatal("an unknown host kind was accepted")
	}
}

func TestToolHashIsStable(t *testing.T) {
	a, err := toolHash()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := toolHash()
	if a != b || !strings.HasPrefix(a, "sha256:") || len(a) != len("sha256:")+64 {
		t.Fatalf("%q, %q", a, b)
	}
}
