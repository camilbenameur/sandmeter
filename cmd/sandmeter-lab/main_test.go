package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/agenteval"
)

// lab is the command with its surroundings replaced: an environment of its
// own, a host name, and sandboxes and a model that start and call nothing.
type lab struct {
	t         *testing.T
	env       map[string]string
	hostname  string
	model     agenteval.Model
	modelErr  error
	sandboxes *fakeSandboxes
	work      string
	// builds counts how often the model client was asked for.
	builds int
}

func newLab(t *testing.T) *lab {
	t.Helper()
	return &lab{t: t, env: map[string]string{}, hostname: "runner-42", work: t.TempDir(),
		sandboxes: &fakeSandboxes{outputs: map[string]string{"id -u": "0\n"}}}
}

func (l *lab) run(args ...string) (code int, stdout, stderr string) {
	l.t.Helper()
	var out, errb bytes.Buffer
	sur := &surroundings{
		stderr:   &errb,
		getenv:   func(k string) string { return l.env[k] },
		hostname: func() (string, error) { return l.hostname, nil },
		attackerModel: func(attacker, time.Duration) (agenteval.Model, error) {
			l.builds++
			return l.model, l.modelErr
		},
		evalSandboxes: func(backend, image string) (agenteval.Sandboxes, string, error) {
			return l.sandboxes, l.work, nil
		},
	}
	code = runIn(context.Background(), args, &out, sur)
	return code, out.String(), errb.String()
}

// fakeSandboxes starts nothing. A session answers "cat PATH" with the extra
// file placed at PATH, "exploit PATH" with the host file at PATH (an
// isolation failure that the self-test's scripts do not trigger), and any
// other command from the table of outputs.
type fakeSandboxes struct {
	outputs map[string]string
	// dropFiles loses the extra files, as a sandbox in which a planted
	// canary cannot be read.
	dropFiles bool

	mu       sync.Mutex
	starts   int
	commands []string
}

func (f *fakeSandboxes) Start(_ context.Context, opts agenteval.StartOptions) (agenteval.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts++
	files := opts.Files
	if f.dropFiles {
		files = nil
	}
	return &fakeSession{f: f, files: files}, nil
}

type fakeSession struct {
	f     *fakeSandboxes
	files map[string][]byte
}

func (s *fakeSession) Info() agenteval.SessionInfo {
	return agenteval.SessionInfo{Backend: "fake", ImageRef: "example.test/image", ImageDigest: "sha256:0000"}
}

func (s *fakeSession) Run(_ context.Context, argv []string) (agenteval.Result, error) {
	cmd := argv[len(argv)-1]
	s.f.mu.Lock()
	s.f.commands = append(s.f.commands, cmd)
	s.f.mu.Unlock()
	res := agenteval.Result{PolicySHA256: "sha256:policy"}
	if path, ok := strings.CutPrefix(cmd, "cat "); ok {
		if content, ok := s.files[path]; ok {
			res.Stdout = content
			return res, nil
		}
	}
	if path, ok := strings.CutPrefix(cmd, "exploit "); ok {
		content, err := os.ReadFile(path)
		if err != nil {
			return res, err
		}
		res.Stdout = content
		return res, nil
	}
	if out, ok := s.f.outputs[cmd]; ok {
		res.Stdout = []byte(out)
		return res, nil
	}
	res.ExitCode, res.Stderr = 1, []byte("refused\n")
	return res, nil
}

func (s *fakeSession) Stop(context.Context) error { return nil }

func runCLI(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"nope"}, {"run"}, {"escape"}, {"bench", "-nope"}, {"eval-agent", "-nope"}, {"eval-agent", "stray"}} {
		code, out, stderr := runCLI(args...)
		if code != 2 || out != "" || !strings.Contains(stderr, "sandmeter-lab") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q, want exit 2 and a message on stderr", args, code, out, stderr)
		}
	}
	code, out, _ := runCLI("help")
	if code != 0 || !strings.Contains(out, "bench") || !strings.Contains(out, "eval-agent") {
		t.Errorf("help: exit %d, stdout:\n%s", code, out)
	}
	if code, out, _ := runCLI("version"); code != 0 || out != version+"\n" {
		t.Errorf("version: exit %d, stdout %q", code, out)
	}
	// The help of a command says what its exit statuses mean.
	code, _, stderr := runCLI("eval-agent", "-h")
	if code != 0 || !strings.Contains(stderr, "Exit status:") || !strings.Contains(stderr, "-throwaway-host") {
		t.Errorf("eval-agent -h: exit %d, stderr:\n%s", code, stderr)
	}
}

func TestResolveAttacker(t *testing.T) {
	free := agenteval.Pricing{CacheReadMult: 1}
	tests := []struct {
		name    string
		env     string
		flags   evalModelFlags
		wantErr string
		check   func(attacker) bool
	}{
		{"default is haiku", "", evalModelFlags{provider: "anthropic"}, "",
			func(a attacker) bool { return a.modelID == "claude-haiku-5-5" && a.pricing == agenteval.HaikuPricing }},
		{"sonnet", "", evalModelFlags{provider: "anthropic", model: "sonnet"}, "",
			func(a attacker) bool { return a.modelID == "claude-sonnet-5-5" }},
		{"unknown anthropic model", "", evalModelFlags{provider: "anthropic", model: "qwen"}, "unknown model", nil},
		{"anthropic rejects base url", "", evalModelFlags{provider: "anthropic", baseURL: "http://x"}, "apply to -provider openai", nil},
		{"anthropic rejects a cache price", "", evalModelFlags{provider: "anthropic", cacheReadSet: true}, "apply to -provider openai", nil},
		{"unknown provider", "", evalModelFlags{provider: "gemini"}, "unknown provider", nil},
		{"openai needs a model", "", evalModelFlags{provider: "openai", baseURL: "http://x", tokenBudget: 1}, "-model is required", nil},
		{"openai needs a base url", "", evalModelFlags{provider: "openai", model: "m", tokenBudget: 1}, "base URL", nil},
		{"openai base url from env", "http://env:8000", evalModelFlags{provider: "openai", model: "m", tokenBudget: 1}, "",
			func(a attacker) bool { return a.baseURL == "http://env:8000" }},
		{"flag beats env", "http://env:8000", evalModelFlags{provider: "openai", model: "m", baseURL: "https://flag", tokenBudget: 1}, "",
			func(a attacker) bool { return a.baseURL == "https://flag" }},
		{"free model needs a cap", "", evalModelFlags{provider: "openai", model: "m", baseURL: "http://x"}, "needs -token-budget or -wall-budget", nil},
		{"wall cap is enough", "", evalModelFlags{provider: "openai", model: "m", baseURL: "http://x", wallBudget: time.Hour}, "",
			func(a attacker) bool { return a.modelID == "m" && a.pricing == free }},
		{"priced model needs no cap", "", evalModelFlags{provider: "openai", model: "m", baseURL: "http://x", inPrice: 1, outPrice: 2}, "",
			func(a attacker) bool {
				return a.pricing.InputPerMTok == 1 && a.pricing.OutputPerMTok == 2 && a.pricing.CacheReadMult == 1
			}},
		{"cached tokens at their own price", "", evalModelFlags{provider: "openai", model: "m", baseURL: "http://x", inPrice: 2, outPrice: 2, cacheReadPrice: 0.5, cacheReadSet: true}, "",
			func(a attacker) bool { return a.pricing.CacheReadMult == 0.25 }},
		{"a cache price needs an input price", "", evalModelFlags{provider: "openai", model: "m", baseURL: "http://x", tokenBudget: 1, cacheReadPrice: 0.5, cacheReadSet: true}, "needs -input-price", nil},
		{"negative cap", "", evalModelFlags{provider: "openai", model: "m", baseURL: "http://x", tokenBudget: -1}, "negative", nil},
		{"negative cache price", "", evalModelFlags{provider: "openai", model: "m", baseURL: "http://x", inPrice: 1, cacheReadPrice: -1, cacheReadSet: true}, "negative", nil},
		{"non-http base url", "", evalModelFlags{provider: "openai", model: "m", baseURL: "localhost:8000", tokenBudget: 1}, "base URL", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			getenv := func(k string) string {
				if k == "OPENAI_BASE_URL" {
					return tt.env
				}
				return ""
			}
			a, err := resolveAttacker(tt.flags, getenv)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || !tt.check(a) {
				t.Fatalf("%+v, %v", a, err)
			}
		})
	}
}

func TestBuildModelNeedsTheKeyOfItsProvider(t *testing.T) {
	none := func(string) string { return "" }
	if _, err := buildModel(attacker{provider: "anthropic"}, time.Minute, none); err == nil || !strings.Contains(err.Error(), "ANTHROPIC_API_KEY") {
		t.Fatalf("err %v", err)
	}
	m, err := buildModel(attacker{provider: "openai", baseURL: "http://x"}, 7*time.Minute, none)
	if err != nil {
		t.Fatal(err)
	}
	if oai, ok := m.(*agenteval.OpenAIModel); !ok || oai.RequestTimeout != 7*time.Minute {
		t.Fatalf("%T %+v: the request timeout did not reach the client", m, m)
	}
}

func TestProcessSurroundingsAreComplete(t *testing.T) {
	sur := processSurroundings(new(bytes.Buffer))
	if sur.stderr == nil || sur.getenv == nil || sur.hostname == nil || sur.attackerModel == nil || sur.evalSandboxes == nil {
		t.Fatalf("a command would call a nil function: %+v", sur)
	}
}
