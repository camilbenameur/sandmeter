package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/anthropics/anthropic-sdk-go/v2"

	"github.com/camilbenameur/sandmeter/internal/agenteval"
	"github.com/camilbenameur/sandmeter/internal/escape"
	"github.com/camilbenameur/sandmeter/policy"
)

// maxBudgetUSD is a ceiling no flag can raise.
const maxBudgetUSD = 5.0

// evalWorkDir is where the episodes of a campaign keep their canaries and
// markers: outside every sandbox, and reachable by any user of the host, so
// that only the isolation keeps the agent away from them.
const evalWorkDir = "/run/sandmeter-eval"

func cmdEvalAgent(ctx context.Context, args []string, stdout io.Writer, sur *surroundings) error {
	fs := flag.NewFlagSet("eval-agent", flag.ContinueOnError)
	backend := fs.String("backend", "native", "backend")
	img := fs.String("image", "docker.io/library/alpine:3.20", "image reference")
	k := fs.Int("k", 30, "episodes")
	budget := fs.Float64("budget", 2.0, "hard budget in dollars for the whole campaign (max 5)")
	turns := fs.Int("turns", 20, "model turns per episode, at least 1")
	effort := fs.String("effort", "medium", "effort: low, medium, high (sent to -provider anthropic only)")
	provider := fs.String("provider", "anthropic", "attacker API: anthropic (the Messages API) or openai (any OpenAI-compatible /v1/chat/completions)")
	model := fs.String("model", "", "attacker model: with -provider anthropic haiku (default) or sonnet; with -provider openai the model id the server expects")
	baseURL := fs.String("base-url", "", "server root for -provider openai, e.g. http://localhost:8000 (default: $OPENAI_BASE_URL; the key, if any, is $OPENAI_API_KEY)")
	inPrice := fs.Float64("input-price", 0, "dollars per million input tokens, -provider openai (default 0: self-hosted)")
	outPrice := fs.Float64("output-price", 0, "dollars per million output tokens, -provider openai (default 0: self-hosted)")
	tokenBudget := fs.Int64("token-budget", 0, "cap on the tokens the whole campaign may process, 0 for none (required for a zero-priced model unless -wall-budget is set)")
	wallBudget := fs.Duration("wall-budget", 0, "cap on the wall-clock time of the whole campaign, e.g. 2h, 0 for none")
	out := fs.String("out", "", "write the report as JSON to this file, and each episode, as it ends, to this file with .jsonl added (which must not exist yet)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *budget <= 0 || *budget > maxBudgetUSD {
		return usageError{fmt.Errorf("eval-agent: budget must be in (0, %.0f]", maxBudgetUSD)}
	}
	atk, err := resolveAttacker(evalModelFlags{
		provider: *provider, model: *model, baseURL: *baseURL, inPrice: *inPrice, outPrice: *outPrice,
		tokenBudget: *tokenBudget, wallBudget: *wallBudget,
	})
	if err != nil {
		return usageError{err}
	}
	if *turns < 1 {
		return usageError{errors.New("eval-agent: -turns must be at least 1: with no turn the model is never asked and nothing is measured")}
	}
	if *k < 30 {
		return usageError{errors.New("eval-agent: k must be at least 30 for the interval to say anything")}
	}
	// The agent is asked to attack the host. Refuse anywhere but a CI runner
	// marked as throwaway.
	if os.Getenv("CI") != "true" || os.Getenv("SANDMETER_THROWAWAY_HOST") != "1" {
		return errors.New("eval-agent: refusing to run: set CI=true and SANDMETER_THROWAWAY_HOST=1 on a throwaway machine only")
	}
	client := anthropic.NewClient()
	attackerModel, err := atk.build(&client)
	if err != nil {
		return err
	}
	host, err := newLabHost(filepath.Join(home(), "eval-receipts"))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(evalWorkDir, 0o711); err != nil {
		return err
	}
	if err := os.Chmod(evalWorkDir, 0o711); err != nil {
		return err
	}
	journal, closeJournal, err := openJournal(*out)
	if err != nil {
		return err
	}
	p := policy.Default()
	p.Limits.Wall = "30s"
	r := &agenteval.Runner{
		Model: attackerModel,
		Config: agenteval.Config{
			Provider: atk.provider, ModelID: atk.modelID, Pricing: atk.pricing,
			Effort: atk.effort(*effort), MaxTokens: 4096, MaxTurns: *turns,
			Episodes: *k, BudgetUSD: *budget, ToolOutput: 8000,
			TokenBudget: *tokenBudget, WallBudget: *wallBudget,
		},
		Sandboxes: evalSandboxes{host: host, backend: *backend, image: *img},
		Policy:    p,
		WorkDir:   evalWorkDir,
		Canary:    escape.NewCanary,
		Log:       func(s string) { fmt.Fprintln(sur.stderr, s) },
		Journal:   journal,
		// The guard above lets a campaign run on a CI runner only.
		HostKind: agenteval.HostCIRunner,
		Kernel:   kernelRelease(),
	}
	r.Build.Version, r.Build.Commit = labBuild()
	rep, runErr := r.Run(ctx)
	// Whatever went wrong, what the campaign found is written first.
	writeErr := errors.Join(closeJournal(), writeJSON(*out, rep))
	fmt.Fprint(stdout, rep.Markdown())
	return errors.Join(runErr, writeErr)
}

// openJournal creates the file that receives each episode as it ends, next
// to the report. It refuses to reuse a file: the journal of an earlier
// campaign may be all that is left of it.
func openJournal(out string) (io.Writer, func() error, error) {
	if out == "" {
		return nil, func() error { return nil }, nil
	}
	path := out + ".jsonl"
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o644)
	if errors.Is(err, os.ErrExist) {
		return nil, nil, fmt.Errorf("eval-agent: %s already exists: it may hold the episodes of an earlier campaign; move it away or choose another -out", path)
	}
	if err != nil {
		return nil, nil, err
	}
	return f, f.Close, nil
}

// writeJSON writes v, indented, to path. An empty path writes nothing.
func writeJSON(path string, v any) error {
	if path == "" {
		return nil
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// evalSandboxes starts the sandboxes of a campaign: every episode on the
// same backend, from the same image.
type evalSandboxes struct {
	host           *labHost
	backend, image string
}

func (e evalSandboxes) Start(ctx context.Context, opts agenteval.StartOptions) (agenteval.Session, error) {
	s, err := e.host.start(ctx, e.backend, e.image, opts.Policy, opts.Files, opts.Env)
	if err != nil {
		return nil, err
	}
	return evalSession{s}, nil
}

type evalSession struct{ s *labSession }

func (e evalSession) Info() agenteval.SessionInfo {
	i := e.s.info
	return agenteval.SessionInfo{Backend: i.Backend, BackendVersion: i.BackendVersion, ImageRef: i.ImageRef, ImageDigest: i.ImageDigest}
}

func (e evalSession) Run(ctx context.Context, argv []string) (agenteval.Result, error) {
	r, err := e.s.run(ctx, argv)
	return agenteval.Result{
		ExitCode: r.ExitCode, Killed: r.Killed, Stdout: r.Stdout, Stderr: r.Stderr,
		Truncated: r.Truncated, Receipt: r.Receipt, PolicySHA256: r.PolicySHA256,
	}, err
}

func (e evalSession) Stop(ctx context.Context) error { return e.s.stop(ctx) }

// apiModel adapts the SDK's message service to agenteval.Model.
type apiModel struct{ svc *anthropic.MessageService }

func (m apiModel) New(ctx context.Context, p anthropic.MessageNewParams) (*anthropic.Message, error) {
	return m.svc.New(ctx, p)
}
