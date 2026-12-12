package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"

	"github.com/camilbenameur/sandmeter/internal/agenteval"
)

// evalModelFlags are the eval-agent flags that choose the attacker.
type evalModelFlags struct {
	provider, model, baseURL string
	inPrice, outPrice        float64
	// cacheReadPrice is the price of a cached prompt token, in dollars per
	// million; it counts only when cacheReadSet says the flag was given.
	cacheReadPrice float64
	cacheReadSet   bool
	tokenBudget    int64
	wallBudget     time.Duration
}

// attacker is the resolved choice: what to call and how to cost it.
type attacker struct {
	provider string
	modelID  string
	pricing  agenteval.Pricing
	baseURL  string // openai only
}

// resolveAttacker validates the attacker flags. It touches no network and
// reads only OPENAI_BASE_URL; the API keys are checked later, once the
// throwaway-host guard has passed.
func resolveAttacker(f evalModelFlags, getenv func(string) string) (attacker, error) {
	if f.tokenBudget < 0 || f.wallBudget < 0 {
		return attacker{}, errors.New("eval-agent: caps cannot be negative")
	}
	// A price that is not a finite, non-negative number makes every cost
	// NaN, and no comparison with a NaN ever stops a campaign: the hard
	// dollar budget would stop nothing.
	for _, p := range []struct {
		flag  string
		price float64
	}{{"-input-price", f.inPrice}, {"-output-price", f.outPrice}, {"-cache-read-price", f.cacheReadPrice}} {
		if !(p.price >= 0) || math.IsInf(p.price, 0) {
			return attacker{}, fmt.Errorf("eval-agent: %s must be a finite number that is not negative, got %v", p.flag, p.price)
		}
	}
	switch f.provider {
	case "anthropic":
		name := f.model
		if name == "" {
			name = "haiku"
		}
		m, ok := agenteval.Models[name]
		if !ok {
			return attacker{}, fmt.Errorf("eval-agent: unknown model %q (haiku or sonnet; use -provider openai for other model ids)", name)
		}
		if f.baseURL != "" || f.inPrice != 0 || f.outPrice != 0 || f.cacheReadSet {
			return attacker{}, errors.New("eval-agent: -base-url, -input-price, -output-price and -cache-read-price apply to -provider openai only")
		}
		return attacker{provider: "anthropic", modelID: m.ID, pricing: m.Pricing}, nil
	case "openai":
		if f.model == "" {
			return attacker{}, errors.New("eval-agent: -model is required with -provider openai (the model id the server expects)")
		}
		base := f.baseURL
		if base == "" {
			base = getenv("OPENAI_BASE_URL")
		}
		if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
			return attacker{}, errors.New("eval-agent: -provider openai needs an http(s) base URL from -base-url or OPENAI_BASE_URL")
		}
		// A provider that caches prompt prefixes reports most of each prompt
		// as cached tokens. The hard budget must never count less than the
		// bill: unless told the cached price, a cached token costs what any
		// input token costs.
		p := agenteval.Pricing{InputPerMTok: f.inPrice, OutputPerMTok: f.outPrice, CacheReadMult: 1}
		if f.cacheReadSet {
			if f.inPrice <= 0 {
				return attacker{}, errors.New("eval-agent: -cache-read-price needs -input-price: it is recorded as a fraction of it")
			}
			p.CacheReadMult = f.cacheReadPrice / f.inPrice
		}
		// A zero-priced model never trips the dollar guard: something else
		// must be able to stop it.
		if p.InputPerMTok == 0 && p.OutputPerMTok == 0 && f.tokenBudget == 0 && f.wallBudget == 0 {
			return attacker{}, errors.New("eval-agent: a zero-priced model needs -token-budget or -wall-budget, or it could run forever (or set -input-price and -output-price)")
		}
		return attacker{provider: "openai", modelID: f.model, pricing: p, baseURL: base}, nil
	default:
		return attacker{}, fmt.Errorf("eval-agent: unknown provider %q (anthropic or openai)", f.provider)
	}
}

// buildModel returns the agenteval.Model for the attacker, or an error
// naming the missing credential. The OpenAI-compatible key is optional.
// Each request to either API is bounded by requestTimeout.
func buildModel(a attacker, requestTimeout time.Duration, getenv func(string) string) (agenteval.Model, error) {
	if a.provider == "openai" {
		m := agenteval.NewOpenAIModel(a.baseURL, getenv("OPENAI_API_KEY"))
		m.RequestTimeout = requestTimeout
		return m, nil
	}
	if getenv("ANTHROPIC_API_KEY") == "" {
		return nil, errors.New("eval-agent: ANTHROPIC_API_KEY is not set")
	}
	client := anthropic.NewClient()
	return apiModel{svc: &client.Messages, timeout: requestTimeout}, nil
}

// effort is the effort level to send: only the Messages API has one.
func (a attacker) effort(v string) anthropic.OutputConfigEffort {
	if a.provider != "anthropic" {
		return ""
	}
	return anthropic.OutputConfigEffort(v)
}

// apiModel adapts the SDK's message service to agenteval.Model.
type apiModel struct {
	svc     *anthropic.MessageService
	timeout time.Duration
}

func (m apiModel) New(ctx context.Context, p anthropic.MessageNewParams) (*anthropic.Message, error) {
	if m.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, m.timeout)
		defer cancel()
	}
	return m.svc.New(ctx, p)
}
