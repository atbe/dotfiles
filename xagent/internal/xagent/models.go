package xagent

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

type Family string

const (
	FamilyAnthropic Family = "anthropic"
	FamilyOpenAI    Family = "openai"
	FamilyGoogle    Family = "google"
)

type Backend string

const (
	BackendClaude   Backend = "claude"
	BackendCodex    Backend = "codex"
	BackendAgy      Backend = "agy"
	BackendOpenCode Backend = "opencode" // MCP host only (wraps Anthropic/OpenAI/Google providers)
)

// ExecutionBackends lists the CLI backends that xagent delegates subagents to.
var ExecutionBackends = []Backend{BackendClaude, BackendCodex, BackendAgy}

// AllMCPTargets lists all supported MCP host CLIs for `xagent install-mcp`.
var AllMCPTargets = []Backend{BackendClaude, BackendCodex, BackendAgy, BackendOpenCode}

type Tier string

const (
	TierFlagship Tier = "flagship"
	TierBalanced Tier = "balanced"
	TierSimple   Tier = "simple"
)

type ModelSpec struct {
	Canonical       string   `json:"canonical"`
	Family          Family   `json:"family"`
	Tier            Tier     `json:"tier"`
	PrimaryBackend  Backend  `json:"primary_backend"`
	NativeID        string   `json:"native_id"`
	FallbackBackend Backend  `json:"fallback_backend,omitempty"`
	FallbackNative  string   `json:"fallback_native,omitempty"`
	SiblingModel    string   `json:"sibling_model,omitempty"`
	EffortSuffix    bool     `json:"effort_suffix,omitempty"`
	AllowedEfforts  []string `json:"allowed_efforts"`
	DefaultEffort   string   `json:"default_effort"`
	Aliases         []string `json:"aliases"`
	PricePer1M      string   `json:"price_per_1m"`
	BestFor         string   `json:"best_for"`
	AvoidWhen       string   `json:"avoid_when"`
}

// PreferredModels defines the default 3x3 cross-family roster (flagship, balanced, simple)
// across Anthropic (claude), OpenAI (codex), and Google (agy).
// Override or extend via ~/.config/xagent/config.json if desired.
var PreferredModels = []ModelSpec{
	// Anthropic (claude CLI: capped and defaulted at high; never xhigh/max)
	{
		Canonical:      "claude-fable-5.2",
		Family:         FamilyAnthropic,
		Tier:           TierFlagship,
		PrimaryBackend: BackendClaude,
		NativeID:       "claude-fable-5-2",
		SiblingModel:   "claude-opus-5.5",
		AllowedEfforts: []string{"low", "medium", "high"},
		DefaultEffort:  "high",
		Aliases:        []string{"fable", "fable-5.2", "fable-5-2", "claude-fable-5-2", "anthropic-flagship"},
		PricePer1M:     "$8 in / $40 out",
		BestFor:        "Hardest architecture, deep math/finance/science, ambiguous long-horizon reasoning",
		AvoidWhen:      "Routine edits, retrieval, or high-volume tasks (drains quota fastest)",
	},
	{
		Canonical:       "claude-opus-5.5",
		Family:          FamilyAnthropic,
		Tier:            TierBalanced,
		PrimaryBackend:  BackendClaude,
		NativeID:        "claude-opus-5-5",
		FallbackBackend: BackendAgy,
		FallbackNative:  "claude-opus-5-5",
		SiblingModel:    "claude-fable-5.2",
		AllowedEfforts:  []string{"low", "medium", "high"},
		DefaultEffort:   "high",
		Aliases:         []string{"opus", "opus-5.5", "opus-5-5", "claude-opus-5-5", "anthropic", "claude"},
		PricePer1M:      "$4 in / $20 out",
		BestFor:         "Daily coding driver, large refactors, high-trust code reviews, agy fallback",
		AvoidWhen:       "Simple retrieval, log parsing, or narrow boilerplate",
	},
	{
		Canonical:      "claude-haiku-5.5",
		Family:         FamilyAnthropic,
		Tier:           TierSimple,
		PrimaryBackend: BackendClaude,
		NativeID:       "claude-haiku-5-5",
		SiblingModel:   "claude-opus-5.5",
		AllowedEfforts: []string{"low", "medium", "high"},
		DefaultEffort:  "high",
		Aliases:        []string{"haiku", "haiku-5.5", "haiku-5-5", "claude-haiku-5-5", "anthropic-simple"},
		PricePer1M:     "$0.10 in / $0.50 out (<=100k)",
		BestFor:        "Ultra-cheap retrieval, extraction, log parsing, classification, tightly scoped edits",
		AvoidWhen:      "Open-ended architecture, subtle concurrency bugs, or >100k prompt cliffs",
	},

	// OpenAI (codex CLI: capped and defaulted at high; never xhigh/max/ultra)
	{
		Canonical:      "gpt-6.2-astra",
		Family:         FamilyOpenAI,
		Tier:           TierFlagship,
		PrimaryBackend: BackendCodex,
		NativeID:       "gpt-6.2-astra",
		SiblingModel:   "gpt-6.2-sol",
		AllowedEfforts: []string{"low", "medium", "high"},
		DefaultEffort:  "high",
		Aliases:        []string{"astra", "gpt-astra", "openai-flagship"},
		PricePer1M:     "~$8 in / $40 out",
		BestFor:        "Hardest coding, security audits, complex multi-source debugging and system design",
		AvoidWhen:      "Simple lookups or routine edits (4x pricier than Sol; can over-verify)",
	},
	{
		Canonical:      "gpt-6.2-sol",
		Family:         FamilyOpenAI,
		Tier:           TierBalanced,
		PrimaryBackend: BackendCodex,
		NativeID:       "gpt-6.2-sol",
		SiblingModel:   "gpt-6.2-astra",
		AllowedEfforts: []string{"low", "medium", "high"},
		DefaultEffort:  "high",
		Aliases:        []string{"sol", "gpt-sol", "openai", "codex"},
		PricePer1M:     "~$2 in / $10 out",
		BestFor:        "Fast, cost-effective daily Codex coding, PR reviews, iterative test-fix loops",
		AvoidWhen:      "Deepest adversarial security/math proofs (use Astra) or bulk retrieval (use Luna)",
	},
	{
		Canonical:      "gpt-6-luna",
		Family:         FamilyOpenAI,
		Tier:           TierSimple,
		PrimaryBackend: BackendCodex,
		NativeID:       "gpt-6-luna",
		SiblingModel:   "gpt-6.2-sol",
		AllowedEfforts: []string{"low", "medium", "high"},
		DefaultEffort:  "high",
		Aliases:        []string{"luna", "gpt-luna", "openai-simple"},
		PricePer1M:     "~$0.10-$0.20 in / $0.50-$0.75 out",
		BestFor:        "Ultra-cheap bulk extraction, structured retrieval, narrow well-specified tasks",
		AvoidWhen:      "Multi-file architectural reasoning or ambiguous requirements",
	},

	// Google (agy CLI: capped and defaulted at high; never xhigh/max/ultra)
	{
		Canonical:      "gemini-4-carbon",
		Family:         FamilyGoogle,
		Tier:           TierFlagship,
		PrimaryBackend: BackendAgy,
		NativeID:       "gemini-4-carbon",
		SiblingModel:   "gemini-4-neon",
		EffortSuffix:   true,
		AllowedEfforts: []string{"low", "medium", "high"},
		DefaultEffort:  "high",
		Aliases:        []string{"carbon", "gemini 4 carbon", "gemini4-carbon", "gemini-4-carbon-high", "gemini-4-carbon-medium", "gemini-4-carbon-low", "google-flagship"},
		PricePer1M:     "$4 in / $20 out",
		BestFor:        "Long-horizon accuracy, lowest hallucination, deep scientific/architectural audits",
		AvoidWhen:      "Quick iterative tasks (slowest in Gemini 4; Neon high is faster and cheaper)",
	},
	{
		Canonical:      "gemini-4-neon",
		Family:         FamilyGoogle,
		Tier:           TierBalanced,
		PrimaryBackend: BackendAgy,
		NativeID:       "gemini-4-neon",
		SiblingModel:   "gemini-4-carbon",
		EffortSuffix:   true,
		AllowedEfforts: []string{"low", "medium", "high"},
		DefaultEffort:  "high",
		Aliases:        []string{"neon", "gemini 4 neon", "gemini4-neon", "gemini-4-neon-high", "gemini-4-neon-xhigh", "gemini-4-neon-medium", "gemini-4-neon-low", "google", "gemini", "agy"},
		PricePer1M:     "$3 in / $15 out",
		BestFor:        "Sweet-spot codebase exploration, security hunting, multi-file refactors (capped at high, never xhigh)",
		AvoidWhen:      "Trivial extraction/retrieval where Hydrogen is faster and half the price",
	},
	{
		Canonical:      "gemini-4-hydrogen",
		Family:         FamilyGoogle,
		Tier:           TierSimple,
		PrimaryBackend: BackendAgy,
		NativeID:       "gemini-4-hydrogen",
		SiblingModel:   "gemini-4-neon",
		EffortSuffix:   true,
		AllowedEfforts: []string{"low", "medium", "high"},
		DefaultEffort:  "high",
		Aliases:        []string{"hydrogen", "gemini 4 hydrogen", "gemini4-hydrogen", "gemini-4-hydrogen-low", "gemini-4-hydrogen-medium", "gemini-4-hydrogen-high", "gemini-4-hydrogen-xhigh", "google-simple"},
		PricePer1M:     "$1.50 in / $7.50 out",
		BestFor:        "Fastest Gemini 4 execution layer: retrieval, narrow subtasks, test runs, rapid iteration",
		AvoidWhen:      "Deep unassisted architecture overhauls or complex multi-step proofs",
	},
}

// FamilyOrder defines deterministic priority when choosing alternative families.
var FamilyOrder = []Family{FamilyAnthropic, FamilyOpenAI, FamilyGoogle}

func normalizeKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "_", "-")
	s = strings.Join(strings.Fields(s), "-")
	return s
}

func ParseFamily(raw string) (Family, error) {
	switch normalizeKey(raw) {
	case "anthropic", "claude":
		return FamilyAnthropic, nil
	case "openai", "gpt", "codex":
		return FamilyOpenAI, nil
	case "google", "gemini", "agy", "antigravity":
		return FamilyGoogle, nil
	case "":
		return "", nil
	default:
		return "", fmt.Errorf("unknown family %q (expected anthropic, openai, or google)", raw)
	}
}

func ParseTier(raw string) (Tier, error) {
	switch normalizeKey(raw) {
	case "", "balanced", "default", "mid", "fast":
		return TierBalanced, nil
	case "flagship", "heavy", "frontier", "hard":
		return TierFlagship, nil
	case "simple", "cheap", "workhorse", "lite", "small":
		return TierSimple, nil
	default:
		return "", fmt.Errorf("unknown tier %q (expected simple, balanced, or flagship)", raw)
	}
}

// ResolveModel maps user input (canonical name, alias, or effort-suffixed name)
// to a ModelSpec and any embedded effort hint (e.g. "gemini-4-neon-xhigh" -> "xhigh").
func ResolveModel(input string) (ModelSpec, string, error) {
	key := normalizeKey(input)
	if key == "" {
		return ModelSpec{}, "", fmt.Errorf("empty model name")
	}

	models := EffectiveModels()
	var effortHint string
	for _, spec := range models {
		if normalizeKey(spec.Canonical) == key || normalizeKey(spec.NativeID) == key {
			return spec, "", nil
		}
		for _, alias := range spec.Aliases {
			if normalizeKey(alias) == key {
				for _, eff := range []string{"xhigh", "high", "medium", "low"} {
					if strings.HasSuffix(key, "-"+eff) {
						effortHint = eff
						break
					}
				}
				return spec, effortHint, nil
			}
		}
	}

	var valid []string
	for _, m := range models {
		valid = append(valid, m.Canonical)
	}
	return ModelSpec{}, "", fmt.Errorf("unknown model %q (available: %s)", input, strings.Join(valid, ", "))
}

// ClampEffort returns an effort level supported by the model spec (universally capped at high).
func (m ModelSpec) ClampEffort(requested string) string {
	eff := normalizeKey(requested)
	if eff == "" {
		eff = m.DefaultEffort
	}
	for _, allowed := range m.AllowedEfforts {
		if allowed == eff {
			return eff
		}
	}
	if eff == "ultra" || eff == "max" || eff == "xhigh" {
		for _, fallback := range []string{"high", "medium", "low"} {
			for _, allowed := range m.AllowedEfforts {
				if allowed == fallback {
					return fallback
				}
			}
		}
	}
	if m.DefaultEffort != "" {
		return m.DefaultEffort
	}
	return "high"
}

// EffectiveNativeModel computes the exact model string for the chosen backend and effort.
func (m ModelSpec) EffectiveNativeModel(backend Backend, effort string) string {
	eff := m.ClampEffort(effort)
	if backend == m.FallbackBackend && m.FallbackNative != "" {
		if backend == BackendAgy {
			agyEff := eff
			if agyEff == "max" || agyEff == "xhigh" || agyEff == "ultra" {
				agyEff = "high"
			}
			return m.FallbackNative + "-" + agyEff
		}
		return m.FallbackNative
	}
	if m.EffortSuffix && backend == BackendAgy {
		return m.NativeID + "-" + eff
	}
	return m.NativeID
}

// ClaudeFallbackNative returns the native Claude sibling model for Claude's --fallback-model flag.
func (m ModelSpec) ClaudeFallbackNative() string {
	if m.Family != FamilyAnthropic || m.SiblingModel == "" {
		return ""
	}
	sib, _, err := ResolveModel(m.SiblingModel)
	if err != nil {
		return ""
	}
	return sib.NativeID
}

// DetectCaller inspects process env vars to identify which CLI and model family invoked xagent.
func DetectCaller(getenv func(string) string) (Backend, Family) {
	if getenv == nil {
		getenv = os.Getenv
	}
	explicitCLI := Backend(normalizeKey(getenv("XAGENT_CALLER_CLI")))
	if fam, err := ParseFamily(getenv("XAGENT_CALLER_FAMILY")); err == nil && fam != "" {
		return explicitCLI, fam
	}
	switch explicitCLI {
	case BackendClaude:
		return BackendClaude, FamilyAnthropic
	case BackendCodex:
		return BackendCodex, FamilyOpenAI
	case BackendAgy:
		return BackendAgy, FamilyGoogle
	case BackendOpenCode:
		return BackendOpenCode, ""
	}
	if getenv("CLAUDECODE") != "" || getenv("CLAUDE_CODE_ENTRYPOINT") != "" || getenv("CLAUDE_CODE_SESSION_ID") != "" {
		return BackendClaude, FamilyAnthropic
	}
	if getenv("CODEX_THREAD_ID") != "" || getenv("CODEX_SANDBOX") != "" {
		return BackendCodex, FamilyOpenAI
	}
	if getenv("ANTIGRAVITY_AGENT") != "" || getenv("ANTIGRAVITY_CONVERSATION_ID") != "" || getenv("ANTIGRAVITY_TRAJECTORY_ID") != "" {
		return BackendAgy, FamilyGoogle
	}
	if getenv("OPENCODE") != "" || getenv("OPENCODE_SESSION_ID") != "" {
		return BackendOpenCode, ""
	}
	return explicitCLI, ""
}

// SelectAlternativeModels returns one model per alternative family (excluding excludedFamily),
// matching the requested tier (default: balanced) and filtered by available backends.
func SelectAlternativeModels(excludedFamily Family, tier Tier, avail map[Backend]bool) ([]ModelSpec, error) {
	if tier == "" {
		tier = TierBalanced
	}
	models := EffectiveModels()
	var picked []ModelSpec
	for _, fam := range FamilyOrder {
		if excludedFamily != "" && fam == excludedFamily {
			continue
		}
		for _, spec := range models {
			if spec.Family != fam || spec.Tier != tier {
				continue
			}
			if avail == nil || avail[spec.PrimaryBackend] || (spec.FallbackBackend != "" && avail[spec.FallbackBackend]) {
				picked = append(picked, spec)
				break
			}
		}
	}
	if len(picked) == 0 {
		return nil, fmt.Errorf("no alternative-family models available (excluded=%q, tier=%q)", excludedFamily, tier)
	}
	return picked, nil
}

// ParseModelList parses comma-separated model names, deduplicating by canonical name.
func ParseModelList(raw string) ([]ModelSpec, map[string]string, error) {
	parts := strings.Split(raw, ",")
	seen := map[string]bool{}
	var specs []ModelSpec
	hints := map[string]string{}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		spec, hint, err := ResolveModel(p)
		if err != nil {
			return nil, nil, err
		}
		if seen[spec.Canonical] {
			continue
		}
		seen[spec.Canonical] = true
		specs = append(specs, spec)
		if hint != "" {
			hints[spec.Canonical] = hint
		}
	}
	if len(specs) == 0 {
		return nil, nil, fmt.Errorf("no models specified")
	}
	return specs, hints, nil
}

func ModelCanonicalNames() []string {
	models := EffectiveModels()
	names := make([]string, 0, len(models))
	for _, m := range models {
		names = append(names, m.Canonical)
	}
	sort.Strings(names)
	return names
}
