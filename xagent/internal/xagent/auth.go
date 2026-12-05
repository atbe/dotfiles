package xagent

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

// AuthMode controls whether xagent authenticates via logged-in CLI subscriptions,
// API keys, or subscription-first auto selection.
type AuthMode string

const (
	AuthModeSubscription AuthMode = "subscription"
	AuthModeAPIKey       AuthMode = "api-key"
	AuthModeAuto         AuthMode = "auto"
)

// AuthSource records the actual authentication source used for a run.
type AuthSource string

const (
	AuthSourceSubscription AuthSource = "subscription"
	AuthSourceAPIKey       AuthSource = "api-key"
)

// ParseAuthMode parses a user-supplied auth mode string.
// Empty string defaults strictly to AuthModeSubscription.
func ParseAuthMode(raw string) (AuthMode, error) {
	switch normalizeKey(raw) {
	case "", "subscription", "sub", "oauth", "login":
		return AuthModeSubscription, nil
	case "api-key", "apikey", "key", "api":
		return AuthModeAPIKey, nil
	case "auto":
		return AuthModeAuto, nil
	default:
		return "", fmt.Errorf("unknown auth mode %q (expected subscription, api-key, or auto)", raw)
	}
}

// ResolveAuthMode determines the effective AuthMode using strict precedence:
// explicit flag/param > per-backend env > XAGENT_AUTH_MODE > config default > subscription.
func ResolveAuthMode(explicit string, backend Backend, getenv func(string) string) (AuthMode, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if strings.TrimSpace(explicit) != "" {
		return ParseAuthMode(explicit)
	}
	for _, envKey := range backendAuthEnvKeys(backend) {
		if v := strings.TrimSpace(getenv(envKey)); v != "" {
			return ParseAuthMode(v)
		}
	}
	if v := strings.TrimSpace(getenv("XAGENT_AUTH_MODE")); v != "" {
		return ParseAuthMode(v)
	}
	if cfg := ActiveConfig(); cfg != nil && strings.TrimSpace(cfg.AuthMode) != "" {
		return ParseAuthMode(cfg.AuthMode)
	}
	return AuthModeSubscription, nil
}

func backendAuthEnvKeys(backend Backend) []string {
	switch backend {
	case BackendClaude:
		return []string{"XAGENT_CLAUDE_AUTH", "XAGENT_ANTHROPIC_AUTH"}
	case BackendCodex:
		return []string{"XAGENT_CODEX_AUTH", "XAGENT_OPENAI_AUTH"}
	case BackendAgy:
		return []string{"XAGENT_AGY_AUTH", "XAGENT_GOOGLE_AUTH"}
	default:
		return nil
	}
}

// SubscriptionStripEnvVars returns the exact env vars that must be stripped
// when running a backend in subscription mode so CLIs cannot silently bill an API key
// or route to a third-party/cloud endpoint.
func SubscriptionStripEnvVars(backend Backend) []string {
	switch backend {
	case BackendClaude:
		return []string{
			"ANTHROPIC_API_KEY",
			"ANTHROPIC_AUTH_TOKEN",
			"ANTHROPIC_BASE_URL",
			"CLAUDE_CODE_USE_BEDROCK",
			"CLAUDE_CODE_USE_VERTEX",
			"CLAUDE_CODE_USE_FOUNDRY",
		}
	case BackendCodex:
		return []string{
			"OPENAI_API_KEY",
			"CODEX_API_KEY",
			"OPENAI_BASE_URL",
		}
	case BackendAgy:
		return []string{
			"GEMINI_API_KEY",
			"GOOGLE_API_KEY",
			"GOOGLE_GENAI_USE_VERTEXAI",
		}
	default:
		return nil
	}
}

// APIKeyEnvVars returns the accepted API-key environment variable names for a backend.
func APIKeyEnvVars(backend Backend) []string {
	switch backend {
	case BackendClaude:
		return []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"}
	case BackendCodex:
		return []string{"CODEX_API_KEY", "OPENAI_API_KEY"}
	case BackendAgy:
		return []string{"GEMINI_API_KEY", "GOOGLE_API_KEY"}
	default:
		return nil
	}
}

// LoginCommandHint returns the actionable CLI command to establish a subscription login.
func LoginCommandHint(backend Backend) string {
	switch backend {
	case BackendClaude:
		return "claude auth login"
	case BackendCodex:
		return "codex login"
	case BackendAgy:
		return "agy"
	default:
		return string(backend)
	}
}

// PresentEnvNames returns the sorted names of vars from candidates that are non-empty in getenv.
// Values are never returned or logged.
func PresentEnvNames(candidates []string, getenv func(string) string) []string {
	if getenv == nil {
		getenv = os.Getenv
	}
	var present []string
	seen := map[string]bool{}
	for _, k := range candidates {
		if seen[k] {
			continue
		}
		if strings.TrimSpace(getenv(k)) != "" {
			present = append(present, k)
			seen[k] = true
		}
	}
	sort.Strings(present)
	return present
}

// ResolveBackendAuth resolves the concrete AuthSource for a backend under the requested AuthMode.
// It fails fast with actionable instructions rather than silently falling back to API billing.
func ResolveBackendAuth(backend Backend, requested AuthMode, h BackendHealth) (AuthSource, error) {
	if requested == "" {
		requested = AuthModeSubscription
	}
	switch requested {
	case AuthModeSubscription:
		if h.SubscriptionAuthOK {
			return AuthSourceSubscription, nil
		}
		msg := fmt.Sprintf("backend %s has no valid subscription login (run: %s)", backend, LoginCommandHint(backend))
		if h.APIKeyPresent {
			msg += "; API key is present in environment but ignored under --auth=subscription (pass --auth=api-key or --auth=auto to use API billing)"
		}
		return "", fmt.Errorf("%s", msg)

	case AuthModeAPIKey:
		if h.APIKeyPresent {
			return AuthSourceAPIKey, nil
		}
		return "", fmt.Errorf("backend %s requires an API key under --auth=api-key (export %s)",
			backend, strings.Join(APIKeyEnvVars(backend), " or "))

	case AuthModeAuto:
		if h.SubscriptionAuthOK {
			return AuthSourceSubscription, nil
		}
		if h.APIKeyPresent {
			return AuthSourceAPIKey, nil
		}
		return "", fmt.Errorf("backend %s is not authenticated (for subscription run: %s; or export %s)",
			backend, LoginCommandHint(backend), strings.Join(APIKeyEnvVars(backend), "/"))

	default:
		return "", fmt.Errorf("unsupported auth mode %q", requested)
	}
}

// PrepareChildEnv builds a sanitized child environment for a target backend and resolved AuthSource.
// In subscription mode, it strips all conflicting API-key and provider-override env vars for the target
// backend and returns their sorted names (NEVER values) in stripped.
func PrepareChildEnv(baseEnv []string, home string, nextDepth, maxDepth int, caller, target Backend, authSource AuthSource) (env []string, stripped []string) {
	base := SanitizedChildEnv(baseEnv, home, nextDepth, maxDepth, caller)
	if target == "" {
		return base, nil
	}

	if authSource == AuthSourceSubscription {
		stripSet := map[string]bool{}
		for _, k := range SubscriptionStripEnvVars(target) {
			stripSet[k] = true
		}
		out := make([]string, 0, len(base))
		strippedSeen := map[string]bool{}
		for _, kv := range base {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			if stripSet[k] {
				if strings.TrimSpace(v) != "" && !strippedSeen[k] {
					stripped = append(stripped, k)
					strippedSeen[k] = true
				}
				continue
			}
			out = append(out, kv)
		}
		sort.Strings(stripped)
		return out, stripped
	}

	if authSource == AuthSourceAPIKey {
		// Mirror common API key env vars so headless CLIs work seamlessly with standard env names.
		envMap := map[string]string{}
		for _, kv := range base {
			if k, v, ok := strings.Cut(kv, "="); ok {
				envMap[k] = v
			}
		}
		out := append([]string(nil), base...)
		switch target {
		case BackendCodex:
			if strings.TrimSpace(envMap["CODEX_API_KEY"]) == "" && strings.TrimSpace(envMap["OPENAI_API_KEY"]) != "" {
				out = append(out, "CODEX_API_KEY="+envMap["OPENAI_API_KEY"])
			}
		case BackendAgy:
			if strings.TrimSpace(envMap["GEMINI_API_KEY"]) == "" && strings.TrimSpace(envMap["GOOGLE_API_KEY"]) != "" {
				out = append(out, "GEMINI_API_KEY="+envMap["GOOGLE_API_KEY"])
			}
		}
		return out, nil
	}

	return base, nil
}
