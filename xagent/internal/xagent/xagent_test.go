package xagent

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResolveModelsAndEfforts(t *testing.T) {
	cases := []struct {
		in          string
		wantCanon   string
		wantFamily  Family
		wantBackend Backend
		wantEffHint string
		reqEffort   string
		wantNative  string
	}{
		{"claude-opus-5.5", "claude-opus-5.5", FamilyAnthropic, BackendClaude, "", "high", "claude-opus-5-5"},
		{"opus", "claude-opus-5.5", FamilyAnthropic, BackendClaude, "", "max", "claude-opus-5-5"},
		{"claude-fable-5.2", "claude-fable-5.2", FamilyAnthropic, BackendClaude, "", "", "claude-fable-5-2"},
		{"fable", "claude-fable-5.2", FamilyAnthropic, BackendClaude, "", "low", "claude-fable-5-2"},
		{"claude-haiku-5.5", "claude-haiku-5.5", FamilyAnthropic, BackendClaude, "", "low", "claude-haiku-5-5"},
		{"haiku", "claude-haiku-5.5", FamilyAnthropic, BackendClaude, "", "medium", "claude-haiku-5-5"},
		{"gpt-6.2-astra", "gpt-6.2-astra", FamilyOpenAI, BackendCodex, "", "xhigh", "gpt-6.2-astra"},
		{"gpt-6.2-sol", "gpt-6.2-sol", FamilyOpenAI, BackendCodex, "", "high", "gpt-6.2-sol"},
		{"gpt-6-luna", "gpt-6-luna", FamilyOpenAI, BackendCodex, "", "low", "gpt-6-luna"},
		{"luna", "gpt-6-luna", FamilyOpenAI, BackendCodex, "", "", "gpt-6-luna"},
		{"gemini 4 neon", "gemini-4-neon", FamilyGoogle, BackendAgy, "", "high", "gemini-4-neon-high"},
		// Gemini models must never use xhigh; clamp xhigh/max -> high
		{"gemini-4-neon-xhigh", "gemini-4-neon", FamilyGoogle, BackendAgy, "xhigh", "", "gemini-4-neon-high"},
		{"gemini 4 carbon", "gemini-4-carbon", FamilyGoogle, BackendAgy, "", "xhigh", "gemini-4-carbon-high"},
		{"carbon", "gemini-4-carbon", FamilyGoogle, BackendAgy, "", "low", "gemini-4-carbon-low"},
		{"gemini 4 hydrogen", "gemini-4-hydrogen", FamilyGoogle, BackendAgy, "", "low", "gemini-4-hydrogen-low"},
		{"hydrogen", "gemini-4-hydrogen", FamilyGoogle, BackendAgy, "", "xhigh", "gemini-4-hydrogen-high"},
	}

	for _, tc := range cases {
		spec, hint, err := ResolveModel(tc.in)
		if err != nil {
			t.Fatalf("ResolveModel(%q) error: %v", tc.in, err)
		}
		if spec.Canonical != tc.wantCanon {
			t.Errorf("ResolveModel(%q) canonical = %q, want %q", tc.in, spec.Canonical, tc.wantCanon)
		}
		if spec.Family != tc.wantFamily {
			t.Errorf("ResolveModel(%q) family = %q, want %q", tc.in, spec.Family, tc.wantFamily)
		}
		if hint != tc.wantEffHint {
			t.Errorf("ResolveModel(%q) hint = %q, want %q", tc.in, hint, tc.wantEffHint)
		}
		eff := tc.reqEffort
		if eff == "" {
			eff = hint
		}
		gotNative := spec.EffectiveNativeModel(tc.wantBackend, eff)
		if gotNative != tc.wantNative {
			t.Errorf("EffectiveNativeModel(%q, %q) = %q, want %q", tc.in, eff, gotNative, tc.wantNative)
		}
	}

	// Verify universal high thinking cap across every model in PreferredModels.
	for _, m := range PreferredModels {
		if m.DefaultEffort != "high" {
			t.Errorf("%s DefaultEffort = %q, want high", m.Canonical, m.DefaultEffort)
		}
		for _, over := range []string{"xhigh", "max", "ultra"} {
			if got := m.ClampEffort(over); got != "high" {
				t.Errorf("%s ClampEffort(%q) = %q, want high", m.Canonical, over, got)
			}
		}
	}

	opus, _, err := ResolveModel("claude-opus-5.5")
	if err != nil {
		t.Fatal(err)
	}
	if got := opus.EffectiveNativeModel(BackendAgy, "xhigh"); got != "claude-opus-5-5-high" {
		t.Errorf("agy fallback native model = %q, want claude-opus-5-5-high", got)
	}
	if got := opus.ClaudeFallbackNative(); got != "claude-fable-5-2" {
		t.Errorf("opus ClaudeFallbackNative = %q, want claude-fable-5-2", got)
	}

	if _, _, err := ResolveModel("nonexistent-model"); err == nil {
		t.Error("expected error for unknown model")
	}
}

func TestAuthModesAndEnvStripping(t *testing.T) {
	// Default auth mode must strictly be subscription.
	mode, err := ResolveAuthMode("", BackendClaude, func(string) string { return "" })
	if err != nil || mode != AuthModeSubscription {
		t.Fatalf("default ResolveAuthMode = (%q, %v), want subscription", mode, err)
	}

	// Precedence: explicit > per-backend env > global env > default.
	env := map[string]string{
		"XAGENT_AUTH_MODE":   "auto",
		"XAGENT_CODEX_AUTH":  "api-key",
		"XAGENT_GOOGLE_AUTH": "subscription",
	}
	lookup := func(k string) string { return env[k] }
	if m, err := ResolveAuthMode("", BackendClaude, lookup); err != nil || m != AuthModeAuto {
		t.Fatalf("global env precedence failed: (%q, %v)", m, err)
	}
	if m, err := ResolveAuthMode("", BackendCodex, lookup); err != nil || m != AuthModeAPIKey {
		t.Fatalf("per-backend env precedence failed: (%q, %v)", m, err)
	}
	if m, err := ResolveAuthMode("", BackendAgy, lookup); err != nil || m != AuthModeSubscription {
		t.Fatalf("provider env precedence failed: (%q, %v)", m, err)
	}
	if m, err := ResolveAuthMode("subscription", BackendCodex, lookup); err != nil || m != AuthModeSubscription {
		t.Fatalf("explicit flag precedence failed: (%q, %v)", m, err)
	}
	if _, err := ParseAuthMode("bogus"); err == nil {
		t.Fatal("expected error for invalid auth mode")
	}

	// Resolution & fail-fast tests (NO silent fallback to API key under subscription!).
	hOnlyKey := BackendHealth{Backend: BackendClaude, SubscriptionAuthOK: false, APIKeyPresent: true, APIKeyEnvVars: []string{"ANTHROPIC_API_KEY"}}
	if _, err := ResolveBackendAuth(BackendClaude, AuthModeSubscription, hOnlyKey); err == nil {
		t.Fatal("subscription mode must fail fast when only API key is present")
	} else if !strings.Contains(err.Error(), "claude auth login") || !strings.Contains(err.Error(), "ignored under --auth=subscription") {
		t.Errorf("unexpected subscription fail-fast message: %v", err)
	}

	hOnlySub := BackendHealth{Backend: BackendCodex, SubscriptionAuthOK: true, APIKeyPresent: false}
	if _, err := ResolveBackendAuth(BackendCodex, AuthModeAPIKey, hOnlySub); err == nil {
		t.Fatal("api-key mode must fail fast when API key is missing")
	} else if !strings.Contains(err.Error(), "OPENAI_API_KEY") {
		t.Errorf("unexpected api-key fail-fast message: %v", err)
	}

	// Auto mode strictly prefers subscription when both are present, else falls back to api-key.
	hBoth := BackendHealth{Backend: BackendAgy, SubscriptionAuthOK: true, APIKeyPresent: true}
	if src, err := ResolveBackendAuth(BackendAgy, AuthModeAuto, hBoth); err != nil || src != AuthSourceSubscription {
		t.Fatalf("auto mode with both should prefer subscription, got (%q, %v)", src, err)
	}
	if src, err := ResolveBackendAuth(BackendClaude, AuthModeAuto, hOnlyKey); err != nil || src != AuthSourceAPIKey {
		t.Fatalf("auto mode with only api-key should select api-key, got (%q, %v)", src, err)
	}

	// Subscription env stripping for all 3 providers + zero secret value leaks.
	secretAnt := "sk-ant-SUPER-SECRET-VALUE-999"
	secretOAI := "sk-proj-SUPER-SECRET-VALUE-888"
	secretGem := "AIza-SUPER-SECRET-VALUE-777"
	poisonedBase := []string{
		"HOME=/tmp/h",
		"PATH=/usr/bin",
		"ANTHROPIC_API_KEY=" + secretAnt,
		"ANTHROPIC_AUTH_TOKEN=tok-secret",
		"ANTHROPIC_BASE_URL=https://custom.invalid",
		"CLAUDE_CODE_USE_BEDROCK=1",
		"CLAUDE_CODE_USE_VERTEX=1",
		"CLAUDE_CODE_USE_FOUNDRY=1",
		"OPENAI_API_KEY=" + secretOAI,
		"CODEX_API_KEY=" + secretOAI,
		"OPENAI_BASE_URL=https://custom.invalid",
		"GEMINI_API_KEY=" + secretGem,
		"GOOGLE_API_KEY=" + secretGem,
		"GOOGLE_GENAI_USE_VERTEXAI=true",
		"SAFE_VAR=keep",
	}

	checkStrip := func(target Backend, wantStripped []string, forbiddenSecret string) {
		t.Helper()
		childEnv, stripped := PrepareChildEnv(poisonedBase, "/tmp/h", 1, 1, BackendClaude, target, AuthSourceSubscription)
		envMap := map[string]string{}
		for _, kv := range childEnv {
			k, v, _ := strings.Cut(kv, "=")
			envMap[k] = v
		}
		for _, k := range wantStripped {
			if _, ok := envMap[k]; ok {
				t.Errorf("%s subscription child env must strip %s", target, k)
			}
		}
		if envMap["SAFE_VAR"] != "keep" {
			t.Errorf("%s child env dropped SAFE_VAR", target)
		}
		if len(stripped) != len(wantStripped) {
			t.Errorf("%s stripped names = %v, want %v", target, stripped, wantStripped)
		}
		joinedStripped := strings.Join(stripped, ",")
		if strings.Contains(joinedStripped, forbiddenSecret) || strings.Contains(joinedStripped, "SECRET") {
			t.Fatalf("secret value leaked into stripped_env_vars: %v", stripped)
		}
	}

	checkStrip(BackendClaude, []string{
		"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL",
		"CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_FOUNDRY", "CLAUDE_CODE_USE_VERTEX",
	}, secretAnt)
	checkStrip(BackendCodex, []string{"CODEX_API_KEY", "OPENAI_API_KEY", "OPENAI_BASE_URL"}, secretOAI)
	checkStrip(BackendAgy, []string{"GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GENAI_USE_VERTEXAI"}, secretGem)

	// API-key mode preserves keys and mirrors OPENAI_API_KEY -> CODEX_API_KEY and GOOGLE_API_KEY -> GEMINI_API_KEY.
	codexAPIEnv, codexStripped := PrepareChildEnv([]string{"OPENAI_API_KEY=" + secretOAI}, "/tmp/h", 1, 1, BackendClaude, BackendCodex, AuthSourceAPIKey)
	if len(codexStripped) != 0 {
		t.Errorf("api-key mode should not strip keys: %v", codexStripped)
	}
	foundCodexMirror := false
	for _, kv := range codexAPIEnv {
		if kv == "CODEX_API_KEY="+secretOAI {
			foundCodexMirror = true
		}
	}
	if !foundCodexMirror {
		t.Errorf("expected OPENAI_API_KEY mirrored to CODEX_API_KEY in api-key mode")
	}

	agyAPIEnv, _ := PrepareChildEnv([]string{"GOOGLE_API_KEY=" + secretGem}, "/tmp/h", 1, 1, BackendClaude, BackendAgy, AuthSourceAPIKey)
	foundAgyMirror := false
	for _, kv := range agyAPIEnv {
		if kv == "GEMINI_API_KEY="+secretGem {
			foundAgyMirror = true
		}
	}
	if !foundAgyMirror {
		t.Errorf("expected GOOGLE_API_KEY mirrored to GEMINI_API_KEY in api-key mode")
	}
}

func TestInspectCodexAuthFile(t *testing.T) {
	tmp := t.TempDir()

	// ChatGPT OAuth subscription file
	pSub := filepath.Join(tmp, "sub.json")
	_ = os.WriteFile(pSub, []byte(`{"auth_mode":"chatgpt","OPENAI_API_KEY":null,"tokens":{"access_token":"secret-tok"}}`), 0o600)
	subOK, fileKey, note := inspectCodexAuthFile(pSub)
	if !subOK || fileKey || strings.Contains(note, "secret-tok") {
		t.Fatalf("chatgpt auth.json mismatch: subOK=%v fileKey=%v note=%q", subOK, fileKey, note)
	}

	// API-key mode auth.json must NOT report subscription OK
	pKey := filepath.Join(tmp, "key.json")
	_ = os.WriteFile(pKey, []byte(`{"auth_mode":"apikey","OPENAI_API_KEY":"sk-secret-key"}`), 0o600)
	subOK, fileKey, note = inspectCodexAuthFile(pKey)
	if subOK || !fileKey || strings.Contains(note, "sk-secret-key") {
		t.Fatalf("apikey auth.json mismatch: subOK=%v fileKey=%v note=%q", subOK, fileKey, note)
	}
}

func TestAlternativeFamilySelectionAndCallerDetection(t *testing.T) {
	allAvail := map[Backend]bool{
		BackendClaude: true,
		BackendCodex:  true,
		BackendAgy:    true,
	}

	// Flagship tier from Anthropic -> OpenAI Astra + Google Carbon
	alts, err := SelectAlternativeModels(FamilyAnthropic, TierFlagship, allAvail)
	if err != nil {
		t.Fatal(err)
	}
	if len(alts) != 2 || alts[0].Canonical != "gpt-6.2-astra" || alts[1].Canonical != "gemini-4-carbon" {
		t.Fatalf("unexpected anthropic flagship alts: %+v", alts)
	}

	// Balanced (default) tier from OpenAI -> Anthropic Opus 5.5 + Google Neon
	alts, err = SelectAlternativeModels(FamilyOpenAI, TierBalanced, allAvail)
	if err != nil {
		t.Fatal(err)
	}
	if len(alts) != 2 || alts[0].Canonical != "claude-opus-5.5" || alts[1].Canonical != "gemini-4-neon" {
		t.Fatalf("unexpected openai balanced alts: %+v", alts)
	}

	// Simple (ultra-low-cost workhorse) tier from Google -> Anthropic Haiku 5.5 + OpenAI Luna
	alts, err = SelectAlternativeModels(FamilyGoogle, TierSimple, allAvail)
	if err != nil {
		t.Fatal(err)
	}
	if len(alts) != 2 || alts[0].Canonical != "claude-haiku-5.5" || alts[1].Canonical != "gpt-6-luna" {
		t.Fatalf("unexpected google simple alts: %+v", alts)
	}

	// Explicit MCP caller env wins
	cli, fam := DetectCaller(func(k string) string {
		if k == "XAGENT_CALLER_CLI" {
			return "codex"
		}
		if k == "XAGENT_CALLER_FAMILY" {
			return "openai"
		}
		return ""
	})
	if cli != BackendCodex || fam != FamilyOpenAI {
		t.Errorf("DetectCaller explicit = (%q, %q)", cli, fam)
	}

	// OpenCode caller detection
	cli, fam = DetectCaller(func(k string) string {
		if k == "XAGENT_CALLER_CLI" {
			return "opencode"
		}
		return ""
	})
	if cli != BackendOpenCode || fam != "" {
		t.Errorf("DetectCaller opencode = (%q, %q)", cli, fam)
	}

	cli, fam = DetectCaller(func(k string) string {
		if k == "CLAUDECODE" {
			return "1"
		}
		return ""
	})
	if cli != BackendClaude || fam != FamilyAnthropic {
		t.Errorf("DetectCaller claude = (%q, %q)", cli, fam)
	}
}

func TestSelfHealingFallbackChainAndTransientErrors(t *testing.T) {
	health := map[Backend]BackendHealth{
		BackendClaude: {Backend: BackendClaude, Available: true, BinPath: "/bin/claude", AuthMode: AuthModeSubscription, AuthSource: AuthSourceSubscription},
		BackendCodex:  {Backend: BackendCodex, Available: true, BinPath: "/bin/codex", AuthMode: AuthModeSubscription, AuthSource: AuthSourceSubscription},
		BackendAgy:    {Backend: BackendAgy, Available: true, BinPath: "/bin/agy", AuthMode: AuthModeSubscription, AuthSource: AuthSourceSubscription},
	}

	opus, _, _ := ResolveModel("claude-opus-5.5")
	chain, err := BuildFallbackChain(opus, "high", health, true)
	if err != nil {
		t.Fatal(err)
	}
	// Should be: claude-opus-5.5@claude -> claude-opus-5.5@agy -> claude-fable-5.2@claude (all Anthropic!)
	if len(chain) != 3 {
		t.Fatalf("expected 3 fallback candidates for opus, got %d: %+v", len(chain), chain)
	}
	if chain[0].Backend != BackendClaude || chain[1].Backend != BackendAgy || chain[2].Spec.Canonical != "claude-fable-5.2" {
		t.Fatalf("unexpected fallback chain: %+v", chain)
	}
	for _, c := range chain {
		if c.Spec.Family != FamilyAnthropic {
			t.Fatalf("fallback violated family invariant: got %s", c.Spec.Family)
		}
	}

	if !IsTransientError(1, "HTTP 429 rate limit exceeded", "") {
		t.Error("expected 429 to be transient")
	}
	if !IsTransientError(1, "", "529 overloaded_error") {
		t.Error("expected 529 overloaded to be transient")
	}
	if !IsTransientError(1, "context deadline exceeded", "") {
		t.Error("expected timeout to be transient")
	}
	if IsTransientError(2, "unknown flag --bogus", "") {
		t.Error("expected syntax error not to be transient")
	}
}

func TestRecursionGuardAndChildEnv(t *testing.T) {
	d, m, err := CheckRecursionGuard(func(string) string { return "" })
	if err != nil || d != 0 || m != 1 {
		t.Fatalf("default guard = (%d, %d, %v)", d, m, err)
	}
	if _, _, err := CheckRecursionGuard(func(k string) string {
		if k == "XAGENT_DEPTH" {
			return "1"
		}
		return ""
	}); err == nil {
		t.Fatal("expected recursion guard error at depth=1")
	}

	env := SanitizedChildEnv([]string{
		"HOME=/tmp/h",
		"PATH=/usr/bin",
		"CLAUDECODE=1",
		"ANTIGRAVITY_CONVERSATION_ID=123",
		"CODEX_THREAD_ID=456",
		"OPENCODE_SESSION_ID=789",
		"XAGENT_CALLER_FAMILY=google",
		"KEEP_ME=yes",
	}, "/tmp/h", 1, 1, BackendClaude)

	envMap := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		envMap[k] = v
	}
	for _, stripped := range []string{"CLAUDECODE", "ANTIGRAVITY_CONVERSATION_ID", "CODEX_THREAD_ID", "OPENCODE_SESSION_ID", "XAGENT_CALLER_FAMILY"} {
		if _, exists := envMap[stripped]; exists {
			t.Errorf("expected %s to be stripped", stripped)
		}
	}
	if envMap["KEEP_ME"] != "yes" {
		t.Errorf("expected KEEP_ME preserved")
	}
	if envMap["XAGENT_DEPTH"] != "1" || envMap["XAGENT_PARENT_CLI"] != "claude" {
		t.Errorf("unexpected depth/parent env: %+v", envMap)
	}
}

func TestBuildCommandsAndMCPInstall(t *testing.T) {
	opus, _, _ := ResolveModel("claude-opus-5.5")
	c := BuildCommand(BackendClaude, opus, "/bin/claude", "claude-opus-5-5", "high", ModeRead, AuthSourceSubscription, "/repo", "check this", "/tmp/p.md", "", "", "", false, false, 2*time.Minute)
	joined := strings.Join(c.Args, " ")
	for _, want := range []string{"--permission-mode plan", "--fallback-model claude-fable-5-2", "--no-chrome", "--append-system-prompt"} {
		if !strings.Contains(joined, want) {
			t.Errorf("claude read cmd missing %q: %s", want, joined)
		}
	}

	// Codex subscription mode passes -c model_provider="openai"
	astra, _, _ := ResolveModel("gpt-6.2-astra")
	c = BuildCommand(BackendCodex, astra, "/bin/codex", "gpt-6.2-astra", "high", ModeWrite, AuthSourceSubscription, "/repo", "continue", "/tmp/p.md", "thread-99", "/tmp/last.md", "", false, false, 2*time.Minute)
	joined = strings.Join(c.Args, " ")
	for _, want := range []string{"exec resume", `sandbox_mode="workspace-write"`, `approval_policy="never"`, `model_provider="openai"`, "thread-99 -"} {
		if !strings.Contains(joined, want) {
			t.Errorf("codex resume cmd missing %q: %s", want, joined)
		}
	}

	// Codex api-key mode must NOT force subscription-only model_provider override
	cKey := BuildCommand(BackendCodex, astra, "/bin/codex", "gpt-6.2-astra", "high", ModeRead, AuthSourceAPIKey, "/repo", "inspect", "/tmp/p.md", "", "/tmp/last.md", "", false, false, 2*time.Minute)
	if strings.Contains(strings.Join(cKey.Args, " "), `model_provider="openai"`) {
		t.Errorf("codex api-key mode should not force model_provider=openai: %v", cKey.Args)
	}

	// Self-healing bypass on Linux hosts with userns=1
	cBypass := BuildCommand(BackendCodex, astra, "/bin/codex", "gpt-6.2-astra", "high", ModeWrite, AuthSourceSubscription, "/wt", "edit", "/tmp/p.md", "", "/tmp/last.md", "", false, true, 2*time.Minute)
	if !strings.Contains(strings.Join(cBypass.Args, " "), "--sandbox danger-full-access") {
		t.Errorf("expected danger-full-access when codexUsernsWorktreeBypass=true (write): %v", cBypass.Args)
	}
	cReadBypass := BuildCommand(BackendCodex, astra, "/bin/codex", "gpt-6.2-astra", "high", ModeRead, AuthSourceSubscription, "/repo", "inspect", "/tmp/p.md", "", "/tmp/last.md", "", false, true, 2*time.Minute)
	if !strings.Contains(strings.Join(cReadBypass.Args, " "), "--sandbox danger-full-access") {
		t.Errorf("expected danger-full-access when codexUsernsWorktreeBypass=true (read): %v", cReadBypass.Args)
	}

	// Agy subscription mode vs api-key mode
	neon, _, _ := ResolveModel("gemini-4-neon")
	c = BuildCommand(BackendAgy, neon, "/bin/agy", "gemini-4-neon-high", "high", ModeRead, AuthSourceSubscription, "/repo", "-starts-with-dash", "/tmp/p.md", "", "", "", false, false, 90*time.Second)
	joined = strings.Join(c.Args, " ")
	for _, want := range []string{"--print=-starts-with-dash", "--sandbox", "--disable-slash-commands", "--settings", "write_file", "command(rg *)"} {
		if !strings.Contains(joined, want) {
			t.Errorf("agy read cmd missing %q: %s", want, joined)
		}
	}
	if strings.Contains(joined, `"modelProvider":"gemini"`) {
		t.Errorf("agy subscription mode must not force modelProvider=gemini: %s", joined)
	}

	cAgyKey := BuildCommand(BackendAgy, neon, "/bin/agy", "gemini-4-neon-high", "high", ModeRead, AuthSourceAPIKey, "/repo", "hi", "/tmp/p.md", "", "", "", false, false, 90*time.Second)
	if !strings.Contains(strings.Join(cAgyKey.Args, " "), `"modelProvider":"gemini"`) {
		t.Errorf("agy api-key mode should set modelProvider=gemini in settings: %v", cAgyKey.Args)
	}

	// Large agy prompt spills to disk path to avoid E2BIG
	huge := strings.Repeat("x", MaxInlineAgyPromptBytes+100)
	cHuge := BuildCommand(BackendAgy, neon, "/bin/agy", "gemini-4-neon-high", "high", ModeRead, AuthSourceSubscription, "/repo", huge, "/tmp/run/prompt.md", "", "", "", false, false, 90*time.Second)
	if !strings.Contains(strings.Join(cHuge.Args, " "), "/tmp/run/prompt.md") {
		t.Errorf("expected large agy prompt to spill to file path: %v", cHuge.Args)
	}

	// Verify exact MCP install commands
	claudeMCP := strings.Join(InstallMCPCommand(BackendClaude, "/bin/claude", "/usr/local/bin/xagent"), " ")
	if !strings.Contains(claudeMCP, "mcp add -s user xagent -e XAGENT_CALLER_CLI=claude") {
		t.Errorf("unexpected claude mcp add: %s", claudeMCP)
	}
	agyMCP := InstallMCPCommand(BackendAgy, "/bin/agy", "/usr/local/bin/xagent")
	nameIdx, envIdx := -1, -1
	for i, a := range agyMCP {
		if a == "--env" && envIdx == -1 {
			envIdx = i
		}
		if a == "xagent" {
			nameIdx = i
		}
	}
	if envIdx == -1 || nameIdx == -1 || envIdx > nameIdx {
		t.Errorf("agy mcp add must place --env before server name: %v", agyMCP)
	}

	// Verify tuneCodexMCPConfig backs up, writes atomically, and is idempotent
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	orig := "[mcp_servers.xagent]\ncommand = \"/bin/xagent\"\nargs = [\"mcp\"]\n\n[mcp_servers.xagent.env]\nXAGENT_CALLER_CLI = \"codex\"\n"
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := tuneCodexMCPConfig(cfgPath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfgPath + ".bak"); err != nil {
		t.Fatalf("expected codex backup file %s.bak: %v", cfgPath, err)
	}
	if err := tuneCodexMCPConfig(cfgPath); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(cfgPath)
	s := string(after)
	if strings.Count(s, "tool_timeout_sec = 660") != 1 || strings.Count(s, `default_tools_approval_mode = "approve"`) != 1 {
		t.Fatalf("unexpected tuned codex config:\n%s", s)
	}
}

func TestOpenCodeMCPInstaller(t *testing.T) {
	home := t.TempDir()
	xagentBin := "/usr/local/bin/xagent"

	// 1. Dry-run creates nothing and returns planned
	resDry := InstallOpenCodeMCP(home, xagentBin, true)
	if resDry.Status != "planned" || !strings.Contains(resDry.Detail, "opencode.json") {
		t.Fatalf("unexpected dry-run result: %+v", resDry)
	}
	cfgPath := filepath.Join(home, ".config", "opencode", "opencode.json")
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not create %s", cfgPath)
	}

	// 2. Fresh install creates valid V2 opencode.json with mcp.servers.xagent
	res := InstallOpenCodeMCP(home, xagentBin, false)
	if res.Status != "installed" {
		t.Fatalf("expected installed, got %+v", res)
	}
	raw1, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read opencode.json: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw1, &doc); err != nil {
		t.Fatalf("invalid JSON written: %v\n%s", err, string(raw1))
	}
	if doc["$schema"] != "https://opencode.ai/config.json" {
		t.Errorf("unexpected $schema: %v", doc["$schema"])
	}
	mcpObj := doc["mcp"].(map[string]any)
	servers := mcpObj["servers"].(map[string]any)
	xEntry := servers["xagent"].(map[string]any)
	if xEntry["type"] != "local" {
		t.Errorf("expected type=local, got %v", xEntry["type"])
	}
	cmdSlice := xEntry["command"].([]any)
	if len(cmdSlice) != 2 || cmdSlice[0] != xagentBin || cmdSlice[1] != "mcp" {
		t.Errorf("unexpected command array: %v", cmdSlice)
	}

	// 3. Re-running creates .bak backup and is idempotent while preserving unrelated keys
	doc["model"] = "anthropic/claude-opus-5-5"
	servers["other"] = map[string]any{"type": "remote", "url": "https://example.com/mcp"}
	customBytes, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(cfgPath, customBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	res2 := InstallOpenCodeMCP(home, xagentBin, false)
	if res2.Status != "installed" || !strings.Contains(res2.Detail, ".bak") {
		t.Fatalf("expected installed with backup note, got %+v", res2)
	}
	if _, err := os.Stat(cfgPath + ".bak"); err != nil {
		t.Fatalf("expected backup file: %v", err)
	}
	raw2, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(raw2), "anthropic/claude-opus-5-5") || !strings.Contains(string(raw2), "https://example.com/mcp") {
		t.Fatalf("existing OpenCode settings were not preserved:\n%s", string(raw2))
	}
	// Run third time and verify identical bytes (idempotency)
	_ = InstallOpenCodeMCP(home, xagentBin, false)
	raw3, _ := os.ReadFile(cfgPath)
	if string(raw2) != string(raw3) {
		t.Fatalf("opencode MCP installer is not idempotent:\n---run2---\n%s\n---run3---\n%s", raw2, raw3)
	}

	// 4. JSONC support (comments + trailing commas in existing opencode.jsonc)
	homeC := t.TempDir()
	jsoncPath := filepath.Join(homeC, ".config", "opencode", "opencode.jsonc")
	_ = os.MkdirAll(filepath.Dir(jsoncPath), 0o700)
	jsoncSample := "{\n  // user comment with https://url\n  \"$schema\": \"https://opencode.ai/config.json\",\n  /* block comment */\n  \"model\": \"openai/gpt-6.2-sol\",\n}\n"
	_ = os.WriteFile(jsoncPath, []byte(jsoncSample), 0o600)
	resC := InstallOpenCodeMCP(homeC, xagentBin, false)
	if resC.Status != "installed" {
		t.Fatalf("expected jsonc install to succeed, got %+v", resC)
	}
	rawC, _ := os.ReadFile(jsoncPath)
	if !strings.Contains(string(rawC), `"openai/gpt-6.2-sol"`) || !strings.Contains(string(rawC), `"xagent"`) {
		t.Fatalf("jsonc update lost fields:\n%s", string(rawC))
	}

	// 5. ParseMCPTargets validation
	targets, explicit, err := ParseMCPTargets("claude,codex,agy,opencode")
	if err != nil || !explicit || len(targets) != 4 {
		t.Fatalf("ParseMCPTargets failed: targets=%v explicit=%v err=%v", targets, explicit, err)
	}
	if _, _, err := ParseMCPTargets("unknown-cli"); err == nil {
		t.Fatal("expected error for unknown MCP target")
	}
}

func TestUserConfigOverrides(t *testing.T) {
	home := t.TempDir()
	cfgPath := filepath.Join(home, ".config", "xagent", "config.json")
	_ = os.MkdirAll(filepath.Dir(cfgPath), 0o700)
	cfgJSON := `{
  "auth_mode": "auto",
  "models": [
    {
      "canonical": "custom-model-1",
      "family": "openai",
      "tier": "balanced",
      "primary_backend": "codex",
      "native_id": "custom-model-1",
      "allowed_efforts": ["low", "medium", "high", "xhigh", "max"],
      "default_effort": "xhigh",
      "aliases": ["custom1"]
    }
  ]
}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XAGENT_CONFIG", cfgPath)
	defer func() {
		configMu.Lock()
		activeConfig = nil
		configMu.Unlock()
	}()

	cfg, err := LoadUserConfig(home)
	if err != nil || cfg == nil {
		t.Fatalf("LoadUserConfig failed: %v", err)
	}
	spec, _, err := ResolveModel("custom1")
	if err != nil || spec.Canonical != "custom-model-1" {
		t.Fatalf("ResolveModel(custom1) failed: %+v, err=%v", spec, err)
	}
	// Thinking cap must still clamp xhigh/max -> high even in user config!
	if spec.DefaultEffort != "high" || spec.ClampEffort("xhigh") != "high" || spec.ClampEffort("max") != "high" {
		t.Fatalf("user config violated high thinking cap: %+v", spec)
	}
	if m, err := ResolveAuthMode("", BackendClaude, func(string) string { return "" }); err != nil || m != AuthModeAuto {
		t.Fatalf("expected config auth_mode=auto, got (%q, %v)", m, err)
	}
}

func TestParsers(t *testing.T) {
	claudeOut := []byte(`{"session_id":"sess-1","result":"LGTM","is_error":false,"total_cost_usd":0.12,"usage":{"input_tokens":10,"output_tokens":5,"cache_read_input_tokens":100}}`)
	pr := ParseClaudeJSON(claudeOut)
	if pr.SessionID != "sess-1" || pr.Output != "LGTM" || pr.IsError || pr.Usage.OutputTokens != 5 {
		t.Fatalf("ParseClaudeJSON mismatch: %+v", pr)
	}

	codexOut := []byte(strings.Join([]string{
		`WARNING: something on stdout`,
		`{"type":"thread.started","thread_id":"thr-42"}`,
		`{"type":"item.completed","item":{"id":"i1","type":"agent_message","text":"First"}}`,
		`{"type":"item.completed","item":{"id":"i2","type":"agent_message","text":"Final answer"}}`,
		`{"type":"turn.completed","usage":{"input_tokens":50,"cached_input_tokens":20,"output_tokens":12}}`,
	}, "\n"))
	pr = ParseCodexJSONL(codexOut, "")
	if pr.SessionID != "thr-42" || pr.Output != "Final answer" || pr.Usage.OutputTokens != 12 {
		t.Fatalf("ParseCodexJSONL mismatch: %+v", pr)
	}

	agyOut := []byte("warning: --mode auto is not available: AppArmor\n" +
		`{"conversation_id":"conv-7","status":"SUCCESS","response":"Done!\n","usage":{"input_tokens":100,"output_tokens":3,"cache_read_tokens":40}}`)
	pr = ParseAgyJSON(agyOut)
	if pr.SessionID != "conv-7" || pr.Output != "Done!" || pr.IsError || pr.Usage.CachedTokens != 40 {
		t.Fatalf("ParseAgyJSON mismatch: %+v", pr)
	}

	agyDenied := []byte(`{"conversation_id":"conv-8","status":"SUCCESS","response":"","denied_actions":[{"action":"command","display_name":"Bash"}]}`)
	pr = ParseAgyJSON(agyDenied)
	if !pr.IsError || !strings.Contains(pr.Output, "command") {
		t.Fatalf("expected ParseAgyJSON to flag empty response with denied_actions as error: %+v", pr)
	}
}

func TestMCPServerAndPersistence(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XAGENT_STATE_DIR", filepath.Join(home, "state"))

	rec := &RunRecord{
		RunID:             "run-test-001",
		Status:            "completed",
		CreatedAt:         time.Now(),
		Canonical:         "gpt-6.2-astra",
		Family:            FamilyOpenAI,
		Backend:           BackendCodex,
		Mode:              ModeRead,
		AuthModeRequested: AuthModeSubscription,
		AuthSourceUsed:    AuthSourceSubscription,
		StrippedEnvVars:   []string{"OPENAI_API_KEY"},
		OK:                true,
		Output:            "ok",
		ArtifactsDir:      filepath.Join(RunsDir(home), "run-test-001"),
	}
	if err := os.MkdirAll(rec.ArtifactsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := SaveRunRecord(rec); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadRunRecord(home, "run-test-001")
	if err != nil || loaded.Canonical != "gpt-6.2-astra" || loaded.AuthSourceUsed != AuthSourceSubscription || len(loaded.StrippedEnvVars) != 1 {
		t.Fatalf("LoadRunRecord mismatch: %+v, err=%v", loaded, err)
	}
	if _, err := LoadRunRecord(home, "../escape"); err == nil {
		t.Fatal("expected path traversal rejection")
	}

	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"delegate_models","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"delegate_show","arguments":{"run_id":"run-test-001"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"delegate_doctor","arguments":{"auth_mode":"subscription"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := ServeMCP(home, strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 MCP responses, got %d: %s", len(lines), out.String())
	}
	if !strings.Contains(lines[1], `"auth_mode"`) {
		t.Fatalf("expected auth_mode parameter in tools/list: %s", lines[1])
	}
	if !strings.Contains(lines[2], "claude-opus-5.5") || !strings.Contains(lines[3], "run-test-001") || !strings.Contains(lines[4], "mcp_hosts") {
		t.Fatalf("unexpected MCP responses: %s | %s | %s", lines[2], lines[3], lines[4])
	}
}

func TestWorktreeLifecycleAndStaleCleanup(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	t.Setenv("XAGENT_STATE_DIR", filepath.Join(home, "state"))
	repo := filepath.Join(tmp, "repo")
	runDir := filepath.Join(RunsDir(home), "run-wt-stale")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}

	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com", "GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}
	mustGit("init")
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("add", "a.txt")
	mustGit("commit", "-m", "init")

	wt, err := CreateWorktree(repo, runDir, "run-wt-stale")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wt.Path, "a.txt"), []byte("hello world\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	status, diff := CaptureGitSummary(wt.Path)
	if !strings.Contains(status, "a.txt") || !strings.Contains(diff, "a.txt") {
		t.Fatalf("expected dirty summary in worktree, got status=%q diff=%q", status, diff)
	}
	origStatus, _ := CaptureGitSummary(repo)
	if origStatus != "" {
		t.Fatalf("expected original repo untouched, got %q", origStatus)
	}

	// Simulate a crashed run with a dead PID -> CleanupStaleRuns should self-heal it.
	rec := &RunRecord{
		RunID:        "run-wt-stale",
		Status:       "running",
		PID:          999999,
		CreatedAt:    time.Now().Add(-time.Hour),
		Worktree:     wt,
		ArtifactsDir: runDir,
	}
	if err := SaveRunRecord(rec); err != nil {
		t.Fatal(err)
	}
	cleaned, err := CleanupStaleRuns(home, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(cleaned) != 1 || cleaned[0] != "run-wt-stale" {
		t.Fatalf("expected stale worktree cleaned, got %v", cleaned)
	}
	updated, err := LoadRunRecord(home, "run-wt-stale")
	if err != nil || updated.Status != "interrupted" {
		t.Fatalf("expected crashed run marked interrupted, got %+v (err=%v)", updated, err)
	}
}
