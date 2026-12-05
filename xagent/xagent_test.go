package main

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

	// Verify second-to-highest thinking cap across every model in PreferredModels:
	// Google Gemini -> high (never xhigh/max); Anthropic & OpenAI -> xhigh (never max/ultra).
	for _, m := range PreferredModels {
		wantCap := "xhigh"
		if m.Family == FamilyGoogle {
			wantCap = "high"
		}
		if m.DefaultEffort != wantCap {
			t.Errorf("%s DefaultEffort = %q, want %q", m.Canonical, m.DefaultEffort, wantCap)
		}
		for _, over := range []string{"max", "ultra"} {
			if got := m.ClampEffort(over); got != wantCap {
				t.Errorf("%s ClampEffort(%q) = %q, want %q", m.Canonical, over, got, wantCap)
			}
		}
		if m.Family == FamilyGoogle {
			if got := m.ClampEffort("xhigh"); got != "high" {
				t.Errorf("%s ClampEffort(xhigh) = %q, want high", m.Canonical, got)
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
		BackendClaude: {Backend: BackendClaude, Available: true, BinPath: "/bin/claude"},
		BackendCodex:  {Backend: BackendCodex, Available: true, BinPath: "/bin/codex"},
		BackendAgy:    {Backend: BackendAgy, Available: true, BinPath: "/bin/agy"},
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

	// Transient error classification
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
		"XAGENT_CALLER_FAMILY=google",
		"KEEP_ME=yes",
	}, "/tmp/h", 1, 1, BackendClaude)

	envMap := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		envMap[k] = v
	}
	for _, stripped := range []string{"CLAUDECODE", "ANTIGRAVITY_CONVERSATION_ID", "CODEX_THREAD_ID", "XAGENT_CALLER_FAMILY"} {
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
	c := BuildCommand(BackendClaude, opus, "/bin/claude", "claude-opus-5-5", "high", ModeRead, "/repo", "check this", "/tmp/p.md", "", "", "", false, false, 2*time.Minute)
	joined := strings.Join(c.Args, " ")
	for _, want := range []string{"--permission-mode plan", "--fallback-model claude-fable-5-2", "--no-chrome", "--append-system-prompt"} {
		if !strings.Contains(joined, want) {
			t.Errorf("claude read cmd missing %q: %s", want, joined)
		}
	}

	astra, _, _ := ResolveModel("gpt-6.2-astra")
	c = BuildCommand(BackendCodex, astra, "/bin/codex", "gpt-6.2-astra", "high", ModeWrite, "/repo", "continue", "/tmp/p.md", "thread-99", "/tmp/last.md", "", false, false, 2*time.Minute)
	joined = strings.Join(c.Args, " ")
	for _, want := range []string{"exec resume", `sandbox_mode="workspace-write"`, `approval_policy="never"`, `model_provider="openai"`, "thread-99 -"} {
		if !strings.Contains(joined, want) {
			t.Errorf("codex resume cmd missing %q: %s", want, joined)
		}
	}

	// Self-healing bypass on Linux hosts with userns=1 (both read with tripwire and write+worktree)
	cBypass := BuildCommand(BackendCodex, astra, "/bin/codex", "gpt-6.2-astra", "high", ModeWrite, "/wt", "edit", "/tmp/p.md", "", "/tmp/last.md", "", false, true, 2*time.Minute)
	if !strings.Contains(strings.Join(cBypass.Args, " "), "--sandbox danger-full-access") {
		t.Errorf("expected danger-full-access when codexUsernsWorktreeBypass=true (write): %v", cBypass.Args)
	}
	cReadBypass := BuildCommand(BackendCodex, astra, "/bin/codex", "gpt-6.2-astra", "high", ModeRead, "/repo", "inspect", "/tmp/p.md", "", "/tmp/last.md", "", false, true, 2*time.Minute)
	if !strings.Contains(strings.Join(cReadBypass.Args, " "), "--sandbox danger-full-access") {
		t.Errorf("expected danger-full-access when codexUsernsWorktreeBypass=true (read): %v", cReadBypass.Args)
	}

	neon, _, _ := ResolveModel("gemini-4-neon")
	c = BuildCommand(BackendAgy, neon, "/bin/agy", "gemini-4-neon-high", "high", ModeRead, "/repo", "-starts-with-dash", "/tmp/p.md", "", "", "", false, false, 90*time.Second)
	joined = strings.Join(c.Args, " ")
	for _, want := range []string{"--print=-starts-with-dash", "--sandbox", "--disable-slash-commands", "--settings", "write_file", "command(rg *)"} {
		if !strings.Contains(joined, want) {
			t.Errorf("agy read cmd missing %q: %s", want, joined)
		}
	}

	// Large agy prompt spills to disk path to avoid E2BIG
	huge := strings.Repeat("x", MaxInlineAgyPromptBytes+100)
	cHuge := BuildCommand(BackendAgy, neon, "/bin/agy", "gemini-4-neon-high", "high", ModeRead, "/repo", huge, "/tmp/run/prompt.md", "", "", "", false, false, 90*time.Second)
	if !strings.Contains(strings.Join(cHuge.Args, " "), "/tmp/run/prompt.md") {
		t.Errorf("expected large agy prompt to spill to file path: %v", cHuge.Args)
	}

	// Verify exact MCP install commands (claude puts name BEFORE variadic -e; agy puts --env BEFORE name)
	claudeMCP := strings.Join(InstallMCPCommand(BackendClaude, "/bin/claude", "/home/u/.local/bin/xagent"), " ")
	if !strings.Contains(claudeMCP, "mcp add -s user xagent -e XAGENT_CALLER_CLI=claude") {
		t.Errorf("unexpected claude mcp add: %s", claudeMCP)
	}
	agyMCP := InstallMCPCommand(BackendAgy, "/bin/agy", "/home/u/.local/bin/xagent")
	// For agy, --env flags MUST precede the server name "xagent"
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

	// Verify tuneCodexMCPConfig injects tool_timeout_sec and default_tools_approval_mode idempotently
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	orig := "[mcp_servers.xagent]\ncommand = \"/bin/xagent\"\nargs = [\"mcp\"]\n\n[mcp_servers.xagent.env]\nXAGENT_CALLER_CLI = \"codex\"\n"
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := tuneCodexMCPConfig(cfgPath); err != nil {
		t.Fatal(err)
	}
	// Run twice to prove idempotency
	if err := tuneCodexMCPConfig(cfgPath); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(cfgPath)
	s := string(after)
	if strings.Count(s, "tool_timeout_sec = 660") != 1 || strings.Count(s, `default_tools_approval_mode = "approve"`) != 1 {
		t.Fatalf("unexpected tuned codex config:\n%s", s)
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
		RunID:        "run-test-001",
		Status:       "completed",
		CreatedAt:    time.Now(),
		Canonical:    "gpt-6.2-astra",
		Family:       FamilyOpenAI,
		Backend:      BackendCodex,
		Mode:         ModeRead,
		OK:           true,
		Output:       "ok",
		ArtifactsDir: filepath.Join(RunsDir(home), "run-test-001"),
	}
	if err := os.MkdirAll(rec.ArtifactsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := SaveRunRecord(rec); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadRunRecord(home, "run-test-001")
	if err != nil || loaded.Canonical != "gpt-6.2-astra" {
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
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := ServeMCP(home, strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 MCP responses, got %d: %s", len(lines), out.String())
	}
	var resp3 map[string]any
	if err := json.Unmarshal([]byte(lines[2]), &resp3); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(lines[2], "claude-opus-5.5") || !strings.Contains(lines[3], "run-test-001") {
		t.Fatalf("unexpected MCP responses: %s | %s", lines[2], lines[3])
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
