package xagent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func setupFakeHomeAndBackends(t *testing.T, scripts map[string]string) (homeDir, binDir string) {
	t.Helper()
	homeDir = t.TempDir()
	binDir = filepath.Join(homeDir, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir binDir: %v", err)
	}
	// Seed valid subscription artifacts for all 3 CLIs inside fake home.
	if err := os.MkdirAll(filepath.Join(homeDir, ".claude"), 0o700); err != nil {
		t.Fatalf("mkdir .claude: %v", err)
	}
	if err := os.WriteFile(filepath.Join(homeDir, ".claude", ".credentials.json"), []byte(`{"claudeAiOauth":{"accessToken":"tok"}}`), 0o600); err != nil {
		t.Fatalf("write claude creds: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(homeDir, ".codex"), 0o700); err != nil {
		t.Fatalf("mkdir .codex: %v", err)
	}
	if err := os.WriteFile(filepath.Join(homeDir, ".codex", "auth.json"), []byte(`{"auth_mode":"chatgpt","tokens":{"access_token":"tok"}}`), 0o600); err != nil {
		t.Fatalf("write codex auth: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(homeDir, ".gemini", "antigravity-cli"), 0o700); err != nil {
		t.Fatalf("mkdir agy dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(homeDir, ".gemini", "antigravity-cli", "antigravity-oauth-token"), []byte(`{"access_token":"tok"}`), 0o600); err != nil {
		t.Fatalf("write agy token: %v", err)
	}

	for name, body := range scripts {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatalf("write stub %s: %v", name, err)
		}
	}
	return homeDir, binDir
}

func initTestGitRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	runGit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-q")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test User")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatalf("seed repo file: %v", err)
	}
	runGit("add", "README.md")
	runGit("commit", "-q", "-m", "initial")
	return repo
}

func TestHelpersParseModeModelsAndPrompt(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want ExecMode
		err  bool
	}{
		{"", ModeRead, false},
		{"read", ModeRead, false},
		{"read-only", ModeRead, false},
		{"write", ModeWrite, false},
		{"edit", ModeWrite, false},
		{"bogus", "", true},
	} {
		got, err := ParseMode(tc.raw)
		if (err != nil) != tc.err || got != tc.want {
			t.Fatalf("ParseMode(%q) = (%q, %v), want (%q, err=%v)", tc.raw, got, err, tc.want, tc.err)
		}
	}

	specs, _, err := ParseModelList("gpt-6.2-sol, claude-opus-5.5, gpt-6.2-sol, ")
	if err != nil || len(specs) != 2 || specs[0].Canonical != "gpt-6.2-sol" || specs[1].Canonical != "claude-opus-5.5" {
		t.Fatalf("unexpected ParseModelList: %+v, err=%v", specs, err)
	}
	if _, _, err := ParseModelList(" , "); err == nil {
		t.Fatalf("expected error on empty ParseModelList")
	}
	names := ModelCanonicalNames()
	if len(names) < 9 {
		t.Fatalf("expected >=9 canonical models, got %d", len(names))
	}

	pRead := BuildDelegationPrompt("Inspect foo.go", ModeRead, false)
	if !strings.Contains(pRead, "mode: read-only") || !strings.Contains(pRead, "Inspect foo.go") {
		t.Fatalf("unexpected read prompt: %s", pRead)
	}
	pResume := BuildDelegationPrompt("Continue", ModeRead, true)
	if pResume != "Continue" {
		t.Fatalf("resume prompt should pass through verbatim, got %q", pResume)
	}

	id := NewRunID(time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC))
	if !strings.HasPrefix(id, "run-20261205-140000-") {
		t.Fatalf("unexpected run ID format: %s", id)
	}
}

func TestRunSingleSubscriptionStrippingAndResumeAndFanout(t *testing.T) {
	home, binDir := setupFakeHomeAndBackends(t, map[string]string{
		"claude": `
if [ "$1" = "auth" ] && [ "$2" = "status" ]; then
  echo '{"loggedIn":true,"authMethod":"claude.ai","subscriptionType":"max"}'
  exit 0
fi
if [ -n "$ANTHROPIC_API_KEY" ]; then
  echo "ERROR: leaked ANTHROPIC_API_KEY" >&2
  exit 1
fi
echo '{"type":"result","subtype":"success","is_error":false,"session_id":"sess-claude-1","result":"CLAUDE_SUB_OK"}'
`,
		"codex": `
if [ -n "$OPENAI_API_KEY" ] || [ -n "$CODEX_API_KEY" ]; then
  echo "ERROR: leaked OPENAI_API_KEY" >&2
  exit 1
fi
echo '{"type":"thread.started","thread_id":"thread-codex-1"}'
echo '{"type":"item.completed","item":{"type":"agent_message","text":"CODEX_SUB_OK"}}'
`,
	})
	repo := initTestGitRepo(t)
	stateDir := filepath.Join(home, "state")

	baseEnv := []string{
		"HOME=" + home,
		"PATH=" + binDir + ":/usr/bin:/bin",
		"XAGENT_STATE_DIR=" + stateDir,
		"XAGENT_CALLER_FAMILY=google",
		"ANTHROPIC_API_KEY=sk-ant-poisoned",
		"OPENAI_API_KEY=sk-poisoned",
		"CODEX_API_KEY=sk-codex-poisoned",
	}
	t.Setenv("XAGENT_STATE_DIR", stateDir)
	t.Setenv("PATH", binDir+":/usr/bin:/bin")
	t.Setenv("XAGENT_CALLER_FAMILY", "google")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-poisoned")
	t.Setenv("OPENAI_API_KEY", "sk-poisoned")
	t.Setenv("CODEX_API_KEY", "sk-codex-poisoned")

	// 1. RunSingle on claude proves ANTHROPIC_API_KEY is stripped and subscription auth succeeds.
	rec, err := RunSingle(context.Background(), home, RunRequest{
		Model:        "claude-opus-5.5",
		CallerFamily: "google",
		Mode:         ModeRead,
		AuthMode:     "subscription",
		Cwd:          repo,
		Prompt:       "Say ok",
		Retries:      -1,
		NoFallback:   true,
		Timeout:      15 * time.Second,
		BaseEnv:      baseEnv,
	})
	if err != nil || !rec.OK {
		t.Fatalf("RunSingle claude failed: err=%v rec=%+v", err, rec)
	}
	if rec.AuthSourceUsed != AuthSourceSubscription || len(rec.StrippedEnvVars) == 0 {
		t.Fatalf("expected subscription auth with stripped env, got source=%q stripped=%v", rec.AuthSourceUsed, rec.StrippedEnvVars)
	}
	if rec.Output != "CLAUDE_SUB_OK" || rec.SessionID != "sess-claude-1" {
		t.Fatalf("unexpected output/session: %q / %q", rec.Output, rec.SessionID)
	}

	// Verify RunRecord persisted and readable via LoadRunRecord / ListRunRecords.
	loaded, err := LoadRunRecord(home, rec.RunID)
	if err != nil || loaded.Output != "CLAUDE_SUB_OK" {
		t.Fatalf("LoadRunRecord failed: %v, %+v", err, loaded)
	}
	listed, err := ListRunRecords(home, 10)
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListRunRecords = (%d, %v)", len(listed), err)
	}

	// 2. ResumeRun continues the saved run session cleanly.
	resumed, err := ResumeRun(context.Background(), home, rec.RunID, "Follow up", 15*time.Second)
	if err != nil || !resumed.OK || resumed.Output != "CLAUDE_SUB_OK" {
		t.Fatalf("ResumeRun failed: err=%v rec=%+v", err, resumed)
	}

	// 3. RunFanout runs claude + codex in parallel under -race with poisoned API keys stripped.
	recs, err := RunFanout(context.Background(), home, FanoutRequest{
		Models:       []string{"claude-opus-5.5", "gpt-6.2-sol"},
		CallerFamily: "google",
		Mode:         ModeRead,
		AuthMode:     "subscription",
		Cwd:          repo,
		Prompt:       "Parallel check",
		Concurrency:  2,
		Retries:      -1,
		NoFallback:   true,
		Timeout:      15 * time.Second,
	})
	if err != nil || len(recs) != 2 {
		t.Fatalf("RunFanout failed: err=%v len=%d", err, len(recs))
	}
	for _, r := range recs {
		if !r.OK || r.AuthSourceUsed != AuthSourceSubscription {
			t.Fatalf("fanout child failed: %+v", r)
		}
	}
}

func TestRunSingleTransientRetryAndReadModeTripwire(t *testing.T) {
	counterFile := filepath.Join(t.TempDir(), "attempts")
	home, binDir := setupFakeHomeAndBackends(t, map[string]string{
		"claude": `
if [ "$1" = "auth" ] && [ "$2" = "status" ]; then
  echo '{"loggedIn":true,"authMethod":"claude.ai","subscriptionType":"max"}'
  exit 0
fi
if [ ! -f "` + counterFile + `" ]; then
  echo 1 > "` + counterFile + `"
  echo "HTTP 429 rate limit exceeded" >&2
  exit 1
fi
echo '{"type":"result","subtype":"success","is_error":false,"session_id":"sess-healed","result":"HEALED_OK"}'
`,
		"codex": `
echo "mutated!" >> README.md
echo '{"type":"thread.started","thread_id":"thread-dirty"}'
echo '{"type":"item.completed","item":{"type":"agent_message","text":"I_EDITED_A_FILE"}}'
`,
	})
	repo := initTestGitRepo(t)
	stateDir := filepath.Join(home, "state")
	t.Setenv("XAGENT_STATE_DIR", stateDir)
	t.Setenv("PATH", binDir+":/usr/bin:/bin")

	baseEnv := []string{
		"HOME=" + home,
		"PATH=" + binDir + ":/usr/bin:/bin",
		"XAGENT_STATE_DIR=" + stateDir,
		"XAGENT_CALLER_FAMILY=google",
	}

	// 1. Transient 429 on attempt 1 heals cleanly on retry.
	rec, err := RunSingle(context.Background(), home, RunRequest{
		Model:        "claude-opus-5.5",
		CallerFamily: "google",
		Mode:         ModeRead,
		AuthMode:     "subscription",
		Cwd:          repo,
		Prompt:       "Retry test",
		Retries:      1,
		NoFallback:   true,
		Timeout:      15 * time.Second,
		BaseEnv:      baseEnv,
	})
	if err != nil || !rec.OK || !rec.Healed || rec.Output != "HEALED_OK" {
		t.Fatalf("expected transient retry to heal, got err=%v rec=%+v", err, rec)
	}

	// 2. Read-mode git-status integrity tripwire catches file mutation under mode=read.
	dirtyRec, err := RunSingle(context.Background(), home, RunRequest{
		Model:        "gpt-6.2-sol",
		CallerFamily: "google",
		Mode:         ModeRead,
		AuthMode:     "subscription",
		Cwd:          repo,
		Prompt:       "Read only please",
		Retries:      -1,
		NoFallback:   true,
		Timeout:      15 * time.Second,
		BaseEnv:      baseEnv,
	})
	if err != nil || dirtyRec.OK || dirtyRec.Status != "failed" || !strings.Contains(dirtyRec.Error, "integrity violation") {
		t.Fatalf("expected failed RunRecord with read-mode integrity violation, got err=%v rec=%+v", err, dirtyRec)
	}
}
