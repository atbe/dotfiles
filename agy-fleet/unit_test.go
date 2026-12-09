package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestRelaunchArgs(t *testing.T) {
	got := relaunchArgs([]string{"--dangerously-skip-permissions", "--conversation=old", "-i", "hello",
		"--model", "fast", "--resume", "x", "-c", "--prompt-interactive=hi"}, "new")
	want := []string{"--dangerously-skip-permissions", "--model", "fast", "--conversation=new"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestResolvePairs(t *testing.T) {
	hs := []string{"local", "box"}
	got, err := resolvePairs(hs, []string{"1=a=b", "box=c"})
	if err != nil || !reflect.DeepEqual(got, map[string]string{"local": "a=b", "box": "c"}) {
		t.Fatalf("got %v %v", got, err)
	}
	for _, bad := range []string{"3=x", "0=x", "box", "box="} {
		if _, err := resolvePairs(hs, []string{bad}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestShellQuote(t *testing.T) {
	for _, s := range []string{"plain", "it's", `a"b$c` + "`d`", "x&y;z", ""} {
		out, err := exec.Command("sh", "-c", "printf %s "+shellQuote(s)).Output()
		if err != nil || string(out) != s {
			t.Errorf("%q came back as %q (%v)", s, out, err)
		}
	}
}

func TestProcStart(t *testing.T) {
	// This test process started before now, and after the test binary was built.
	got, ok := procStart(os.Getpid())
	if !ok || got.After(time.Now()) || time.Since(got) > time.Minute {
		t.Fatalf("procStart = %v %v", got, ok)
	}
}

func TestDedupe(t *testing.T) {
	self, _ := os.Hostname()
	got := dedupe([]string{"local", "box", self, "box", "other"})
	if want := []string{"local", "box", "other"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q want %q", got, want)
	}
}

func makeCleanHost(host, goos, goarch, rev, shaPrefix string) HostParity {
	return HostParity{
		Host:       host,
		Hostname:   host,
		GOOS:       goos,
		GOARCH:     goarch,
		AgyVersion: "1.5.24",
		Git: GitState{
			Path:       "/home/user/dotfiles",
			Present:    true,
			Branch:     "main",
			Commit:     "53f2d91abcde",
			DirtyCount: 0,
		},
		Dotfiles: DotfilesStatus{
			Available:         true,
			JSONSupported:     true,
			Profile:           "work",
			RepoBranch:        "main",
			RepoCommit:        "53f2d91abcde",
			RepoDirtyCount:    0,
			VerifyOK:          true,
			VerifyErrors:      []string{},
			ManifestSHA256:    strings.Repeat("a", 64),
			DocCount:          12,
			SymlinksOK:        true,
			AgentsMDMtimeUnix: 1700001000,
			RolloutTsUnix:     1700002000,
		},
		Binaries: map[string]BinaryInfo{
			"dotfiles": {
				Name: "dotfiles", Required: true, Present: true,
				GOOS: goos, GOARCH: goarch, Version: "(devel)",
				VCSRevision: rev, VCSModified: false, SHA256_12: shaPrefix + "0001",
			},
			"xagent": {
				Name: "xagent", Required: true, Present: true,
				GOOS: goos, GOARCH: goarch, Version: "(devel)",
				VCSRevision: rev, VCSModified: false, SHA256_12: shaPrefix + "0002",
			},
			"subhop": {
				Name: "subhop", Required: true, Present: true,
				GOOS: goos, GOARCH: goarch, Version: "(devel)",
				VCSRevision: rev, VCSModified: false, SHA256_12: shaPrefix + "0005",
			},
			"agy-fleet": {
				Name: "agy-fleet", Required: true, Present: true,
				GOOS: goos, GOARCH: goarch, Version: "(devel)",
				VCSRevision: rev, VCSModified: false, SHA256_12: shaPrefix + "0003",
			},
			"agent-guard": {
				Name: "agent-guard", Required: false, Present: false,
			},
		},
		Harness: HarnessConfig{
			Claude: ClaudeHarness{
				Present:           true,
				EffortLevel:       "high",
				EnabledPlugins:    []string{"alpha@plug", "beta@plug"},
				HasAgentGuardHook: true,
			},
			Codex: CodexHarness{
				Present:              true,
				ModelReasoningEffort: "high",
				MCPServers:           []CodexMCPInfo{{Name: "xagent", ToolTimeoutSec: 660}},
				HasHooksJSON:         true,
			},
			Gemini: GeminiHarness{
				Present:               true,
				PermissionsAllowCount: 6,
				HasHooksJSON:          true,
			},
		},
		Sessions: []SessionAudit{},
	}
}

func containsDrift(drift []string, sub string) bool {
	for _, d := range drift {
		if strings.Contains(d, sub) {
			return true
		}
	}
	return false
}

func TestParityBinaryCrossArchAndSameArch(t *testing.T) {
	rev := "0123456789abcdef0123456789abcdef01234567"

	// 1. Cross-arch (linux/arm64 + linux/amd64): same vcs_revision, vcs_modified=false,
	// different sha256_12 across arches -> PASS.
	armHost := makeCleanHost("arm-box", "linux", "arm64", rev, "aaaaaaaa")
	amdHost1 := makeCleanHost("amd-box-1", "linux", "amd64", rev, "bbbbbbbb")
	amdHost2 := makeCleanHost("amd-box-2", "linux", "amd64", rev, "bbbbbbbb")

	res := evaluateParity([]HostParity{armHost, amdHost1, amdHost2}, 5.0, false)
	if !res.ParityOK || res.ExitCode != 0 || len(res.Drift) != 0 {
		t.Fatalf("expected cross-arch parity pass, got ok=%v exit=%d drift=%v", res.ParityOK, res.ExitCode, res.Drift)
	}

	// 2. vcs_modified=true on one host -> FAIL.
	dirtyBin := makeCleanHost("amd-dirty", "linux", "amd64", rev, "bbbbbbbb")
	b := dirtyBin.Binaries["dotfiles"]
	b.VCSModified = true
	dirtyBin.Binaries["dotfiles"] = b

	resModified := evaluateParity([]HostParity{armHost, dirtyBin}, 5.0, false)
	if resModified.ParityOK || resModified.ExitCode != 1 || !containsDrift(resModified.Drift, "vcs_modified=true") {
		t.Fatalf("expected vcs_modified=true fail, got ok=%v exit=%d drift=%v", resModified.ParityOK, resModified.ExitCode, resModified.Drift)
	}

	// 3. Same-arch sha256_12 mismatch (same vcs_revision, vcs_modified=false) -> FAIL.
	amdMismatch := makeCleanHost("amd-box-2", "linux", "amd64", rev, "cccccccc")
	resSHA := evaluateParity([]HostParity{armHost, amdHost1, amdMismatch}, 5.0, false)
	if resSHA.ParityOK || resSHA.ExitCode != 1 || !containsDrift(resSHA.Drift, "sha256_12 mismatch") {
		t.Fatalf("expected same-arch sha256_12 mismatch fail, got ok=%v exit=%d drift=%v", resSHA.ParityOK, resSHA.ExitCode, resSHA.Drift)
	}

	// 4. Cross-arch vcs_revision mismatch -> FAIL.
	amdOldRev := makeCleanHost("amd-old", "linux", "amd64", "fedcba9876543210fedcba9876543210fedcba98", "dddddddd")
	resRev := evaluateParity([]HostParity{armHost, amdOldRev}, 5.0, false)
	if resRev.ParityOK || resRev.ExitCode != 1 || !containsDrift(resRev.Drift, "vcs_revision mismatch") {
		t.Fatalf("expected vcs_revision mismatch fail, got ok=%v exit=%d drift=%v", resRev.ParityOK, resRev.ExitCode, resRev.Drift)
	}

	// 5. Missing required binary fails; optional binary present on only one host fails.
	missingReq := makeCleanHost("amd-miss", "linux", "amd64", rev, "bbbbbbbb")
	missingReq.Binaries["xagent"] = BinaryInfo{Name: "xagent", Required: true, Present: false}
	resMissing := evaluateParity([]HostParity{armHost, missingReq}, 5.0, false)
	if resMissing.ParityOK || resMissing.ExitCode != 1 || !containsDrift(resMissing.Drift, "binary xagent: missing") {
		t.Fatalf("expected missing required binary fail, got drift=%v", resMissing.Drift)
	}

	optOnlyOne := makeCleanHost("amd-opt", "linux", "amd64", rev, "bbbbbbbb")
	optOnlyOne.Binaries["agent-guard"] = BinaryInfo{
		Name: "agent-guard", Required: false, Present: true,
		GOOS: "linux", GOARCH: "amd64", Version: "(devel)",
		VCSRevision: rev, VCSModified: false, SHA256_12: "eeeeeeee0004",
	}
	resOpt := evaluateParity([]HostParity{armHost, optOnlyOne}, 5.0, false)
	if resOpt.ParityOK || resOpt.ExitCode != 1 || !containsDrift(resOpt.Drift, "binary agent-guard: missing") {
		t.Fatalf("expected partial optional binary drift, got drift=%v", resOpt.Drift)
	}
}

func writeConvFixture(t *testing.T, agyRoot, convID string, firstTS time.Time, extraTranscriptLines []string, brainPadBytes, pbBytes int) {
	t.Helper()
	logDir := filepath.Join(agyRoot, "brain", convID, ".system_generated", "logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, `{"step_index":0,"source":"USER","type":"USER_MESSAGE","created_at":%q,"content":"hi"}`+"\n", firstTS.UTC().Format(time.RFC3339))
	for _, l := range extraTranscriptLines {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(filepath.Join(logDir, "transcript.jsonl"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if brainPadBytes > 0 {
		pad := make([]byte, brainPadBytes)
		if err := os.WriteFile(filepath.Join(agyRoot, "brain", convID, "blob.bin"), pad, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if pbBytes > 0 {
		convDir := filepath.Join(agyRoot, "conversations")
		if err := os.MkdirAll(convDir, 0o755); err != nil {
			t.Fatal(err)
		}
		pb := make([]byte, pbBytes)
		if err := os.WriteFile(filepath.Join(convDir, convID+".pb"), pb, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestParityStaleSessions(t *testing.T) {
	agyRoot := t.TempDir()
	rolloutTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	preTime := rolloutTime.Add(-2 * time.Hour)
	postTime := rolloutTime.Add(1 * time.Hour)

	const mb = 1024 * 1024

	// A: pre-rollout, small (1MB), no daemon cron -> NOT stale.
	writeConvFixture(t, agyRoot, "conv-small-pre", preTime, nil, 1*mb, 0)
	sSmall := auditSession(agyRoot, "tmux", "main:0.0", 101, "conv-small-pre", rolloutTime.Unix(), 5.0)
	if !sSmall.PreRollout || sSmall.Stale || sSmall.HasDaemonCron {
		t.Fatalf("small pre-rollout should not be stale: %+v", sSmall)
	}

	// B: pre-rollout, combined brain (3MB) + pb (2.5MB) = 5.5MB >= 5MB -> STALE.
	writeConvFixture(t, agyRoot, "conv-big-pre", preTime, nil, 3*mb, 2*mb+mb/2)
	sBig := auditSession(agyRoot, "tmux", "main:0.1", 102, "conv-big-pre", rolloutTime.Unix(), 5.0)
	if !sBig.PreRollout || !sBig.Stale || sBig.SizeMB < 5.0 {
		t.Fatalf("large pre-rollout should be stale: %+v", sBig)
	}

	// C: pre-rollout, tiny, WITH daemon cron in last 200 lines -> STALE.
	daemonLine := `{"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","tool_calls":[{"name":"schedule","args":{"CronExpression":"*/5 * * * *","IsDaemon":"true"}}]}`
	writeConvFixture(t, agyRoot, "conv-cron-pre", preTime, []string{daemonLine}, 0, 0)
	sCron := auditSession(agyRoot, "stray", "", 103, "conv-cron-pre", rolloutTime.Unix(), 5.0)
	if !sCron.PreRollout || !sCron.HasDaemonCron || !sCron.Stale {
		t.Fatalf("daemon cron pre-rollout should be stale: %+v", sCron)
	}

	// D: pre-rollout, schedule with IsDaemon=false -> NOT daemon cron, NOT stale.
	nonDaemonLine := `{"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","tool_calls":[{"name":"schedule","args":{"CronExpression":"*/5 * * * *","IsDaemon":"false"}}]}`
	writeConvFixture(t, agyRoot, "conv-nondaemon-pre", preTime, []string{nonDaemonLine}, 0, 0)
	sNonDaemon := auditSession(agyRoot, "tmux", "main:0.2", 104, "conv-nondaemon-pre", rolloutTime.Unix(), 5.0)
	if sNonDaemon.HasDaemonCron || sNonDaemon.Stale {
		t.Fatalf("IsDaemon=false should not trigger daemon cron stale: %+v", sNonDaemon)
	}

	// E: pre-rollout, daemon cron older than last 200 lines -> NOT detected in last 200 lines.
	var paddedLines []string
	paddedLines = append(paddedLines, daemonLine)
	for i := 0; i < 205; i++ {
		paddedLines = append(paddedLines, fmt.Sprintf(`{"step_index":%d,"source":"MODEL","type":"GENERIC","content":"ok"}`, i+10))
	}
	writeConvFixture(t, agyRoot, "conv-oldcron-pre", preTime, paddedLines, 0, 0)
	sOldCron := auditSession(agyRoot, "tmux", "main:0.3", 105, "conv-oldcron-pre", rolloutTime.Unix(), 5.0)
	if sOldCron.HasDaemonCron || sOldCron.Stale {
		t.Fatalf("daemon cron >200 lines old should not flag has_daemon_cron: %+v", sOldCron)
	}

	// F: post-rollout, large AND daemon cron -> pre_rollout=false -> NOT stale.
	writeConvFixture(t, agyRoot, "conv-big-post", postTime, []string{daemonLine}, 6*mb, 0)
	sPost := auditSession(agyRoot, "tmux", "main:0.4", 106, "conv-big-post", rolloutTime.Unix(), 5.0)
	if sPost.PreRollout || sPost.Stale {
		t.Fatalf("post-rollout session must not be stale: %+v", sPost)
	}

	// Evaluate default (warn only -> exit 0) vs --strict-stale (exit 1).
	host := makeCleanHost("box-1", "linux", "amd64", "0123456789abcdef0123456789abcdef01234567", "bbbbbbbb")
	host.Dotfiles.AgentsMDMtimeUnix = rolloutTime.Add(-10 * time.Minute).Unix()
	host.Dotfiles.RolloutTsUnix = rolloutTime.Unix()
	host.Sessions = []SessionAudit{sSmall, sBig, sCron, sPost}

	resWarn := evaluateParity([]HostParity{host}, 5.0, false)
	if !resWarn.ParityOK || resWarn.ExitCode != 0 {
		t.Fatalf("default stale mode should warn and exit 0, got ok=%v exit=%d drift=%v", resWarn.ParityOK, resWarn.ExitCode, resWarn.Drift)
	}
	if len(resWarn.Stale) != 2 {
		t.Fatalf("expected 2 stale sessions, got %d: %+v", len(resWarn.Stale), resWarn.Stale)
	}

	resStrict := evaluateParity([]HostParity{host}, 5.0, true)
	if resStrict.ParityOK || resStrict.ExitCode != 1 {
		t.Fatalf("--strict-stale should fail with exit 1 when stale sessions exist, got ok=%v exit=%d", resStrict.ParityOK, resStrict.ExitCode)
	}
}

func TestParityHarnessKnobDriftAndNoSecretLeakage(t *testing.T) {
	homeA := t.TempDir()
	homeB := t.TempDir()

	writeFile := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	secrets := []string{
		"sk-super-secret-claude-token",
		"codex-secret-api-key-999",
		"codex-bearer-secret-888",
		"gemini-oauth-secret-777",
	}

	claudeA := `{
  "effortLevel": "high",
  "apiKey": "sk-super-secret-claude-token",
  "enabledPlugins": {
    "zeta@plug": true,
    "alpha@plug": true,
    "disabled@plug": false
  },
  "hooks": {
    "PreToolUse": [
      {"hooks": [{"type": "command", "command": "/home/user/.local/bin/agent-guard claude"}]}
    ]
  }
}`
	claudeB := `{
  "effortLevel": "medium",
  "apiKey": "sk-super-secret-claude-token",
  "enabledPlugins": {
    "alpha@plug": true
  },
  "hooks": {}
}`
	codexA := `model_reasoning_effort = "high"
[mcp_servers.xagent]
command = "/usr/local/bin/xagent"
tool_timeout_sec = 660
[mcp_servers.xagent.env]
API_KEY = "codex-secret-api-key-999"
BEARER_TOKEN = "codex-bearer-secret-888"
`
	codexB := `model_reasoning_effort = "medium"
[mcp_servers.xagent]
command = "/usr/local/bin/xagent"
tool_timeout_sec = 300
[mcp_servers.xagent.env]
API_KEY = "codex-secret-api-key-999"
`
	geminiA := `{
  "oauthToken": "gemini-oauth-secret-777",
  "permissions": {
    "allow": ["a", "b", "c"]
  }
}`
	geminiB := `{
  "oauthToken": "gemini-oauth-secret-777",
  "permissions": {
    "allow": ["a"]
  }
}`

	writeFile(filepath.Join(homeA, ".claude", "settings.json"), claudeA)
	writeFile(filepath.Join(homeA, ".codex", "config.toml"), codexA)
	writeFile(filepath.Join(homeA, ".codex", "hooks.json"), `{}`)
	writeFile(filepath.Join(homeA, ".gemini", "antigravity-cli", "settings.json"), geminiA)
	writeFile(filepath.Join(homeA, ".gemini", "config", "hooks.json"), `{}`)

	writeFile(filepath.Join(homeB, ".claude", "settings.json"), claudeB)
	writeFile(filepath.Join(homeB, ".codex", "config.toml"), codexB)
	writeFile(filepath.Join(homeB, ".gemini", "antigravity-cli", "settings.json"), geminiB)

	hA := collectHarnessConfig(homeA)
	hB := collectHarnessConfig(homeB)

	if hA.Claude.EffortLevel != "high" || !reflect.DeepEqual(hA.Claude.EnabledPlugins, []string{"alpha@plug", "zeta@plug"}) || !hA.Claude.HasAgentGuardHook {
		t.Fatalf("unexpected claude A: %+v", hA.Claude)
	}
	if hA.Codex.ModelReasoningEffort != "high" || !hA.Codex.HasHooksJSON || len(hA.Codex.MCPServers) != 1 || hA.Codex.MCPServers[0].ToolTimeoutSec != 660 {
		t.Fatalf("unexpected codex A: %+v", hA.Codex)
	}
	if hA.Gemini.PermissionsAllowCount != 3 || !hA.Gemini.HasHooksJSON {
		t.Fatalf("unexpected gemini A: %+v", hA.Gemini)
	}

	rev := "0123456789abcdef0123456789abcdef01234567"
	hostA := makeCleanHost("host-a", "linux", "amd64", rev, "bbbbbbbb")
	hostB := makeCleanHost("host-b", "linux", "amd64", rev, "bbbbbbbb")
	hostA.Harness = hA
	hostB.Harness = hB

	res := evaluateParity([]HostParity{hostA, hostB}, 5.0, false)
	if res.ParityOK || res.ExitCode != 1 {
		t.Fatalf("expected harness drift failure, got ok=%v exit=%d", res.ParityOK, res.ExitCode)
	}
	for _, want := range []string{
		"harness claude.effort_level mismatch",
		"harness claude.enabled_plugins mismatch",
		"harness claude.has_agent_guard_hook mismatch",
		"harness codex.model_reasoning_effort mismatch",
		"harness codex.mcp_servers mismatch",
		"harness codex.has_hooks_json mismatch",
		"harness gemini.permissions_allow_count mismatch",
		"harness gemini.has_hooks_json mismatch",
	} {
		if !containsDrift(res.Drift, want) {
			t.Errorf("missing expected drift %q in %v", want, res.Drift)
		}
	}

	// Confirm zero secrets appear in JSON output or rendered table/drift output.
	jsonBytes, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	var rendered bytes.Buffer
	renderParity(&rendered, res)
	combined := string(jsonBytes) + "\n" + rendered.String()
	for _, sec := range secrets {
		if strings.Contains(combined, sec) {
			t.Fatalf("secret %q leaked into parity output!", sec)
		}
	}
}

func TestInspectBinarySelfAndDotfilesFallback(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bi := inspectBinary("agy-fleet", self, true)
	if !bi.Present || len(bi.SHA256_12) != 12 || bi.GOOS != runtime.GOOS || bi.GOARCH != runtime.GOARCH {
		t.Fatalf("unexpected inspectBinary(self): %+v", bi)
	}

	// Test graceful fallback when older dotfiles ignores --json and prints legacy output.
	home := t.TempDir()
	repo := t.TempDir()
	binDir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeDotfiles := filepath.Join(binDir, "dotfiles")
	script := "#!/bin/sh\necho '  work       .enc: present               tree: decrypted & verified (7 docs, 2 topics, sha256:abcdef0123)'\n"
	if err := os.WriteFile(fakeDotfiles, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(home, "whoami"), []byte("device=work\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	manifestHex := strings.Repeat("b", 64)
	agentsTarget := filepath.Join(repo, "agents", "work", "AGENTS.md")
	aiDocsTarget := filepath.Join(repo, "agents", "work", "ai-docs")
	if err := os.MkdirAll(aiDocsTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agentsTarget, []byte("<!-- manifest-sha256: "+manifestHex+" -->\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Date(2025, 3, 10, 9, 0, 0, 0, time.UTC)
	if err := os.Chtimes(agentsTarget, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	for _, pair := range [][2]string{
		{agentsTarget, filepath.Join(home, ".claude", "CLAUDE.md")},
		{agentsTarget, filepath.Join(home, ".codex", "AGENTS.md")},
		{agentsTarget, filepath.Join(home, ".gemini", "AGENTS.md")},
		{aiDocsTarget, filepath.Join(home, ".ai-docs")},
	} {
		if err := os.MkdirAll(filepath.Dir(pair[1]), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
	}

	ds := collectDotfilesStatus(home, repo, GitState{Path: repo, Present: false, Branch: "main", Commit: "1234567890ab"})
	if !ds.Available || ds.JSONSupported {
		t.Fatalf("expected Available=true JSONSupported=false, got %+v", ds)
	}
	if !ds.VerifyOK || ds.DocCount != 7 || !ds.SymlinksOK || ds.ManifestSHA256 != manifestHex || ds.AgentsMDMtimeUnix != oldTime.Unix() {
		t.Fatalf("unexpected fallback dotfiles status: %+v", ds)
	}
}
