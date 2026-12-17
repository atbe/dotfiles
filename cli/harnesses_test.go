package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func globBackups(t *testing.T, dir, base string) []string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, base+".bak-*"))
	if err != nil {
		t.Fatalf("glob backups: %v", err)
	}
	return matches
}

func TestSyncHarnessesMissingCLIsSkip(t *testing.T) {
	home := t.TempDir()

	var stdout, stderr bytes.Buffer
	code := runSyncHarnessesCLI([]string{"--home", home}, &stdout, &stderr, colors{})
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr: %s)", code, stderr.String())
	}
	out := stdout.String()
	if strings.Count(out, "skipped (not installed)") != 3 {
		t.Fatalf("expected 3 skipped targets, got:\n%s", out)
	}
	for _, p := range []string{
		filepath.Join(home, ".claude"),
		filepath.Join(home, ".codex"),
		filepath.Join(home, ".gemini"),
	} {
		if fileExists(p) {
			t.Fatalf("missing CLI path should not be created: %s", p)
		}
	}
}

func TestSyncHarnessesDryRunBackupPreserveAndIdempotent(t *testing.T) {
	home := t.TempDir()

	// Seed ~/.claude/settings.json with plugins, hooks (including && and >), modelSettings,
	// extraKnownMarketplaces, trustedWorkspaces, and mock OAuth/token fields.
	claudeDir := filepath.Join(home, ".claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	claudeOrig := `{
  "oauthToken": "super-secret-claude-token-xyz",
  "trustedWorkspaces": ["/tmp/work"],
  "enabledPlugins": {
    "ponytail@ponytail": true,
    "local-custom@local": true
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [{"type": "command", "command": "guard && echo ok >/dev/null"}]
      }
    ]
  },
  "modelSettings": {
    "default": "opus"
  },
  "extraKnownMarketplaces": {
    "custom": {"source": "github"}
  },
  "customKey": 1234567890123456
}
`
	claudePath := filepath.Join(claudeDir, "settings.json")
	if err := os.WriteFile(claudePath, []byte(claudeOrig), 0o600); err != nil {
		t.Fatal(err)
	}

	// Seed ~/.codex/config.toml with comments, project trust, and [mcp_servers.xagent] + nested env table.
	codexDir := filepath.Join(home, ".codex")
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatal(err)
	}
	codexOrig := `# Codex user config
# model_reasoning_effort = "low"
model = "gpt-5.4" # inline comment
prompt_note = """
[mcp_servers.xagent]
model_reasoning_effort = "decoy"
"""

[projects."/tmp/repo"]
trust_level = "trusted"

# xagent MCP config
[mcp_servers.xagent]
command = "/usr/local/bin/xagent"
# keep comment inside xagent section
args = ["mcp"]

[mcp_servers.xagent.env]
KEEP_ME = "1"
`
	codexPath := filepath.Join(codexDir, "config.toml")
	if err := os.WriteFile(codexPath, []byte(codexOrig), 0o600); err != nil {
		t.Fatal(err)
	}

	// Seed ~/.gemini/antigravity-cli/settings.json with auth/secret fields.
	agyDir := filepath.Join(home, ".gemini", "antigravity-cli")
	if err := os.MkdirAll(agyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	agySecret := "ag-oauth-secret-do-not-log-99999"
	agyOrig := `{
  "oauth": {"accessToken": "` + agySecret + `"},
  "trustedWorkspaces": ["/tmp/work"],
  "theme": "dark"
}
`
	agyPath := filepath.Join(agyDir, "settings.json")
	if err := os.WriteFile(agyPath, []byte(agyOrig), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Dry-run: reports would-update for all 3, modifies nothing, writes no backups, leaks no secrets.
	var dryOut, dryErr bytes.Buffer
	if code := runSyncHarnessesCLI([]string{"--dry-run", "--home", home}, &dryOut, &dryErr, colors{}); code != 0 {
		t.Fatalf("dry-run exit %d: %s", code, dryErr.String())
	}
	if strings.Count(dryOut.String(), "would-update") != 3 {
		t.Fatalf("expected 3 would-update lines, got:\n%s", dryOut.String())
	}
	if !strings.Contains(dryOut.String(), `toolPermission="always-proceed"`) {
		t.Fatalf("expected antigravity toolPermission plan line, got:\n%s", dryOut.String())
	}
	if strings.Contains(dryOut.String()+dryErr.String(), agySecret) || strings.Contains(dryOut.String()+dryErr.String(), "super-secret-claude-token-xyz") {
		t.Fatalf("secret leaked in dry-run output")
	}
	if got, _ := os.ReadFile(claudePath); string(got) != claudeOrig {
		t.Fatalf("dry-run modified claude settings")
	}
	if got, _ := os.ReadFile(codexPath); string(got) != codexOrig {
		t.Fatalf("dry-run modified codex config")
	}
	if got, _ := os.ReadFile(agyPath); string(got) != agyOrig {
		t.Fatalf("dry-run modified antigravity settings")
	}
	if len(globBackups(t, claudeDir, "settings.json")) != 0 || len(globBackups(t, codexDir, "config.toml")) != 0 || len(globBackups(t, agyDir, "settings.json")) != 0 {
		t.Fatalf("dry-run should not create backup files")
	}

	// 2. Real run: updates claude, codex, and antigravity with backups.
	var runOut, runErr bytes.Buffer
	if code := runSyncHarnessesCLI([]string{"--home=" + home}, &runOut, &runErr, colors{}); code != 0 {
		t.Fatalf("sync-harnesses exit %d: %s", code, runErr.String())
	}
	if strings.Contains(runOut.String()+runErr.String(), agySecret) || strings.Contains(runOut.String()+runErr.String(), "super-secret-claude-token-xyz") {
		t.Fatalf("secret leaked in sync output")
	}
	if strings.Count(runOut.String(), "updated (backup:") != 3 {
		t.Fatalf("expected 3 updated (backup: ...) lines, got:\n%s", runOut.String())
	}

	// Verify backups contain exact original bytes.
	claudeBaks := globBackups(t, claudeDir, "settings.json")
	if len(claudeBaks) != 1 {
		t.Fatalf("expected 1 claude backup, got %v", claudeBaks)
	}
	if b, _ := os.ReadFile(claudeBaks[0]); string(b) != claudeOrig {
		t.Fatalf("claude backup does not match original")
	}
	codexBaks := globBackups(t, codexDir, "config.toml")
	if len(codexBaks) != 1 {
		t.Fatalf("expected 1 codex backup, got %v", codexBaks)
	}
	if b, _ := os.ReadFile(codexBaks[0]); string(b) != codexOrig {
		t.Fatalf("codex backup does not match original")
	}
	agyBaks := globBackups(t, agyDir, "settings.json")
	if len(agyBaks) != 1 {
		t.Fatalf("expected 1 antigravity backup, got %v", agyBaks)
	}
	if b, _ := os.ReadFile(agyBaks[0]); string(b) != agyOrig {
		t.Fatalf("antigravity backup does not match original")
	}

	// Verify Claude updated JSON preserves all keys and shell operators without HTML escaping.
	claudeAfterBytes, err := os.ReadFile(claudePath)
	if err != nil {
		t.Fatal(err)
	}
	claudeAfterStr := string(claudeAfterBytes)
	if strings.Contains(claudeAfterStr, `\u0026`) || strings.Contains(claudeAfterStr, `\u003e`) {
		t.Fatalf("claude settings escaped HTML chars in hook command:\n%s", claudeAfterStr)
	}
	var claudeObj map[string]any
	if err := json.Unmarshal(claudeAfterBytes, &claudeObj); err != nil {
		t.Fatalf("updated claude settings invalid JSON: %v", err)
	}
	if claudeObj["effortLevel"] != "medium" {
		t.Fatalf("expected effortLevel=medium, got %v", claudeObj["effortLevel"])
	}
	if claudeObj["skipDangerousModePermissionPrompt"] != true {
		t.Fatalf("expected skipDangerousModePermissionPrompt=true, got %v", claudeObj["skipDangerousModePermissionPrompt"])
	}
	if claudeObj["switchModelsOnFlag"] != true {
		t.Fatalf("expected switchModelsOnFlag=true, got %v", claudeObj["switchModelsOnFlag"])
	}
	if claudeObj["oauthToken"] != "super-secret-claude-token-xyz" {
		t.Fatalf("oauthToken was clobbered")
	}
	for _, preservedKey := range []string{"trustedWorkspaces", "enabledPlugins", "hooks", "modelSettings", "extraKnownMarketplaces", "customKey"} {
		if _, ok := claudeObj[preservedKey]; !ok {
			t.Fatalf("expected key %q to be preserved", preservedKey)
		}
	}

	// Verify Codex updated TOML preserves comments, sections, and places both keys cleanly.
	codexAfterBytes, err := os.ReadFile(codexPath)
	if err != nil {
		t.Fatal(err)
	}
	codexAfter := string(codexAfterBytes)
	for _, want := range []string{
		"# Codex user config",
		`# model_reasoning_effort = "low"`,
		`model = "gpt-5.4" # inline comment`,
		`model_reasoning_effort = "high"`,
		`project_doc_max_bytes = 131072`,
		`[projects."/tmp/repo"]`,
		`trust_level = "trusted"`,
		`# keep comment inside xagent section`,
		`tool_timeout_sec = 660`,
		`[mcp_servers.xagent.env]`,
		`KEEP_ME = "1"`,
	} {
		if !strings.Contains(codexAfter, want) {
			t.Fatalf("codex config missing %q:\n%s", want, codexAfter)
		}
	}
	// Ensure model_reasoning_effort is BEFORE [projects...] (top-level),
	// and tool_timeout_sec is AFTER [mcp_servers.xagent] and BEFORE [mcp_servers.xagent.env].
	idxEffort := strings.Index(codexAfter, "\nmodel_reasoning_effort = \"high\"")
	idxProjects := strings.Index(codexAfter, `[projects."/tmp/repo"]`)
	idxXagent := strings.Index(codexAfter, "\n[mcp_servers.xagent]\n")
	idxTimeout := strings.Index(codexAfter, "\ntool_timeout_sec = 660")
	idxXagentEnv := strings.Index(codexAfter, "[mcp_servers.xagent.env]")
	if !(idxEffort > 0 && idxEffort < idxProjects) {
		t.Fatalf("model_reasoning_effort not placed at top level:\n%s", codexAfter)
	}
	if !(idxXagent > 0 && idxTimeout > idxXagent && idxTimeout < idxXagentEnv) {
		t.Fatalf("tool_timeout_sec not placed inside [mcp_servers.xagent] before .env:\n%s", codexAfter)
	}

	// Verify Antigravity updated JSON sets toolPermission="always-proceed" and preserves auth/other keys.
	agyAfterBytes, err := os.ReadFile(agyPath)
	if err != nil {
		t.Fatal(err)
	}
	var agyObj map[string]any
	if err := json.Unmarshal(agyAfterBytes, &agyObj); err != nil {
		t.Fatalf("updated antigravity settings invalid JSON: %v", err)
	}
	if agyObj["toolPermission"] != "always-proceed" {
		t.Fatalf("expected toolPermission=always-proceed, got %v", agyObj["toolPermission"])
	}
	if agyObj["theme"] != "dark" {
		t.Fatalf("expected theme=dark preserved, got %v", agyObj["theme"])
	}
	if oauthMap, ok := agyObj["oauth"].(map[string]any); !ok || oauthMap["accessToken"] != agySecret {
		t.Fatalf("antigravity oauth field was clobbered")
	}
	if _, ok := agyObj["trustedWorkspaces"]; !ok {
		t.Fatalf("antigravity trustedWorkspaces was clobbered")
	}

	// 3. Idempotent second run: 0 changes, all ok, no extra backups.
	var run2Out, run2Err bytes.Buffer
	if code := runSyncHarnessesCLI([]string{"--home", home}, &run2Out, &run2Err, colors{}); code != 0 {
		t.Fatalf("second run exit %d: %s", code, run2Err.String())
	}
	if strings.Count(run2Out.String(), ": ok") != 3 {
		t.Fatalf("expected 3 ok lines on idempotent re-run, got:\n%s", run2Out.String())
	}
	if len(globBackups(t, claudeDir, "settings.json")) != 1 {
		t.Fatalf("idempotent re-run created extra claude backup")
	}
	if len(globBackups(t, codexDir, "config.toml")) != 1 {
		t.Fatalf("idempotent re-run created extra codex backup")
	}
	if len(globBackups(t, agyDir, "settings.json")) != 1 {
		t.Fatalf("idempotent re-run created extra antigravity backup")
	}
}

func TestSyncHarnessesRespectsExistingOverridesAndEdgeCases(t *testing.T) {
	home := t.TempDir()

	// Claude dir exists without settings.json -> creates settings.json with defaults and no backup.
	claudeDir := filepath.Join(home, ".claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Codex config has custom model_reasoning_effort="low", project_doc_max_bytes=262144, and NO [mcp_servers.xagent].
	codexDir := filepath.Join(home, ".codex")
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatal(err)
	}
	codexOrig := "model_reasoning_effort = \"low\"\nproject_doc_max_bytes = 262144\n\n[mcp_servers.other]\ncommand = \"other\"\n"
	codexPath := filepath.Join(codexDir, "config.toml")
	if err := os.WriteFile(codexPath, []byte(codexOrig), 0o600); err != nil {
		t.Fatal(err)
	}

	results, err := SyncHarnesses(home, false, "20261206-120000")
	if err != nil {
		t.Fatalf("SyncHarnesses: %v", err)
	}
	if results[0].Status != "updated" || results[0].BackupPath != "" {
		t.Fatalf("expected new claude settings created without backup, got %+v", results[0])
	}
	if results[1].Status != "ok" {
		t.Fatalf("expected codex unchanged when effort already set and xagent absent, got %+v", results[1])
	}
	if got, _ := os.ReadFile(codexPath); string(got) != codexOrig {
		t.Fatalf("codex config should not have been modified:\n%s", string(got))
	}

	// Verify existing non-empty effortLevel ("high") in Claude is never overwritten.
	claudePath := filepath.Join(claudeDir, "settings.json")
	customClaude := `{"effortLevel": "high", "skipDangerousModePermissionPrompt": true, "switchModelsOnFlag": true}`
	if err := os.WriteFile(claudePath, []byte(customClaude), 0o600); err != nil {
		t.Fatal(err)
	}
	results2, err := SyncHarnesses(home, false, "20261206-120001")
	if err != nil {
		t.Fatalf("SyncHarnesses 2: %v", err)
	}
	if results2[0].Status != "ok" {
		t.Fatalf("expected claude ok when effortLevel already set to high, got %+v", results2[0])
	}
	if got, _ := os.ReadFile(claudePath); string(got) != customClaude {
		t.Fatalf("existing effortLevel=high was modified: %s", string(got))
	}

	// Verify Codex starting directly with [mcp_servers.xagent] on line 0 inserts cleanly.
	codexStartSection := "[mcp_servers.xagent]\ncommand = \"xagent\"\n"
	updated, changes := reconcileCodexTOML(codexStartSection)
	if len(changes) != 3 {
		t.Fatalf("expected 3 changes, got %v", changes)
	}
	want := "model_reasoning_effort = \"high\"\nproject_doc_max_bytes = 131072\n\n[mcp_servers.xagent]\ncommand = \"xagent\"\ntool_timeout_sec = 660\n"
	if updated != want {
		t.Fatalf("unexpected codex output:\ngot:\n%s\nwant:\n%s", updated, want)
	}
	// Idempotent check.
	if updated2, changes2 := reconcileCodexTOML(updated); len(changes2) != 0 || updated2 != updated {
		t.Fatalf("reconcileCodexTOML not idempotent: changes=%v", changes2)
	}

	// Verify undersized project_doc_max_bytes is upgraded in place while preserving inline comments.
	smallDocMax := "model_reasoning_effort = \"high\"\nproject_doc_max_bytes = 32768 # default\n"
	bumped, bumpChanges := reconcileCodexTOML(smallDocMax)
	if len(bumpChanges) != 1 || bumpChanges[0] != "project_doc_max_bytes=131072" {
		t.Fatalf("expected project_doc_max_bytes bump, got %v", bumpChanges)
	}
	if bumped != "model_reasoning_effort = \"high\"\nproject_doc_max_bytes = 131072 # default\n" {
		t.Fatalf("unexpected bumped TOML:\n%s", bumped)
	}

	// Verify ~/.gemini exists without antigravity-cli/settings.json -> creates it without backup.
	geminiDir := filepath.Join(home, ".gemini")
	if err := os.MkdirAll(geminiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	results3, err := SyncHarnesses(home, false, "20261206-120002")
	if err != nil {
		t.Fatalf("SyncHarnesses 3: %v", err)
	}
	if results3[2].Status != "updated" || results3[2].BackupPath != "" {
		t.Fatalf("expected new antigravity settings created without backup, got %+v", results3[2])
	}
	agyPath := filepath.Join(geminiDir, "antigravity-cli", "settings.json")
	agyData, err := os.ReadFile(agyPath)
	if err != nil {
		t.Fatal(err)
	}
	var agyObj map[string]any
	if err := json.Unmarshal(agyData, &agyObj); err != nil {
		t.Fatalf("parse new antigravity settings: %v", err)
	}
	if agyObj["toolPermission"] != "always-proceed" {
		t.Fatalf("expected toolPermission=always-proceed, got %v", agyObj["toolPermission"])
	}
	// Existing request-review is reconciled to always-proceed with backup.
	if err := os.WriteFile(agyPath, []byte(`{"toolPermission": "request-review", "theme": "dark"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	results4, err := SyncHarnesses(home, false, "20261206-120003")
	if err != nil {
		t.Fatalf("SyncHarnesses 4: %v", err)
	}
	if results4[2].Status != "updated" || results4[2].BackupPath == "" {
		t.Fatalf("expected antigravity update with backup, got %+v", results4[2])
	}
	// Already always-proceed stays byte-for-byte untouched.
	customAgy := `{"toolPermission":"always-proceed","theme":"dark"}`
	if err := os.WriteFile(agyPath, []byte(customAgy), 0o600); err != nil {
		t.Fatal(err)
	}
	results5, err := SyncHarnesses(home, false, "20261206-120004")
	if err != nil {
		t.Fatalf("SyncHarnesses 5: %v", err)
	}
	if results5[2].Status != "ok" {
		t.Fatalf("expected antigravity ok when already always-proceed, got %+v", results5[2])
	}
	if got, _ := os.ReadFile(agyPath); string(got) != customAgy {
		t.Fatalf("existing always-proceed antigravity settings was modified: %s", string(got))
	}
}

func TestSyncHarnessesInvalidAntigravityJSONDoesNotLeakSecrets(t *testing.T) {
	home := t.TempDir()
	agyDir := filepath.Join(home, ".gemini", "antigravity-cli")
	if err := os.MkdirAll(agyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	secret := "ultra-secret-token-should-never-appear"
	if err := os.WriteFile(filepath.Join(agyDir, "settings.json"), []byte(`{"token":"`+secret+`", bad`), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := runSyncHarnessesCLI([]string{"--home", home}, &stdout, &stderr, colors{})
	if code != 1 {
		t.Fatalf("expected exit 1 on corrupt JSON, got %d", code)
	}
	if strings.Contains(stdout.String()+stderr.String(), secret) {
		t.Fatalf("secret leaked in error output: %s", stderr.String())
	}
}

func TestPatchPonytailCheckPatchAndIdempotent(t *testing.T) {
	home := t.TempDir()

	// 0. When ponytail is absent, --check exits 0 cleanly.
	var absentOut, absentErr bytes.Buffer
	if code := runPatchPonytailCLI([]string{"--check", "--home", home}, &absentOut, &absentErr, colors{}); code != 0 {
		t.Fatalf("expected exit 0 when ponytail absent, got %d (stderr: %s)", code, absentErr.String())
	}
	if !strings.Contains(absentOut.String(), "skipped (not installed)") {
		t.Fatalf("expected skipped output, got: %s", absentOut.String())
	}

	// Build cache and marketplace ponytail trees.
	cacheHooks := filepath.Join(home, ".claude", "plugins", "cache", "ponytail", "ponytail", "4.9.0", "hooks")
	mktDir := filepath.Join(home, ".claude", "plugins", "marketplaces", "ponytail")
	mktHooks := filepath.Join(mktDir, "hooks")
	mktGit := filepath.Join(mktDir, ".git")
	for _, d := range []string{cacheHooks, mktHooks, mktGit} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 1) Shebang JS hook missing guard + containing em dash (executable 0755).
	activatePath := filepath.Join(cacheHooks, "ponytail-activate.js")
	activateOrig := "#!/usr/bin/env node\n// ponytail " + emDashStr + " activate hook\nconsole.log('hi');\n"
	if err := os.WriteFile(activatePath, []byte(activateOrig), 0o755); err != nil {
		t.Fatal(err)
	}

	// 2) Non-shebang JS hook missing guard.
	subagentPath := filepath.Join(cacheHooks, "ponytail-subagent.js")
	subagentOrig := "// subagent hook\nconsole.log('sub');\n"
	if err := os.WriteFile(subagentPath, []byte(subagentOrig), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3) Shebang mode-tracker in marketplace missing guard.
	trackerPath := filepath.Join(mktHooks, "ponytail-mode-tracker.js")
	trackerOrig := "#!/usr/bin/env node\n// mode tracker\n"
	if err := os.WriteFile(trackerPath, []byte(trackerOrig), 0o755); err != nil {
		t.Fatal(err)
	}

	// 4) Markdown + JSON files with em dashes.
	readmePath := filepath.Join(mktDir, "README.md")
	readmeOrig := "# Ponytail " + emDashStr + " terse mode " + emDashStr + " fast\n"
	if err := os.WriteFile(readmePath, []byte(readmeOrig), 0o644); err != nil {
		t.Fatal(err)
	}
	jsonPath := filepath.Join(mktDir, "plugin.json")
	jsonOrig := `{"desc": "a ` + emDashStr + ` b"}` + "\n"
	if err := os.WriteFile(jsonPath, []byte(jsonOrig), 0o644); err != nil {
		t.Fatal(err)
	}

	// 5) Files that MUST be skipped: .git/*, *.bak-*, binary .png with NUL + em-dash bytes.
	gitFile := filepath.Join(mktGit, "COMMIT_EDITMSG")
	gitOrig := "commit " + emDashStr + " msg\n"
	if err := os.WriteFile(gitFile, []byte(gitOrig), 0o644); err != nil {
		t.Fatal(err)
	}
	oldBakFile := filepath.Join(mktDir, "README.md.bak-20260101")
	oldBakOrig := "old backup " + emDashStr + " keep\n"
	if err := os.WriteFile(oldBakFile, []byte(oldBakOrig), 0o644); err != nil {
		t.Fatal(err)
	}
	pngFile := filepath.Join(mktDir, "logo.png")
	pngOrig := append([]byte{0x89, 'P', 'N', 'G', 0x00}, []byte(emDashStr)...)
	if err := os.WriteFile(pngFile, pngOrig, 0o644); err != nil {
		t.Fatal(err)
	}

	// RED: --check must fail (exit 1), list all 5 offending files, and make zero edits/backups.
	var chkOut, chkErr bytes.Buffer
	if code := runPatchPonytailCLI([]string{"--check", "--home", home}, &chkOut, &chkErr, colors{}); code != 1 {
		t.Fatalf("expected --check exit 1 on dirty tree, got %d", code)
	}
	for _, p := range []string{activatePath, subagentPath, trackerPath, readmePath, jsonPath} {
		if !strings.Contains(chkErr.String(), p) {
			t.Fatalf("--check stderr missing offending file %s:\n%s", p, chkErr.String())
		}
	}
	for _, skipped := range []string{gitFile, oldBakFile, pngFile} {
		if strings.Contains(chkErr.String(), skipped) {
			t.Fatalf("--check should have skipped %s:\n%s", skipped, chkErr.String())
		}
	}
	if got, _ := os.ReadFile(activatePath); string(got) != activateOrig {
		t.Fatalf("--check modified activate file")
	}
	if len(globBackups(t, cacheHooks, "ponytail-activate.js")) != 0 {
		t.Fatalf("--check created backup file")
	}

	// Dry-run: exit 0, zero edits, zero backups.
	var dryOut, dryErr bytes.Buffer
	if code := runPatchPonytailCLI([]string{"--dry-run", "--home", home}, &dryOut, &dryErr, colors{}); code != 0 {
		t.Fatalf("expected --dry-run exit 0, got %d (stderr: %s)", code, dryErr.String())
	}
	if strings.Count(dryOut.String(), "would-update") != 5 {
		t.Fatalf("expected 5 would-update lines, got:\n%s", dryOut.String())
	}
	if got, _ := os.ReadFile(readmePath); string(got) != readmeOrig {
		t.Fatalf("--dry-run modified README.md")
	}

	// PATCH: apply fixes and create backups.
	var patchOut, patchErr bytes.Buffer
	if code := runPatchPonytailCLI([]string{"--home", home}, &patchOut, &patchErr, colors{}); code != 0 {
		t.Fatalf("patch-ponytail exit %d: %s", code, patchErr.String())
	}
	if strings.Count(patchOut.String(), "updated (backup:") != 5 {
		t.Fatalf("expected 5 patched files, got:\n%s", patchOut.String())
	}

	// Verify shebang JS file: shebang stays line 1, guard is line 2, em dash replaced, mode 0755 preserved, 1 backup.
	gotAct, err := os.ReadFile(activatePath)
	if err != nil {
		t.Fatal(err)
	}
	wantAct := "#!/usr/bin/env node\n" + xagentDepthGuard + "\n// ponytail - activate hook\nconsole.log('hi');\n"
	if string(gotAct) != wantAct {
		t.Fatalf("activate mismatch:\ngot:\n%s\nwant:\n%s", string(gotAct), wantAct)
	}
	if info, err := os.Stat(activatePath); err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("expected activate perm 0755 preserved, got %v (err=%v)", info.Mode().Perm(), err)
	}
	actBaks := globBackups(t, cacheHooks, "ponytail-activate.js")
	if len(actBaks) != 1 {
		t.Fatalf("expected 1 backup for activate (even with 2 fixes), got %v", actBaks)
	}
	if b, _ := os.ReadFile(actBaks[0]); string(b) != activateOrig {
		t.Fatalf("activate backup content mismatch")
	}

	// Verify non-shebang JS file: guard is line 1.
	gotSub, _ := os.ReadFile(subagentPath)
	wantSub := xagentDepthGuard + "\n// subagent hook\nconsole.log('sub');\n"
	if string(gotSub) != wantSub {
		t.Fatalf("subagent mismatch:\ngot:\n%s\nwant:\n%s", string(gotSub), wantSub)
	}

	// Verify mode-tracker JS file: shebang line 1, guard line 2.
	gotTrk, _ := os.ReadFile(trackerPath)
	wantTrk := "#!/usr/bin/env node\n" + xagentDepthGuard + "\n// mode tracker\n"
	if string(gotTrk) != wantTrk {
		t.Fatalf("tracker mismatch:\ngot:\n%s\nwant:\n%s", string(gotTrk), wantTrk)
	}

	// Verify MD & JSON em dashes replaced.
	if got, _ := os.ReadFile(readmePath); string(got) != "# Ponytail - terse mode - fast\n" {
		t.Fatalf("readme mismatch: %q", string(got))
	}
	if got, _ := os.ReadFile(jsonPath); string(got) != "{\"desc\": \"a - b\"}\n" {
		t.Fatalf("json mismatch: %q", string(got))
	}

	// Verify skipped files (.git, .bak-*, .png) untouched.
	if got, _ := os.ReadFile(gitFile); string(got) != gitOrig {
		t.Fatalf(".git file was modified")
	}
	if got, _ := os.ReadFile(oldBakFile); string(got) != oldBakOrig {
		t.Fatalf(".bak-* file was modified")
	}
	if got, _ := os.ReadFile(pngFile); !bytes.Equal(got, pngOrig) {
		t.Fatalf("binary png file was modified")
	}

	// GREEN: --check after patch must exit 0.
	var chk2Out, chk2Err bytes.Buffer
	if code := runPatchPonytailCLI([]string{"--check", "--home", home}, &chk2Out, &chk2Err, colors{}); code != 0 {
		t.Fatalf("expected --check exit 0 after patch, got %d (stderr: %s)", code, chk2Err.String())
	}

	// IDEMPOTENT: re-running patch makes 0 edits and creates 0 extra backups.
	var patch2Out, patch2Err bytes.Buffer
	if code := runPatchPonytailCLI([]string{"--home", home}, &patch2Out, &patch2Err, colors{}); code != 0 {
		t.Fatalf("idempotent patch exit %d: %s", code, patch2Err.String())
	}
	if !strings.Contains(patch2Out.String(), "clean") {
		t.Fatalf("expected clean message on re-run, got:\n%s", patch2Out.String())
	}
	if len(globBackups(t, cacheHooks, "ponytail-activate.js")) != 1 {
		t.Fatalf("idempotent re-run created extra backup")
	}
}

func TestPatchPonytailSetupHelperNonFatal(t *testing.T) {
	// Absent ponytail -> no panic, no error.
	emptyHome := t.TempDir()
	patchPonytail(emptyHome, false, colors{})
	patchPonytail(emptyHome, true, colors{})

	// Present dirty ponytail -> setup helper auto-heals it.
	home := t.TempDir()
	hooksDir := filepath.Join(home, ".claude", "plugins", "cache", "ponytail", "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	hookPath := filepath.Join(hooksDir, "ponytail-activate.js")
	if err := os.WriteFile(hookPath, []byte("#!/usr/bin/env node\n// hook "+emDashStr+" test\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	patchPonytail(home, false, colors{})

	rep, err := PatchPonytail(home, true, false, "20261206-120000")
	if err != nil {
		t.Fatalf("PatchPonytail check: %v", err)
	}
	if len(rep.Offending) != 0 {
		t.Fatalf("expected setup patchPonytail to heal dirty hook, still offending: %+v", rep.Offending)
	}
}
