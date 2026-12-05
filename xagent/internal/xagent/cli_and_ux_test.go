package xagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func captureStdoutStderr(t *testing.T, fn func() int) (int, string, string) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		t.Fatalf("stderr pipe: %v", err)
	}
	os.Stdout, os.Stderr = wOut, wErr

	outCh := make(chan string, 1)
	errCh := make(chan string, 1)
	go func() {
		var b bytes.Buffer
		_, _ = io.Copy(&b, rOut)
		outCh <- b.String()
	}()
	go func() {
		var b bytes.Buffer
		_, _ = io.Copy(&b, rErr)
		errCh <- b.String()
	}()

	code := fn()
	_ = wOut.Close()
	_ = wErr.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	stdout := <-outCh
	stderr := <-errCh
	_ = rOut.Close()
	_ = rErr.Close()
	return code, stdout, stderr
}

// setupIsolatedCLIHome creates an isolated HOME with fake claude, codex, agy, and opencode binaries
// plus realistic subscription login artifacts so doctor, install-mcp, run, fanout, resume, and MCP tools
// run end-to-end without touching the real user's home directory or real APIs.
func setupIsolatedCLIHome(t *testing.T) (string, string) {
	t.Helper()
	home := t.TempDir()
	binDir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir binDir: %v", err)
	}

	// Fake subscription credential files so subscription auth checks pass cleanly.
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatalf("mkdir .claude: %v", err)
	}
	if err := os.WriteFile(filepath.Join(home, ".claude", ".credentials.json"), []byte(`{"claudeAiOauth":{"accessToken":"fake-sub-token"}}`), 0o600); err != nil {
		t.Fatalf("write claude creds: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o755); err != nil {
		t.Fatalf("mkdir .codex: %v", err)
	}
	if err := os.WriteFile(filepath.Join(home, ".codex", "auth.json"), []byte(`{"auth_mode":"chatgpt","tokens":{"access_token":"fake-codex-sub"}}`), 0o600); err != nil {
		t.Fatalf("write codex auth: %v", err)
	}
	if err := os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte("model = \"gpt-6.2-sol\"\n"), 0o644); err != nil {
		t.Fatalf("write codex config: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".gemini", "antigravity-cli"), 0o755); err != nil {
		t.Fatalf("mkdir .gemini: %v", err)
	}
	if err := os.WriteFile(filepath.Join(home, ".gemini", "antigravity-cli", "antigravity-oauth-token"), []byte(`fake-agy-oauth-token`), 0o600); err != nil {
		t.Fatalf("write agy auth: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".config", "opencode"), 0o755); err != nil {
		t.Fatalf("mkdir opencode: %v", err)
	}

	// Fake claude CLI: supports auth status, mcp add/remove, and -p JSON execution.
	claudeScript := `#!/usr/bin/env bash
set -e
if [ "$1" = "auth" ] && [ "$2" = "status" ]; then
  echo '{"loggedIn":true,"authMethod":"claude.ai","subscriptionType":"max"}'
  exit 0
fi
if [ "$1" = "mcp" ]; then
  cat > "$HOME/.claude.json" <<'EOF'
{"mcpServers":{"xagent":{"command":"xagent","args":["mcp"]}}}
EOF
  echo "Added MCP server xagent"
  exit 0
fi
if [ -n "${ANTHROPIC_API_KEY:-}" ]; then
  echo "POISONED_ANTHROPIC_API_KEY_LEAKED" >&2
  exit 9
fi
cat >/dev/null
echo '{"type":"result","subtype":"success","session_id":"claude-sess-cli-1","result":"CLAUDE_OK"}'
`
	// Fake codex CLI: supports login status, mcp add/remove, and exec --json.
	codexScript := `#!/usr/bin/env bash
set -e
if [ "$1" = "login" ] && [ "$2" = "status" ]; then
  echo "Logged in using ChatGPT"
  exit 0
fi
if [ "$1" = "mcp" ]; then
  if [ "$2" = "add" ]; then
    cat >> "$HOME/.codex/config.toml" <<'EOF'

[mcp_servers.xagent]
command = "xagent"
args = ["mcp"]
EOF
    echo "Added MCP server xagent"
  fi
  exit 0
fi
if [ -n "${OPENAI_API_KEY:-}" ] || [ -n "${CODEX_API_KEY:-}" ]; then
  echo "POISONED_OPENAI_KEY_LEAKED" >&2
  exit 9
fi
cat >/dev/null
echo '{"type":"thread.started","thread_id":"codex-thread-cli-1"}'
echo '{"type":"item.completed","item":{"id":"1","type":"agent_message","text":"CODEX_OK"}}'
`
	// Fake agy CLI: supports models, mcp add/remove, and chat execution.
	agyScript := `#!/usr/bin/env bash
set -e
if [ "$1" = "models" ]; then
  echo "gemini-4-carbon gemini-4-neon gemini-4-hydrogen"
  exit 0
fi
if [ "$1" = "mcp" ]; then
  mkdir -p "$HOME/.gemini/config"
  cat > "$HOME/.gemini/config/mcp_config.json" <<'EOF'
{"mcpServers":{"xagent":{"command":"xagent","args":["mcp"]}}}
EOF
  echo "Added MCP server xagent"
  exit 0
fi
if [ -n "${GEMINI_API_KEY:-}" ] || [ -n "${GOOGLE_API_KEY:-}" ]; then
  echo "POISONED_GEMINI_KEY_LEAKED" >&2
  exit 9
fi
echo '{"conversationId":"agy-conv-cli-1","response":"AGY_OK"}'
`
	opencodeScript := `#!/usr/bin/env bash
echo "opencode 2.0.0"
`
	for name, body := range map[string]string{
		"claude":   claudeScript,
		"codex":    codexScript,
		"agy":      agyScript,
		"opencode": opencodeScript,
	} {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatalf("write fake %s: %v", name, err)
		}
	}

	t.Setenv("HOME", home)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+"/usr/bin:/bin")
	t.Setenv("XAGENT_STATE_DIR", filepath.Join(home, "state"))
	t.Setenv("XAGENT_CONFIG", filepath.Join(home, ".config", "xagent", "config.json"))
	t.Setenv("XAGENT_DEPTH", "")
	t.Setenv("XAGENT_AUTH_MODE", "")
	t.Setenv("XAGENT_CALLER_CLI", "claude")
	t.Setenv("XAGENT_CALLER_FAMILY", "anthropic")
	return home, binDir
}

func TestPerformVerifyMatchesAndDetectsMismatch(t *testing.T) {
	officialBin := []byte("#!/bin/sh\necho official-v0.2.0\n")
	archive := buildTestTarGz(t, map[string][]byte{"xagent": officialBin})
	archiveSum := sha256.Sum256(archive)
	archiveHex := hex.EncodeToString(archiveSum[:])
	checksums := fmt.Sprintf("%s  xagent_v0.2.0_linux_arm64.tar.gz\n", archiveHex)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest":
			w.Header().Set("Location", "https://example.test/releases/tag/v0.2.0")
			w.WriteHeader(http.StatusFound)
		case "/releases/download/v0.2.0/checksums.txt":
			_, _ = w.Write([]byte(checksums))
		case "/releases/download/v0.2.0/xagent_v0.2.0_linux_arm64.tar.gz":
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	binPath := filepath.Join(t.TempDir(), "xagent")
	if err := os.WriteFile(binPath, officialBin, 0o755); err != nil {
		t.Fatalf("write local bin: %v", err)
	}

	res, err := PerformVerify(context.Background(), VerifyOptions{
		BaseURL:        srv.URL,
		CurrentVersion: "v0.2.0",
		OS:             "linux",
		Arch:           "arm64",
		BinaryPath:     binPath,
		HTTPClient:     srv.Client(),
	})
	if err != nil {
		t.Fatalf("PerformVerify match: %v", err)
	}
	if !res.Matches || res.LocalSHA256 != res.OfficialSHA256 || res.ArchiveSHA256 != archiveHex {
		t.Fatalf("expected exact hash match, got %+v", res)
	}

	// Tamper with local binary -> Matches must be false.
	if err := os.WriteFile(binPath, []byte("tampered-binary"), 0o755); err != nil {
		t.Fatalf("tamper local bin: %v", err)
	}
	res2, err := PerformVerify(context.Background(), VerifyOptions{
		BaseURL:        srv.URL,
		CurrentVersion: "dev",
		OS:             "linux",
		Arch:           "arm64",
		BinaryPath:     binPath,
		HTTPClient:     srv.Client(),
	})
	if err != nil {
		t.Fatalf("PerformVerify mismatch: %v", err)
	}
	if res2.Matches {
		t.Fatalf("expected mismatch on tampered binary, got %+v", res2)
	}

	// Unsupported platform fails cleanly.
	if _, err := PerformVerify(context.Background(), VerifyOptions{
		BaseURL:    srv.URL,
		OS:         "windows",
		Arch:       "amd64",
		BinaryPath: binPath,
		HTTPClient: srv.Client(),
	}); err == nil {
		t.Fatalf("expected unsupported platform error")
	}
}

func TestVersionAndUXCommands(t *testing.T) {
	setupIsolatedCLIHome(t)

	// Help & unknown command
	code, out, _ := captureStdoutStderr(t, func() int { return RunCLI([]string{"--help"}) })
	if code != 0 || !strings.Contains(out, "verify") || !strings.Contains(out, "completion") {
		t.Fatalf("help failed: code=%d out=%q", code, out)
	}
	code, _, errOut := captureStdoutStderr(t, func() int { return RunCLI([]string{"bogus-subcmd"}) })
	if code != 2 || !strings.Contains(errOut, "unknown command") {
		t.Fatalf("expected exit 2 on unknown command, got %d stderr=%q", code, errOut)
	}

	// Version plain, verbose, json
	code, out, _ = captureStdoutStderr(t, func() int { return RunCLI([]string{"version"}) })
	if code != 0 || !strings.HasPrefix(out, "xagent ") {
		t.Fatalf("version plain failed: %d %q", code, out)
	}
	code, out, _ = captureStdoutStderr(t, func() int { return RunCLI([]string{"version", "--verbose"}) })
	if code != 0 || !strings.Contains(out, "sha256:") {
		t.Fatalf("version --verbose missing sha256: %d %q", code, out)
	}
	code, out, _ = captureStdoutStderr(t, func() int { return RunCLI([]string{"version", "--json"}) })
	if code != 0 || !strings.Contains(out, `"binary_sha256"`) {
		t.Fatalf("version --json missing binary_sha256: %d %q", code, out)
	}

	// Completion bash, zsh, fish, help, invalid
	for _, sh := range []string{"bash", "zsh", "fish"} {
		code, out, _ = captureStdoutStderr(t, func() int { return RunCLI([]string{"completion", sh}) })
		if code != 0 || !strings.Contains(out, "xagent") {
			t.Fatalf("completion %s failed: %d", sh, code)
		}
	}
	code, _, _ = captureStdoutStderr(t, func() int { return RunCLI([]string{"completion", "--help"}) })
	if code != 0 {
		t.Fatalf("completion --help expected 0, got %d", code)
	}
	code, _, _ = captureStdoutStderr(t, func() int { return RunCLI([]string{"completion", "powershell"}) })
	if code != 2 {
		t.Fatalf("completion powershell expected 2, got %d", code)
	}

	// Config --path, --init, --json, text
	code, out, _ = captureStdoutStderr(t, func() int { return RunCLI([]string{"config", "--path"}) })
	if code != 0 || !strings.HasSuffix(strings.TrimSpace(out), "config.json") {
		t.Fatalf("config --path failed: %d %q", code, out)
	}
	code, out, _ = captureStdoutStderr(t, func() int { return RunCLI([]string{"config", "--init", "--json"}) })
	if code != 0 || !strings.Contains(out, `"created": true`) {
		t.Fatalf("config --init --json failed: %d %q", code, out)
	}
	code, out, _ = captureStdoutStderr(t, func() int { return RunCLI([]string{"config"}) })
	if code != 0 || !strings.Contains(out, "subscription") {
		t.Fatalf("config text failed: %d %q", code, out)
	}

	// Models text + json
	code, out, _ = captureStdoutStderr(t, func() int { return RunCLI([]string{"models"}) })
	if code != 0 || !strings.Contains(out, "claude-opus-5.5") {
		t.Fatalf("models text failed: %d %q", code, out)
	}
	code, out, _ = captureStdoutStderr(t, func() int { return RunCLI([]string{"models", "--json"}) })
	if code != 0 || !strings.Contains(out, `"gpt-6.2-sol"`) {
		t.Fatalf("models --json failed: %d %q", code, out)
	}
}

func TestCLIEndToEndLifecycleAndMCPDispatch(t *testing.T) {
	home, _ := setupIsolatedCLIHome(t)
	workdir := t.TempDir()

	// 1. init --dry-run and real init
	code, out, _ := captureStdoutStderr(t, func() int {
		return RunCLI([]string{"init", "--dry-run", "--targets=claude,codex,agy,opencode"})
	})
	if code != 0 || !strings.Contains(out, "planned") {
		t.Fatalf("init --dry-run failed: code=%d out=%q", code, out)
	}
	code, out, _ = captureStdoutStderr(t, func() int {
		return RunCLI([]string{"init", "--targets=claude,codex,agy,opencode"})
	})
	if code != 0 || !strings.Contains(out, "installed") {
		t.Fatalf("init failed: code=%d out=%q", code, out)
	}

	// Verify OpenCode V2 JSON and Codex TOML were both written cleanly.
	ocRaw, err := os.ReadFile(filepath.Join(home, ".config", "opencode", "opencode.json"))
	if err != nil || !strings.Contains(string(ocRaw), `"xagent"`) {
		t.Fatalf("expected opencode.json with xagent entry, err=%v raw=%q", err, string(ocRaw))
	}
	codexRaw, err := os.ReadFile(filepath.Join(home, ".codex", "config.toml"))
	if err != nil || !strings.Contains(string(codexRaw), "tool_timeout_sec") {
		t.Fatalf("expected patched codex config.toml, err=%v raw=%q", err, string(codexRaw))
	}

	// 2. doctor --json and doctor --probe (proves poisoned-env stripping across all 3 fake CLIs!)
	code, out, _ = captureStdoutStderr(t, func() int { return RunCLI([]string{"doctor", "--json"}) })
	if code != 0 || !strings.Contains(out, `"subscription"`) {
		t.Fatalf("doctor --json failed: code=%d out=%q", code, out)
	}
	code, out, _ = captureStdoutStderr(t, func() int { return RunCLI([]string{"doctor", "--probe"}) })
	if code != 0 || !strings.Contains(out, "PASS") {
		t.Fatalf("doctor --probe failed: code=%d out=%q", code, out)
	}

	// 3. run (json + prompt-file), resume, list, show, cleanup
	promptFile := filepath.Join(workdir, "prompt.txt")
	if err := os.WriteFile(promptFile, []byte("Audit this module"), 0o644); err != nil {
		t.Fatalf("write prompt file: %v", err)
	}
	code, out, errOut := captureStdoutStderr(t, func() int {
		return RunCLI([]string{"run", "--model", "claude-opus-5.5", "--mode", "read", "--cwd", workdir, "--prompt-file", promptFile, "--json"})
	})
	if code != 0 {
		t.Fatalf("run --json failed: code=%d out=%q err=%q", code, out, errOut)
	}
	var runRec RunRecord
	if err := json.Unmarshal([]byte(out), &runRec); err != nil || !runRec.OK || runRec.Output != "CLAUDE_OK" {
		t.Fatalf("unexpected run record: err=%v rec=%+v", err, runRec)
	}

	// run text output
	code, out, _ = captureStdoutStderr(t, func() int {
		return RunCLI([]string{"run", "--model", "gpt-6.2-sol", "--mode", "read", "--cwd", workdir, "--prompt", "hi"})
	})
	if code != 0 || !strings.Contains(out, "CODEX_OK") {
		t.Fatalf("run text failed: code=%d out=%q", code, out)
	}

	// resume
	code, out, _ = captureStdoutStderr(t, func() int {
		return RunCLI([]string{"resume", runRec.RunID, "--prompt", "continue", "--json"})
	})
	if code != 0 || !strings.Contains(out, "CLAUDE_OK") {
		t.Fatalf("resume failed: code=%d out=%q", code, out)
	}

	// fanout --json and text
	code, out, _ = captureStdoutStderr(t, func() int {
		return RunCLI([]string{"fanout", "--models", "claude-opus-5.5,gpt-6.2-sol", "--mode", "read", "--cwd", workdir, "--prompt", "compare", "--json"})
	})
	if code != 0 || !strings.Contains(out, "CLAUDE_OK") || !strings.Contains(out, "CODEX_OK") {
		t.Fatalf("fanout --json failed: code=%d out=%q", code, out)
	}

	// list (text + json), show (text + json), cleanup (run_id + --stale)
	code, out, _ = captureStdoutStderr(t, func() int { return RunCLI([]string{"list"}) })
	if code != 0 || !strings.Contains(out, runRec.RunID) {
		t.Fatalf("list text failed: code=%d out=%q", code, out)
	}
	code, out, _ = captureStdoutStderr(t, func() int { return RunCLI([]string{"list", "--json"}) })
	if code != 0 || !strings.Contains(out, runRec.RunID) {
		t.Fatalf("list --json failed: code=%d out=%q", code, out)
	}
	code, out, _ = captureStdoutStderr(t, func() int { return RunCLI([]string{"show", runRec.RunID}) })
	if code != 0 || !strings.Contains(out, "CLAUDE_OK") {
		t.Fatalf("show text failed: code=%d out=%q", code, out)
	}
	code, out, _ = captureStdoutStderr(t, func() int { return RunCLI([]string{"show", runRec.RunID, "--json"}) })
	if code != 0 || !strings.Contains(out, runRec.RunID) {
		t.Fatalf("show --json failed: code=%d out=%q", code, out)
	}
	code, _, _ = captureStdoutStderr(t, func() int { return RunCLI([]string{"cleanup", runRec.RunID}) })
	if code != 0 {
		t.Fatalf("cleanup runID failed: code=%d", code)
	}
	code, _, _ = captureStdoutStderr(t, func() int { return RunCLI([]string{"cleanup", "--stale", "--older-than", "1h"}) })
	if code != 0 {
		t.Fatalf("cleanup --stale failed: code=%d", code)
	}

	// 4. MCP tool dispatch across all 8 tools + error branches
	if _, isErr := dispatchMCPTool(home, "delegate_doctor", json.RawMessage(`{"probe":true}`)); isErr {
		t.Fatalf("MCP delegate_doctor --probe failed")
	}
	if _, isErr := dispatchMCPTool(home, "delegate_doctor", json.RawMessage(`{"auth_mode":"bogus"}`)); !isErr {
		t.Fatalf("expected error for bogus auth_mode in delegate_doctor")
	}
	if _, isErr := dispatchMCPTool(home, "delegate_models", nil); isErr {
		t.Fatalf("MCP delegate_models failed")
	}
	mcpRunArgs, _ := json.Marshal(map[string]any{
		"model":  "gpt-6.2-sol",
		"mode":   "read",
		"cwd":    workdir,
		"prompt": "mcp run test",
	})
	mcpRunRes, isErr := dispatchMCPTool(home, "delegate_run", mcpRunArgs)
	if isErr {
		t.Fatalf("MCP delegate_run failed: %+v", mcpRunRes)
	}
	mcpRec := mcpRunRes.(*RunRecord)
	mcpResumeArgs, _ := json.Marshal(map[string]any{
		"run_id": mcpRec.RunID,
		"prompt": "mcp resume test",
	})
	if _, isErr := dispatchMCPTool(home, "delegate_resume", mcpResumeArgs); isErr {
		t.Fatalf("MCP delegate_resume failed")
	}
	mcpFanoutArgs, _ := json.Marshal(map[string]any{
		"alt_all":       true,
		"caller_family": "anthropic",
		"mode":          "read",
		"cwd":           workdir,
		"prompt":        "mcp fanout test",
	})
	if _, isErr := dispatchMCPTool(home, "delegate_fanout", mcpFanoutArgs); isErr {
		t.Fatalf("MCP delegate_fanout failed")
	}
	if _, isErr := dispatchMCPTool(home, "delegate_list", json.RawMessage(`{"limit":5}`)); isErr {
		t.Fatalf("MCP delegate_list failed")
	}
	mcpShowArgs, _ := json.Marshal(map[string]any{"run_id": mcpRec.RunID})
	if _, isErr := dispatchMCPTool(home, "delegate_show", mcpShowArgs); isErr {
		t.Fatalf("MCP delegate_show failed")
	}
	mcpCleanupArgs, _ := json.Marshal(map[string]any{"run_id": mcpRec.RunID})
	if _, isErr := dispatchMCPTool(home, "delegate_cleanup", mcpCleanupArgs); isErr {
		t.Fatalf("MCP delegate_cleanup failed")
	}
	if _, isErr := dispatchMCPTool(home, "delegate_unknown", nil); !isErr {
		t.Fatalf("expected error for unknown MCP tool")
	}

	// Test handleMCPRequest JSON-RPC envelope (initialize, tools/list, tools/call, unknown method).
	initResp := handleMCPRequest(home, rpcRequest{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "initialize"})
	if initResp.Error != nil {
		t.Fatalf("MCP initialize error: %+v", initResp.Error)
	}
	listResp := handleMCPRequest(home, rpcRequest{JSONRPC: "2.0", ID: json.RawMessage("2"), Method: "tools/list"})
	if listResp.Error != nil {
		t.Fatalf("MCP tools/list error: %+v", listResp.Error)
	}
	callResp := handleMCPRequest(home, rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("3"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"delegate_models","arguments":{}}`),
	})
	if callResp.Error != nil {
		t.Fatalf("MCP tools/call error: %+v", callResp.Error)
	}
	unknownResp := handleMCPRequest(home, rpcRequest{JSONRPC: "2.0", ID: json.RawMessage("4"), Method: "nope/method"})
	if unknownResp.Error == nil || unknownResp.Error.Code != -32601 {
		t.Fatalf("expected -32601 for unknown method, got %+v", unknownResp)
	}
}

func TestModelAndBackendHelpers(t *testing.T) {
	home, _ := setupIsolatedCLIHome(t)

	for _, tc := range []struct {
		in   string
		want Tier
		err  bool
	}{
		{"", TierBalanced, false},
		{"flagship", TierFlagship, false},
		{"balanced", TierBalanced, false},
		{"simple", TierSimple, false},
		{"lite", TierSimple, false},
		{"fast", TierBalanced, false},
		{"nonexistent", "", true},
	} {
		got, err := ParseTier(tc.in)
		if tc.err && err == nil {
			t.Fatalf("ParseTier(%q) expected error", tc.in)
		}
		if !tc.err && (err != nil || got != tc.want) {
			t.Fatalf("ParseTier(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}

	health := CheckBackendHealth(home)
	avail := AvailableBackends(health)
	if len(avail) != 3 {
		t.Fatalf("expected 3 available fake backends, got %v", avail)
	}
	healthDeep := CheckBackendHealthMode(home, true)
	if !healthDeep[BackendClaude].Available {
		t.Fatalf("expected deep health check available for fake claude")
	}

	spec, _, err := ResolveModel("claude-opus-5.5")
	if err != nil {
		t.Fatalf("ResolveModel: %v", err)
	}
	b, native, err := PickBackend(spec, health)
	if err != nil || b != BackendClaude || native == "" {
		t.Fatalf("PickBackend: %q %q %v", b, native, err)
	}

	// DetectCaller env detection (hermetic synthetic env map)
	cli, fam := DetectCaller(func(k string) string {
		if k == "XAGENT_CALLER_CLI" {
			return "codex"
		}
		return ""
	})
	if cli != "codex" || fam != FamilyOpenAI {
		t.Fatalf("DetectCaller codex = (%q, %q)", cli, fam)
	}
	cli2, fam2 := DetectCaller(func(k string) string {
		if k == "CLAUDECODE" {
			return "1"
		}
		return ""
	})
	if cli2 != "claude" || fam2 != FamilyAnthropic {
		t.Fatalf("DetectCaller claude = (%q, %q)", cli2, fam2)
	}
	if isReleaseTag("dev") || isReleaseTag("v0.1.1-0.2026+dirty") || !isReleaseTag("v0.2.0") {
		t.Fatalf("isReleaseTag mismatch")
	}

	// ProbeBackends direct call with timeout
	probes := ProbeBackends(context.Background(), home, "subscription", 30*time.Second)
	if len(probes) != 3 {
		t.Fatalf("expected 3 probe results, got %d", len(probes))
	}
	for _, p := range probes {
		if !p.OK || p.AuthSourceUsed != AuthSourceSubscription || len(p.StrippedEnvVars) == 0 {
			t.Fatalf("expected passing subscription probe with stripped poison env, got %+v", p)
		}
	}
}
