package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// LinuxUsernsRestricted reports whether Linux AppArmor blocks unprivileged user
// namespaces (Ubuntu 24.04 default), which breaks bubblewrap-based sandboxes
// such as `codex --sandbox workspace-write` and `agy --mode auto`.
func LinuxUsernsRestricted() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	b, err := os.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(b)) == "1"
}

type BackendHealth struct {
	Backend       Backend `json:"backend"`
	Available     bool    `json:"available"`
	BinPath       string  `json:"bin_path,omitempty"`
	AuthOK        bool    `json:"auth_ok"`
	AuthNote      string  `json:"auth_note"`
	MCPRegistered bool    `json:"mcp_registered"`
}

// ExtraBinDirs returns common macOS/Linux CLI locations missed by non-login shells
// (including nvm-installed node CLIs such as claude).
func ExtraBinDirs(home string) []string {
	dirs := []string{
		filepath.Join(home, ".local", "bin"),
		filepath.Join(home, ".bun", "bin"),
		filepath.Join(home, ".npm-global", "bin"),
		"/opt/homebrew/bin",
		"/home/linuxbrew/.linuxbrew/bin",
		"/usr/local/bin",
		"/usr/local/go/bin",
	}

	nvmRoot := filepath.Join(home, ".nvm", "versions", "node")
	if entries, err := os.ReadDir(nvmRoot); err == nil {
		var versions []string
		for _, e := range entries {
			if e.IsDir() {
				versions = append(versions, e.Name())
			}
		}
		sort.Sort(sort.Reverse(sort.StringSlice(versions)))
		for _, v := range versions {
			dirs = append(dirs, filepath.Join(nvmRoot, v, "bin"))
		}
	}

	return dirs
}

// FindBinary locates a CLI binary via PATH first, then ExtraBinDirs.
func FindBinary(name, home string) (string, bool) {
	if p, err := exec.LookPath(name); err == nil {
		return p, true
	}
	for _, dir := range ExtraBinDirs(home) {
		cand := filepath.Join(dir, name)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return cand, true
		}
	}
	return "", false
}

func fileNonEmpty(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && info.Size() > 0
}

func fileContains(path, needle string) bool {
	b, err := os.ReadFile(path)
	return err == nil && strings.Contains(string(b), needle)
}

func CheckBackendHealth(home string) map[Backend]BackendHealth {
	return CheckBackendHealthMode(home, false)
}

func CheckBackendHealthMode(home string, deep bool) map[Backend]BackendHealth {
	res := map[Backend]BackendHealth{}

	// Claude
	claudePath, claudeFound := FindBinary("claude", home)
	claudeCred := filepath.Join(home, ".claude", ".credentials.json")
	claudeAuth := fileNonEmpty(claudeCred) || os.Getenv("ANTHROPIC_API_KEY") != ""
	claudeNote := "missing ~/.claude/.credentials.json (run: claude auth login)"
	if fileNonEmpty(claudeCred) {
		claudeNote = "logged in (~/.claude/.credentials.json)"
	} else if os.Getenv("ANTHROPIC_API_KEY") != "" {
		claudeNote = "ANTHROPIC_API_KEY set"
	}
	if deep && claudeFound {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, claudePath, "auth", "status")
		out, err := cmd.Output()
		cancel()
		if err == nil {
			var st struct {
				LoggedIn         bool   `json:"loggedIn"`
				AuthMethod       string `json:"authMethod"`
				SubscriptionType string `json:"subscriptionType"`
			}
			if json.Unmarshal(out, &st) == nil {
				claudeAuth = st.LoggedIn
				if st.LoggedIn {
					claudeNote = fmt.Sprintf("verified (%s, %s)", st.AuthMethod, st.SubscriptionType)
				} else {
					claudeNote = "not logged in (run: claude auth login)"
				}
			}
		}
	}
	claudeMCP := fileContains(filepath.Join(home, ".claude.json"), `"xagent"`)
	res[BackendClaude] = BackendHealth{
		Backend:       BackendClaude,
		Available:     claudeFound && claudeAuth,
		BinPath:       claudePath,
		AuthOK:        claudeAuth,
		AuthNote:      claudeNote,
		MCPRegistered: claudeMCP,
	}

	// Codex
	codexPath, codexFound := FindBinary("codex", home)
	codexAuthFile := filepath.Join(home, ".codex", "auth.json")
	codexAuth := fileNonEmpty(codexAuthFile) || os.Getenv("OPENAI_API_KEY") != ""
	codexNote := "missing ~/.codex/auth.json (run: codex login)"
	if fileNonEmpty(codexAuthFile) {
		codexNote = "logged in (~/.codex/auth.json)"
	} else if os.Getenv("OPENAI_API_KEY") != "" {
		codexNote = "OPENAI_API_KEY set"
	}
	codexMCP := fileContains(filepath.Join(home, ".codex", "config.toml"), "[mcp_servers.xagent]")
	res[BackendCodex] = BackendHealth{
		Backend:       BackendCodex,
		Available:     codexFound && codexAuth,
		BinPath:       codexPath,
		AuthOK:        codexAuth,
		AuthNote:      codexNote,
		MCPRegistered: codexMCP,
	}

	// Antigravity (agy)
	agyPath, agyFound := FindBinary("agy", home)
	agyDir := filepath.Join(home, ".gemini", "antigravity-cli")
	agyAuth := false
	agyNote := "missing ~/.gemini/antigravity-cli session (run: agy)"
	if info, err := os.Stat(agyDir); err == nil && info.IsDir() {
		agyAuth = true
		agyNote = "logged in (~/.gemini/antigravity-cli)"
	}
	if deep && agyFound && agyAuth {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cmd := exec.CommandContext(ctx, agyPath, "models")
		out, err := cmd.CombinedOutput()
		cancel()
		if err == nil && strings.Contains(string(out), "gemini-4-") {
			agyNote = "verified (agy models reachable)"
		} else if err != nil {
			agyAuth = false
			agyNote = fmt.Sprintf("agy models failed: %v", err)
		}
	}
	agyMCP := fileContains(filepath.Join(home, ".gemini", "antigravity-cli", "mcp_config.json"), `"xagent"`) ||
		fileContains(filepath.Join(home, ".gemini", "antigravity", "mcp_config.json"), `"xagent"`) ||
		fileContains(filepath.Join(home, ".gemini", "settings.json"), `"xagent"`)
	if !agyMCP && agyFound && deep {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		out, err := exec.CommandContext(ctx, agyPath, "mcp", "list").CombinedOutput()
		cancel()
		if err == nil && strings.Contains(string(out), "xagent") {
			agyMCP = true
		}
	}
	res[BackendAgy] = BackendHealth{
		Backend:       BackendAgy,
		Available:     agyFound && agyAuth,
		BinPath:       agyPath,
		AuthOK:        agyAuth,
		AuthNote:      agyNote,
		MCPRegistered: agyMCP,
	}

	return res
}

func AvailableBackends(health map[Backend]BackendHealth) map[Backend]bool {
	out := map[Backend]bool{}
	for b, h := range health {
		out[b] = h.Available
	}
	return out
}

// PickBackend chooses the primary backend if available, else the fallback backend.
func PickBackend(spec ModelSpec, health map[Backend]BackendHealth) (Backend, string, error) {
	if h, ok := health[spec.PrimaryBackend]; ok && h.Available && h.BinPath != "" {
		return spec.PrimaryBackend, h.BinPath, nil
	}
	if spec.FallbackBackend != "" {
		if h, ok := health[spec.FallbackBackend]; ok && h.Available && h.BinPath != "" {
			return spec.FallbackBackend, h.BinPath, nil
		}
	}
	h := health[spec.PrimaryBackend]
	if h.BinPath == "" {
		return "", "", fmt.Errorf("backend %s not found on PATH for model %s", spec.PrimaryBackend, spec.Canonical)
	}
	return "", "", fmt.Errorf("backend %s not authenticated for model %s (%s)", spec.PrimaryBackend, spec.Canonical, h.AuthNote)
}

// InstallMCPCommand returns the exact CLI registration command for each backend.
func InstallMCPCommand(backend Backend, binPath, xagentBin string) []string {
	switch backend {
	case BackendClaude:
		return []string{
			binPath, "mcp", "add",
			"-s", "user",
			"xagent",
			"-e", "XAGENT_CALLER_CLI=claude",
			"-e", "XAGENT_CALLER_FAMILY=anthropic",
			"--", xagentBin, "mcp",
		}
	case BackendCodex:
		return []string{
			binPath, "mcp", "add",
			"xagent",
			"--env", "XAGENT_CALLER_CLI=codex",
			"--env", "XAGENT_CALLER_FAMILY=openai",
			"--", xagentBin, "mcp",
		}
	case BackendAgy:
		return []string{
			binPath, "mcp", "add",
			"--env", "XAGENT_CALLER_CLI=agy",
			"--env", "XAGENT_CALLER_FAMILY=google",
			"xagent", "--", xagentBin, "mcp",
		}
	}
	return nil
}

type MCPInstallResult struct {
	Backend Backend `json:"backend"`
	Status  string  `json:"status"` // installed, skipped, planned, failed
	Detail  string  `json:"detail"`
}

func InstallMCPAll(home, xagentBin string, dryRun bool) []MCPInstallResult {
	health := CheckBackendHealth(home)
	var out []MCPInstallResult
	for _, b := range []Backend{BackendClaude, BackendCodex, BackendAgy} {
		h := health[b]
		if h.BinPath == "" {
			out = append(out, MCPInstallResult{Backend: b, Status: "skipped", Detail: "CLI not installed"})
			continue
		}
		argv := InstallMCPCommand(b, h.BinPath, xagentBin)
		if dryRun {
			out = append(out, MCPInstallResult{Backend: b, Status: "planned", Detail: strings.Join(argv, " ")})
			continue
		}
		// Remove existing entry cleanly before re-adding so re-runs are idempotent.
		switch b {
		case BackendClaude:
			_ = exec.Command(h.BinPath, "mcp", "remove", "-s", "user", "xagent").Run()
		case BackendCodex:
			_ = exec.Command(h.BinPath, "mcp", "remove", "xagent").Run()
		case BackendAgy:
			_ = exec.Command(h.BinPath, "mcp", "remove", "xagent").Run()
		}
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Env = SanitizedChildEnv(os.Environ(), home, 0, 1, "")
		raw, err := cmd.CombinedOutput()
		if err != nil {
			out = append(out, MCPInstallResult{
				Backend: b,
				Status:  "failed",
				Detail:  fmt.Sprintf("%v: %s", err, strings.TrimSpace(string(raw))),
			})
			continue
		}
		out = append(out, MCPInstallResult{
			Backend: b,
			Status:  "installed",
			Detail:  strings.TrimSpace(string(raw)),
		})
		if b == BackendCodex {
			if tuneErr := tuneCodexMCPConfig(filepath.Join(home, ".codex", "config.toml")); tuneErr != nil {
				out[len(out)-1].Detail += fmt.Sprintf(" (warn: could not set tool_timeout_sec/approval_mode: %v)", tuneErr)
			} else {
				out[len(out)-1].Detail += " (configured tool_timeout_sec=660, default_tools_approval_mode=approve)"
			}
		}
	}
	return out
}

// tuneCodexMCPConfig ensures [mcp_servers.xagent] in ~/.codex/config.toml has
// tool_timeout_sec = 660 (preventing Codex's 60s default MCP timeout) and
// default_tools_approval_mode = "approve" (so non-interactive codex exec can call xagent MCP).
func tuneCodexMCPConfig(configPath string) error {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	lines := strings.Split(string(raw), "\n")
	var out []string
	inSection := false
	hasTimeout := false
	hasApproval := false

	flushMissing := func() {
		if !hasTimeout {
			out = append(out, "tool_timeout_sec = 660")
		}
		if !hasApproval {
			out = append(out, `default_tools_approval_mode = "approve"`)
		}
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			if inSection {
				flushMissing()
				inSection = false
			}
			if trimmed == "[mcp_servers.xagent]" {
				inSection = true
				hasTimeout = false
				hasApproval = false
			}
			out = append(out, line)
			continue
		}
		if inSection {
			if strings.HasPrefix(trimmed, "tool_timeout_sec") {
				out = append(out, "tool_timeout_sec = 660")
				hasTimeout = true
				continue
			}
			if strings.HasPrefix(trimmed, "default_tools_approval_mode") {
				out = append(out, `default_tools_approval_mode = "approve"`)
				hasApproval = true
				continue
			}
		}
		out = append(out, line)
	}
	if inSection {
		flushMissing()
	}

	tmp := configPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(out, "\n")), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, configPath)
}

// SanitizedChildEnv prepares environment variables for delegated CLI child processes:
// - strips parent session/nesting guards so nested launches succeed cleanly
// - adds ExtraBinDirs to PATH so node/claude/codex/agy are resolvable
// - sets XAGENT_DEPTH / XAGENT_MAX_DEPTH to prevent recursive delegation
func SanitizedChildEnv(baseEnv []string, home string, nextDepth, maxDepth int, caller Backend) []string {
	stripKeys := map[string]bool{
		"CLAUDECODE":                  true,
		"CLAUDE_CODE_ENTRYPOINT":      true,
		"CLAUDE_CODE_SESSION_ID":      true,
		"CODEX_THREAD_ID":             true,
		"ANTIGRAVITY_AGENT":           true,
		"ANTIGRAVITY_CONVERSATION_ID": true,
		"ANTIGRAVITY_TRAJECTORY_ID":   true,
		"ANTIGRAVITY_SOURCE_METADATA": true,
		"XAGENT_CALLER_CLI":           true,
		"XAGENT_CALLER_FAMILY":        true,
	}

	extra := ExtraBinDirs(home)
	out := make([]string, 0, len(baseEnv)+4)
	sawPath := false

	for _, kv := range baseEnv {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if stripKeys[k] || k == "XAGENT_DEPTH" || k == "XAGENT_MAX_DEPTH" || k == "XAGENT_PARENT_CLI" {
			continue
		}
		if k == "PATH" {
			sawPath = true
			v = appendMissingPathDirs(v, extra)
			out = append(out, "PATH="+v)
			continue
		}
		out = append(out, kv)
	}

	if !sawPath {
		out = append(out, "PATH="+strings.Join(extra, string(os.PathListSeparator)))
	}
	out = append(out,
		fmt.Sprintf("XAGENT_DEPTH=%d", nextDepth),
		fmt.Sprintf("XAGENT_MAX_DEPTH=%d", maxDepth),
		fmt.Sprintf("XAGENT_PARENT_CLI=%s", caller),
	)
	return out
}

func appendMissingPathDirs(cur string, extra []string) string {
	existing := map[string]bool{}
	for _, p := range filepath.SplitList(cur) {
		existing[p] = true
	}
	parts := []string{}
	if cur != "" {
		parts = append(parts, cur)
	}
	for _, d := range extra {
		if !existing[d] {
			parts = append(parts, d)
			existing[d] = true
		}
	}
	return strings.Join(parts, string(os.PathListSeparator))
}
