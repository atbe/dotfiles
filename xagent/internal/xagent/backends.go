package xagent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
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
	Backend            Backend    `json:"backend"`
	Available          bool       `json:"available"`
	BinPath            string     `json:"bin_path,omitempty"`
	AuthMode           AuthMode   `json:"auth_mode"`
	AuthSource         AuthSource `json:"auth_source,omitempty"`
	AuthOK             bool       `json:"auth_ok"`
	AuthNote           string     `json:"auth_note"`
	SubscriptionAuthOK bool       `json:"subscription_auth_ok"`
	SubscriptionNote   string     `json:"subscription_note"`
	APIKeyPresent      bool       `json:"api_key_present"`
	APIKeyEnvVars      []string   `json:"api_key_env_vars,omitempty"`
	WillStripInSubMode []string   `json:"will_strip_in_sub_mode,omitempty"`
	MCPRegistered      bool       `json:"mcp_registered"`
}

type MCPHostStatus struct {
	Host       Backend `json:"host"`
	Installed  bool    `json:"installed"`
	BinPath    string  `json:"bin_path,omitempty"`
	ConfigPath string  `json:"config_path,omitempty"`
	Registered bool    `json:"registered"`
	Role       string  `json:"role"` // "backend+mcp-host" or "mcp-host"
}

// ExtraBinDirs returns common macOS/Linux CLI locations missed by non-login shells
// (including nvm-installed node CLIs such as claude).
func ExtraBinDirs(home string) []string {
	dirs := []string{
		filepath.Join(home, ".local", "bin"),
		filepath.Join(home, ".bun", "bin"),
		filepath.Join(home, ".npm-global", "bin"),
		filepath.Join(home, ".opencode", "bin"),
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

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// inspectCodexAuthFile inspects ~/.codex/auth.json without ever returning secret values.
func inspectCodexAuthFile(path string) (subOK bool, fileAPIKeyPresent bool, note string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, false, "missing ~/.codex/auth.json (run: codex login)"
	}
	var doc struct {
		AuthMode     string  `json:"auth_mode"`
		OpenAIAPIKey *string `json:"OPENAI_API_KEY"`
		Tokens       *struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false, false, "unreadable ~/.codex/auth.json (run: codex login)"
	}
	hasTokens := doc.Tokens != nil && (strings.TrimSpace(doc.Tokens.AccessToken) != "" || strings.TrimSpace(doc.Tokens.RefreshToken) != "")
	hasFileKey := doc.OpenAIAPIKey != nil && strings.TrimSpace(*doc.OpenAIAPIKey) != ""
	mode := strings.ToLower(strings.TrimSpace(doc.AuthMode))

	if mode == "apikey" || mode == "api_key" || mode == "api-key" {
		return false, hasFileKey, "~/.codex/auth.json is in apikey mode (run: codex login for ChatGPT subscription)"
	}
	if mode == "chatgpt" || hasTokens {
		if mode == "" {
			mode = "oauth"
		}
		return true, hasFileKey, fmt.Sprintf("verified (%s OAuth, ~/.codex/auth.json)", mode)
	}
	return false, hasFileKey, "no ChatGPT OAuth tokens in ~/.codex/auth.json (run: codex login)"
}

// CheckBackendHealth inspects all execution backends under the default/env AuthMode.
func CheckBackendHealth(home string) map[Backend]BackendHealth {
	return CheckBackendHealthWithAuth(home, false, "", os.Getenv)
}

func CheckBackendHealthMode(home string, deep bool) map[Backend]BackendHealth {
	return CheckBackendHealthWithAuth(home, deep, "", os.Getenv)
}

// CheckBackendHealthWithAuth inspects all execution backends for binary presence,
// subscription login status, API key presence (names only), env vars that will be
// stripped under subscription mode, and MCP registration.
func CheckBackendHealthWithAuth(home string, deep bool, explicitAuthMode string, getenv func(string) string) map[Backend]BackendHealth {
	if getenv == nil {
		getenv = os.Getenv
	}
	res := map[Backend]BackendHealth{}

	resolveFor := func(b Backend) AuthMode {
		m, err := ResolveAuthMode(explicitAuthMode, b, getenv)
		if err != nil {
			return AuthModeSubscription
		}
		return m
	}

	finalize := func(h BackendHealth) BackendHealth {
		src, authErr := ResolveBackendAuth(h.Backend, h.AuthMode, h)
		if authErr == nil {
			h.AuthOK = true
			h.AuthSource = src
			if src == AuthSourceSubscription {
				h.AuthNote = h.SubscriptionNote
				if len(h.WillStripInSubMode) > 0 {
					h.AuthNote += fmt.Sprintf(" [strips: %s]", strings.Join(h.WillStripInSubMode, ","))
				}
			} else {
				h.AuthNote = fmt.Sprintf("api-key (%s)", strings.Join(h.APIKeyEnvVars, ","))
			}
		} else {
			h.AuthOK = false
			h.AuthNote = authErr.Error()
		}
		h.Available = h.BinPath != "" && h.AuthOK
		return h
	}

	// Claude
	claudePath, claudeFound := FindBinary("claude", home)
	claudeCred := filepath.Join(home, ".claude", ".credentials.json")
	claudeSubOK := fileNonEmpty(claudeCred)
	claudeSubNote := "missing ~/.claude/.credentials.json (run: claude auth login)"
	if claudeSubOK {
		claudeSubNote = "subscription login (~/.claude/.credentials.json)"
	}
	// Run `claude auth status` with stripped API-key env when deep, or on macOS/Keychain
	// where ~/.claude/.credentials.json may not exist on disk.
	if claudeFound && (deep || (!claudeSubOK && runtime.GOOS == "darwin")) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, claudePath, "auth", "status")
		cmd.Env, _ = PrepareChildEnv(os.Environ(), home, 0, 1, "", BackendClaude, AuthSourceSubscription)
		out, err := cmd.Output()
		cancel()
		if err == nil {
			var st struct {
				LoggedIn            bool   `json:"loggedIn"`
				AuthMethod          string `json:"authMethod"`
				SubscriptionType    string `json:"subscriptionType"`
				StoredClaudeAiLogin bool   `json:"storedClaudeAiLogin"`
			}
			if json.Unmarshal(out, &st) == nil {
				isSub := st.LoggedIn && (strings.EqualFold(st.AuthMethod, "claude.ai") || st.StoredClaudeAiLogin)
				claudeSubOK = isSub
				if isSub {
					detail := st.AuthMethod
					if st.SubscriptionType != "" {
						detail += ", " + st.SubscriptionType
					}
					claudeSubNote = fmt.Sprintf("verified (%s)", detail)
				} else if st.LoggedIn {
					claudeSubNote = fmt.Sprintf("logged in via %s, not claude.ai subscription (run: claude auth login)", st.AuthMethod)
				} else {
					claudeSubNote = "not logged in (run: claude auth login)"
				}
			}
		}
	}
	claudeKeyVars := PresentEnvNames(APIKeyEnvVars(BackendClaude), getenv)
	claudeStripVars := PresentEnvNames(SubscriptionStripEnvVars(BackendClaude), getenv)
	claudeMCP := fileContains(filepath.Join(home, ".claude.json"), `"xagent"`)
	res[BackendClaude] = finalize(BackendHealth{
		Backend:            BackendClaude,
		BinPath:            claudePath,
		AuthMode:           resolveFor(BackendClaude),
		SubscriptionAuthOK: claudeSubOK,
		SubscriptionNote:   claudeSubNote,
		APIKeyPresent:      len(claudeKeyVars) > 0,
		APIKeyEnvVars:      claudeKeyVars,
		WillStripInSubMode: claudeStripVars,
		MCPRegistered:      claudeMCP,
	})

	// Codex
	codexPath, _ := FindBinary("codex", home)
	codexAuthFile := filepath.Join(home, ".codex", "auth.json")
	codexSubOK, codexFileKey, codexSubNote := inspectCodexAuthFile(codexAuthFile)
	codexKeyVars := PresentEnvNames(APIKeyEnvVars(BackendCodex), getenv)
	if codexFileKey {
		codexKeyVars = append(codexKeyVars, "~/.codex/auth.json")
	}
	codexStripVars := PresentEnvNames(SubscriptionStripEnvVars(BackendCodex), getenv)
	codexMCP := fileContains(filepath.Join(home, ".codex", "config.toml"), "[mcp_servers.xagent]")
	res[BackendCodex] = finalize(BackendHealth{
		Backend:            BackendCodex,
		BinPath:            codexPath,
		AuthMode:           resolveFor(BackendCodex),
		SubscriptionAuthOK: codexSubOK,
		SubscriptionNote:   codexSubNote,
		APIKeyPresent:      len(codexKeyVars) > 0,
		APIKeyEnvVars:      codexKeyVars,
		WillStripInSubMode: codexStripVars,
		MCPRegistered:      codexMCP,
	})

	// Antigravity (agy)
	agyPath, agyFound := FindBinary("agy", home)
	agyToken := filepath.Join(home, ".gemini", "antigravity-cli", "antigravity-oauth-token")
	agySubOK := fileNonEmpty(agyToken)
	agySubNote := "missing Google OAuth token (~/.gemini/antigravity-cli/antigravity-oauth-token; run: agy)"
	if agySubOK {
		agySubNote = "Google OAuth (~/.gemini/antigravity-cli/antigravity-oauth-token)"
	}
	// Newer agy builds keep the OAuth token in the OS keyring (macOS Keychain), not in the
	// token file, so a missing file proves nothing. Ask agy itself: `agy models` lists
	// Gemini models only when signed in, and prints a sign-in error otherwise.
	if agyFound && (deep || !agySubOK) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cmd := exec.CommandContext(ctx, agyPath, "models")
		cmd.Env, _ = PrepareChildEnv(os.Environ(), home, 0, 1, "", BackendAgy, AuthSourceSubscription)
		out, err := cmd.CombinedOutput()
		cancel()
		switch {
		case err == nil && strings.Contains(string(out), "gemini-4-"):
			agySubOK = true
			agySubNote = "verified (Google OAuth, agy models reachable)"
		case err != nil:
			agySubOK = false
			agySubNote = fmt.Sprintf("agy models failed: %v (run: agy)", err)
		default:
			agySubOK = false
			agySubNote = "not signed in to Antigravity (run: agy)"
		}
	}
	agyKeyVars := PresentEnvNames(APIKeyEnvVars(BackendAgy), getenv)
	agyStripVars := PresentEnvNames(SubscriptionStripEnvVars(BackendAgy), getenv)
	agyMCP := fileContains(filepath.Join(home, ".gemini", "config", "mcp_config.json"), `"xagent"`) ||
		fileContains(filepath.Join(home, ".gemini", "antigravity-cli", "mcp_config.json"), `"xagent"`) ||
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
	res[BackendAgy] = finalize(BackendHealth{
		Backend:            BackendAgy,
		BinPath:            agyPath,
		AuthMode:           resolveFor(BackendAgy),
		SubscriptionAuthOK: agySubOK,
		SubscriptionNote:   agySubNote,
		APIKeyPresent:      len(agyKeyVars) > 0,
		APIKeyEnvVars:      agyKeyVars,
		WillStripInSubMode: agyStripVars,
		MCPRegistered:      agyMCP,
	})

	return res
}

// CheckMCPHosts reports MCP registration status across all 4 supported CLI hosts
// (claude, codex, agy, and opencode).
func CheckMCPHosts(home string, health map[Backend]BackendHealth) []MCPHostStatus {
	ocBin, ocFound := FindBinary("opencode", home)
	ocCfg := ResolveOpenCodeConfigPath(home)
	ocReg := fileContains(ocCfg, `"xagent"`)
	return []MCPHostStatus{
		{
			Host:       BackendClaude,
			Installed:  health[BackendClaude].BinPath != "",
			BinPath:    health[BackendClaude].BinPath,
			ConfigPath: filepath.Join(home, ".claude.json"),
			Registered: health[BackendClaude].MCPRegistered,
			Role:       "backend+mcp-host",
		},
		{
			Host:       BackendCodex,
			Installed:  health[BackendCodex].BinPath != "",
			BinPath:    health[BackendCodex].BinPath,
			ConfigPath: filepath.Join(home, ".codex", "config.toml"),
			Registered: health[BackendCodex].MCPRegistered,
			Role:       "backend+mcp-host",
		},
		{
			Host:       BackendAgy,
			Installed:  health[BackendAgy].BinPath != "",
			BinPath:    health[BackendAgy].BinPath,
			ConfigPath: resolveAgyMCPConfigPath(home),
			Registered: health[BackendAgy].MCPRegistered,
			Role:       "backend+mcp-host",
		},
		{
			Host:       BackendOpenCode,
			Installed:  ocFound || dirExists(filepath.Join(home, ".config", "opencode")),
			BinPath:    ocBin,
			ConfigPath: ocCfg,
			Registered: ocReg,
			Role:       "mcp-host",
		},
	}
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

// ParseMCPTargets parses a comma-separated --targets list for `xagent install-mcp`.
func ParseMCPTargets(raw string) ([]Backend, bool, error) {
	if strings.TrimSpace(raw) == "" {
		return append([]Backend(nil), AllMCPTargets...), false, nil
	}
	seen := map[Backend]bool{}
	var out []Backend
	for _, p := range strings.Split(raw, ",") {
		k := normalizeKey(p)
		if k == "" {
			continue
		}
		var b Backend
		switch k {
		case "claude", "claude-code":
			b = BackendClaude
		case "codex":
			b = BackendCodex
		case "agy", "antigravity":
			b = BackendAgy
		case "opencode":
			b = BackendOpenCode
		default:
			return nil, true, fmt.Errorf("unknown MCP target %q (expected claude, codex, agy, opencode)", p)
		}
		if !seen[b] {
			seen[b] = true
			out = append(out, b)
		}
	}
	if len(out) == 0 {
		return append([]Backend(nil), AllMCPTargets...), false, nil
	}
	return out, true, nil
}

// InstallMCPCommand returns the exact CLI registration command for CLI-managed backends.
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
	return InstallMCPTargets(home, xagentBin, AllMCPTargets, false, dryRun)
}

// InstallMCPTargets registers xagent MCP across the specified target CLIs.
func InstallMCPTargets(home, xagentBin string, targets []Backend, explicit bool, dryRun bool) []MCPInstallResult {
	health := CheckBackendHealth(home)
	var out []MCPInstallResult
	for _, b := range targets {
		if b == BackendOpenCode {
			ocBin, ocFound := FindBinary("opencode", home)
			ocDir := filepath.Join(home, ".config", "opencode")
			if !explicit && !ocFound && !dirExists(ocDir) {
				out = append(out, MCPInstallResult{Backend: b, Status: "skipped", Detail: "opencode CLI and ~/.config/opencode not found (pass --targets=opencode to pre-configure)"})
				continue
			}
			_ = ocBin
			out = append(out, InstallOpenCodeMCP(home, xagentBin, dryRun))
			continue
		}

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
		mcpCtx, mcpCancel := context.WithTimeout(context.Background(), 30*time.Second)
		switch b {
		case BackendClaude:
			_ = exec.CommandContext(mcpCtx, h.BinPath, "mcp", "remove", "-s", "user", "xagent").Run()
		case BackendCodex:
			_ = exec.CommandContext(mcpCtx, h.BinPath, "mcp", "remove", "xagent").Run()
		case BackendAgy:
			_ = exec.CommandContext(mcpCtx, h.BinPath, "mcp", "remove", "xagent").Run()
		}
		cmd := exec.CommandContext(mcpCtx, argv[0], argv[1:]...)
		cmd.Env = SanitizedChildEnv(os.Environ(), home, 0, 1, "")
		raw, err := cmd.CombinedOutput()
		mcpCancel()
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

// resolveAgyMCPConfigPath returns the detected Antigravity MCP config file path.
func resolveAgyMCPConfigPath(home string) string {
	candidates := []string{
		filepath.Join(home, ".gemini", "config", "mcp_config.json"),
		filepath.Join(home, ".gemini", "antigravity-cli", "mcp_config.json"),
		filepath.Join(home, ".gemini", "antigravity", "mcp_config.json"),
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return candidates[0]
}

// ResolveOpenCodeConfigPath returns the global OpenCode config file path.
// Prefers existing opencode.json, then existing opencode.jsonc, else defaults to opencode.json.
func ResolveOpenCodeConfigPath(home string) string {
	dir := filepath.Join(home, ".config", "opencode")
	jsonPath := filepath.Join(dir, "opencode.json")
	if _, err := os.Stat(jsonPath); err == nil {
		return jsonPath
	}
	jsoncPath := filepath.Join(dir, "opencode.jsonc")
	if _, err := os.Stat(jsoncPath); err == nil {
		return jsoncPath
	}
	return jsonPath
}

// InstallOpenCodeMCP idempotently writes the OpenCode V2 MCP server entry under
// mcp.servers.xagent using backup-before-edit and atomic temp+rename writes.
func InstallOpenCodeMCP(home, xagentBin string, dryRun bool) MCPInstallResult {
	cfgPath := ResolveOpenCodeConfigPath(home)
	if dryRun {
		return MCPInstallResult{
			Backend: BackendOpenCode,
			Status:  "planned",
			Detail:  fmt.Sprintf("update %s (mcp.servers.xagent -> %s mcp)", cfgPath, xagentBin),
		}
	}

	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		return MCPInstallResult{Backend: BackendOpenCode, Status: "failed", Detail: fmt.Sprintf("mkdir: %v", err)}
	}

	root := map[string]any{}
	existed := false
	if raw, err := os.ReadFile(cfgPath); err == nil {
		existed = true
		cleaned := stripJSONC(raw)
		if len(bytes.TrimSpace(cleaned)) > 0 {
			if err := json.Unmarshal(cleaned, &root); err != nil {
				return MCPInstallResult{
					Backend: BackendOpenCode,
					Status:  "failed",
					Detail:  fmt.Sprintf("parse %s: %v", cfgPath, err),
				}
			}
		}
	} else if !os.IsNotExist(err) {
		return MCPInstallResult{Backend: BackendOpenCode, Status: "failed", Detail: fmt.Sprintf("read %s: %v", cfgPath, err)}
	}

	if _, hasSchema := root["$schema"]; !hasSchema {
		root["$schema"] = "https://opencode.ai/config.json"
	}

	mcpObj, ok := root["mcp"].(map[string]any)
	if !ok || mcpObj == nil {
		mcpObj = map[string]any{}
	}
	serversObj, ok := mcpObj["servers"].(map[string]any)
	if !ok || serversObj == nil {
		serversObj = map[string]any{}
	}
	serversObj["xagent"] = map[string]any{
		"type":    "local",
		"command": []string{xagentBin, "mcp"},
		"environment": map[string]string{
			"XAGENT_CALLER_CLI": "opencode",
		},
		"timeout": map[string]int{
			"execution": 660000,
		},
	}
	mcpObj["servers"] = serversObj
	root["mcp"] = mcpObj

	encoded, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return MCPInstallResult{Backend: BackendOpenCode, Status: "failed", Detail: fmt.Sprintf("marshal: %v", err)}
	}
	encoded = append(encoded, '\n')

	if existed {
		if err := backupFile(cfgPath); err != nil {
			return MCPInstallResult{Backend: BackendOpenCode, Status: "failed", Detail: fmt.Sprintf("backup %s: %v", cfgPath, err)}
		}
	}
	if err := atomicWriteFile(cfgPath, encoded, 0o600); err != nil {
		return MCPInstallResult{Backend: BackendOpenCode, Status: "failed", Detail: fmt.Sprintf("write %s: %v", cfgPath, err)}
	}

	detail := fmt.Sprintf("updated %s (mcp.servers.xagent)", cfgPath)
	if existed {
		detail += " [backup: " + cfgPath + ".bak]"
	}
	return MCPInstallResult{
		Backend: BackendOpenCode,
		Status:  "installed",
		Detail:  detail,
	}
}

// stripJSONC removes // line comments, /* */ block comments, and trailing commas
// outside JSON strings so OpenCode .jsonc files can be parsed with encoding/json.
func stripJSONC(in []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(in))
	inString := false
	escaped := false
	for i := 0; i < len(in); i++ {
		c := in[i]
		if inString {
			out.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(in) {
			if in[i+1] == '/' {
				i += 2
				for i < len(in) && in[i] != '\n' {
					i++
				}
				if i < len(in) {
					out.WriteByte('\n')
				}
				continue
			}
			if in[i+1] == '*' {
				i += 2
				for i+1 < len(in) && (in[i] != '*' || in[i+1] != '/') {
					i++
				}
				i++
				continue
			}
		}
		out.WriteByte(c)
	}

	// Remove trailing commas before '}' or ']' outside strings.
	step1 := out.Bytes()
	var clean bytes.Buffer
	clean.Grow(len(step1))
	inString = false
	escaped = false
	for i := 0; i < len(step1); i++ {
		c := step1[i]
		if inString {
			clean.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			clean.WriteByte(c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(step1) && (step1[j] == ' ' || step1[j] == '\t' || step1[j] == '\n' || step1[j] == '\r') {
				j++
			}
			if j < len(step1) && (step1[j] == '}' || step1[j] == ']') {
				continue
			}
		}
		clean.WriteByte(c)
	}
	return clean.Bytes()
}

func backupFile(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return atomicWriteFile(path+".bak", raw, 0o600)
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmpFile, err := os.CreateTemp(dir, ".xagent-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmpFile.Chmod(perm); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// tuneCodexMCPConfig ensures [mcp_servers.xagent] in ~/.codex/config.toml has
// tool_timeout_sec = 660 (preventing Codex's 60s default MCP timeout) and
// default_tools_approval_mode = "approve" (so non-interactive codex exec can call xagent MCP).
func tuneCodexMCPConfig(configPath string) error {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	if err := backupFile(configPath); err != nil {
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

	return atomicWriteFile(configPath, []byte(strings.Join(out, "\n")), 0o600)
}

type ProbeResult struct {
	Backend           Backend    `json:"backend"`
	Model             string     `json:"model"`
	OK                bool       `json:"ok"`
	AuthModeRequested AuthMode   `json:"auth_mode_requested"`
	AuthSourceUsed    AuthSource `json:"auth_source_used,omitempty"`
	StrippedEnvVars   []string   `json:"stripped_env_vars,omitempty"`
	DurationMS        int64      `json:"duration_ms"`
	Output            string     `json:"output,omitempty"`
	Error             string     `json:"error,omitempty"`
}

// ProbeBackends executes a minimal live read-only prompt against each execution backend
// using its cheapest simple-tier model. Under subscription mode, it injects dummy poisoned
// API keys into the probe parent env if absent and proves they are stripped while the real
// subscription succeeds.
func ProbeBackends(ctx context.Context, home string, explicitAuthMode string, timeout time.Duration) []ProbeResult {
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	type target struct {
		backend Backend
		model   string
		poison  map[string]string
	}
	targets := []target{
		{
			backend: BackendClaude,
			model:   "claude-haiku-5.5",
			poison:  map[string]string{"ANTHROPIC_API_KEY": "sk-ant-xagent-probe-must-be-stripped"},
		},
		{
			backend: BackendCodex,
			model:   "gpt-6-luna",
			poison: map[string]string{
				"OPENAI_API_KEY": "sk-xagent-probe-must-be-stripped",
				"CODEX_API_KEY":  "sk-xagent-probe-must-be-stripped",
			},
		},
		{
			backend: BackendAgy,
			model:   "gemini-4-hydrogen",
			poison:  map[string]string{"GEMINI_API_KEY": "xagent-probe-must-be-stripped"},
		},
	}

	results := make([]ProbeResult, len(targets))
	var wg sync.WaitGroup
	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, t target) {
			defer wg.Done()
			reqMode, err := ResolveAuthMode(explicitAuthMode, t.backend, os.Getenv)
			if err != nil {
				results[idx] = ProbeResult{Backend: t.backend, Model: t.model, Error: err.Error()}
				return
			}

			// Build probe base env: start from real parent env; in subscription mode,
			// guarantee poison keys exist in the parent env so stripping is behaviorally proven.
			probeEnv := append([]string(nil), os.Environ()...)
			if reqMode == AuthModeSubscription {
				existing := map[string]bool{}
				for _, kv := range probeEnv {
					if k, v, ok := strings.Cut(kv, "="); ok && strings.TrimSpace(v) != "" {
						existing[k] = true
					}
				}
				for k, v := range t.poison {
					if !existing[k] {
						probeEnv = append(probeEnv, k+"="+v)
					}
				}
			}

			start := time.Now()
			rec, runErr := RunSingle(ctx, home, RunRequest{
				Model:      t.model,
				Effort:     "low",
				Mode:       ModeRead,
				AuthMode:   string(reqMode),
				Prompt:     "Reply with exactly: OK",
				Timeout:    timeout,
				Retries:    -1,
				NoFallback: true,
				BaseEnv:    probeEnv,
			})
			elapsed := time.Since(start).Milliseconds()
			if runErr != nil {
				res := ProbeResult{
					Backend:           t.backend,
					Model:             t.model,
					OK:                false,
					AuthModeRequested: reqMode,
					DurationMS:        elapsed,
					Error:             runErr.Error(),
				}
				if rec != nil {
					res.AuthSourceUsed = rec.AuthSourceUsed
					res.StrippedEnvVars = rec.StrippedEnvVars
				}
				results[idx] = res
				return
			}

			outSnippet := strings.TrimSpace(rec.Output)
			if len(outSnippet) > 120 {
				outSnippet = outSnippet[:120] + "..."
			}
			results[idx] = ProbeResult{
				Backend:           t.backend,
				Model:             rec.Canonical,
				OK:                rec.OK,
				AuthModeRequested: rec.AuthModeRequested,
				AuthSourceUsed:    rec.AuthSourceUsed,
				StrippedEnvVars:   rec.StrippedEnvVars,
				DurationMS:        elapsed,
				Output:            outSnippet,
				Error:             rec.Error,
			}
		}(i, tgt)
	}
	wg.Wait()
	return results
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
		"OPENCODE":                    true,
		"OPENCODE_SESSION_ID":         true,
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
