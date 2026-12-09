package main

// Read-only fleet parity audit across hosts: git state, dotfiles verification,
// Go binary buildinfo/SHA-256 (cross-arch + same-arch invariants), agy version,
// non-secret harness knobs, and stale live AGY sessions.
//
// Never kills, compacts, or restarts any session.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"
)

const defaultStaleMB = 5.0

type GitState struct {
	Path       string `json:"path"`
	Present    bool   `json:"present"`
	Branch     string `json:"branch"`
	Commit     string `json:"commit"`
	DirtyCount int    `json:"dirty_count"`
}

type DotfilesStatus struct {
	Available         bool     `json:"available"`
	JSONSupported     bool     `json:"json_supported"`
	Profile           string   `json:"profile"`
	RepoBranch        string   `json:"repo_branch"`
	RepoCommit        string   `json:"repo_commit"`
	RepoDirtyCount    int      `json:"repo_dirty_count"`
	VerifyOK          bool     `json:"verify_ok"`
	VerifyErrors      []string `json:"verify_errors"`
	ManifestSHA256    string   `json:"manifest_sha256"`
	DocCount          int      `json:"doc_count"`
	SymlinksOK        bool     `json:"symlinks_ok"`
	AgentsMDMtimeUnix int64    `json:"agents_md_mtime_unix"`
	RolloutTsUnix     int64    `json:"rollout_ts_unix"`
	FallbackNote      string   `json:"fallback_note,omitempty"`
}

type BinaryInfo struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Required    bool   `json:"required"`
	Present     bool   `json:"present"`
	GOOS        string `json:"goos,omitempty"`
	GOARCH      string `json:"goarch,omitempty"`
	Version     string `json:"version,omitempty"`
	VCSRevision string `json:"vcs_revision,omitempty"`
	VCSModified bool   `json:"vcs_modified"`
	SHA256_12   string `json:"sha256_12,omitempty"`
	Error       string `json:"error,omitempty"`
}

type ClaudeHarness struct {
	Present           bool     `json:"present"`
	EffortLevel       string   `json:"effort_level"`
	EnabledPlugins    []string `json:"enabled_plugins"`
	HasAgentGuardHook bool     `json:"has_agent_guard_hook"`
}

type CodexMCPInfo struct {
	Name              string `json:"name"`
	ToolTimeoutSec    int    `json:"tool_timeout_sec,omitempty"`
	StartupTimeoutSec int    `json:"startup_timeout_sec,omitempty"`
}

type CodexHarness struct {
	Present              bool           `json:"present"`
	ModelReasoningEffort string         `json:"model_reasoning_effort"`
	MCPServers           []CodexMCPInfo `json:"mcp_servers"`
	HasHooksJSON         bool           `json:"has_hooks_json"`
}

type GeminiHarness struct {
	Present               bool `json:"present"`
	PermissionsAllowCount int  `json:"permissions_allow_count"`
	HasHooksJSON          bool `json:"has_hooks_json"`
}

type HarnessConfig struct {
	Claude ClaudeHarness `json:"claude"`
	Codex  CodexHarness  `json:"codex"`
	Gemini GeminiHarness `json:"gemini"`
}

type SessionAudit struct {
	Source        string  `json:"source"`
	Pane          string  `json:"pane,omitempty"`
	SessionID     string  `json:"session_id,omitempty"`
	WindowID      string  `json:"window_id,omitempty"`
	BlockID       string  `json:"block_id,omitempty"`
	PID           int     `json:"pid"`
	ConvID        string  `json:"conv_id"`
	FirstTsUnix   int64   `json:"first_ts_unix"`
	SizeMB        float64 `json:"size_mb"`
	HasDaemonCron bool    `json:"has_daemon_cron"`
	PreRollout    bool    `json:"pre_rollout"`
	Stale         bool    `json:"stale"`
}

type HostParity struct {
	Host       string                `json:"host"`
	Hostname   string                `json:"hostname"`
	GOOS       string                `json:"goos"`
	GOARCH     string                `json:"goarch"`
	Error      string                `json:"error,omitempty"`
	Git        GitState              `json:"git"`
	Dotfiles   DotfilesStatus        `json:"dotfiles"`
	Binaries   map[string]BinaryInfo `json:"binaries"`
	AgyVersion string                `json:"agy_version"`
	Harness    HarnessConfig         `json:"harness"`
	Sessions   []SessionAudit        `json:"sessions"`
}

type StaleSession struct {
	Host string `json:"host"`
	SessionAudit
}

type ParityResult struct {
	Hosts       []HostParity   `json:"hosts"`
	StaleMB     float64        `json:"stale_mb"`
	StrictStale bool           `json:"strict_stale"`
	Drift       []string       `json:"drift"`
	Stale       []StaleSession `json:"stale_sessions"`
	ParityOK    bool           `json:"parity_ok"`
	ExitCode    int            `json:"exit_code"`
}

type binarySpec struct {
	name     string
	required bool
}

var defaultBinarySpecs = []binarySpec{
	{name: "dotfiles", required: true},
	{name: "xagent", required: true},
	{name: "subhop", required: true},
	{name: "agy-fleet", required: true},
	{name: "agent-guard", required: false},
}

// ---- per-host step (--here parity) -----------------------------------------

func hostParity(args []string) int {
	staleMB := defaultStaleMB
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case strings.HasPrefix(a, "--stale-mb="):
			v, err := strconv.ParseFloat(strings.TrimPrefix(a, "--stale-mb="), 64)
			if err != nil || v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
				fmt.Fprintf(os.Stderr, "invalid --stale-mb: %q\n", a)
				return 2
			}
			staleMB = v
		case a == "--stale-mb":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "--stale-mb requires a value")
				return 2
			}
			v, err := strconv.ParseFloat(args[i+1], 64)
			if err != nil || v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
				fmt.Fprintf(os.Stderr, "invalid --stale-mb: %q\n", args[i+1])
				return 2
			}
			staleMB = v
			i++
		default:
			fmt.Fprintf(os.Stderr, "unknown --here parity flag: %q\n", a)
			return 2
		}
	}

	h := home()
	repo := filepath.Join(h, "dotfiles")
	if env := os.Getenv("DOTFILES_DIR"); env != "" {
		repo = env
	}

	hp := collectHostParity(h, repo, filepath.Join(h, ".gemini/antigravity-cli"), staleMB)
	enc := json.NewEncoder(os.Stdout)
	if err := enc.Encode(hp); err != nil {
		fmt.Fprintf(os.Stderr, "encode host parity: %v\n", err)
		return 1
	}
	return 0
}

func collectHostParity(homeDir, repoDir, agyDataDir string, staleMB float64) HostParity {
	hostname, _ := os.Hostname()
	gitState := collectGitState(repoDir)
	dotfilesStatus := collectDotfilesStatus(homeDir, repoDir, gitState)
	rolloutCutoff := maxInt64(dotfilesStatus.AgentsMDMtimeUnix, dotfilesStatus.RolloutTsUnix)

	return HostParity{
		Hostname:   hostname,
		GOOS:       runtime.GOOS,
		GOARCH:     runtime.GOARCH,
		Git:        gitState,
		Dotfiles:   dotfilesStatus,
		Binaries:   inspectBinaries(homeDir),
		AgyVersion: collectAgyVersion(),
		Harness:    collectHarnessConfig(homeDir),
		Sessions:   collectLiveSessions(agyDataDir, rolloutCutoff, staleMB),
	}
}

func collectGitState(repo string) GitState {
	gs := GitState{Path: repo}
	if _, err := exec.Command("git", "-C", repo, "rev-parse", "--git-dir").Output(); err != nil {
		return gs
	}
	gs.Present = true
	if out, err := exec.Command("git", "-C", repo, "rev-parse", "--abbrev-ref", "HEAD").Output(); err == nil {
		gs.Branch = strings.TrimSpace(string(out))
	}
	if out, err := exec.Command("git", "-C", repo, "rev-parse", "--short=12", "HEAD").Output(); err == nil {
		gs.Commit = strings.TrimSpace(string(out))
	}
	if out, err := exec.Command("git", "-C", repo, "status", "--porcelain").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if strings.TrimSpace(line) != "" {
				gs.DirtyCount++
			}
		}
	}
	return gs
}

var (
	manifestCommentRe = regexp.MustCompile(`<!--\s*manifest-sha256:\s*([0-9a-fA-F]{64})\s*-->`)
	docsCountRe       = regexp.MustCompile(`\((\d+)\s+docs\b`)
)

func collectDotfilesStatus(homeDir, repo string, gitState GitState) DotfilesStatus {
	ds := DotfilesStatus{
		VerifyErrors: []string{},
	}

	binPath := filepath.Join(homeDir, ".local", "bin", "dotfiles")
	if info, err := os.Stat(binPath); err != nil || info.IsDir() {
		if p, lookErr := exec.LookPath("dotfiles"); lookErr == nil {
			binPath = p
		} else {
			binPath = ""
		}
	}

	var rawOut []byte
	if binPath != "" {
		ds.Available = true
		args := []string{"status", "--json"}
		if gitState.Present {
			args = append(args, "--repo", repo)
		}
		if out, err := exec.Command(binPath, args...).Output(); err == nil {
			rawOut = out
			trimmed := bytes.TrimSpace(out)
			if len(trimmed) > 0 && trimmed[0] == '{' {
				var parsed struct {
					Profile           string   `json:"profile"`
					RepoBranch        string   `json:"repo_branch"`
					RepoCommit        string   `json:"repo_commit"`
					RepoDirtyCount    int      `json:"repo_dirty_count"`
					VerifyOK          bool     `json:"verify_ok"`
					VerifyErrors      []string `json:"verify_errors"`
					ManifestSHA256    string   `json:"manifest_sha256"`
					DocCount          int      `json:"doc_count"`
					SymlinksOK        bool     `json:"symlinks_ok"`
					AgentsMDMtimeUnix int64    `json:"agents_md_mtime_unix"`
					RolloutTsUnix     int64    `json:"rollout_ts_unix"`
				}
				if err := json.Unmarshal(trimmed, &parsed); err == nil {
					ds.JSONSupported = true
					ds.Profile = parsed.Profile
					ds.RepoBranch = parsed.RepoBranch
					ds.RepoCommit = parsed.RepoCommit
					ds.RepoDirtyCount = parsed.RepoDirtyCount
					ds.VerifyOK = parsed.VerifyOK
					if len(parsed.VerifyErrors) > 0 {
						ds.VerifyErrors = parsed.VerifyErrors
					}
					ds.ManifestSHA256 = parsed.ManifestSHA256
					ds.DocCount = parsed.DocCount
					ds.SymlinksOK = parsed.SymlinksOK
					ds.AgentsMDMtimeUnix = parsed.AgentsMDMtimeUnix
					ds.RolloutTsUnix = parsed.RolloutTsUnix
					return ds
				}
			}
		}
	}

	// Graceful fallback for older dotfiles binaries lacking --json or missing binary.
	if binPath == "" {
		ds.FallbackNote = "dotfiles binary not found"
	} else {
		ds.FallbackNote = "dotfiles lacks --json; collected fallback status"
	}
	ds.Profile = readProfileFromWhoami(homeDir)
	ds.RepoBranch = gitState.Branch
	ds.RepoCommit = gitState.Commit
	ds.RepoDirtyCount = gitState.DirtyCount

	// Check agent rule symlinks.
	symlinksOK := true
	for _, rel := range []string{".claude/CLAUDE.md", ".codex/AGENTS.md", ".gemini/AGENTS.md", ".ai-docs"} {
		p := filepath.Join(homeDir, rel)
		if _, err := os.Readlink(p); err != nil {
			symlinksOK = false
			break
		}
		if _, err := os.Stat(p); err != nil {
			symlinksOK = false
			break
		}
	}
	ds.SymlinksOK = symlinksOK

	// Symlink-following os.Stat on active AGENTS.md target.
	var agentsPath string
	for _, cand := range []string{
		filepath.Join(homeDir, ".gemini", "AGENTS.md"),
		filepath.Join(homeDir, ".claude", "CLAUDE.md"),
		filepath.Join(homeDir, ".codex", "AGENTS.md"),
		filepath.Join(repo, "agents", ds.Profile, "AGENTS.md"),
	} {
		if info, err := os.Stat(cand); err == nil {
			ds.AgentsMDMtimeUnix = info.ModTime().Unix()
			agentsPath = cand
			break
		}
	}
	if agentsPath != "" {
		if b, err := os.ReadFile(agentsPath); err == nil {
			if m := manifestCommentRe.FindSubmatch(b); m != nil {
				ds.ManifestSHA256 = strings.ToLower(string(m[1]))
			}
		}
	}

	if gitState.Present {
		encRel := filepath.Join("agents", ds.Profile+".enc")
		if out, err := exec.Command("git", "-C", repo, "log", "-1", "--format=%ct", "--", encRel).Output(); err == nil {
			if ts, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64); err == nil {
				ds.RolloutTsUnix = ts
			}
		}
	}

	// Best-effort parse of legacy human-readable `dotfiles status` output.
	if len(rawOut) > 0 {
		for _, line := range strings.Split(string(rawOut), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, ds.Profile+" ") || strings.HasPrefix(trimmed, ds.Profile+"\t") {
				if strings.Contains(trimmed, "decrypted & verified") {
					ds.VerifyOK = true
					if m := docsCountRe.FindStringSubmatch(trimmed); m != nil {
						ds.DocCount, _ = strconv.Atoi(m[1])
					}
				}
			}
		}
	}
	if !ds.VerifyOK && len(ds.VerifyErrors) == 0 {
		ds.VerifyErrors = []string{"verification status unavailable from legacy dotfiles"}
	}
	return ds
}

func readProfileFromWhoami(homeDir string) string {
	b, err := os.ReadFile(filepath.Join(homeDir, "whoami"))
	if err != nil {
		return "work"
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "device" {
			v = strings.TrimSpace(v)
			if v != "" {
				return v
			}
		}
	}
	return "work"
}

func inspectBinaries(homeDir string) map[string]BinaryInfo {
	out := make(map[string]BinaryInfo, len(defaultBinarySpecs))
	binDir := filepath.Join(homeDir, ".local", "bin")
	for _, sp := range defaultBinarySpecs {
		out[sp.name] = inspectBinary(sp.name, filepath.Join(binDir, sp.name), sp.required)
	}
	return out
}

func inspectBinary(name, path string, required bool) BinaryInfo {
	info := BinaryInfo{
		Name:     name,
		Path:     path,
		Required: required,
	}
	st, err := os.Stat(path)
	if err != nil || st.IsDir() {
		return info
	}
	info.Present = true

	if sum, err := sha256Prefix12(path); err == nil {
		info.SHA256_12 = sum
	} else {
		info.Error = fmt.Sprintf("sha256: %v", err)
	}

	bi, err := buildinfo.ReadFile(path)
	if err != nil {
		if info.Error == "" {
			info.Error = fmt.Sprintf("buildinfo: %v", err)
		}
		return info
	}
	info.Version = bi.Main.Version
	if info.Version == "" {
		info.Version = bi.GoVersion
	}
	for _, s := range bi.Settings {
		switch s.Key {
		case "GOOS":
			info.GOOS = s.Value
		case "GOARCH":
			info.GOARCH = s.Value
		case "vcs.revision":
			info.VCSRevision = s.Value
		case "vcs.modified":
			info.VCSModified = s.Value == "true"
		}
	}
	return info
}

func sha256Prefix12(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil))[:12], nil
}

func collectAgyVersion() string {
	out := output("agy", "--version")
	for _, line := range strings.Split(out, "\n") {
		if s := strings.TrimSpace(line); s != "" {
			return s
		}
	}
	return ""
}

// ---- non-secret harness knobs ----------------------------------------------

func collectHarnessConfig(homeDir string) HarnessConfig {
	return HarnessConfig{
		Claude: parseClaudeSettings(filepath.Join(homeDir, ".claude", "settings.json")),
		Codex:  parseCodexConfig(filepath.Join(homeDir, ".codex", "config.toml"), filepath.Join(homeDir, ".codex", "hooks.json")),
		Gemini: parseGeminiSettings(
			filepath.Join(homeDir, ".gemini", "antigravity-cli", "settings.json"),
			filepath.Join(homeDir, ".gemini", "config", "hooks.json"),
		),
	}
}

func parseClaudeSettings(path string) ClaudeHarness {
	ch := ClaudeHarness{EnabledPlugins: []string{}}
	b, err := os.ReadFile(path)
	if err != nil {
		return ch
	}
	ch.Present = true

	// Decode strictly non-secret fields only.
	var raw struct {
		EffortLevel    string          `json:"effortLevel"`
		EnabledPlugins map[string]bool `json:"enabledPlugins"`
		Hooks          any             `json:"hooks"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return ch
	}
	ch.EffortLevel = raw.EffortLevel
	for k, enabled := range raw.EnabledPlugins {
		if enabled {
			ch.EnabledPlugins = append(ch.EnabledPlugins, k)
		}
	}
	sort.Strings(ch.EnabledPlugins)
	ch.HasAgentGuardHook = hooksContainAgentGuard(raw.Hooks)
	return ch
}

// hooksContainAgentGuard inspects only hook command strings for "agent-guard"
// and returns a boolean without retaining any command text.
func hooksContainAgentGuard(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		if cmd, ok := x["command"].(string); ok && strings.Contains(cmd, "agent-guard") {
			return true
		}
		for _, val := range x {
			if hooksContainAgentGuard(val) {
				return true
			}
		}
	case []any:
		for _, elem := range x {
			if hooksContainAgentGuard(elem) {
				return true
			}
		}
	}
	return false
}

func parseCodexConfig(tomlPath, hooksJSONPath string) CodexHarness {
	ch := CodexHarness{
		MCPServers:   []CodexMCPInfo{},
		HasHooksJSON: fileExistsPath(hooksJSONPath),
	}
	b, err := os.ReadFile(tomlPath)
	if err != nil {
		return ch
	}
	ch.Present = true

	servers := map[string]*CodexMCPInfo{}
	currentSection := ""
	currentMCP := ""

	for _, rawLine := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(stripTOMLComment(rawLine))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			if strings.HasPrefix(line, "[[") {
				currentSection = line
				currentMCP = ""
				continue
			}
			sec := strings.TrimSpace(line[1 : len(line)-1])
			currentSection = sec
			currentMCP = ""
			parts := splitTOMLPath(sec)
			// Only inspect [mcp_servers.<name>], ignoring deeper tables like .env or .headers.
			if len(parts) == 2 && parts[0] == "mcp_servers" && parts[1] != "" {
				currentMCP = parts[1]
				if _, ok := servers[currentMCP]; !ok {
					servers[currentMCP] = &CodexMCPInfo{Name: currentMCP}
				}
			}
			continue
		}

		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := unquoteTOML(strings.TrimSpace(k))
		val := strings.TrimSpace(v)

		if currentSection == "" && key == "model_reasoning_effort" {
			ch.ModelReasoningEffort = unquoteTOML(val)
		} else if currentMCP != "" {
			switch key {
			case "tool_timeout_sec":
				if n, err := parseTOMLInt(val); err == nil {
					servers[currentMCP].ToolTimeoutSec = n
				}
			case "startup_timeout_sec":
				if n, err := parseTOMLInt(val); err == nil {
					servers[currentMCP].StartupTimeoutSec = n
				}
			}
		}
	}

	for _, srv := range servers {
		ch.MCPServers = append(ch.MCPServers, *srv)
	}
	sort.Slice(ch.MCPServers, func(i, j int) bool {
		return ch.MCPServers[i].Name < ch.MCPServers[j].Name
	})
	return ch
}

func stripTOMLComment(line string) string {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble && c == '\\' {
			escaped = true
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '#' && !inSingle && !inDouble {
			return line[:i]
		}
	}
	return line
}

func splitTOMLPath(sec string) []string {
	var parts []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(sec); i++ {
		c := sec[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inDouble && c == '\\' {
			escaped = true
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '.' && !inSingle && !inDouble {
			parts = append(parts, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	parts = append(parts, strings.TrimSpace(cur.String()))
	return parts
}

func unquoteTOML(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if u, err := strconv.Unquote(s); err == nil {
			return u
		}
		return s[1 : len(s)-1]
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return s[1 : len(s)-1]
	}
	return s
}

func parseTOMLInt(s string) (int, error) {
	cleaned := strings.ReplaceAll(strings.TrimSpace(s), "_", "")
	return strconv.Atoi(cleaned)
}

func parseGeminiSettings(settingsPath, hooksJSONPath string) GeminiHarness {
	gh := GeminiHarness{
		HasHooksJSON: fileExistsPath(hooksJSONPath),
	}
	b, err := os.ReadFile(settingsPath)
	if err != nil {
		return gh
	}
	gh.Present = true

	var raw struct {
		Permissions struct {
			Allow []json.RawMessage `json:"allow"`
		} `json:"permissions"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return gh
	}
	gh.PermissionsAllowCount = len(raw.Permissions.Allow)
	return gh
}

func fileExistsPath(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// ---- read-only stale AGY session audit -------------------------------------

func collectLiveSessions(agyDataDir string, rolloutCutoff int64, staleMB float64) []SessionAudit {
	pt := snapshotProc()
	tmuxPanes := tmuxAgyPanes(pt)
	inMux := make(map[int]bool, len(tmuxPanes))
	for _, p := range tmuxPanes {
		if p.agyPID != 0 {
			inMux[p.agyPID] = true
		}
	}
	rexPanes := rexAgyPanes(pt, inMux)
	for _, p := range rexPanes {
		if p.agyPID != 0 {
			inMux[p.agyPID] = true
		}
	}
	allPanes := make([]pane, 0, len(tmuxPanes)+len(rexPanes))
	allPanes = append(allPanes, tmuxPanes...)
	allPanes = append(allPanes, rexPanes...)

	strayStrs := strayAgyFrom(pt, inMux, os.Getpid(), os.Getuid())
	strayPIDs := make([]int, 0, len(strayStrs))
	for _, pidStr := range strayStrs {
		if pid, err := strconv.Atoi(pidStr); err == nil && pid != 0 {
			strayPIDs = append(strayPIDs, pid)
		}
	}

	return collectLiveSessionsFrom(agyDataDir, allPanes, strayPIDs, sessionConvsForPID, rolloutCutoff, staleMB)
}

func collectLiveSessionsFrom(
	agyDataDir string,
	panes []pane,
	strayPIDs []int,
	convsForPID func(int) []string,
	rolloutCutoff int64,
	staleMB float64,
) []SessionAudit {
	sessions := []SessionAudit{}
	seen := map[string]bool{}

	for _, p := range panes {
		pid := p.agyPID
		if pid == 0 {
			pid = paneAgyPID(p)
		}
		if pid == 0 {
			continue
		}
		src := p.source
		if src == "" {
			src = muxTmux
		}
		convs := convsForPID(pid)
		for _, conv := range convs {
			if seen[conv] {
				continue
			}
			seen[conv] = true
			sa := auditSession(agyDataDir, src, p.name, pid, conv, rolloutCutoff, staleMB)
			if src == muxRex {
				sa.SessionID = p.sessionID
				sa.WindowID = p.windowID
				sa.BlockID = p.id
			}
			sessions = append(sessions, sa)
		}
	}

	for _, pid := range strayPIDs {
		if pid == 0 {
			continue
		}
		convs := convsForPID(pid)
		for _, conv := range convs {
			if seen[conv] {
				continue
			}
			seen[conv] = true
			sessions = append(sessions, auditSession(agyDataDir, "stray", "", pid, conv, rolloutCutoff, staleMB))
		}
	}

	sort.Slice(sessions, func(i, j int) bool {
		if sessions[i].Source != sessions[j].Source {
			return sessions[i].Source < sessions[j].Source
		}
		if sessions[i].Pane != sessions[j].Pane {
			return sessions[i].Pane < sessions[j].Pane
		}
		if sessions[i].PID != sessions[j].PID {
			return sessions[i].PID < sessions[j].PID
		}
		return sessions[i].ConvID < sessions[j].ConvID
	})
	return sessions
}

func sessionConvsForPID(pid int) []string {
	if c := paneConv(pid); c != "" {
		return []string{c}
	}
	convs := heldConvs(pid)
	sort.Strings(convs)
	return convs
}

func auditSession(agyDataDir, source, paneName string, pid int, convID string, rolloutCutoff int64, staleMB float64) SessionAudit {
	transcriptPath := filepath.Join(agyDataDir, "brain", convID, ".system_generated", "logs", "transcript.jsonl")
	firstTs := readTranscriptFirstTS(transcriptPath)
	totalBytes := dirSizeBytes(filepath.Join(agyDataDir, "brain", convID)) +
		fileSizeBytes(filepath.Join(agyDataDir, "conversations", convID+".pb"))
	sizeMB := math.Round((float64(totalBytes)/(1024.0*1024.0))*10000) / 10000
	hasDaemon := transcriptHasDaemonCron(transcriptPath, 200)

	s := SessionAudit{
		Source:        source,
		Pane:          paneName,
		PID:           pid,
		ConvID:        convID,
		FirstTsUnix:   firstTs,
		SizeMB:        sizeMB,
		HasDaemonCron: hasDaemon,
	}
	evaluateSessionStale(&s, rolloutCutoff, staleMB)
	return s
}

func evaluateSessionStale(s *SessionAudit, rolloutCutoff int64, staleMB float64) {
	s.PreRollout = s.FirstTsUnix > 0 && rolloutCutoff > 0 && s.FirstTsUnix < rolloutCutoff
	s.Stale = s.PreRollout && (s.SizeMB >= staleMB || s.HasDaemonCron)
}

func readTranscriptFirstTS(path string) int64 {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 64*1024)
	line, err := r.ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return 0
	}
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return 0
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(line, &obj); err != nil {
		return 0
	}
	for _, key := range []string{"created_at", "timestamp", "time", "ts"} {
		raw, ok := obj[key]
		if !ok {
			continue
		}
		if ts := parseTimestampRaw(raw); ts > 0 {
			return ts
		}
	}
	return 0
}

func parseTimestampRaw(raw json.RawMessage) int64 {
	var str string
	if err := json.Unmarshal(raw, &str); err == nil {
		str = strings.TrimSpace(str)
		if t, err := time.Parse(time.RFC3339Nano, str); err == nil {
			return t.Unix()
		}
		if t, err := time.Parse(time.RFC3339, str); err == nil {
			return t.Unix()
		}
		if n, err := strconv.ParseInt(str, 10, 64); err == nil && n > 0 {
			if n > 1e12 {
				return n / 1000
			}
			return n
		}
	}
	var num float64
	if err := json.Unmarshal(raw, &num); err == nil && num > 0 {
		n := int64(num)
		if n > 1e12 {
			return n / 1000
		}
		return n
	}
	return 0
}

func dirSizeBytes(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, err := d.Info(); err == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}

func fileSizeBytes(path string) int64 {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return 0
	}
	return info.Size()
}

var isDaemonTrueRe = regexp.MustCompile(`"IsDaemon"\s*:\s*"?true"?`)

func transcriptHasDaemonCron(path string, maxLines int) bool {
	lines, err := readLastLines(path, maxLines)
	if err != nil {
		return false
	}
	for _, line := range lines {
		if lineHasDaemonCron(line) {
			return true
		}
	}
	return false
}

func lineHasDaemonCron(line string) bool {
	if !strings.Contains(line, "schedule") || !strings.Contains(line, "IsDaemon") {
		return false
	}
	var row struct {
		Source    string `json:"source"`
		Type      string `json:"type"`
		ToolCalls []struct {
			Name string                     `json:"name"`
			Args map[string]json.RawMessage `json:"args"`
		} `json:"tool_calls"`
	}
	if err := json.Unmarshal([]byte(line), &row); err == nil {
		if len(row.ToolCalls) > 0 {
			for _, tc := range row.ToolCalls {
				if tc.Name != "schedule" {
					continue
				}
				if raw, ok := tc.Args["IsDaemon"]; ok {
					v := strings.ToLower(strings.Trim(strings.TrimSpace(string(raw)), `"`))
					if v == "true" {
						return true
					}
				}
			}
			return false
		}
		if row.Source == "SYSTEM" || row.Type == "SYSTEM_MESSAGE" {
			return false
		}
	}
	return isDaemonTrueRe.MatchString(line)
}

func readLastLines(path string, maxLines int) ([]string, error) {
	if maxLines <= 0 {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := st.Size()
	if size == 0 {
		return nil, nil
	}

	const chunkSize int64 = 64 * 1024
	offset := size
	var chunks [][]byte
	newlines := 0
	skippedTrailing := false

	for offset > 0 && newlines < maxLines {
		readSize := chunkSize
		if offset < readSize {
			readSize = offset
		}
		offset -= readSize
		buf := make([]byte, readSize)
		if _, err := f.ReadAt(buf, offset); err != nil && err != io.EOF {
			return nil, err
		}
		for i := len(buf) - 1; i >= 0; i-- {
			if !skippedTrailing {
				skippedTrailing = true
				if buf[i] == '\n' {
					continue
				}
			}
			if buf[i] == '\n' {
				newlines++
				if newlines >= maxLines {
					buf = buf[i+1:]
					offset = 0
					break
				}
			}
		}
		chunks = append(chunks, buf)
	}

	var combined bytes.Buffer
	for i := len(chunks) - 1; i >= 0; i-- {
		combined.Write(chunks[i])
	}
	rawLines := strings.Split(strings.TrimRight(combined.String(), "\r\n"), "\n")
	if len(rawLines) > maxLines {
		rawLines = rawLines[len(rawLines)-maxLines:]
	}
	for i := range rawLines {
		rawLines[i] = strings.TrimRight(rawLines[i], "\r")
	}
	return rawLines, nil
}

// ---- controller (cmdParity + cross-host evaluation + rendering) ------------

func cmdParity(args []string) int {
	asJSON := false
	strictStale := false
	staleMB := defaultStaleMB
	var hostArgs []string

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--json":
			asJSON = true
		case a == "--strict-stale":
			strictStale = true
		case strings.HasPrefix(a, "--stale-mb="):
			v, err := strconv.ParseFloat(strings.TrimPrefix(a, "--stale-mb="), 64)
			if err != nil || v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
				fmt.Fprintf(os.Stderr, "agy-fleet parity: invalid --stale-mb %q\n", a)
				return 2
			}
			staleMB = v
		case a == "--stale-mb":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "agy-fleet parity: --stale-mb requires a value")
				return 2
			}
			v, err := strconv.ParseFloat(args[i+1], 64)
			if err != nil || v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
				fmt.Fprintf(os.Stderr, "agy-fleet parity: invalid --stale-mb %q\n", args[i+1])
				return 2
			}
			staleMB = v
			i++
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(os.Stderr, "agy-fleet parity: unknown flag %q\n", a)
			return 2
		default:
			hostArgs = append(hostArgs, a)
		}
	}

	var hs []string
	if len(hostArgs) > 0 {
		hs = dedupe(hostArgs)
	} else {
		hs, _ = hosts()
	}

	reports := make([]HostParity, len(hs))
	stepFlag := fmt.Sprintf("--stale-mb=%g", staleMB)
	var wg sync.WaitGroup
	for i, h := range hs {
		wg.Add(1)
		go func(i int, h string) {
			defer wg.Done()
			var buf bytes.Buffer
			err := on(h, &buf, "parity", stepFlag)
			raw := bytes.TrimSpace(buf.Bytes())
			var hp HostParity
			if len(raw) > 0 && json.Unmarshal(raw, &hp) == nil && (hp.Hostname != "" || hp.GOOS != "" || hp.Git.Path != "") {
				hp.Host = h
				if err != nil && hp.Error == "" {
					hp.Error = err.Error()
				}
				reports[i] = hp
				return
			}
			errMsg := strings.TrimSpace(buf.String())
			if errMsg == "" && err != nil {
				errMsg = err.Error()
			}
			if errMsg == "" {
				errMsg = "empty parity output"
			}
			reports[i] = HostParity{Host: h, Error: errMsg}
		}(i, h)
	}
	wg.Wait()

	res := evaluateParity(reports, staleMB, strictStale)
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			fmt.Fprintf(os.Stderr, "agy-fleet parity: encode json: %v\n", err)
			return 1
		}
		return res.ExitCode
	}

	renderParity(os.Stdout, res)
	return res.ExitCode
}

func evaluateParity(reports []HostParity, staleMB float64, strictStale bool) ParityResult {
	copied := make([]HostParity, len(reports))
	for i, r := range reports {
		cp := r
		if len(r.Sessions) > 0 {
			cp.Sessions = append([]SessionAudit(nil), r.Sessions...)
			cutoff := maxInt64(r.Dotfiles.AgentsMDMtimeUnix, r.Dotfiles.RolloutTsUnix)
			for j := range cp.Sessions {
				evaluateSessionStale(&cp.Sessions[j], cutoff, staleMB)
			}
		} else {
			cp.Sessions = []SessionAudit{}
		}
		copied[i] = cp
	}

	res := ParityResult{
		Hosts:       copied,
		StaleMB:     staleMB,
		StrictStale: strictStale,
		Drift:       []string{},
		Stale:       []StaleSession{},
	}

	var okHosts []HostParity
	for _, r := range copied {
		if r.Error != "" {
			res.Drift = append(res.Drift, fmt.Sprintf("%s: collection error: %s", r.Host, r.Error))
			continue
		}
		okHosts = append(okHosts, r)
		for _, s := range r.Sessions {
			if s.Stale {
				res.Stale = append(res.Stale, StaleSession{Host: r.Host, SessionAudit: s})
			}
		}
	}

	if len(okHosts) == 0 {
		if len(res.Drift) == 0 {
			res.Drift = append(res.Drift, "no hosts evaluated")
		}
		res.ParityOK = false
		res.ExitCode = 1
		return res
	}

	// 1. Per-host git, dotfiles verification, symlinks, agy version.
	gitCommits := map[string][]string{}
	manifests := map[string][]string{}
	agyVersions := map[string][]string{}

	for _, r := range okHosts {
		if !r.Git.Present {
			res.Drift = append(res.Drift, fmt.Sprintf("%s: dotfiles git repo missing (%s)", r.Host, r.Git.Path))
		} else {
			if r.Git.Branch != "main" {
				res.Drift = append(res.Drift, fmt.Sprintf("%s: git branch=%q (want \"main\")", r.Host, r.Git.Branch))
			}
			if r.Git.DirtyCount != 0 {
				res.Drift = append(res.Drift, fmt.Sprintf("%s: git dirty_count=%d (want 0)", r.Host, r.Git.DirtyCount))
			}
			if r.Git.Commit == "" {
				res.Drift = append(res.Drift, fmt.Sprintf("%s: git commit empty", r.Host))
			} else {
				gitCommits[r.Git.Commit] = append(gitCommits[r.Git.Commit], r.Host)
			}
		}

		if !r.Dotfiles.Available {
			res.Drift = append(res.Drift, fmt.Sprintf("%s: dotfiles binary unavailable", r.Host))
		}
		if !r.Dotfiles.VerifyOK {
			if len(r.Dotfiles.VerifyErrors) > 0 {
				res.Drift = append(res.Drift, fmt.Sprintf("%s: dotfiles verify failed: %s", r.Host, strings.Join(r.Dotfiles.VerifyErrors, "; ")))
			} else {
				res.Drift = append(res.Drift, fmt.Sprintf("%s: dotfiles verify_ok=false", r.Host))
			}
		}
		if !r.Dotfiles.SymlinksOK {
			res.Drift = append(res.Drift, fmt.Sprintf("%s: dotfiles symlinks_ok=false", r.Host))
		}
		manifests[r.Dotfiles.ManifestSHA256] = append(manifests[r.Dotfiles.ManifestSHA256], r.Host)

		if r.AgyVersion == "" {
			res.Drift = append(res.Drift, fmt.Sprintf("%s: agy --version unavailable", r.Host))
		} else {
			agyVersions[r.AgyVersion] = append(agyVersions[r.AgyVersion], r.Host)
		}
	}

	if len(gitCommits) > 1 {
		res.Drift = append(res.Drift, fmt.Sprintf("git commit mismatch: %s", formatCohortDiff(gitCommits, 12)))
	}
	if len(manifests) > 1 {
		res.Drift = append(res.Drift, fmt.Sprintf("manifest_sha256 mismatch: %s", formatCohortDiff(manifests, 12)))
	}
	if len(agyVersions) > 1 {
		res.Drift = append(res.Drift, fmt.Sprintf("agy --version mismatch: %s", formatCohortDiff(agyVersions, 0)))
	}

	// 2. Binary invariants: cross-arch vcs_revision + vcs_modified==false + same-arch sha256_12.
	binNames := orderedBinaryNames(okHosts)
	for _, binName := range binNames {
		required := isDefaultRequiredBinary(binName)
		var presentHosts, missingHosts []string
		revisions := map[string][]string{}
		archSHAs := map[string]map[string][]string{}

		for _, r := range okHosts {
			b, exists := r.Binaries[binName]
			if b.Required {
				required = true
			}
			if !exists || !b.Present {
				missingHosts = append(missingHosts, r.Host)
				continue
			}
			presentHosts = append(presentHosts, r.Host)

			if b.Error != "" {
				res.Drift = append(res.Drift, fmt.Sprintf("%s: binary %s error: %s", r.Host, binName, b.Error))
			}
			if b.VCSModified {
				res.Drift = append(res.Drift, fmt.Sprintf("%s: binary %s vcs_modified=true", r.Host, binName))
			}
			if b.VCSRevision == "" && b.Error == "" {
				res.Drift = append(res.Drift, fmt.Sprintf("%s: binary %s missing vcs_revision", r.Host, binName))
			} else if b.VCSRevision != "" {
				revisions[b.VCSRevision] = append(revisions[b.VCSRevision], r.Host)
			}

			cohort := binaryCohort(b, r)
			if archSHAs[cohort] == nil {
				archSHAs[cohort] = map[string][]string{}
			}
			if b.SHA256_12 != "" {
				archSHAs[cohort][b.SHA256_12] = append(archSHAs[cohort][b.SHA256_12], r.Host)
			}
		}

		if len(presentHosts) == 0 {
			if required {
				res.Drift = append(res.Drift, fmt.Sprintf("binary %s: missing on %s", binName, strings.Join(missingHosts, ", ")))
			}
			continue
		}
		if len(missingHosts) > 0 {
			res.Drift = append(res.Drift, fmt.Sprintf("binary %s: missing on %s (present on %s)",
				binName, strings.Join(missingHosts, ", "), strings.Join(presentHosts, ", ")))
		}
		if len(revisions) > 1 {
			res.Drift = append(res.Drift, fmt.Sprintf("binary %s: vcs_revision mismatch: %s",
				binName, formatCohortDiff(revisions, 12)))
		}
		var cohorts []string
		for c := range archSHAs {
			cohorts = append(cohorts, c)
		}
		sort.Strings(cohorts)
		for _, c := range cohorts {
			if len(archSHAs[c]) > 1 {
				res.Drift = append(res.Drift, fmt.Sprintf("binary %s (%s): sha256_12 mismatch: %s",
					binName, c, formatCohortDiff(archSHAs[c], 12)))
			}
		}
	}

	// 3. Non-secret harness knob parity across hosts.
	if len(okHosts) > 1 {
		checkKnob := func(label string, fn func(HostParity) string) {
			vals := map[string][]string{}
			for _, r := range okHosts {
				v := fn(r)
				vals[v] = append(vals[v], r.Host)
			}
			if len(vals) > 1 {
				res.Drift = append(res.Drift, fmt.Sprintf("harness %s mismatch: %s", label, formatCohortDiff(vals, 0)))
			}
		}

		checkKnob("claude.present", func(r HostParity) string { return strconv.FormatBool(r.Harness.Claude.Present) })
		checkKnob("claude.effort_level", func(r HostParity) string { return emptyDash(r.Harness.Claude.EffortLevel) })
		checkKnob("claude.enabled_plugins", func(r HostParity) string {
			ps := append([]string(nil), r.Harness.Claude.EnabledPlugins...)
			sort.Strings(ps)
			return emptyDash(strings.Join(ps, ","))
		})
		checkKnob("claude.has_agent_guard_hook", func(r HostParity) string { return strconv.FormatBool(r.Harness.Claude.HasAgentGuardHook) })

		checkKnob("codex.present", func(r HostParity) string { return strconv.FormatBool(r.Harness.Codex.Present) })
		checkKnob("codex.model_reasoning_effort", func(r HostParity) string { return emptyDash(r.Harness.Codex.ModelReasoningEffort) })
		checkKnob("codex.mcp_servers", func(r HostParity) string { return formatCodexMCP(r.Harness.Codex.MCPServers) })
		checkKnob("codex.has_hooks_json", func(r HostParity) string { return strconv.FormatBool(r.Harness.Codex.HasHooksJSON) })

		checkKnob("gemini.present", func(r HostParity) string { return strconv.FormatBool(r.Harness.Gemini.Present) })
		checkKnob("gemini.permissions_allow_count", func(r HostParity) string { return strconv.Itoa(r.Harness.Gemini.PermissionsAllowCount) })
		checkKnob("gemini.has_hooks_json", func(r HostParity) string { return strconv.FormatBool(r.Harness.Gemini.HasHooksJSON) })
	}

	res.ParityOK = len(res.Drift) == 0 && (!strictStale || len(res.Stale) == 0)
	if res.ParityOK {
		res.ExitCode = 0
	} else {
		res.ExitCode = 1
	}
	return res
}

func orderedBinaryNames(hosts []HostParity) []string {
	seen := map[string]bool{}
	var names []string
	for _, sp := range defaultBinarySpecs {
		seen[sp.name] = true
		names = append(names, sp.name)
	}
	var extras []string
	for _, h := range hosts {
		for name := range h.Binaries {
			if !seen[name] {
				seen[name] = true
				extras = append(extras, name)
			}
		}
	}
	sort.Strings(extras)
	return append(names, extras...)
}

func isDefaultRequiredBinary(name string) bool {
	for _, sp := range defaultBinarySpecs {
		if sp.name == name {
			return sp.required
		}
	}
	return false
}

func binaryCohort(b BinaryInfo, r HostParity) string {
	goos, goarch := b.GOOS, b.GOARCH
	if goos == "" {
		goos = r.GOOS
	}
	if goarch == "" {
		goarch = r.GOARCH
	}
	if goos == "" && goarch == "" {
		return "unknown"
	}
	return goos + "/" + goarch
}

func formatCodexMCP(srvs []CodexMCPInfo) string {
	if len(srvs) == 0 {
		return "-"
	}
	cp := append([]CodexMCPInfo(nil), srvs...)
	sort.Slice(cp, func(i, j int) bool { return cp[i].Name < cp[j].Name })
	parts := make([]string, 0, len(cp))
	for _, s := range cp {
		parts = append(parts, fmt.Sprintf("%s(tool=%d,start=%d)", s.Name, s.ToolTimeoutSec, s.StartupTimeoutSec))
	}
	return strings.Join(parts, ",")
}

func formatCohortDiff(m map[string][]string, maxValLen int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		label := k
		if label == "" {
			label = "<empty>"
		} else if maxValLen > 0 && len(label) > maxValLen {
			label = label[:maxValLen]
		}
		hs := append([]string(nil), m[k]...)
		sort.Strings(hs)
		parts = append(parts, fmt.Sprintf("%s [%s]", label, strings.Join(hs, ",")))
	}
	return strings.Join(parts, "; ")
}

func renderParity(w io.Writer, res ParityResult) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "HOST\tARCH\tBRANCH\tCOMMIT\tDIRTY\tVERIFY\tMANIFEST\tAGY\tBINS\tSTALE")
	for _, h := range res.Hosts {
		if h.Error != "" {
			fmt.Fprintf(tw, "%s\t-\t-\t-\t-\tERROR\t-\t-\t-\t-\n", h.Host)
			continue
		}
		arch := emptyDash(strings.Trim(h.GOOS+"/"+h.GOARCH, "/"))
		branch := emptyDash(h.Git.Branch)
		commit := shortHex(h.Git.Commit, 12)
		verify := "fail"
		if h.Dotfiles.VerifyOK && h.Dotfiles.SymlinksOK {
			verify = "ok"
		} else if h.Dotfiles.VerifyOK {
			verify = "links!"
		}
		manifest := shortHex(h.Dotfiles.ManifestSHA256, 10)
		agyVer := emptyDash(h.AgyVersion)
		bins := summarizeHostBins(h)
		staleCount := 0
		for _, s := range h.Sessions {
			if s.Stale {
				staleCount++
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\t%s\t%d\n",
			h.Host, arch, branch, commit, h.Git.DirtyCount, verify, manifest, agyVer, bins, staleCount)
	}
	tw.Flush()

	fmt.Fprintln(w)
	if len(res.Drift) == 0 {
		fmt.Fprintln(w, "DRIFT: none")
	} else {
		fmt.Fprintf(w, "DRIFT (%d):\n", len(res.Drift))
		for _, d := range res.Drift {
			fmt.Fprintf(w, "  - %s\n", d)
		}
	}

	fmt.Fprintln(w)
	if len(res.Stale) == 0 {
		fmt.Fprintln(w, "STALE SESSIONS (read-only): none")
	} else {
		mode := "warn"
		if res.StrictStale {
			mode = "strict-fail"
		}
		fmt.Fprintf(w, "STALE SESSIONS (read-only, %d, threshold=%.2fMB, mode=%s):\n", len(res.Stale), res.StaleMB, mode)
		stw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(stw, "  HOST\tSOURCE\tPANE\tPID\tCONV\tSIZE_MB\tDAEMON_CRON\tSTARTED_UTC")
		for _, s := range res.Stale {
			pane := emptyDash(s.Pane)
			started := "-"
			if s.FirstTsUnix > 0 {
				started = time.Unix(s.FirstTsUnix, 0).UTC().Format(time.RFC3339)
			}
			daemon := "no"
			if s.HasDaemonCron {
				daemon = "yes"
			}
			fmt.Fprintf(stw, "  %s\t%s\t%s\t%d\t%s\t%.2f\t%s\t%s\n",
				s.Host, s.Source, pane, s.PID, shortHex(s.ConvID, 12), s.SizeMB, daemon, started)
		}
		stw.Flush()
	}
}

func summarizeHostBins(h HostParity) string {
	present := 0
	totalTracked := 0
	missingReq := 0
	dirty := 0
	for _, sp := range defaultBinarySpecs {
		b, ok := h.Binaries[sp.name]
		if !ok || !b.Present {
			if sp.required {
				totalTracked++
				missingReq++
			}
			continue
		}
		totalTracked++
		present++
		if b.VCSModified {
			dirty++
		}
	}
	if missingReq > 0 {
		return fmt.Sprintf("%d/%d missing", present, totalTracked)
	}
	if dirty > 0 {
		return fmt.Sprintf("%d/%d dirty", present, totalTracked)
	}
	return fmt.Sprintf("%d/%d clean", present, totalTracked)
}

func emptyDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func shortHex(s string, n int) string {
	if s == "" {
		return "-"
	}
	if len(s) > n {
		return s[:n]
	}
	return s
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
