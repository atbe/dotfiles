package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const pinnedWorktrunkVersion = "v0.84.0"

func workspaceLinkMappings() []linkMapping {
	return []linkMapping{
		{"global/worktrunk/config.toml", ".config/worktrunk/config.toml"},
		{"global/ws/ws.sh", ".config/ws/ws.sh"},
		{"global/ws/ws.fish", ".config/ws/ws.fish"},
		{"scripts/ws-core", ".local/bin/ws-core"},
		{"scripts/ws-core", ".local/bin/ws"},
		{"scripts/ws-bootstrap", ".local/bin/ws-bootstrap"},
		{"scripts/wt-spawn", ".local/bin/wt-spawn"},
		{"global/skills/ws", ".agents/skills/ws"},
		{"global/skills/ws", ".claude/skills/ws"},
		{"global/skills/ws", ".codex/skills/ws"},
	}
}

// augmentedToolPath prepends common user tool directories (including NVM Node
// versions, Bun, Homebrew, and ~/.local/bin) so headless daemons (systemd/launchd)
// and non-login SSH shells can find agy, claude, codex, and wt reliably.
func augmentedToolPath(home string) string {
	var dirs []string
	seen := map[string]bool{}
	add := func(d string) {
		if d == "" || seen[d] {
			return
		}
		if dirExists(d) {
			seen[d] = true
			dirs = append(dirs, d)
		}
	}

	add(filepath.Join(home, ".local", "bin"))
	add(filepath.Join(home, ".bun", "bin"))

	// Prefer the newest NVM Node bin dir when multiple versions exist.
	if nvmMatches, err := filepath.Glob(filepath.Join(home, ".nvm", "versions", "node", "*", "bin")); err == nil && len(nvmMatches) > 0 {
		sort.Sort(sort.Reverse(sort.StringSlice(nvmMatches)))
		for _, d := range nvmMatches {
			add(d)
		}
	}

	add("/opt/homebrew/bin")
	add("/home/linuxbrew/.linuxbrew/bin")
	add("/usr/local/go/bin")
	add("/usr/local/bin")

	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		dirs = append(dirs, d)
	}
	return strings.Join(dirs, string(os.PathListSeparator))
}

func findExecutableInPath(name, pathList string) string {
	for _, dir := range filepath.SplitList(pathList) {
		if dir == "" {
			continue
		}
		cand := filepath.Join(dir, name)
		info, err := os.Stat(cand)
		if err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return cand
		}
	}
	return ""
}

func envWithHomeAndPath(home, toolPath string) []string {
	var out []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "HOME=") || strings.HasPrefix(kv, "PATH=") || strings.HasPrefix(kv, "GOROOT=") {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, "HOME="+home, "PATH="+toolPath)
	return out
}

func installedWorktrunkVersion(binPath string) string {
	if !fileExists(binPath) {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binPath, "--version").CombinedOutput()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// ensureWorkspaceLinksQuiet idempotently creates/heals Worktrunk config, ws
// wrappers/binaries, and canonical ws skills across agy, claude, and codex.
func ensureWorkspaceLinksQuiet(repo, home string) int {
	changed := 0
	for _, m := range workspaceLinkMappings() {
		srcAbs := filepath.Join(repo, m.Src)
		if !fileExists(srcAbs) {
			continue
		}
		dstAbs := filepath.Join(home, m.Dst)
		if isSameLink(srcAbs, dstAbs) {
			continue
		}
		if _, err := os.Lstat(dstAbs); err == nil {
			backupPath := filepath.Join(defaultBackupDir(home), m.Dst)
			if err := os.MkdirAll(filepath.Dir(backupPath), 0o755); err != nil {
				continue
			}
			if err := os.Rename(dstAbs, backupPath); err != nil {
				continue
			}
		}
		if err := os.MkdirAll(filepath.Dir(dstAbs), 0o755); err != nil {
			continue
		}
		if err := os.Symlink(srcAbs, dstAbs); err == nil {
			changed++
		}
	}
	return changed
}

func claudeConfigDir(home string) string {
	if custom := strings.TrimSpace(os.Getenv("CLAUDE_CONFIG_DIR")); custom != "" {
		return custom
	}
	return filepath.Join(home, ".claude")
}

func isWorktrunkPluginInstalled(home, plugin string) bool {
	switch plugin {
	case "antigravity":
		return dirExists(filepath.Join(home, ".gemini", "config", "plugins", "worktrunk"))
	case "claude":
		data, err := os.ReadFile(filepath.Join(claudeConfigDir(home), "plugins", "installed_plugins.json"))
		return err == nil && strings.Contains(string(data), "worktrunk@worktrunk")
	case "codex":
		data, err := os.ReadFile(filepath.Join(home, ".codex", "config.toml"))
		if err != nil {
			return false
		}
		s := string(data)
		return strings.Contains(s, "worktrunk@worktrunk") && strings.Contains(s, "worktrunk-markers@worktrunk")
	default:
		return false
	}
}

func shouldTryLegacyClaudePluginInstall(wtOut string) bool {
	lower := strings.ToLower(wtOut)
	for _, pat := range []string{
		"unknown option '--marketplace'",
		"unknown option: '--marketplace'",
		"unknown option: --marketplace",
		"unknown option --marketplace",
		"unknown flag: --marketplace",
		"unknown flag '--marketplace'",
		"unrecognized option '--marketplace'",
		"unrecognized option: --marketplace",
	} {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

// installClaudePluginLegacy handles Claude CLI versions (< 2.1.292) that do not
// support `claude plugin install --marketplace`, using the 2-step flow:
// `claude plugin marketplace add` followed by `claude plugin install`.
func installClaudePluginLegacy(claudePath string, env []string) (string, error) {
	ctx1, cancel1 := context.WithTimeout(context.Background(), 30*time.Second)
	cmd1 := exec.CommandContext(ctx1, claudePath, "plugin", "marketplace", "add", "max-sixty/worktrunk")
	cmd1.Env = env
	out1, err1 := cmd1.CombinedOutput()
	cancel1()

	ctx2, cancel2 := context.WithTimeout(context.Background(), 45*time.Second)
	cmd2 := exec.CommandContext(ctx2, claudePath, "plugin", "install", "worktrunk@worktrunk")
	cmd2.Env = env
	out2, err2 := cmd2.CombinedOutput()
	cancel2()

	if err2 == nil {
		return strings.TrimSpace(string(out2)), nil
	}
	parts := []string{}
	if err1 != nil {
		parts = append(parts, fmt.Sprintf("marketplace add: %v (%s)", err1, strings.TrimSpace(string(out1))))
	}
	parts = append(parts, fmt.Sprintf("install: %v (%s)", err2, strings.TrimSpace(string(out2))))
	return strings.Join(parts, "; "), err2
}

// pruneIncompatibleWorktrunkSkills removes the Claude-Code-only `wt-switch-create`
// skill bundled inside the upstream Worktrunk plugin for harnesses (agy, codex)
// that do not implement Claude's EnterWorktree/ExitWorktree tools. Leaving it
// installed causes agy/codex to hijack `wt` worktree prompts into raw
// `wt switch --create --no-cd` in the wrong cwd instead of `wt spawn`, skipping
// target-repo skills, hooks, and MCPs. Keeps `skills/worktrunk` and activity hooks.
func pruneIncompatibleWorktrunkSkills(home string, dryRun bool) int {
	candidates := []string{
		filepath.Join(home, ".gemini", "config", "plugins", "worktrunk", "skills", "wt-switch-create"),
	}
	if matches, err := filepath.Glob(filepath.Join(home, ".codex", "plugins", "cache", "worktrunk", "*", "*", "skills", "wt-switch-create")); err == nil {
		candidates = append(candidates, matches...)
	}

	removed := 0
	for _, path := range candidates {
		if _, err := os.Lstat(path); err != nil {
			continue
		}
		if dryRun {
			removed++
			continue
		}
		if err := os.RemoveAll(path); err == nil {
			removed++
		}
	}
	return removed
}

// ensureWorktrunkPlugins checks agy, claude, and codex (using an augmented PATH
// that includes NVM/Bun/Homebrew) and installs any missing Worktrunk plugin.
// Pure local stat/read no-op (~1ms) when all present CLIs already have plugins.
func ensureWorktrunkPlugins(wtPath, home string, dryRun bool) (int, []string) {
	if !fileExists(wtPath) {
		return 0, nil
	}
	toolPath := augmentedToolPath(home)
	env := envWithHomeAndPath(home, toolPath)
	targets := []struct {
		cli    string
		plugin string
	}{
		{"agy", "antigravity"},
		{"claude", "claude"},
		{"codex", "codex"},
	}

	installed := 0
	var warnings []string
	for _, t := range targets {
		cliPath := findExecutableInPath(t.cli, toolPath)
		if cliPath == "" {
			continue
		}
		if isWorktrunkPluginInstalled(home, t.plugin) {
			continue
		}
		if dryRun {
			installed++
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		cmd := exec.CommandContext(ctx, wtPath, "config", "plugins", t.plugin, "install", "-y")
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			outStr := strings.TrimSpace(string(out))
			if t.plugin == "claude" && shouldTryLegacyClaudePluginInstall(outStr) {
				legOut, legErr := installClaudePluginLegacy(cliPath, env)
				if legErr == nil && isWorktrunkPluginInstalled(home, t.plugin) {
					installed++
					continue
				}
				warnings = append(warnings, fmt.Sprintf("wt plugin %s: %v (%s); legacy fallback failed: %s", t.plugin, err, outStr, legOut))
				continue
			}
			warnings = append(warnings, fmt.Sprintf("wt plugin %s: %v (%s)", t.plugin, err, outStr))
			continue
		}
		installed++
	}
	pruneIncompatibleWorktrunkSkills(home, dryRun)
	return installed, warnings
}

// ensureWorktrunkInstalled ensures ~/.local/bin/wt is installed at the pinned
// version (delegating SHA-256 verification to scripts/install-worktrunk.sh).
// Fast no-op when already at pinnedWorktrunkVersion.
func ensureWorktrunkInstalled(repo, home string, dryRun bool) (bool, string, error) {
	wtPath := filepath.Join(home, ".local", "bin", "wt")
	if ver := installedWorktrunkVersion(wtPath); strings.Contains(ver, pinnedWorktrunkVersion) {
		return false, fmt.Sprintf("wt %s already installed -> %s", pinnedWorktrunkVersion, wtPath), nil
	}

	script := filepath.Join(repo, "scripts", "install-worktrunk.sh")
	if !fileExists(script) {
		return false, "", fmt.Errorf("missing %s", script)
	}
	if dryRun {
		return true, fmt.Sprintf("plan install wt %s -> %s", pinnedWorktrunkVersion, wtPath), nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", script)
	cmd.Env = envWithHomeAndPath(home, augmentedToolPath(home))
	out, err := cmd.CombinedOutput()
	if err != nil {
		return false, "", fmt.Errorf("install-worktrunk.sh failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return true, fmt.Sprintf("installed wt %s -> %s", pinnedWorktrunkVersion, wtPath), nil
}

func installWorkspaces(repo, home string, dryRun bool, col colors) {
	_, status, err := ensureWorktrunkInstalled(repo, home, dryRun)
	if err != nil {
		fmt.Printf("%s(wt %s install failed: %v)%s\n", col.warn, pinnedWorktrunkVersion, err, col.reset)
		return
	}
	fmt.Printf("%s  %s%s\n", col.ok, status, col.reset)

	wtPath := filepath.Join(home, ".local", "bin", "wt")
	n, warns := ensureWorktrunkPlugins(wtPath, home, dryRun)
	for _, w := range warns {
		fmt.Printf("%s(%s)%s\n", col.warn, w, col.reset)
	}
	if n > 0 {
		if dryRun {
			fmt.Printf("%s plan install %d Worktrunk agent plugin(s)%s\n", col.ok, n, col.reset)
		} else {
			fmt.Printf("%s  installed %d Worktrunk agent plugin(s)%s\n", col.ok, n, col.reset)
		}
	}
}

func runWorktrunkSelfHeal(repo, home string) (wtInstalled bool, pluginsInstalled int) {
	installed, _, err := ensureWorktrunkInstalled(repo, home, false)
	if err == nil && installed {
		wtInstalled = true
	}
	wtPath := filepath.Join(home, ".local", "bin", "wt")
	pluginsInstalled, _ = ensureWorktrunkPlugins(wtPath, home, false)
	return wtInstalled, pluginsInstalled
}
