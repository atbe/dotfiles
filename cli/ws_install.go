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
		if strings.HasPrefix(kv, "HOME=") || strings.HasPrefix(kv, "PATH=") {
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

func isWorktrunkPluginInstalled(home, plugin string) bool {
	switch plugin {
	case "antigravity":
		return dirExists(filepath.Join(home, ".gemini", "config", "plugins", "worktrunk"))
	case "claude":
		data, err := os.ReadFile(filepath.Join(home, ".claude", "plugins", "installed_plugins.json"))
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
		if findExecutableInPath(t.cli, toolPath) == "" {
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
			warnings = append(warnings, fmt.Sprintf("wt plugin %s: %v (%s)", t.plugin, err, strings.TrimSpace(string(out))))
			continue
		}
		installed++
	}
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
