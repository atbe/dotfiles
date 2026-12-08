package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
	}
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

// ensureWorkspaceLinksQuiet idempotently creates/heals Worktrunk config and ws
// symlinks under home, backing up any conflicting non-matching file.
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

// ensureWorktrunkInstalled ensures ~/.local/bin/wt is installed at the pinned
// version (delegating SHA-256 verification to scripts/install-worktrunk.sh) and
// installs wt agent plugins when a fresh install occurs. Fast no-op when already
// at pinnedWorktrunkVersion.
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
	cmd.Env = append(os.Environ(), "HOME="+home)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return false, "", fmt.Errorf("install-worktrunk.sh failed: %v: %s", err, strings.TrimSpace(string(out)))
	}

	// Best-effort install of wt plugins for any coding agent CLIs present on PATH.
	installWorktrunkPlugins(wtPath, home)
	return true, fmt.Sprintf("installed wt %s -> %s", pinnedWorktrunkVersion, wtPath), nil
}

func installWorktrunkPlugins(wtPath, home string) {
	if !fileExists(wtPath) {
		return
	}
	plugins := []struct {
		cli    string
		plugin string
	}{
		{"agy", "antigravity"},
		{"claude", "claude"},
		{"codex", "codex"},
	}
	for _, p := range plugins {
		if _, err := exec.LookPath(p.cli); err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		cmd := exec.CommandContext(ctx, wtPath, "config", "plugins", p.plugin, "install", "-y")
		cmd.Env = append(os.Environ(), "HOME="+home)
		_ = cmd.Run()
		cancel()
	}
}

func installWorkspaces(repo, home string, dryRun bool, col colors) {
	_, status, err := ensureWorktrunkInstalled(repo, home, dryRun)
	if err != nil {
		fmt.Printf("%s(wt %s install failed: %v)%s\n", col.warn, pinnedWorktrunkVersion, err, col.reset)
		return
	}
	fmt.Printf("%s  %s%s\n", col.ok, status, col.reset)
}

func runWorktrunkSelfHeal(repo, home string) bool {
	installed, _, err := ensureWorktrunkInstalled(repo, home, false)
	return err == nil && installed
}
