package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

type linkMapping struct {
	Src string // repo-relative
	Dst string // $HOME-relative
}

type linkStats struct {
	Linked   int
	Skipped  int
	BackedUp int
}

func baseMappings(repo, platform string) []linkMapping {
	mappings := []linkMapping{
		{platform + "/tmux.conf", ".tmux.conf"},
		{platform + "/bashrc", ".bashrc"},
		{platform + "/zshrc", ".zshrc"},
		{platform + "/config.fish", ".config/fish/config.fish"},
		{"global/vimrc", ".vimrc"},
		{"global/vimrc", ".config/nvim/init.vim"},
		{"global/gitconfig", ".gitconfig"},
		{"global/gh/config.yml", ".config/gh/config.yml"},
		{"global/zsh_plugins", ".zsh_plugins"},
		{"global/zshenv", ".zshenv"},
		{"global/llm.sh", ".llm.sh"},
		{"global/k9s/config.yaml", ".config/k9s/config.yaml"},
		{"global/k9s/views.yaml", ".config/k9s/views.yaml"},
		{"global/rex/init.lua", ".config/rex/init.lua"},
	}
	mappings = append(mappings, workspaceLinkMappings()...)

	if platform == "mac" {
		pattern := filepath.Join(repo, "mac", "LaunchAgents", "*.plist")
		matches, _ := filepath.Glob(pattern)
		sort.Strings(matches)
		for _, plist := range matches {
			name := filepath.Base(plist)
			mappings = append(mappings, linkMapping{
				Src: filepath.Join("mac", "LaunchAgents", name),
				Dst: filepath.Join("Library", "LaunchAgents", name),
			})
		}
	}

	return mappings
}

func defaultBackupDir(home string) string {
	if env := os.Getenv("DOTFILES_BACKUP_DIR"); env != "" {
		return env
	}
	return filepath.Join(home, "dotfiles_old", time.Now().Format("20060102-150405"))
}

// isSameLink checks whether dst already points to src (resolving symlinks if possible,
// or comparing symlink target directly when src doesn't exist yet during dry-run).
func isSameLink(src, dst string) bool {
	if target, err := os.Readlink(dst); err == nil {
		if target == src {
			return true
		}
	}
	srcInfo, err1 := os.Stat(src)
	dstInfo, err2 := os.Stat(dst)
	if err1 == nil && err2 == nil && os.SameFile(srcInfo, dstInfo) {
		return true
	}
	return false
}

func linkOne(srcAbs, srcLabel, dstAbs, dstLabel, backupDir string, dryRun, allowMissingDryRun bool, stats *linkStats, col colors) error {
	if _, err := os.Stat(srcAbs); err != nil {
		if !(dryRun && allowMissingDryRun) {
			fmt.Fprintf(os.Stderr, "%smissing source, skipping: %s%s\n", col.warn, srcLabel, col.reset)
			return nil
		}
	}

	if isSameLink(srcAbs, dstAbs) {
		fmt.Printf("%s  ok  %s%s\n", col.skip, dstLabel, col.reset)
		stats.Skipped++
		return nil
	}

	if _, err := os.Lstat(dstAbs); err == nil {
		if dryRun {
			fmt.Printf("%s back %s (would move to %s)%s\n", col.warn, dstLabel, backupDir, col.reset)
		} else {
			backupPath := filepath.Join(backupDir, dstLabel)
			if err := os.MkdirAll(filepath.Dir(backupPath), 0o755); err != nil {
				return fmt.Errorf("mkdir backup dir: %w", err)
			}
			if err := os.Rename(dstAbs, backupPath); err != nil {
				return fmt.Errorf("backup %s -> %s: %w", dstAbs, backupPath, err)
			}
			fmt.Printf("%s back %s -> %s%s\n", col.warn, dstLabel, backupPath, col.reset)
		}
		stats.BackedUp++
	}

	if dryRun {
		fmt.Printf("%s plan %s -> %s%s\n", col.ok, dstLabel, srcLabel, col.reset)
		stats.Linked++
		return nil
	}

	if err := os.MkdirAll(filepath.Dir(dstAbs), 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", filepath.Dir(dstAbs), err)
	}
	if err := os.Symlink(srcAbs, dstAbs); err != nil {
		return fmt.Errorf("symlink %s -> %s: %w", dstAbs, srcAbs, err)
	}
	fmt.Printf("%s link %s -> %s%s\n", col.ok, dstLabel, srcLabel, col.reset)
	stats.Linked++
	return nil
}

func linkDotfiles(repo, home, platform, backupDir string, dryRun bool, col colors) (linkStats, error) {
	var stats linkStats
	for _, m := range baseMappings(repo, platform) {
		srcAbs := filepath.Join(repo, m.Src)
		dstAbs := filepath.Join(home, m.Dst)
		if err := linkOne(srcAbs, m.Src, dstAbs, m.Dst, backupDir, dryRun, false, &stats, col); err != nil {
			return stats, err
		}
	}
	return stats, nil
}

func linkAgentRules(repo, home, profile, backupDir string, dryRun bool, col colors) (linkStats, error) {
	var stats linkStats
	for _, t := range AgentTargets {
		var srcAbs, srcLabel string
		if t.IsDir {
			srcAbs = ProfileAiDocsDir(repo, profile)
			srcLabel = filepath.Join("agents", profile, "ai-docs")
		} else {
			srcAbs = ProfileAgentsFile(repo, profile)
			srcLabel = filepath.Join("agents", profile, "AGENTS.md")
		}
		dstAbs := filepath.Join(home, t.RelHome)
		if err := linkOne(srcAbs, srcLabel, dstAbs, t.RelHome, backupDir, dryRun, true, &stats, col); err != nil {
			return stats, err
		}
	}
	guardSrc := ProfileGuardrailsFile(repo, profile)
	if fileExists(guardSrc) {
		guardLabel := filepath.Join("agents", profile, "guardrails.json")
		guardDstRel := filepath.Join(".config", "agent-guardrails", "policy.json")
		guardDstAbs := filepath.Join(home, guardDstRel)
		if err := linkOne(guardSrc, guardLabel, guardDstAbs, guardDstRel, backupDir, dryRun, false, &stats, col); err != nil {
			return stats, err
		}
	}
	return stats, nil
}

func lockK9s(repo string, dryRun bool, col colors) {
	script := filepath.Join(repo, "global", "k9s", "lock-all-ns.sh")
	info, err := os.Stat(script)
	if err != nil || info.Mode()&0o111 == 0 {
		return
	}
	if _, err := exec.LookPath("kubectl"); err != nil {
		return
	}
	if dryRun {
		fmt.Printf("\n%s plan k9s: pin current context to all namespaces%s\n", col.ok, col.reset)
		return
	}
	fmt.Println()
	cmd := exec.Command(script)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Printf("%s(k9s all-namespace pin skipped - run global/k9s/lock-all-ns.sh after k9s has used the context)%s\n", col.skip, col.reset)
	}
}

// cleanupLegacyAgyFleetWithRunner disables and removes the retired
// agy-auto-resume daemon unit files and legacy agy-fleet binaries idempotently.
// Spawns zero subprocesses once cleaned.
func cleanupLegacyAgyFleetWithRunner(home string, runCmd func(name string, args ...string) error) bool {
	cleaned := false
	if runCmd == nil {
		runCmd = func(name string, args ...string) error {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return exec.CommandContext(ctx, name, args...).Run()
		}
	}

	switch runtime.GOOS {
	case "linux":
		unitDir := filepath.Join(home, ".config", "systemd", "user")
		timerPath := filepath.Join(unitDir, "agy-auto-resume.timer")
		svcPath := filepath.Join(unitDir, "agy-auto-resume.service")
		hasTimer := fileExists(timerPath)
		hasSvc := fileExists(svcPath)
		if hasTimer || hasSvc {
			_ = runCmd("systemctl", "--user", "disable", "--now", "agy-auto-resume.timer", "agy-auto-resume.service")
			if hasTimer && os.Remove(timerPath) == nil {
				cleaned = true
			}
			if hasSvc && os.Remove(svcPath) == nil {
				cleaned = true
			}
			_ = runCmd("systemctl", "--user", "daemon-reload")
		}
	case "darwin":
		plistPath := filepath.Join(home, "Library", "LaunchAgents", "dev.atbe.agy-auto-resume.plist")
		if fileExists(plistPath) {
			domain := fmt.Sprintf("gui/%d/dev.atbe.agy-auto-resume", os.Getuid())
			_ = runCmd("launchctl", "bootout", domain)
			if os.Remove(plistPath) == nil {
				cleaned = true
			}
		}
	}

	binDir := filepath.Join(home, ".local", "bin")
	for _, name := range []string{"agy-fleet", "agy-fleet-linux-amd64", "agy-fleet-linux-arm64"} {
		p := filepath.Join(binDir, name)
		if _, err := os.Lstat(p); err == nil {
			if os.Remove(p) == nil {
				cleaned = true
			}
		}
	}
	return cleaned
}

func cleanupLegacyAgyFleet(home string, dryRun bool, col colors) {
	if !hasLegacyAgyFleetArtifacts(home) {
		return
	}
	if dryRun {
		fmt.Printf("%s plan cleanup legacy agy-fleet binaries and agy-auto-resume timer%s\n", col.ok, col.reset)
		return
	}
	if cleanupLegacyAgyFleetWithRunner(home, nil) {
		fmt.Printf("%s cleaned legacy agy-fleet binaries and agy-auto-resume timer%s\n", col.ok, col.reset)
	}
}

func loadLaunchAgents(repo, home string, dryRun bool, col colors) {
	if runtime.GOOS != "darwin" {
		return
	}
	matches, _ := filepath.Glob(filepath.Join(repo, "mac", "LaunchAgents", "*.plist"))
	sort.Strings(matches)
	if len(matches) == 0 {
		return
	}
	domain := fmt.Sprintf("gui/%d", os.Getuid())
	for _, plist := range matches {
		name := filepath.Base(plist)
		label := strings.TrimSuffix(name, ".plist")
		if dryRun {
			fmt.Printf("%s plan launchctl: reload %s%s\n", col.ok, label, col.reset)
			continue
		}
		_ = exec.Command("launchctl", "bootout", domain+"/"+label).Run()
		dst := filepath.Join(home, "Library", "LaunchAgents", name)
		if err := exec.Command("launchctl", "bootstrap", domain, dst).Run(); err == nil {
			fmt.Printf("%s load %s%s\n", col.ok, label, col.reset)
		} else {
			fmt.Printf("%s(failed to load %s: launchctl bootstrap %s ~/Library/LaunchAgents/%s)%s\n", col.warn, label, domain, name, col.reset)
		}
	}
}

func buildAgentGuardBinaries(repo, home string) error {
	guardDir := filepath.Join(repo, "guardrails")
	if !fileExists(filepath.Join(guardDir, "go.mod")) {
		return nil
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		return err
	}
	binDir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return err
	}

	buildAtomic := func(goos, goarch, outPath string) error {
		tmpFile, err := os.CreateTemp(binDir, ".tmp-agent-guard-*")
		if err != nil {
			return err
		}
		tmpPath := tmpFile.Name()
		_ = tmpFile.Close()
		defer os.Remove(tmpPath)

		cmd := exec.Command(goBin, "build", "-ldflags=-s -w", "-o", tmpPath, ".")
		cmd.Dir = guardDir
		env := append(os.Environ(), "CGO_ENABLED=0")
		if goos != "" {
			env = append(env, "GOOS="+goos)
		}
		if goarch != "" {
			env = append(env, "GOARCH="+goarch)
		}
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
		}
		if err := os.Chmod(tmpPath, 0o755); err != nil {
			return err
		}
		return os.Rename(tmpPath, outPath)
	}

	if err := buildAtomic("", "", filepath.Join(binDir, "agent-guard")); err != nil {
		return err
	}
	for _, arch := range []string{"amd64", "arm64"} {
		outPath := filepath.Join(binDir, "agent-guard-linux-"+arch)
		if err := buildAtomic("linux", arch, outPath); err != nil {
			return fmt.Errorf("linux/%s: %w", arch, err)
		}
	}
	return nil
}

func buildAgentGuard(repo, home string, dryRun bool, col colors) {
	guardDir := filepath.Join(repo, "guardrails")
	if !fileExists(filepath.Join(guardDir, "go.mod")) {
		return
	}
	if _, err := exec.LookPath("go"); err != nil {
		fmt.Printf("%s(agent-guard not built: no go)%s\n", col.skip, col.reset)
		return
	}
	binDir := filepath.Join(home, ".local", "bin")
	if dryRun {
		fmt.Printf("%s plan build agent-guard -> %s%s\n", col.ok, binDir, col.reset)
		return
	}
	if err := buildAgentGuardBinaries(repo, home); err != nil {
		fmt.Printf("%s(agent-guard build failed: %v)%s\n", col.warn, err, col.reset)
		return
	}
	fmt.Printf("%s  built agent-guard (+ linux amd64/arm64)%s\n", col.ok, col.reset)
}

func installAgentGuardHooks(home string, dryRun bool, col colors) {
	bin := filepath.Join(home, ".local", "bin", "agent-guard")
	if dryRun {
		fmt.Printf("%s plan agent-guard: install hooks (agy, codex, claude)%s\n", col.ok, col.reset)
		return
	}
	if !fileExists(bin) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "install-hooks", "--home", home, "--bin", bin)
	if out, err := cmd.CombinedOutput(); err == nil {
		fmt.Printf("%s install agent-guard hooks%s\n", col.ok, col.reset)
	} else {
		fmt.Printf("%s(agent-guard install-hooks skipped: %v: %s)%s\n", col.warn, err, strings.TrimSpace(string(out)), col.reset)
	}
}

func buildRexResumeBinaries(repo, home string) error {
	resumeDir := filepath.Join(repo, "rex-resume")
	if !fileExists(filepath.Join(resumeDir, "go.mod")) {
		return fmt.Errorf("rex-resume/go.mod not found")
	}
	toolPath := augmentedToolPath(home)
	goBin := findExecutableInPath("go", toolPath)
	if goBin == "" {
		return fmt.Errorf("no go binary in PATH")
	}
	binDir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return err
	}

	buildAtomic := func(goos, goarch, outPath string) error {
		tmpFile, err := os.CreateTemp(binDir, ".tmp-rex-resume-*")
		if err != nil {
			return err
		}
		tmpPath := tmpFile.Name()
		_ = tmpFile.Close()
		defer os.Remove(tmpPath)

		cmd := exec.Command(goBin, "build", "-ldflags=-s -w", "-o", tmpPath, ".")
		cmd.Dir = resumeDir
		env := append(envWithHomeAndPath(home, toolPath), "CGO_ENABLED=0")
		if goos != "" {
			env = append(env, "GOOS="+goos)
		}
		if goarch != "" {
			env = append(env, "GOARCH="+goarch)
		}
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
		}
		if err := os.Chmod(tmpPath, 0o755); err != nil {
			return err
		}
		return os.Rename(tmpPath, outPath)
	}

	if err := buildAtomic("", "", filepath.Join(binDir, "rex-resume")); err != nil {
		return err
	}
	for _, arch := range []string{"amd64", "arm64"} {
		outPath := filepath.Join(binDir, "rex-resume-linux-"+arch)
		if err := buildAtomic("linux", arch, outPath); err != nil {
			return fmt.Errorf("linux/%s: %w", arch, err)
		}
	}
	return nil
}

func buildRexResume(repo, home string, dryRun bool, col colors) {
	resumeDir := filepath.Join(repo, "rex-resume")
	if !fileExists(filepath.Join(resumeDir, "go.mod")) {
		return
	}
	if findExecutableInPath("go", augmentedToolPath(home)) == "" {
		fmt.Printf("%s(rex-resume not built: no go)%s\n", col.skip, col.reset)
		return
	}
	binDir := filepath.Join(home, ".local", "bin")
	if dryRun {
		fmt.Printf("%s plan build rex-resume -> %s%s\n", col.ok, binDir, col.reset)
		return
	}
	if err := buildRexResumeBinaries(repo, home); err != nil {
		fmt.Printf("%s(rex-resume build failed: %v)%s\n", col.warn, err, col.reset)
		return
	}
	fmt.Printf("%s  built rex-resume (+ linux amd64/arm64)%s\n", col.ok, col.reset)
}

func findRexCLI(home string) string {
	if p, err := exec.LookPath("rex"); err == nil {
		return p
	}
	// On macOS, /Applications/Rex.app/Contents/MacOS/Rex is the GUI app (case-insensitive APFS
	// would match "rex" to it and launch duplicate GUI windows). Use the CLI binary inside
	// Rex Server.app / Rex Server.rex instead.
	for _, cand := range []string{
		filepath.Join(home, "Library", "Application Support", "com.superlogical.rex", "RexServer", "Versions", "Current", "Rex Server.app", "Contents", "MacOS", "rex"),
		"/Applications/Rex.app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex",
	} {
		if fileExists(cand) {
			return cand
		}
	}
	versionsDir := filepath.Join(home, "Library", "Application Support", "com.superlogical.rex", "RexServer", "Versions")
	if entries, err := os.ReadDir(versionsDir); err == nil {
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() > entries[j].Name() })
		for _, e := range entries {
			cand := filepath.Join(versionsDir, e.Name(), "Rex Server.app", "Contents", "MacOS", "rex")
			if fileExists(cand) {
				return cand
			}
		}
	}
	return ""
}

func installRexResume(home string, dryRun bool, col colors) {
	if findRexCLI(home) == "" {
		return
	}
	bin := filepath.Join(home, ".local", "bin", "rex-resume")
	if dryRun {
		fmt.Printf("%s plan rex-resume: install systemd/launchd services & SessionStart hooks%s\n", col.ok, col.reset)
		return
	}
	if !fileExists(bin) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "install")
	if out, err := cmd.CombinedOutput(); err == nil {
		fmt.Printf("%s install rex-resume services & hooks%s\n", col.ok, col.reset)
	} else {
		fmt.Printf("%s(rex-resume install skipped: %v: %s)%s\n", col.warn, err, strings.TrimSpace(string(out)), col.reset)
	}
}

func buildRexLinkBinaries(repo, home string) error {
	linkDir := filepath.Join(repo, "rex-link")
	if !fileExists(filepath.Join(linkDir, "go.mod")) {
		return fmt.Errorf("rex-link/go.mod not found")
	}
	toolPath := augmentedToolPath(home)
	goBin := findExecutableInPath("go", toolPath)
	if goBin == "" {
		return fmt.Errorf("no go binary in PATH")
	}
	binDir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return err
	}

	buildAtomic := func(goos, goarch, outPath string) error {
		tmpFile, err := os.CreateTemp(binDir, ".tmp-rex-link-*")
		if err != nil {
			return err
		}
		tmpPath := tmpFile.Name()
		_ = tmpFile.Close()
		defer os.Remove(tmpPath)

		cmd := exec.Command(goBin, "build", "-ldflags=-s -w", "-o", tmpPath, ".")
		cmd.Dir = linkDir
		env := append(envWithHomeAndPath(home, toolPath), "CGO_ENABLED=0")
		if goos != "" {
			env = append(env, "GOOS="+goos)
		}
		if goarch != "" {
			env = append(env, "GOARCH="+goarch)
		}
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
		}
		if err := os.Chmod(tmpPath, 0o755); err != nil {
			return err
		}
		return os.Rename(tmpPath, outPath)
	}

	if err := buildAtomic("", "", filepath.Join(binDir, "rex-link")); err != nil {
		return err
	}
	for _, arch := range []string{"amd64", "arm64"} {
		outPath := filepath.Join(binDir, "rex-link-linux-"+arch)
		if err := buildAtomic("linux", arch, outPath); err != nil {
			return fmt.Errorf("linux/%s: %w", arch, err)
		}
	}
	return nil
}

func buildRexLink(repo, home string, dryRun bool, col colors) {
	linkDir := filepath.Join(repo, "rex-link")
	if !fileExists(filepath.Join(linkDir, "go.mod")) {
		return
	}
	if findExecutableInPath("go", augmentedToolPath(home)) == "" {
		fmt.Printf("%s(rex-link not built: no go)%s\n", col.skip, col.reset)
		return
	}
	binDir := filepath.Join(home, ".local", "bin")
	if dryRun {
		fmt.Printf("%s plan build rex-link -> %s%s\n", col.ok, binDir, col.reset)
		return
	}
	if err := buildRexLinkBinaries(repo, home); err != nil {
		fmt.Printf("%s(rex-link build failed: %v)%s\n", col.warn, err, col.reset)
		return
	}
	fmt.Printf("%s  built rex-link (+ linux amd64/arm64)%s\n", col.ok, col.reset)
}

func installRexLink(home string, dryRun bool, col colors) {
	if findRexCLI(home) == "" {
		return
	}
	bin := filepath.Join(home, ".local", "bin", "rex-link")
	if dryRun {
		fmt.Printf("%s plan rex-link: install rex-open shim (Linux) or LaunchAgent daemon (macOS)%s\n", col.ok, col.reset)
		return
	}
	if !fileExists(bin) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "install")
	if out, err := cmd.CombinedOutput(); err == nil {
		fmt.Printf("%s install rex-link (%s)%s\n", col.ok, strings.TrimSpace(string(out)), col.reset)
	} else {
		fmt.Printf("%s(rex-link install skipped: %v: %s)%s\n", col.warn, err, strings.TrimSpace(string(out)), col.reset)
	}
}

// reloadRex makes a running Rex server re-read ~/.config/rex/init.lua. The
// server reads its config at startup, so a link created after Rex launched
// (e.g. a first setup on a new machine) otherwise leaves no custom bindings
// until Rex restarts. It never starts a server.
func reloadRex(home string, dryRun bool, col colors) {
	rexBin := findRexCLI(home)
	if rexBin == "" {
		return
	}
	if dryRun {
		fmt.Printf("%s plan rex: reload config%s\n", col.ok, col.reset)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, rexBin, "config", "reload", "--autostart=false", "--timeout", "5s")
	if err := cmd.Run(); err == nil {
		fmt.Printf("%s reload rex config%s\n", col.ok, col.reset)
	} else {
		fmt.Printf("%s(rex config not reloaded - no running server; it loads on next start)%s\n", col.skip, col.reset)
	}
}
