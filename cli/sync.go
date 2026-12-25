package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	syncServiceName = "dotfiles-sync.service"
	syncTimerName   = "dotfiles-sync.timer"
	syncLaunchLabel = "dev.atbe.dotfiles-sync"
)

// SyncState records the last synced encrypted bundle and canonical tree hash so
// background syncs are no-ops when unchanged and never clobber local un-encrypted edits.
type SyncState struct {
	Profile        string `json:"profile"`
	EncSHA256      string `json:"enc_sha256"`
	BundleSHA256   string `json:"bundle_sha256"`
	ManifestSHA256 string `json:"manifest_sha256"`
	SyncedAt       string `json:"synced_at"`
	Source         string `json:"source"`
}

type SyncOptions struct {
	Repo         string
	Home         string
	Profile      string
	NoPull       bool
	NoHarnesses  bool
	ForceDecrypt bool
	DryRun       bool
	Quiet        bool
}

type SyncResult struct {
	Profile              string `json:"profile"`
	Branch               string `json:"branch"`
	GitFetched           bool   `json:"git_fetched"`
	GitUpdated           bool   `json:"git_updated"`
	GitSkippedReason     string `json:"git_skipped_reason,omitempty"`
	BundleSource         string `json:"bundle_source,omitempty"`
	Decrypted            bool   `json:"decrypted"`
	UpToDate             bool   `json:"up_to_date"`
	SkippedLock          bool   `json:"skipped_lock,omitempty"`
	SkippedLocalEdits    bool   `json:"skipped_local_edits,omitempty"`
	SkippedNoBundle      bool   `json:"skipped_no_bundle,omitempty"`
	ManifestSHA256       string `json:"manifest_sha256,omitempty"`
	SymlinksUpdated      int    `json:"symlinks_updated,omitempty"`
	WorkspacesHealed     int    `json:"workspaces_healed,omitempty"`
	WorktrunkInstalled   bool   `json:"worktrunk_installed,omitempty"`
	WtPluginsInstalled   int    `json:"wt_plugins_installed,omitempty"`
	SubhopInstalled      bool   `json:"subhop_installed,omitempty"`
	AgentGuardUpdated     bool   `json:"agent_guard_updated,omitempty"`
	DotfilesUpdated       bool   `json:"dotfiles_updated,omitempty"`
	RexLinkUpdated        bool   `json:"rex_link_updated,omitempty"`
	RexResumeUpdated      bool   `json:"rex_resume_updated,omitempty"`
	RexConfigReloaded     bool   `json:"rex_config_reloaded,omitempty"`
	LegacyAgyFleetCleaned bool   `json:"legacy_agy_fleet_cleaned,omitempty"`
	HarnessesChanged     int    `json:"harnesses_changed,omitempty"`
	GHProtocolHealed     int    `json:"gh_protocol_healed,omitempty"`
	PonytailPatched      int    `json:"ponytail_patched,omitempty"`
	Warning              string `json:"warning,omitempty"`
}

func SyncStatePath(home, profile string) string {
	return filepath.Join(CacheDirForHome(home), fmt.Sprintf("sync-state-%s.json", profile))
}

func SyncLockPath(home string) string {
	return filepath.Join(CacheDirForHome(home), "sync.lock")
}

func LoadSyncState(home, profile string) (SyncState, bool, error) {
	var st SyncState
	data, err := os.ReadFile(SyncStatePath(home, profile))
	if err != nil {
		if os.IsNotExist(err) {
			return st, false, nil
		}
		return st, false, err
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return st, false, err
	}
	return st, true, nil
}

func SaveSyncState(home string, st SyncState) error {
	path := SyncStatePath(home, st.Profile)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0o700)
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(path, data, 0o600)
}

// RecordSyncStateFromDir snapshots the current agents/<profile>.enc and
// agents/<profile>/ canonical hashes after an interactive encrypt or decrypt.
func RecordSyncStateFromDir(home, repo, profile, source string) error {
	encBytes, err := os.ReadFile(EncryptedPath(repo, profile))
	if err != nil {
		return err
	}
	profDir := ProfileDir(repo, profile)
	bundle, err := PackDirDeterministic(profDir)
	if err != nil {
		return err
	}
	rep := VerifyProfileTree(profDir)
	return SaveSyncState(home, SyncState{
		Profile:        profile,
		EncSHA256:      sha256Hex(encBytes),
		BundleSHA256:   sha256Hex(bundle),
		ManifestSHA256: rep.ManifestSHA256,
		SyncedAt:       time.Now().UTC().Format(time.RFC3339),
		Source:         source,
	})
}

func acquireSyncLock(home string) (unlock func(), busy bool, err error) {
	lockPath := SyncLockPath(home)
	dir := filepath.Dir(lockPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, true, nil
		}
		return nil, false, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, false, nil
}

func runGitWithTimeout(repo string, timeout time.Duration, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	full := append([]string{"-C", repo}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	return cmd.CombinedOutput()
}

func gitRawOutputWithTimeout(repo string, timeout time.Duration, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	full := append([]string{"-C", repo}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	return cmd.Output()
}

// RunSync safely fetches origin/main, fast-forwards when on clean main, and
// atomically decrypts + verifies + links updated agent rules using the cached key
// without ever clobbering un-encrypted local edits.
func RunSync(opts SyncOptions) (SyncResult, error) {
	home := opts.Home
	if home == "" {
		home = homeDir()
	}
	profile := opts.Profile
	if profile == "" {
		profile = activeProfileFromWhoami(home)
	}
	if _, err := NormalizeProfile(profile); err != nil {
		return SyncResult{}, err
	}

	res := SyncResult{Profile: profile}

	unlock, busy, err := acquireSyncLock(home)
	if err != nil {
		return res, fmt.Errorf("acquire sync lock: %w", err)
	}
	if busy {
		res.SkippedLock = true
		return res, nil
	}
	defer unlock()

	// 1. Safe git fetch and conditional ff-only merge on clean main.
	if out, err := gitRawOutputWithTimeout(opts.Repo, 10*time.Second, "rev-parse", "--abbrev-ref", "HEAD"); err == nil {
		res.Branch = strings.TrimSpace(string(out))
	}

	if !opts.NoPull && dirExists(filepath.Join(opts.Repo, ".git")) {
		if out, err := runGitWithTimeout(opts.Repo, 30*time.Second, "fetch", "origin", "main", "--quiet"); err != nil {
			res.GitSkippedReason = fmt.Sprintf("fetch failed: %s", strings.TrimSpace(string(out)))
		} else {
			res.GitFetched = true
			dirtyOut, _ := gitRawOutputWithTimeout(opts.Repo, 10*time.Second, "status", "--porcelain")
			dirty := strings.TrimSpace(string(dirtyOut))
			if res.Branch != "main" {
				res.GitSkippedReason = fmt.Sprintf("on branch %s", res.Branch)
			} else if dirty != "" {
				res.GitSkippedReason = "working tree dirty"
			} else {
				headOut, errH := gitRawOutputWithTimeout(opts.Repo, 10*time.Second, "rev-parse", "HEAD")
				remOut, errR := gitRawOutputWithTimeout(opts.Repo, 10*time.Second, "rev-parse", "origin/main")
				if errH == nil && errR == nil && strings.TrimSpace(string(headOut)) != strings.TrimSpace(string(remOut)) {
					if opts.DryRun {
						res.GitUpdated = true
					} else if mergeOut, mErr := runGitWithTimeout(opts.Repo, 20*time.Second, "merge", "--ff-only", "origin/main"); mErr != nil {
						return res, fmt.Errorf("git merge --ff-only origin/main failed: %s", strings.TrimSpace(string(mergeOut)))
					} else {
						res.GitUpdated = true
					}
				}
			}
		}
	}

	// 2. Resolve encrypted bundle bytes (prefer origin/main on feature branches if local .enc is unmodified).
	encRel := filepath.ToSlash(filepath.Join("agents", profile+".enc"))
	encDiskPath := EncryptedPath(opts.Repo, profile)

	var encBytes []byte
	encModifiedLocally := false
	if out, err := gitRawOutputWithTimeout(opts.Repo, 10*time.Second, "status", "--porcelain", "--", encRel); err == nil {
		encModifiedLocally = strings.TrimSpace(string(out)) != ""
	}

	if !opts.NoPull && res.GitFetched && res.Branch != "main" && !encModifiedLocally {
		if b, err := gitRawOutputWithTimeout(opts.Repo, 10*time.Second, "show", "origin/main:"+encRel); err == nil && len(b) > 0 {
			encBytes = b
			res.BundleSource = "origin/main"
		}
	}
	if len(encBytes) == 0 {
		if b, err := os.ReadFile(encDiskPath); err == nil {
			encBytes = b
			res.BundleSource = "worktree"
		} else if os.IsNotExist(err) {
			res.SkippedNoBundle = true
			res.UpToDate = true
			return res, nil
		} else {
			return res, fmt.Errorf("read %s: %w", encDiskPath, err)
		}
	}

	encSHA := sha256Hex(encBytes)
	profDir := ProfileDir(opts.Repo, profile)
	state, hasState, _ := LoadSyncState(home, profile)

	// 3. Fast path: already synced to this exact .enc and directory exists.
	if !opts.ForceDecrypt && dirExists(profDir) && hasState && state.EncSHA256 == encSHA {
		res.UpToDate = true
		res.ManifestSHA256 = state.ManifestSHA256
		if !opts.DryRun {
			runSyncPostActions(opts, home, profile, &res)
		}
		return res, nil
	}

	// 4. Decrypt in memory using env or cached key (never blocks on TTY prompt).
	pw, _, err := ReadPasswordWithCache(home, profile, "", false)
	if err != nil {
		return res, err
	}
	defer zeroBytes(pw)

	newBundle, err := Decrypt(encBytes, pw)
	if err != nil {
		return res, fmt.Errorf("decrypt %s (%s): %w", profile, res.BundleSource, err)
	}
	newBundleSHA := sha256Hex(newBundle)

	// 5. Anti-clobber check: protect un-encrypted local edits in agents/<profile>/.
	if dirExists(profDir) {
		localBundle, packErr := PackDirDeterministic(profDir)
		if packErr == nil {
			localBundleSHA := sha256Hex(localBundle)
			if localBundleSHA == newBundleSHA {
				// Local directory already matches the new encrypted bundle byte-for-byte.
				rep := VerifyProfileTree(profDir)
				res.UpToDate = true
				res.ManifestSHA256 = rep.ManifestSHA256
				if !opts.DryRun {
					_ = SaveSyncState(home, SyncState{
						Profile:        profile,
						EncSHA256:      encSHA,
						BundleSHA256:   newBundleSHA,
						ManifestSHA256: rep.ManifestSHA256,
						SyncedAt:       time.Now().UTC().Format(time.RFC3339),
						Source:         res.BundleSource,
					})
					runSyncPostActions(opts, home, profile, &res)
				}
				return res, nil
			}
			if !opts.ForceDecrypt && hasState && state.BundleSHA256 != "" && localBundleSHA != state.BundleSHA256 {
				res.SkippedLocalEdits = true
				res.Warning = fmt.Sprintf("un-encrypted local edits detected in agents/%s/; skipping decrypt (run 'dotfiles encrypt %s' or 'dotfiles sync --force-decrypt')", profile, profile)
				return res, nil
			}
		}
	}

	if opts.DryRun {
		res.Decrypted = true
		return res, nil
	}

	// 6. Atomic unpack with pre-swap verification (corrupt bundle never replaces live rules).
	var verifiedManifest string
	err = UnpackDirAtomicVerified(newBundle, profDir, func(tmpDir string) error {
		rep := VerifyProfileTree(tmpDir)
		if !rep.OK() {
			return fmt.Errorf("pre-swap verification failed for %s (%d error(s)): %s", profile, len(rep.Errors), strings.Join(rep.Errors, "; "))
		}
		verifiedManifest = rep.ManifestSHA256
		return nil
	})
	if err != nil {
		return res, err
	}

	res.Decrypted = true
	res.ManifestSHA256 = verifiedManifest

	if err := SaveSyncState(home, SyncState{
		Profile:        profile,
		EncSHA256:      encSHA,
		BundleSHA256:   newBundleSHA,
		ManifestSHA256: verifiedManifest,
		SyncedAt:       time.Now().UTC().Format(time.RFC3339),
		Source:         res.BundleSource,
	}); err != nil {
		return res, fmt.Errorf("save sync state: %w", err)
	}

	runSyncPostActions(opts, home, profile, &res)

	return res, nil
}

func runSyncPostActions(opts SyncOptions, home, profile string, res *SyncResult) {
	res.SymlinksUpdated = ensureAgentLinksQuiet(opts.Repo, home, profile)
	res.WorkspacesHealed = ensureWorkspaceLinksQuiet(opts.Repo, home)
	if !opts.NoHarnesses {
		res.WorktrunkInstalled, res.WtPluginsInstalled = runWorktrunkSelfHeal(opts.Repo, home)
		res.SubhopInstalled = runSubhopSelfHeal(home)
		res.AgentGuardUpdated = runAgentGuardSelfHeal(opts.Repo, home, res.GitUpdated)
		res.DotfilesUpdated = runDotfilesSelfHeal(opts.Repo, home, res.GitUpdated)
		res.RexLinkUpdated = runRexLinkSelfHeal(opts.Repo, home, res.GitUpdated)
		res.RexResumeUpdated = runRexResumeSelfHeal(opts.Repo, home, res.GitUpdated)
		var rexLinkHealed bool
		rexLinkHealed, res.RexConfigReloaded = ensureRexConfigSelfHeal(opts.Repo, home, res.GitUpdated)
		if rexLinkHealed {
			res.SymlinksUpdated++
		}
		res.LegacyAgyFleetCleaned = cleanupLegacyAgyFleetWithRunner(home, nil)
		res.HarnessesChanged = runHarnessesSelfHeal(home)
		if ensureGHConfigLinkSelfHeal(opts.Repo, home) {
			res.SymlinksUpdated++
		}
		res.GHProtocolHealed = runGHProtocolSelfHeal(home)
		res.PonytailPatched = runPonytailSelfHeal(home)
	}
}

func ensureAgentLinksQuiet(repo, home, profile string) int {
	changed := 0
	for _, t := range AgentTargets {
		var srcAbs string
		if t.IsDir {
			srcAbs = ProfileAiDocsDir(repo, profile)
		} else {
			srcAbs = ProfileAgentsFile(repo, profile)
		}
		if !fileExists(srcAbs) {
			continue
		}
		dstAbs := filepath.Join(home, t.RelHome)
		if isSameLink(srcAbs, dstAbs) {
			continue
		}
		if _, err := os.Lstat(dstAbs); err == nil {
			backupPath := filepath.Join(defaultBackupDir(home), t.RelHome)
			_ = os.MkdirAll(filepath.Dir(backupPath), 0o755)
			if err := os.Rename(dstAbs, backupPath); err != nil {
				continue
			}
		}
		_ = os.MkdirAll(filepath.Dir(dstAbs), 0o755)
		if err := os.Symlink(srcAbs, dstAbs); err == nil {
			changed++
		}
	}
	guardSrc := ProfileGuardrailsFile(repo, profile)
	if fileExists(guardSrc) {
		guardDst := filepath.Join(home, ".config", "agent-guardrails", "policy.json")
		if !isSameLink(guardSrc, guardDst) {
			_ = os.MkdirAll(filepath.Dir(guardDst), 0o755)
			_ = os.Remove(guardDst)
			if err := os.Symlink(guardSrc, guardDst); err == nil {
				changed++
			}
		}
	}
	return changed
}

func runHarnessesSelfHeal(home string) int {
	ts := time.Now().UTC().Format("20060102-150405")
	results, err := SyncHarnesses(home, false, ts)
	if err != nil {
		return 0
	}
	changed := 0
	for _, r := range results {
		if r.Status == "updated" {
			changed++
		}
	}
	return changed
}

func runAgentGuardSelfHeal(repo, home string, gitUpdated bool) bool {
	updated := false
	bin := filepath.Join(home, ".local", "bin", "agent-guard")
	if (gitUpdated || !fileExists(bin)) && fileExists(filepath.Join(repo, "guardrails", "go.mod")) {
		if err := buildAgentGuardBinaries(repo, home); err == nil {
			updated = true
		}
	}
	if !fileExists(bin) {
		return updated
	}
	hasHarnessDir := dirExists(filepath.Join(home, ".gemini", "config")) ||
		dirExists(filepath.Join(home, ".claude")) ||
		dirExists(filepath.Join(home, ".codex"))
	if !hasHarnessDir {
		return updated
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "install-hooks", "--home", home, "--bin", bin).CombinedOutput()
	if err != nil {
		return updated
	}
	s := string(out)
	if strings.Contains(s, " installed ") || strings.Contains(s, " updated ") {
		updated = true
	}
	return updated
}

func runRexLinkSelfHeal(repo, home string, gitUpdated bool) bool {
	updated := false
	bin := filepath.Join(home, ".local", "bin", "rex-link")
	linkDir := filepath.Join(repo, "rex-link")
	if (gitUpdated || !fileExists(bin) || dotfilesBinStale(linkDir, bin)) && fileExists(filepath.Join(linkDir, "go.mod")) {
		if err := buildRexLinkBinaries(repo, home); err == nil {
			updated = true
		}
	}
	if !fileExists(bin) {
		return updated
	}

	needsInstall := false
	switch runtime.GOOS {
	case "linux":
		for _, name := range []string{"rex-open", "xdg-open"} {
			cur, err := os.Readlink(filepath.Join(home, ".local", "bin", name))
			if err != nil || cur != bin {
				needsInstall = true
				break
			}
		}
	case "darwin":
		plist := filepath.Join(home, "Library", "LaunchAgents", "dev.atbe.rex-link.plist")
		if updated || !fileExists(plist) {
			needsInstall = true
		}
	}
	if !needsInstall {
		return updated
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "install")
	cmd.Env = append(os.Environ(), "HOME="+home)
	if err := cmd.Run(); err == nil {
		updated = true
	}
	return updated
}

func runRexResumeSelfHeal(repo, home string, gitUpdated bool) bool {
	updated := false
	bin := filepath.Join(home, ".local", "bin", "rex-resume")
	resumeDir := filepath.Join(repo, "rex-resume")
	if (gitUpdated || !fileExists(bin) || dotfilesBinStale(resumeDir, bin)) && fileExists(filepath.Join(resumeDir, "go.mod")) {
		if err := buildRexResumeBinaries(repo, home); err == nil {
			updated = true
		}
	}
	return updated
}

func rexConfigReloadStampPath(home string) string {
	return filepath.Join(CacheDirForHome(home), "rex-config-reloaded.sha256")
}

// ensureRexConfigSelfHeal repairs ~/.config/rex/init.lua if it drifted from a
// symlink to global/rex/init.lua, validates it with `rex config check`, and
// reloads any running Rex server whenever init.lua content has not yet been
// reloaded (tracked via SHA-256 stamp so reloads still happen after a prior
// tick upgraded the dotfiles binary itself).
func ensureRexConfigSelfHeal(repo, home string, gitUpdated bool) (linkUpdated bool, reloaded bool) {
	src := filepath.Join(repo, "global", "rex", "init.lua")
	srcBytes, err := os.ReadFile(src)
	if err != nil {
		return false, false
	}
	dst := filepath.Join(home, ".config", "rex", "init.lua")
	if !isSameLink(src, dst) {
		if _, err := os.Lstat(dst); err == nil {
			backupPath := filepath.Join(defaultBackupDir(home), ".config", "rex", "init.lua")
			_ = os.MkdirAll(filepath.Dir(backupPath), 0o755)
			if err := os.Rename(dst, backupPath); err != nil {
				return false, false
			}
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return false, false
		}
		if err := os.Symlink(src, dst); err == nil {
			linkUpdated = true
		}
	}

	curSHA := sha256Hex(srcBytes)
	stampPath := rexConfigReloadStampPath(home)
	lastSHA := ""
	if b, rerr := os.ReadFile(stampPath); rerr == nil {
		lastSHA = strings.TrimSpace(string(b))
	}
	if !gitUpdated && !linkUpdated && lastSHA == curSHA {
		return linkUpdated, false
	}

	rexBin := findRexCLI(home)
	if rexBin == "" {
		return linkUpdated, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	checkCmd := exec.CommandContext(ctx, rexBin, "config", "check", dst)
	if err := checkCmd.Run(); err != nil {
		return linkUpdated, false
	}
	reloadCmd := exec.CommandContext(ctx, rexBin, "config", "reload", "--autostart=false", "--timeout", "5s")
	if err := reloadCmd.Run(); err == nil {
		reloaded = true
		_ = os.MkdirAll(filepath.Dir(stampPath), 0o700)
		_ = writeFileAtomic(stampPath, []byte(curSHA+"\n"), 0o600)
	}
	return linkUpdated, reloaded
}

func dotfilesBinStale(cliDir, binPath string) bool {
	binInfo, err := os.Stat(binPath)
	if err != nil {
		return true
	}
	binMtime := binInfo.ModTime()
	entries, err := os.ReadDir(cliDir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name != "go.mod" && name != "go.sum" && (!strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go")) {
			continue
		}
		if info, err := entry.Info(); err == nil && info.ModTime().After(binMtime) {
			return true
		}
	}
	return false
}

func runDotfilesSelfHeal(repo, home string, gitUpdated bool) bool {
	cliDir := filepath.Join(repo, "cli")
	if !fileExists(filepath.Join(cliDir, "go.mod")) {
		return false
	}
	binDir := filepath.Join(home, ".local", "bin")
	binPath := filepath.Join(binDir, "dotfiles")
	if !gitUpdated && !dotfilesBinStale(cliDir, binPath) {
		return false
	}
	toolPath := augmentedToolPath(home)
	goBin := findExecutableInPath("go", toolPath)
	if goBin == "" {
		return false
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return false
	}
	tmpFile, err := os.CreateTemp(binDir, ".tmp-dotfiles-*")
	if err != nil {
		return false
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()
	defer os.Remove(tmpPath)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, goBin, "build", "-trimpath", "-ldflags=-s -w", "-o", tmpPath, ".")
	cmd.Dir = cliDir
	cmd.Env = append(envWithHomeAndPath(home, toolPath), "CGO_ENABLED=0")
	if err := cmd.Run(); err != nil {
		return false
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return false
	}
	return os.Rename(tmpPath, binPath) == nil
}

func ensureGHConfigLinkSelfHeal(repo, home string) bool {
	src := filepath.Join(repo, "global", "gh", "config.yml")
	if !fileExists(src) {
		return false
	}
	dst := filepath.Join(ghConfigDir(home), "config.yml")
	if isSameLink(src, dst) {
		return false
	}
	if _, err := os.Lstat(dst); err == nil {
		backupPath := filepath.Join(defaultBackupDir(home), ".config", "gh", "config.yml")
		_ = os.MkdirAll(filepath.Dir(backupPath), 0o755)
		if err := os.Rename(dst, backupPath); err != nil {
			return false
		}
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return false
	}
	return os.Symlink(src, dst) == nil
}

func runGHProtocolSelfHeal(home string) int {
	changed, err := ensureGHHTTPSProtocol(home, false)
	if err != nil {
		return 0
	}
	return len(changed)
}

func runPonytailSelfHeal(home string) int {
	ts := time.Now().UTC().Format("20060102-150405")
	rep, err := PatchPonytail(home, false, false, ts)
	if err != nil || rep == nil {
		return 0
	}
	return len(rep.Patched)
}

// --- Durable Sync Daemon (systemd --user on Linux, launchd on macOS) ---

type SyncDaemonStatus struct {
	Platform    string     `json:"platform"`
	Installed   bool       `json:"installed"`
	Active      bool       `json:"active"`
	Enabled     bool       `json:"enabled"`
	Linger      string     `json:"linger,omitempty"`
	NextTrigger string     `json:"next_trigger,omitempty"`
	UnitPath    string     `json:"unit_path"`
	CachedKey   bool       `json:"cached_key"`
	Profile     string     `json:"profile"`
	LastSync    *SyncState `json:"last_sync,omitempty"`
}

func resolveDotfilesBinary(home string) string {
	if exe, err := os.Executable(); err == nil {
		if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil {
			exe = resolved
		}
		// Avoid pinning a transient `go test` / `go run` binary path.
		if !strings.Contains(exe, string(filepath.Separator)+"go-build") && !strings.HasSuffix(exe, ".test") {
			return exe
		}
	}
	cand := filepath.Join(home, ".local", "bin", "dotfiles")
	if fileExists(cand) {
		return cand
	}
	if p, err := exec.LookPath("dotfiles"); err == nil {
		return p
	}
	return cand
}

func renderSystemdService(binPath, repoPath string) string {
	return fmt.Sprintf(`[Unit]
Description=Sync ~/dotfiles and auto-decrypt agent rules
After=network-online.target

[Service]
Type=oneshot
ExecStart=%s sync --quiet --repo %s
Environment=PATH=%%h/.local/bin:/home/linuxbrew/.linuxbrew/bin:/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin
TimeoutStartSec=90
Nice=10
IOSchedulingClass=idle
`, binPath, repoPath)
}

func renderSystemdTimer(interval string) string {
	if interval == "" {
		interval = "2m"
	}
	return fmt.Sprintf(`[Unit]
Description=Periodically sync ~/dotfiles and agent rules

[Timer]
OnBootSec=45s
OnUnitActiveSec=%s
RandomizedDelaySec=20s
Persistent=true

[Install]
WantedBy=timers.target
`, interval)
}

func xmlEscapePlist(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}

func renderLaunchdPlist(binPath, repoPath, home string, intervalSec int) string {
	if intervalSec <= 0 {
		intervalSec = 120
	}
	logPath := filepath.Join(CacheDirForHome(home), "sync.log")
	pathVal := strings.Join([]string{
		filepath.Join(home, ".local", "bin"),
		"/opt/homebrew/bin",
		"/opt/homebrew/sbin",
		"/usr/local/bin",
		"/usr/local/go/bin",
		"/usr/bin",
		"/bin",
		"/usr/sbin",
		"/sbin",
	}, ":")
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>sync</string>
    <string>--quiet</string>
    <string>--repo</string>
    <string>%s</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key>
    <string>%s</string>
    <key>PATH</key>
    <string>%s</string>
  </dict>
  <key>StartInterval</key>
  <integer>%d</integer>
  <key>RunAtLoad</key>
  <true/>
  <key>StandardOutPath</key>
  <string>%s</string>
  <key>StandardErrorPath</key>
  <string>%s</string>
</dict>
</plist>
`, syncLaunchLabel, xmlEscapePlist(binPath), xmlEscapePlist(repoPath), xmlEscapePlist(home), xmlEscapePlist(pathVal), intervalSec, xmlEscapePlist(logPath), xmlEscapePlist(logPath))
}

func InstallSyncDaemon(home, repo, interval string, dryRun bool) (string, error) {
	if interval == "" {
		interval = "2m"
	}
	binPath := resolveDotfilesBinary(home)

	switch runtime.GOOS {
	case "linux":
		unitDir := filepath.Join(home, ".config", "systemd", "user")
		svcPath := filepath.Join(unitDir, syncServiceName)
		tmrPath := filepath.Join(unitDir, syncTimerName)
		if dryRun {
			return fmt.Sprintf("would install %s + %s (interval=%s)", svcPath, tmrPath, interval), nil
		}
		if err := os.MkdirAll(unitDir, 0o755); err != nil {
			return "", err
		}
		if err := writeFileAtomic(svcPath, []byte(renderSystemdService(binPath, repo)), 0o644); err != nil {
			return "", err
		}
		if err := writeFileAtomic(tmrPath, []byte(renderSystemdTimer(interval)), 0o644); err != nil {
			return "", err
		}
		if _, err := exec.LookPath("systemctl"); err != nil {
			return "wrote unit files (systemctl not found)", nil
		}
		if out, err := exec.Command("systemctl", "--user", "daemon-reload").CombinedOutput(); err != nil {
			return "", fmt.Errorf("systemctl --user daemon-reload: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		if out, err := exec.Command("systemctl", "--user", "enable", "--now", syncTimerName).CombinedOutput(); err != nil {
			return "", fmt.Errorf("systemctl --user enable --now %s: %w (%s)", syncTimerName, err, strings.TrimSpace(string(out)))
		}
		// Best-effort linger enablement so timer survives logout and reboot.
		if u, uErr := user.Current(); uErr == nil {
			if out, err := exec.Command("loginctl", "show-user", u.Username, "-p", "Linger", "--value").Output(); err == nil {
				if strings.TrimSpace(string(out)) != "yes" {
					_ = exec.Command("loginctl", "enable-linger", u.Username).Run()
				}
			}
		}
		return fmt.Sprintf("installed & active (%s, interval=%s)", syncTimerName, interval), nil

	case "darwin":
		dur, err := time.ParseDuration(interval)
		if err != nil {
			dur = 2 * time.Minute
		}
		plistPath := filepath.Join(home, "Library", "LaunchAgents", syncLaunchLabel+".plist")
		if dryRun {
			return fmt.Sprintf("would install %s (interval=%ds)", plistPath, int(dur.Seconds())), nil
		}
		if err := os.MkdirAll(filepath.Dir(plistPath), 0o755); err != nil {
			return "", err
		}
		if err := os.MkdirAll(CacheDirForHome(home), 0o700); err != nil {
			return "", err
		}
		plistBody := renderLaunchdPlist(binPath, repo, home, int(dur.Seconds()))
		existingBody, readErr := os.ReadFile(plistPath)
		plistChanged := readErr != nil || string(existingBody) != plistBody
		if plistChanged {
			if err := writeFileAtomic(plistPath, []byte(plistBody), 0o644); err != nil {
				return "", err
			}
		}
		domain := "gui/" + strconv.Itoa(os.Getuid())
		serviceTarget := domain + "/" + syncLaunchLabel
		printOut, printErr := exec.Command("launchctl", "print", serviceTarget).CombinedOutput()
		alreadyLoaded := printErr == nil
		healthy := alreadyLoaded && launchdPrintHealthy(string(printOut))
		if alreadyLoaded && !plistChanged && healthy {
			if out, err := exec.Command("launchctl", "kickstart", "-k", serviceTarget).CombinedOutput(); err == nil {
				return fmt.Sprintf("installed & reloaded (%s, interval=%s)", syncLaunchLabel, interval), nil
			} else {
				_ = out
			}
		}
		if alreadyLoaded {
			_ = exec.Command("launchctl", "bootout", serviceTarget).Run()
			deadline := time.Now().Add(4 * time.Second)
			for time.Now().Before(deadline) {
				if exec.Command("launchctl", "print", serviceTarget).Run() != nil {
					break
				}
				time.Sleep(150 * time.Millisecond)
			}
		}
		var lastOut []byte
		var lastErr error
		for attempt := 0; attempt < 5; attempt++ {
			lastOut, lastErr = exec.Command("launchctl", "bootstrap", domain, plistPath).CombinedOutput()
			if lastErr == nil {
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
		if lastErr != nil {
			return "", fmt.Errorf("launchctl bootstrap: %w (%s)", lastErr, strings.TrimSpace(string(lastOut)))
		}
		return fmt.Sprintf("installed & loaded (%s, interval=%s)", syncLaunchLabel, interval), nil

	default:
		return "", fmt.Errorf("unsupported OS for sync-daemon: %s", runtime.GOOS)
	}
}

func UninstallSyncDaemon(home string) (string, error) {
	switch runtime.GOOS {
	case "linux":
		unitDir := filepath.Join(home, ".config", "systemd", "user")
		svcPath := filepath.Join(unitDir, syncServiceName)
		tmrPath := filepath.Join(unitDir, syncTimerName)
		if _, err := exec.LookPath("systemctl"); err == nil {
			_ = exec.Command("systemctl", "--user", "disable", "--now", syncTimerName).Run()
		}
		_ = os.Remove(tmrPath)
		_ = os.Remove(svcPath)
		if _, err := exec.LookPath("systemctl"); err == nil {
			_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
		}
		return "removed " + syncTimerName, nil

	case "darwin":
		plistPath := filepath.Join(home, "Library", "LaunchAgents", syncLaunchLabel+".plist")
		uid := strconv.Itoa(os.Getuid())
		_ = exec.Command("launchctl", "bootout", "gui/"+uid, plistPath).Run()
		_ = os.Remove(plistPath)
		return "removed " + syncLaunchLabel, nil

	default:
		return "", fmt.Errorf("unsupported OS for sync-daemon: %s", runtime.GOOS)
	}
}

func QuerySyncDaemonStatus(home string) SyncDaemonStatus {
	profile := activeProfileFromWhoami(home)
	st := SyncDaemonStatus{
		Platform:  runtime.GOOS,
		Profile:   profile,
		CachedKey: HasCachedPassword(home, profile),
	}
	if s, ok, err := LoadSyncState(home, profile); err == nil && ok {
		st.LastSync = &s
	}

	switch runtime.GOOS {
	case "linux":
		tmrPath := filepath.Join(home, ".config", "systemd", "user", syncTimerName)
		st.UnitPath = tmrPath
		st.Installed = fileExists(tmrPath)
		if out, err := exec.Command("systemctl", "--user", "is-enabled", syncTimerName).Output(); err == nil {
			st.Enabled = strings.TrimSpace(string(out)) == "enabled"
		}
		if out, err := exec.Command("systemctl", "--user", "is-active", syncTimerName).Output(); err == nil {
			st.Active = strings.TrimSpace(string(out)) == "active"
		}
		if u, uErr := user.Current(); uErr == nil {
			if out, err := exec.Command("loginctl", "show-user", u.Username, "-p", "Linger", "--value").Output(); err == nil {
				st.Linger = strings.TrimSpace(string(out))
			}
		}
		if out, err := exec.Command("systemctl", "--user", "show", syncTimerName, "-p", "NextElapseUSecRealtime", "--value").Output(); err == nil {
			st.NextTrigger = strings.TrimSpace(string(out))
		}
	case "darwin":
		plistPath := filepath.Join(home, "Library", "LaunchAgents", syncLaunchLabel+".plist")
		st.UnitPath = plistPath
		st.Installed = fileExists(plistPath)
		st.Enabled = st.Installed
		uid := strconv.Itoa(os.Getuid())
		if out, err := exec.Command("launchctl", "print", "gui/"+uid+"/"+syncLaunchLabel).CombinedOutput(); err == nil {
			st.Active = launchdPrintHealthy(string(out))
		}
	}
	return st
}

// launchdPrintHealthy reports whether `launchctl print` output for a macOS
// LaunchAgent indicates a healthy service rather than a BTM/LWCR spawn failure
// (e.g., `job state = spawn failed` or `last exit code = 78: EX_CONFIG`).
func launchdPrintHealthy(out string) bool {
	lower := strings.ToLower(out)
	if strings.Contains(lower, "job state = spawn failed") {
		return false
	}
	if strings.Contains(lower, "last exit code = 78:") || strings.Contains(lower, "ex_config") {
		return false
	}
	return true
}
