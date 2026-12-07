package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

var ValidProfiles = []string{ProfilePersonal, ProfileWork}

type AgentTarget struct {
	CLI     string
	RelHome string // relative to $HOME
	IsDir   bool
}

// AgentTargets are the global paths linked for the active profile:
// claude, codex, and agy load AGENTS.md; all three reference ~/.ai-docs.
var AgentTargets = []AgentTarget{
	{CLI: "claude", RelHome: ".claude/CLAUDE.md", IsDir: false},
	{CLI: "codex", RelHome: ".codex/AGENTS.md", IsDir: false},
	{CLI: "agy", RelHome: ".gemini/AGENTS.md", IsDir: false},
	{CLI: "ai-docs", RelHome: ".ai-docs", IsDir: true},
}

func AgentsDir(repo string) string {
	return filepath.Join(repo, "agents")
}

func ProfileDir(repo, profile string) string {
	return filepath.Join(repo, "agents", profile)
}

func ProfileAgentsFile(repo, profile string) string {
	return filepath.Join(repo, "agents", profile, "AGENTS.md")
}

func ProfileAiDocsDir(repo, profile string) string {
	return filepath.Join(repo, "agents", profile, "ai-docs")
}

func ProfileGuardrailsFile(repo, profile string) string {
	return filepath.Join(repo, "agents", profile, "guardrails.json")
}

func EncryptedPath(repo, profile string) string {
	return filepath.Join(repo, "agents", profile+".enc")
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// EncryptProfile verifies (unless skipVerify), deterministically packs
// agents/<profile>/, and encrypts into agents/<profile>.enc.
// Unless force is true, skips rewriting when existing .enc already decrypts
// with the same password to identical canonical archive bytes.
func EncryptProfile(repo, profile string, password []byte, force, skipVerify bool) (changed bool, err error) {
	if _, err := NormalizeProfile(profile); err != nil {
		return false, err
	}
	dir := ProfileDir(repo, profile)
	if !dirExists(dir) {
		return false, fmt.Errorf("profile directory not found: %s", dir)
	}
	if !skipVerify {
		rep := VerifyProfileTree(dir)
		if !rep.OK() {
			return false, fmt.Errorf("verification failed for %s (%d error(s)):\n  - %s", profile, len(rep.Errors), strings.Join(rep.Errors, "\n  - "))
		}
	}

	bundle, err := PackDirDeterministic(dir)
	if err != nil {
		return false, fmt.Errorf("pack %s: %w", dir, err)
	}

	encPath := EncryptedPath(repo, profile)
	if !force {
		if existingEnc, err := os.ReadFile(encPath); err == nil {
			if existingBundle, decErr := Decrypt(existingEnc, password); decErr == nil {
				if bytes.Equal(existingBundle, bundle) {
					return false, nil
				}
			}
		}
	}

	armored, err := Encrypt(bundle, password)
	if err != nil {
		return false, err
	}
	if err := writeFileAtomic(encPath, armored, 0o644); err != nil {
		return false, err
	}
	return true, nil
}

// DecryptProfile decrypts agents/<profile>.enc and atomically unpacks it into
// agents/<profile>/ (mode 0700 dirs, 0600 files).
func DecryptProfile(repo, profile string, password []byte) error {
	if _, err := NormalizeProfile(profile); err != nil {
		return err
	}
	encPath := EncryptedPath(repo, profile)
	armored, err := os.ReadFile(encPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", encPath, err)
	}
	_, err = DecryptProfileBytes(armored, password, ProfileDir(repo, profile), false)
	return err
}

// DecryptProfileBytes decrypts armored bundle bytes and atomically unpacks them
// into destDir. When verifyBeforeSwap is true, VerifyProfileTree runs on the
// staging directory before replacing destDir so a corrupt bundle never touches
// live rules.
func DecryptProfileBytes(armored, password []byte, destDir string, verifyBeforeSwap bool) ([]byte, error) {
	bundle, err := Decrypt(armored, password)
	if err != nil {
		return nil, err
	}
	var verifyFn func(string) error
	if verifyBeforeSwap {
		verifyFn = func(tmpDir string) error {
			rep := VerifyProfileTree(tmpDir)
			if !rep.OK() {
				return fmt.Errorf("pre-swap verification failed (%d error(s)): %s", len(rep.Errors), strings.Join(rep.Errors, "; "))
			}
			return nil
		}
	}
	if err := UnpackDirAtomicVerified(bundle, destDir, verifyFn); err != nil {
		return nil, err
	}
	return bundle, nil
}

const preCommitMarker = "# dotfiles-agent-guard-v2"

const preCommitHookScript = `#!/usr/bin/env bash
# dotfiles-agent-guard-v2
# Prevent committing unencrypted files under agents/ (only README.md and *.enc allowed).
set -euo pipefail

staged=$(git diff --cached --name-only --diff-filter=ACMR || true)
blocked=""
while IFS= read -r path; do
  [ -z "$path" ] && continue
  case "$path" in
    agents/README.md|agents/*.enc) ;;
    agents/*) blocked="${blocked}  ${path}\n" ;;
  esac
done <<< "$staged"

if [ -n "$blocked" ]; then
  printf 'ERROR: Refusing to commit unencrypted files under agents/:\n%b\n' "$blocked" >&2
  printf 'Encrypt them first with: dotfiles encrypt   (or: task agents:encrypt)\n' >&2
  printf 'Only agents/README.md and agents/*.enc may be committed.\n' >&2
  exit 1
fi
`

func InstallPreCommitHook(repo string, dryRun bool) (string, error) {
	gitDir := filepath.Join(repo, ".git")
	if info, err := os.Stat(gitDir); err != nil || !info.IsDir() {
		return "skipped (not a git repo)", nil
	}
	hookPath := filepath.Join(gitDir, "hooks", "pre-commit")
	existing, err := os.ReadFile(hookPath)
	if err == nil {
		text := string(existing)
		if strings.Contains(text, preCommitMarker) {
			return "ok", nil
		}
		// Upgrade our own v1 hook cleanly.
		if strings.Contains(text, "# dotfiles-agent-guard") {
			if dryRun {
				return "would upgrade pre-commit hook to v2", nil
			}
			if err := writeFileAtomic(hookPath, []byte(preCommitHookScript), 0o755); err != nil {
				return "", err
			}
			return "upgraded", nil
		}
		if dryRun {
			return "would append guard to existing pre-commit hook", nil
		}
		combined := text
		if !strings.HasSuffix(combined, "\n") {
			combined += "\n"
		}
		combined += "\n" + strings.TrimPrefix(preCommitHookScript, "#!/usr/bin/env bash\n")
		if err := writeFileAtomic(hookPath, []byte(combined), 0o755); err != nil {
			return "", err
		}
		return "updated", nil
	}
	if !os.IsNotExist(err) {
		return "", err
	}
	if dryRun {
		return "would install pre-commit hook", nil
	}
	if err := writeFileAtomic(hookPath, []byte(preCommitHookScript), 0o755); err != nil {
		return "", err
	}
	return "installed", nil
}

func CheckStagedFiles(repo string) error {
	cmd := exec.Command("git", "-C", repo, "diff", "--cached", "--name-only", "--diff-filter=ACMR")
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("git diff --cached: %w", err)
	}
	var blocked []string
	for _, line := range strings.Split(string(out), "\n") {
		p := strings.TrimSpace(line)
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "agents/") && p != "agents/README.md" && !strings.HasSuffix(p, ".enc") {
			blocked = append(blocked, p)
		}
	}
	if len(blocked) > 0 {
		return fmt.Errorf("refusing to commit unencrypted files under agents/: %s (run 'dotfiles encrypt' and unstage plaintext files)", strings.Join(blocked, ", "))
	}
	return nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func isEncryptedPresent(repo, profile string) bool {
	return fileExists(EncryptedPath(repo, profile))
}

func removePlaintextProfile(repo, profile string) error {
	if !isEncryptedPresent(repo, profile) {
		return fmt.Errorf("refusing to delete %s: encrypted bundle %s does not exist", ProfileDir(repo, profile), EncryptedPath(repo, profile))
	}
	return os.RemoveAll(ProfileDir(repo, profile))
}
