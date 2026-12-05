package xagent

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type WorktreeInfo struct {
	RepoRoot string `json:"repo_root"`
	Path     string `json:"path"`
	Branch   string `json:"branch"`
}

func gitOutput(dir string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		return "", fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, msg)
	}
	return strings.TrimSpace(stdout.String()), nil
}

func CreateWorktree(workdir, runDir, runID string) (*WorktreeInfo, error) {
	repoRoot, err := gitOutput(workdir, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, fmt.Errorf("--worktree requires a git repository: %w", err)
	}
	wtPath := filepath.Join(runDir, "worktree")
	branch := "xagent/" + runID
	if _, err := gitOutput(repoRoot, "worktree", "add", "-b", branch, wtPath, "HEAD"); err != nil {
		return nil, err
	}
	return &WorktreeInfo{
		RepoRoot: repoRoot,
		Path:     wtPath,
		Branch:   branch,
	}, nil
}

func CaptureGitSummary(dir string) (statusShort, diffStat string) {
	if s, err := gitOutput(dir, "status", "--short"); err == nil {
		statusShort = s
	}
	if d, err := gitOutput(dir, "diff", "--stat"); err == nil {
		diffStat = d
	}
	return statusShort, diffStat
}

func RemoveWorktree(wt *WorktreeInfo) error {
	if wt == nil || wt.Path == "" || wt.RepoRoot == "" {
		return nil
	}
	if _, err := gitOutput(wt.RepoRoot, "worktree", "remove", "--force", wt.Path); err != nil {
		return err
	}
	if wt.Branch != "" {
		_, _ = gitOutput(wt.RepoRoot, "branch", "-D", wt.Branch)
	}
	return nil
}
