---
name: ws
description: Create, switch, inspect, or remove isolated git worktree workspaces across any repository using `ws` (Worktrunk-backed). Use whenever you need a fresh folder/branch for parallel work, want to check out a PR, audit worktree disk usage, or clean up finished worktrees instead of cloning duplicate `-one`/`-two` repo folders.
argument-hint: "[<repo> [branch|pr:N] | ls | disk | gc | rm | subdir]"
---

# `ws` Cross-Repo Workspace Workflow

Use `ws` (backed by Worktrunk `wt`) for isolated worktree folders across **any** repository instead of manually cloning duplicate `-one`/`-two` folders.

## Using `ws` Inside Agent Tool Shells (Claude Code, Antigravity, Codex)

Non-interactive agent Bash calls run `~/.local/bin/ws` directly (without interactive shell `cd`). `ws <repo> [branch]` prints the exact resolved landing directory (including any configured `ws.subdir`) on stdout and sends all progress logs to stderr.

```bash
# 1. Spin up a fresh slot (ws-1, ws-2, ...) or named branch and capture its landing path
dir="$(ws <repo> [branch])"

# 2. Run commands inside that workspace (or pass -x directly)
git -C "$dir" status
ws <repo> [branch] --no-cd -x <cmd> -- <args...>
```

## Targeting Any Repository

- **Repo in `WS_ROOTS`** (`~/code:~/dotfiles` by default, depth 2): `ws myrepo [branch]`
- **Disambiguate duplicate names**: `ws parent/myrepo [branch]`
- **Current repo anywhere on disk**: `ws . [branch]`
- **Arbitrary path anywhere on disk**: `ws /abs/path/to/repo [branch]`
- **Uncloned remote repo**: `ws owner/repo [branch]` or `ws https://github.com/owner/repo [branch]` (auto-clones into `WS_CLONE_DIR`, default `~/code`, or `WS_CLONE_DIR/<owner>/<repo>` on cross-org basename collision)

## Default Subdir & Overrides

- Configure a repo's default landing directory once: `ws subdir <repo> <relpath>` (stored in `git config ws.subdir`, shared across all worktrees) or in `~/.config/ws/config.toml` under `[subdirs]`.
- Override for a single call with `--root` (force worktree root) or `-s`/`--subdir <relpath>`.

## Launching Agents From Interactive Terminals

- `ws <repo> [branch] -a` (Antigravity `agy`)
- `ws <repo> [branch] --claude` (Claude Code `claude`)
- `ws <repo> [branch] --codex` (Codex `codex`)
- `ws <repo> pr:1234` (PR checkout; hooks skipped by default for safety, pass `--trust-hooks` to opt in)
- `ws` (interactive `fzf` picker across all repos)

## Disk Safety & Cleanup

Pre-flight guards block creation when free disk `< WS_MIN_FREE_GB` (default `20`), free inodes `< WS_MIN_FREE_INODES` (default `500000`), or linked worktrees `>= WS_MAX_WORKTREES` (default `12`; override with `--force-cap`).

- **Inspect active workspaces**: `ws ls [repo]` or `ws repos`
- **Audit exclusive disk usage (excluding hardlinks) & orphans**: `ws disk [repo]`
- **Reclaim orphans & idle build caches (`>= 7d`)**: preview first with `ws gc [repo|--all]`, then apply with `ws gc [repo|--all] --apply` (never deletes dirty worktrees or unpushed commits)
- **Remove a finished workspace**: `ws rm <repo> <branch>` (or `ws rm` from inside it; reaps child processes via `--reap`; pass `-f` for dirty worktrees and `-D` to also delete unmerged branches)
