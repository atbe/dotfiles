---
name: ws
description: Create, switch, spawn, inspect, or remove isolated git worktree workspaces across any repository using `ws` or `wt spawn` (Worktrunk-backed). Use whenever the user asks to start a new worktree, spin up a fresh folder/branch, or start/launch a new agent session (including `/swarm`) in another repo or subdirectory so folder-specific `.agents/skills`, `AGENTS.md`, hooks, and MCPs load natively; also for checking out PRs, auditing worktree disk usage, or cleaning up finished worktrees instead of cloning duplicate `-one`/`-two` repo folders.
argument-hint: "[spawn] [<repo>[/<subdir>] [branch|pr:N] | ls | disk | gc | rm | subdir]"
---

# `ws` Cross-Repo Workspace & Session Spawning Workflow

Use `ws` (backed by Worktrunk `wt`) for isolated worktree folders and properly anchored agent sessions across **any** repository instead of manually cloning duplicate `-one`/`-two` folders.

## Spawning a New Agent Session or Worktree in Another Repo/Subdir (Loads Folder-Specific Skills & Rules)

**Critical harness behavior (`agy`, `claude`, `codex`)**: All three harnesses discover project skills (`.agents/skills/*/SKILL.md`), `AGENTS.md` / `CLAUDE.md`, `.agents/hooks.json`, `.claude/rules/*`, and `.mcp.json` **at session startup from the process working directory (`cwd`)**. Running raw `wt switch --create --no-cd` or `cd` inside a tool shell from `~` (or a parent folder like `~/code/inference`) **does NOT load** the target folder's skills, rules, hooks, or MCPs into the current session or any `/swarm` workers (`workspace: inherit`).

**Never follow `wt-switch-create` in `agy` or `codex`**: its `EnterWorktree`/`ExitWorktree` tools are Claude Code-only, and its fallback (`wt switch --create --no-cd`) leaves the session in the wrong `cwd` without target-repo skills or `ws` safety guards.

Whenever your current `cwd` is outside `<repo>/<subdir>` and the user asks to **start a new worktree or new session in `<repo>` or `<repo>/<subdir>`** (whether they say `ws`, `wt`, or invoke `/swarm use wt to start a new worktree in monorepo/inference ...`):

1. Write the task prompt to a unique temporary file using your file-write tool (e.g. a per-task `/tmp/ws-task-<slug>.md` or via `--prompt-file -` on stdin; avoid reusing a shared `/tmp/ws-task.md` across parallel spawns).
   - **If `/swarm` was invoked**: prefix the prompt file with `/swarm ` followed by the actual task (strip the `use wt to start a new worktree in <repo>/<subdir>` setup instruction, because the spawned window is already anchored inside `<worktree>/<subdir>`). In `agy`, `--prompt-interactive="/swarm ..."` natively activates `/swarm` mode in the new window so BOTH the coordinator and every swarm worker inherit all project `.agents/skills/*`, `AGENTS.md`, hooks, and `.mcp.json`.
2. Run `ws spawn` (primary command; `wt spawn` delegates to it):

```bash
ws spawn <repo>[/<subdir>] [branch|pr:N] [--agy|--claude|--codex] --prompt-file /tmp/ws-task-<slug>.md --json
# Equivalent via Worktrunk custom subcommand:
wt spawn <repo>[/<subdir>] [branch|pr:N] --prompt-file /tmp/ws-task-<slug>.md --json
```

What `ws spawn` does atomically:
- Resolves `<repo>` and optional `<subdir>` shorthand (e.g. `myrepo/app`, or the repo's configured `ws.subdir`).
- Self-heals any corrupted `core.worktree` in the canonical repo before Worktrunk runs, then creates or switches to the worktree via Worktrunk with disk/inode/worktree-cap guards and `.env`/`.dev.vars` copying.
- Auto-detects the calling harness (`agy`, `claude`, or `codex`) unless overridden with `-a`/`--agy`, `-c`/`--claude`, or `--codex`.
- Strips nested-harness session env vars (`CLAUDECODE`, `ANTIGRAVITY_*`, `CODEX_*`) so the new session is clean and independent.
- Opens a new window in the active multiplexer (`rex` via `$REX_BLOCK`, `tmux` via `$TMUX`, or `zellij` via `$ZELLIJ`) with **`cwd = <worktree>/<subdir>`** inside a native interactive login shell (via `ws.sh`/`ws.fish` `WS_LAUNCH_SPEC`) so all folder-specific skills, rules, hooks, and MCP configs load natively AND `subhop auto` / `subhop reload` can cleanly `/exit` and relaunch the session in the exact same directory.
- Pass `-d` / `--no-focus` when fanning out multiple sessions in parallel; avoid `--no-shell` if you want `subhop auto` to be able to reload the session on subscription switch.

3. Return the spawned window ID, branch, and `<worktree>/<subdir>` path concisely to the user and stop (do not spawn duplicate swarm workers or duplicate the task in the caller session).

**`agy` first-run trust note**: Antigravity CLI trusts workspaces by exact directory path and runs `--prompt-interactive` immediately even if a brand-new worktree path has not been trusted yet (so turn 1 can run before project skills load). Prefer omitting `[branch]` to reuse numbered slots (`ws-1`, `ws-2`, ...) once trusted, or confirm the folder trust prompt in the new window before running project-skill tasks.

### Fallback When Staying In-Process (No Multiplexer or Explicitly In-Session)

Only when no multiplexer is active (`$REX_BLOCK`, `$TMUX`, `$ZELLIJ` all unset) or the user explicitly asks to keep working in the current window:
1. Create the worktree via `ws` (never raw `wt switch --create --no-cd`, so `ws` guards and `core.worktree` self-heal still run): `dir="$(command ws <repo>[/<subdir>] [branch] --no-cd)"`
2. **Manually bootstrap target context before acting**: read `<dir>/AGENTS.md` (and `<worktree>/AGENTS.md` if distinct), enumerate `<dir>/.agents/skills/*/SKILL.md` (and `<worktree>/.agents/skills/*/SKILL.md`), read every skill relevant to the task, and pass those exact `SKILL.md` paths in every subagent or swarm worker brief.

## Using `ws` Inside Agent Tool Shells (In-Place Worktree Ops)

Non-interactive agent shells run `~/.local/bin/ws` directly (without interactive shell `cd`). Use `command ws ... --no-cd` so even interactive shell wrappers do not swallow stdout; it prints the exact resolved landing directory on stdout and sends progress logs to stderr.

```bash
# 1. Spin up a fresh slot (ws-1, ws-2, ...) or named branch and capture its landing path
dir="$(command ws <repo>[/<subdir>] [branch] --no-cd)"

# 2. Run commands inside that workspace (or pass -x directly)
git -C "$dir" status
command ws <repo>[/<subdir>] [branch] --no-cd -x <cmd> -- <args...>
```

## Targeting Any Repository

- **Repo in `WS_ROOTS`** (`~/code:~/dotfiles` by default, depth 2): `ws myrepo [branch]`
- **Repo + subdirectory shorthand**: `ws myrepo/app [branch]` (lands in `<worktree>/app` even if `ws.subdir` is unset)
- **Disambiguate duplicate names**: `ws parent/myrepo [branch]` or `ws parent/myrepo/app [branch]`
- **Current repo anywhere on disk**: `ws . [branch]`
- **Arbitrary path anywhere on disk**: `ws /abs/path/to/repo[/subdir] [branch]`
- **Uncloned remote repo**: `ws owner/repo [branch]` or `ws https://github.com/owner/repo [branch]` (auto-clones into `WS_CLONE_DIR`, default `~/code`, or `WS_CLONE_DIR/<owner>/<repo>` on cross-org basename collision)

## Default Subdir & Overrides

- Configure a repo's default landing directory once: `ws subdir <repo> <relpath>` (stored in `git config ws.subdir`, shared across all worktrees) or in `~/.config/ws/config.toml` under `[subdirs]`.
- Override for a single call with `--root` (force worktree root) or `-s`/`--subdir <relpath>`.

## Launching Agents From Interactive Terminals

- `ws <repo>[/<subdir>] [branch] -a [-p "prompt"]` (Antigravity `agy` in current terminal)
- `ws <repo>[/<subdir>] [branch] --claude [-p "prompt"]` (Claude Code `claude`)
- `ws <repo>[/<subdir>] [branch] --codex [-p "prompt"]` (Codex `codex`)
- `ws spawn <repo>[/<subdir>] [branch] [-a|--claude|--codex] [-p "prompt"]` (same, in a new Rex/tmux/zellij window; `-w`/`--new-window` on `ws` is an alias)
- `ws <repo> pr:1234` (PR checkout; hooks skipped by default for safety, pass `--trust-hooks` to opt in)
- `ws` (interactive `fzf` picker across all repos)

## Disk Safety & Cleanup

Pre-flight guards block creation when free disk `< WS_MIN_FREE_GB` (default `20`), free inodes `< WS_MIN_FREE_INODES` (default `500000`), or linked worktrees `>= WS_MAX_WORKTREES` (default `12`; override with `--force-cap`).

- **Inspect active workspaces**: `ws ls [repo]` or `ws repos`
- **Audit exclusive disk usage (excluding hardlinks) & orphans**: `ws disk [repo]`
- **Reclaim orphans & idle build caches (`>= 7d`)**: preview first with `ws gc [repo|--all]`, then apply with `ws gc [repo|--all] --apply` (never deletes dirty worktrees or unpushed commits)
- **Remove a finished workspace**: `ws rm <repo> <branch>` (or `ws rm` from inside it; reaps child processes via `--reap`; pass `-f` for dirty worktrees and `-D` to also delete unmerged branches)
