# dotfiles

Personal and work shell, editor, Git, tmux, fish, k9s, and AI agent
configuration for Linux and macOS (arm64 and amd64). Shared configuration lives
in `global`; platform-specific files live in `linux` and `mac`.

## Quick start

```sh
# Check/install dependencies (Go, Task, core CLI tools, hooks)
task check:env

# Link dotfiles, seed ~/whoami if missing, decrypt & link agent rules + ~/.ai-docs
./setup.sh            # or: task setup
./setup.sh --dry-run  # preview without modifying files
```

The k9s config (mouse enabled, `NODE` column hidden, pods sorted by age) lives in
`global/k9s` and links to `~/.config/k9s`. Setup also pins k9s to open on all
namespaces for the current kube context; re-run `global/k9s/lock-all-ns.sh`
after connecting a new cluster (`--unlock` to undo).

## Encrypted agent rules & progressive disclosure (`~/.ai-docs`)

`agents/` stores password-encrypted (`Argon2id` + `AES-256-GCM`) bundles for
two profiles, each with its own independent encryption password:

- `agents/personal.enc` (used when `~/whoami` has `device=personal`)
- `agents/work.enc` (used when `~/whoami` has `device=work`)

When `./setup.sh` runs, it reads `~/whoami` (seeding it with your name,
hostname, OS, arch, and device profile if missing), prompts for that profile's
password once to decrypt `agents/<profile>.enc` into `agents/<profile>/` (`0700`
dirs, `0600` files, gitignored and guarded by a `pre-commit` hook), caches the
verified password locally at `~/.config/dotfiles/keys/<profile>.key` (`0700`
dir, `0600` file, outside git), verifies all progressive-disclosure index & link
proofs, installs the background auto-sync daemon, and symlinks:

- `~/.claude/CLAUDE.md` -> `agents/<profile>/AGENTS.md` (`claude`)
- `~/.codex/AGENTS.md` -> `agents/<profile>/AGENTS.md` (`codex`)
- `~/.gemini/AGENTS.md` -> `agents/<profile>/AGENTS.md` (`agy`)
- `~/.ai-docs` -> `agents/<profile>/ai-docs` (deterministic progressive-disclosure tree)
- `~/.config/agent-guardrails/policy.json` -> `agents/<profile>/guardrails.json` (when present)

See `agents/README.md` for the leaf doc frontmatter contract and the 7
deterministic correctness invariants checked by `dotfiles verify`.

### Common CLI / Task commands

```sh
dotfiles new topic/doc --profile work   # or: task agents:new -- topic/doc --profile work
dotfiles index                          # or: task agents:index    (rebuild INDEX.md & AGENTS.md index)
dotfiles verify                         # or: task agents:verify   (prove schema, links, anchors, reachability, hashes)
dotfiles encrypt                        # or: task agents:encrypt  (verify, pack, encrypt per profile)
dotfiles decrypt [all]                  # or: task agents:decrypt  (decrypt, verify, & link)
dotfiles edit [profile] [doc]           # or: task agents:edit     (decrypt, edit, reindex, re-encrypt)
dotfiles status                         # or: task agents:status   (identity, proofs, symlinks, hook, auto-sync)
dotfiles sync [--dry-run] [--json]      # or: task agents:sync     (fetch origin/main, auto-decrypt, heal links)
dotfiles sync-daemon install|status     # or: task agents:sync-daemon -- status (persistent 2m timer)
dotfiles whoami [set personal|work]     # or: task whoami
dotfiles lock [--inactive] [--purge-keys] # or: task agents:lock   (remove plaintext dirs and optional cached keys)
```

### Auto-sync, local password cache, & durable daemon

- **Password cache**: Successful `dotfiles decrypt`, `dotfiles encrypt`, and `./setup.sh` runs cache the verified key at `~/.config/dotfiles/keys/<profile>.key` (`0700` dir, `0600` file, never inside the git repo; pass `--no-save-key` to opt out, `--prompt` on `encrypt` to rotate, or `dotfiles lock --purge-keys` to remove). Key files with group/world permissions are refused.
- **Safe background sync (`dotfiles sync`)**: Acquires an exclusive non-blocking flock (`~/.cache/dotfiles/sync.lock`), runs `git fetch origin main`, fast-forwards only on a clean `main` checkout, reads `origin/main:agents/<profile>.enc` on feature branches without touching git state, refuses to clobber un-encrypted local edits in `agents/<profile>/` (unless `--force-decrypt`), runs `dotfiles verify` BEFORE swapping `agents/<profile>/` atomically, and heals symlinks + harness guards.
- **Reboot-durable daemon (`dotfiles sync-daemon install`)**: Installs a persistent `2m` `systemd --user` timer (`dotfiles-sync.timer` with `Persistent=true` and `Linger=yes` on Linux) or `launchd` LaunchAgent (`dev.atbe.dotfiles-sync` on macOS). Check status anytime with `dotfiles sync-daemon status` or `dotfiles status`.

## Agent workspaces (wt + ws)

Parallel agent workspaces use [Worktrunk (`wt`)](https://worktrunk.dev) for managed
Git worktrees paired with `ws`, a thin cross-repo wrapper in `scripts/ws-core`
and `global/ws/ws.sh`. Worktrees live in `<repo>.wt/<branch>` next to each
canonical repo, share the `.git` object store, copy small local `.env`/`.dev.vars`
files in `pre-start` (`scripts/ws-bootstrap`), and warm Bun dependencies in
`post-start`.

Install or refresh on any machine with `task ws:install` (or `./scripts/install-ws.sh`).

```sh
ws                              # Pick any active workspace across ~/code and ~/dotfiles
ws myrepo                       # Spin up fresh slot (ws-1, ws-2, ...) and cd in
ws myrepo -a                    # Fresh slot + launch Antigravity (agy)
ws myrepo fix-auth --claude     # Create/switch branch + launch Claude Code
ws myrepo pr:123 --codex        # Check out PR #123 (hooks off) + launch Codex
ws owner/repo feat-x            # Clone if missing, then open workspace
ws subdir myrepo app            # Always land in <worktree>/app for myrepo (--root overrides)
ws ls                           # Fast parallel cross-repo dashboard + disk headroom
ws disk [myrepo]                # Exclusive disk size (no hardlink inflation), inodes, orphans
ws gc --all [--apply]           # Preview or reclaim idle build caches, orphans, merged worktrees
ws rm [-f] [-D]                 # Remove worktree (reaps background procs) and return to main
ws prune --all --dry-run        # Preview merged/stale worktrees via Worktrunk
```

## xagent (cross-model subagent delegation)

[atbe/xagent](https://github.com/atbe/xagent) is a zero-dependency Go CLI and stdio MCP server that lets `claude`,
`codex`, and `agy` delegate subagents to alternative model families using your
already logged-in CLI accounts (no extra API keys).

`./setup.sh` downloads and SHA-256-verifies the pinned `atbe/xagent` release
binary into `~/.local/bin/xagent`. Run `xagent update && xagent verify` to
upgrade, `xagent doctor --deep` to verify all three CLIs and accounts, or
`xagent install-mcp` to register it globally across `claude`, `codex`, and `agy`.

## subhop (Claude & AGY subscription switcher)

[atbe/subhop](https://github.com/atbe/subhop) is a zero-dependency Go CLI that
switches saved Claude Code and Antigravity (`agy`) accounts, inspects live
quotas, transfers encrypted vaults across machines, and reloads live `rex`/`tmux`
`agy` sessions with exact conversation-ID resume and preserved startup flags.

`./setup.sh` (and `dotfiles sync`) downloads and SHA-256-verifies the pinned
`atbe/subhop` release binary into `~/.local/bin/subhop` without downgrading
newer manually upgraded installs. Run `subhop status`, `subhop use agy <acct> --reload`,
or `subhop upgrade && subhop verify`.

## agent-guard (cross-CLI mechanical guardrails)

`guardrails/` builds a `<3ms` static Go Bash-AST hook binary (`agent-guard`)
into `~/.local/bin/agent-guard` for Claude Code, Codex, and AGY (`PreToolUse`,
`PostToolUse`, and AGY `Stop`): shell-safety AST rules, `git commit`/`gh pr`
em-dash checks, dirty `git reset --hard` protection, optional policy-driven
pre-merge gates (`~/.config/agent-guardrails/policy.json`), and bounded
auto-resume for transient AGY upstream API errors (such as HTTP 404
`NOT_FOUND: Requested entity was not found`, 5xx, and stream resets) plus
quota/rate-limit reset scheduling (`quota-wait` handoff to `agy-fleet auto-resume`). Run
`agent-guard install-hooks`.

## agy-fleet

`agy-fleet/` is a small Go CLI for running many `agy` (Antigravity CLI)
sessions in tmux across machines: sign every machine in to a new Google
account, finish Slack MCP sign-ins over SSH, check plugins, restart
sessions back onto their own conversations, audit cross-host parity, and
inspect or switch `subhop` accounts fleet-wide (`agy-fleet subhop status`
and AGY-only `agy-fleet subhop switch <email|best> [--host H | --low-below 15%] [--reload] [--dry-run]`),
and auto-resume quota/rate-limited `agy` sessions once their reset window clears
(`agy-fleet auto-resume install|status|tick`, backed by a 30s systemd user timer
or LaunchAgent; disable via `AGY_AUTO_RESUME_DISABLE=1`). `./setup.sh` and `task cli:build`
build it into `~/.local/bin` (along with Linux amd64/arm64 binaries). Run
`agy-fleet --help`.

Machines come from `$AGY_FLEET_HOSTS` or `~/.config/agy-fleet/hosts` (one ssh
host per line, `local` for this machine); host names stay out of this repo.
`cd agy-fleet && go test ./...` runs it end to end against real tmux and checks
the recorded traces against TLA+ models with
[everystate](https://github.com/mattzcarey/everystate); see
`agy-fleet/spec/README.md`. `agy-fleet/sim/run.sh` runs it over real ssh
against a simulated two-machine fleet (arm64 and amd64) in Docker.

## Linux

From this checkout, run:

```sh
./linux/setup.sh
```

The bootstrap installs the packages used by the Linux configuration, installs
Go, runs `./setup.sh`, and initializes the zsh, tmux, Vim/Neovim, and fish
plugin managers. It is safe to re-run.

## macOS

Install Homebrew first, then install packages and run setup:

```sh
brew bundle --file=brew/Brewfile
task check:env
./setup.sh
```
