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
password to decrypt `agents/<profile>.enc` into `agents/<profile>/` (`0700`
dirs, `0600` files, gitignored and guarded by a `pre-commit` hook), verifies
all progressive-disclosure index & link proofs, and symlinks:

- `~/.claude/CLAUDE.md` -> `agents/<profile>/AGENTS.md` (`claude`)
- `~/.codex/AGENTS.md` -> `agents/<profile>/AGENTS.md` (`codex`)
- `~/.gemini/AGENTS.md` -> `agents/<profile>/AGENTS.md` (`agy`)
- `~/.ai-docs` -> `agents/<profile>/ai-docs` (deterministic progressive-disclosure tree)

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
dotfiles status                         # or: task agents:status   (identity, proofs, symlinks, hook)
dotfiles whoami [set personal|work]     # or: task whoami
dotfiles lock [--inactive]              # or: task agents:lock     (remove decrypted plaintext dirs)
```

## xagent (cross-model subagent delegation)

[atbe/xagent](https://github.com/atbe/xagent) is a zero-dependency Go CLI and stdio MCP server that lets `claude`,
`codex`, and `agy` delegate subagents to alternative model families using your
already logged-in CLI accounts (no extra API keys).

`./setup.sh` downloads and SHA-256-verifies the pinned `atbe/xagent` release
binary into `~/.local/bin/xagent`. Run `xagent update && xagent verify` to
upgrade, `xagent doctor --deep` to verify all three CLIs and accounts, or
`xagent install-mcp` to register it globally across `claude`, `codex`, and `agy`.

## agent-guard (cross-CLI mechanical guardrails)

`guardrails/` builds a `<3ms` static Go Bash-AST hook binary (`agent-guard`)
into `~/.local/bin/agent-guard` for Claude Code, Codex, and AGY (`PreToolUse`
and `PostToolUse`): shell-safety AST rules, `git commit`/`gh pr` em-dash checks,
dirty `git reset --hard` protection, and optional policy-driven pre-merge gates
(`~/.config/agent-guardrails/policy.json`). Run `agent-guard install-hooks`.

## agy-fleet

`agy-fleet/` is a small Go CLI for running many `agy` (Antigravity CLI)
sessions in tmux across machines: sign every machine in to a new Google
account, finish Slack MCP sign-ins over SSH, check plugins, and restart
sessions back onto their own conversations. `./setup.sh` and `task cli:build`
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
