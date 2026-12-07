# Encrypted Agent Rules & `~/.ai-docs`

This directory stores password-encrypted (`Argon2id` + `AES-256-GCM`) bundles
for two independent profiles, each with its own encryption password:

- `personal.enc` - used on machines where `~/whoami` has `device=personal`
- `work.enc` - used on work machines (`device=work` in `~/whoami`)

Each bundle unpacks into a gitignored, `pre-commit`-guarded directory (`0700`
dirs, `0600` files) with progressive disclosure:

```text
agents/<profile>/
  AGENTS.md                 -> linked to ~/.claude/CLAUDE.md, ~/.codex/AGENTS.md, ~/.gemini/AGENTS.md
  ai-docs/                  -> linked to ~/.ai-docs
    INDEX.md                (generated deterministic root index + manifest-sha256)
    <topic>/
      _meta.yaml            (optional: title, summary, when)
      INDEX.md              (generated deterministic topic index + manifest-sha256)
      <doc>.md              (leaf doc with required title, summary, when frontmatter)
```

## Leaf doc frontmatter contract

Every leaf doc in `ai-docs/**/*.md` (kebab-case filename) starts with:

```yaml
---
title: Code Review
summary: Checklist for reviewing pull requests.
when: When reviewing a PR, diff, or design change.
---
```

## Deterministic indexing & correctness proofs

`dotfiles verify` proves 7 invariants over the tree (and `dotfiles encrypt`
runs it as a gate before encrypting):

1. `AGENTS.md` progressive-disclosure block is present and byte-for-byte fresh
2. Kebab-case naming hygiene (no stray non-markdown files, no empty subdirs)
3. Required frontmatter (`title`, `summary`, `when`) + no duplicate titles per dir
4. Zero dangling references (`~/.ai-docs/...` and relative `.md` links) and valid `#anchors`
5. 100% reachability from `AGENTS.md` (zero orphan `.md` files)
6. Every `INDEX.md` matches the deterministic generator byte-for-byte
7. Every embedded `manifest-sha256` matches the canonical tree content hash

## Local password cache & automatic background sync

- On successful `dotfiles decrypt`, `dotfiles encrypt`, or `./setup.sh`, the verified passphrase is saved at `~/.config/dotfiles/keys/<profile>.key` (`0700` dir, `0600` file, outside the git repo). Pass `--no-save-key` to skip caching, `--prompt` on `encrypt` to rotate, or `dotfiles lock --purge-keys` to delete cached keys.
- `dotfiles sync` safely fetches `origin/main`, fast-forwards clean `main` (or reads `origin/main:agents/<profile>.enc` on feature branches without touching git state), verifies the decrypted bundle BEFORE atomically swapping `agents/<profile>/`, and refuses to clobber un-encrypted local edits unless `--force-decrypt` is passed.
- `dotfiles sync-daemon install` installs a reboot-durable `2m` background timer (`systemd --user` `dotfiles-sync.timer` + `Linger=yes` on Linux; `~/Library/LaunchAgents/dev.atbe.dotfiles-sync.plist` on macOS).

## Common commands

```sh
dotfiles new engineering/code-review --profile work   # scaffold doc & reindex
dotfiles index [personal|work|all]                    # regenerate indexes & verify
dotfiles verify [personal|work|all]                   # run correctness proofs
dotfiles encrypt [personal|work|all] [--prompt]       # verify, pack, & encrypt (reuses cached key)
dotfiles decrypt [personal|work|all] [--no-save-key]  # decrypt, verify, cache key, & link
dotfiles sync [--dry-run] [--force-decrypt] [--json]  # fetch, auto-decrypt, & heal symlinks
dotfiles sync-daemon install|status|uninstall         # manage reboot-durable 2m sync timer
dotfiles edit [personal|work] [ai-docs-relpath]       # edit, reindex, & re-encrypt
dotfiles status                                       # identity, proofs, symlinks, hook, auto-sync
dotfiles lock [personal|work|all|--inactive] [--purge-keys] # remove plaintext dirs (& optional keys)
```
