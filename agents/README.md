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

## Common commands

```sh
dotfiles new engineering/code-review --profile work   # scaffold doc & reindex
dotfiles index [personal|work|all]                    # regenerate indexes & verify
dotfiles verify [personal|work|all]                   # run correctness proofs
dotfiles encrypt [personal|work|all]                  # verify, pack, & encrypt (per-profile key)
dotfiles decrypt [personal|work|all]                  # decrypt, verify, & link
dotfiles edit [personal|work] [ai-docs-relpath]       # edit, reindex, & re-encrypt
dotfiles status                                       # identity, proofs, symlinks, hook
dotfiles lock [personal|work|all|--inactive]          # remove decrypted plaintext dirs
```
