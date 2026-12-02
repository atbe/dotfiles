# Preferred LLM CLI settings. Sourced by ~/.zshenv and ~/.bashrc so every
# shell, including non-interactive `ssh host agy ...` runs, picks them up.

# Auto-compact conversations at this many tokens.
export LLM_AUTO_COMPACT_TOKENS=250000
# Claude Code: takes precedence over autoCompactWindow in ~/.claude/settings.json.
export CLAUDE_CODE_AUTO_COMPACT_WINDOW=$LLM_AUTO_COMPACT_TOKENS
# Antigravity CLI (agy): has no settings-file key for this.
export AGY_CLI_AUTO_COMPACT_OVERRIDE=$LLM_AUTO_COMPACT_TOKENS
