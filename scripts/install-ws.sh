#!/usr/bin/env bash
# Install Worktrunk (wt), optional pinned fzf, and link the ws workspace tooling
# from ~/dotfiles. Safe to re-run (idempotent) and backs up conflicting regular
# config files instead of overwriting them.

set -Eeuo pipefail

dotfiles_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bin_dir="${HOME}/.local/bin"
xdg_cfg="${XDG_CONFIG_HOME:-${HOME}/.config}"

mkdir -p \
    "$bin_dir" \
    "${xdg_cfg}/worktrunk" \
    "${xdg_cfg}/ws" \
    "${HOME}/.agents/skills" \
    "${HOME}/.claude/skills" \
    "${HOME}/.codex/skills"

safe_link() {
    local src="$1" dst="$2"
    if [[ -L "$dst" ]]; then
        local cur=""
        cur="$(readlink "$dst" || true)"
        if [[ "$cur" == "$src" ]]; then
            return 0
        fi
    elif [[ -e "$dst" ]]; then
        local backup="${dst}.bak.$(date +%Y%m%d-%H%M%S)"
        mv "$dst" "$backup"
        printf 'Backed up existing %s -> %s\n' "$dst" "$backup"
    fi
    ln -sfn "$src" "$dst"
}

# 1. Install pinned Worktrunk (wt) binary with SHA-256 verification.
"${dotfiles_dir}/scripts/install-worktrunk.sh"

# 2. Link Worktrunk config and ws binaries/shell wrappers.
safe_link "${dotfiles_dir}/global/worktrunk/config.toml" "${xdg_cfg}/worktrunk/config.toml"
safe_link "${dotfiles_dir}/global/ws/ws.sh" "${xdg_cfg}/ws/ws.sh"
safe_link "${dotfiles_dir}/global/ws/ws.fish" "${xdg_cfg}/ws/ws.fish"

chmod +x \
    "${dotfiles_dir}/scripts/ws-core" \
    "${dotfiles_dir}/scripts/ws-bootstrap" \
    "${dotfiles_dir}/scripts/wt-spawn" \
    "${dotfiles_dir}/scripts/install-worktrunk.sh"

safe_link "${dotfiles_dir}/scripts/ws-core" "${bin_dir}/ws-core"
safe_link "${dotfiles_dir}/scripts/ws-core" "${bin_dir}/ws"
safe_link "${dotfiles_dir}/scripts/ws-bootstrap" "${bin_dir}/ws-bootstrap"
safe_link "${dotfiles_dir}/scripts/wt-spawn" "${bin_dir}/wt-spawn"
safe_link "${dotfiles_dir}/global/skills/ws" "${HOME}/.agents/skills/ws"
safe_link "${dotfiles_dir}/global/skills/ws" "${HOME}/.claude/skills/ws"
safe_link "${dotfiles_dir}/global/skills/ws" "${HOME}/.codex/skills/ws"

printf 'Linked Worktrunk config (%s/worktrunk/config.toml), ws tooling, and agent skills\n' "$xdg_cfg"

# 3. Install Worktrunk agent plugins when the corresponding CLIs are present.
# Augment PATH with NVM/Bun/Homebrew so non-login shells find claude/codex/agy.
for d in "${HOME}/.bun/bin" "/opt/homebrew/bin" "/home/linuxbrew/.linuxbrew/bin" "/usr/local/bin"; do
    [[ -d "$d" ]] && [[ ":$PATH:" != *":$d:"* ]] && PATH="${d}:${PATH}"
done
for d in "${HOME}"/.nvm/versions/node/*/bin; do
    [[ -d "$d" ]] && [[ ":$PATH:" != *":$d:"* ]] && PATH="${d}:${PATH}"
done
export PATH

wt_bin="${bin_dir}/wt"
if [[ -x "$wt_bin" ]]; then
    install_plugin() {
        local cli="$1" plugin="$2"
        if ! command -v "$cli" >/dev/null 2>&1; then
            return 0
        fi
        local out=""
        if ! out="$("$wt_bin" config plugins "$plugin" install -y 2>&1)"; then
            local lower_out=""
            lower_out="$(printf '%s' "$out" | tr '[:upper:]' '[:lower:]')"
            if [[ "$plugin" == "claude" ]] && [[ "$lower_out" == *"unknown option '--marketplace'"* || "$lower_out" == *"unknown flag: --marketplace"* || "$lower_out" == *"unrecognized option '--marketplace'"* || "$lower_out" == *"unknown option: --marketplace"* ]]; then
                "$cli" plugin marketplace add max-sixty/worktrunk >/dev/null 2>&1 || true
                local claude_cfg="${CLAUDE_CONFIG_DIR:-${HOME}/.claude}"
                if "$cli" plugin install worktrunk@worktrunk >/dev/null 2>&1 && grep -q "worktrunk@worktrunk" "${claude_cfg}/plugins/installed_plugins.json" 2>/dev/null; then
                    return 0
                fi
            fi
            printf 'Warning: wt plugin install failed for %s: %s\n' "$plugin" "$out" >&2
        fi
    }
    install_plugin agy antigravity
    install_plugin claude claude
    install_plugin codex codex

    # Prune Claude-only `wt-switch-create` skill from agy and codex Worktrunk plugins
    # while keeping the `worktrunk` reference skill and hooks intact.
    rm -rf "${HOME}/.gemini/config/plugins/worktrunk/skills/wt-switch-create"
    for wt_skill in "${HOME}"/.codex/plugins/cache/worktrunk/*/*/skills/wt-switch-create; do
        if [[ -e "$wt_skill" ]]; then
            rm -rf "$wt_skill"
        fi
    done
fi
