#!/usr/bin/env bash
# Set up this machine from this dotfiles checkout (replaces makesymlinks.sh).
#
# Seeds ~/whoami if missing, symlinks OS + global dotfiles into $HOME (backing
# up conflicts to ~/dotfiles_old/<timestamp>/), decrypts the active profile's
# agent rules (personal or work) and links them for claude, codex, and agy,
# builds the Go CLIs into ~/.local/bin, and installs the git pre-commit guard.
#
# Usage:
#   ./setup.sh                      run full setup (prompts for decrypt password)
#   ./setup.sh --dry-run            preview all changes, touch nothing
#   ./setup.sh --skip-agents        link dotfiles without decrypting agent rules
#   ./setup.sh --profile personal   override ~/whoami profile for this run
#   ./setup.sh -h                   show help

set -Eeuo pipefail

dotfiles_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Include standard Go / Homebrew install locations so setup.sh works in non-login shells.
for dir in \
    "$HOME/.local/bin" \
    "/opt/homebrew/bin" \
    "/usr/local/bin" \
    "/usr/local/go/bin" \
    "/home/linuxbrew/.linuxbrew/bin"; do
    if [[ -d "$dir" ]] && [[ ":$PATH:" != *":$dir:"* ]]; then
        export PATH="$dir:$PATH"
    fi
done

if ! command -v go >/dev/null 2>&1; then
    printf 'Error: Go is required to build the dotfiles CLI.\n' >&2
    case "$(uname -s)" in
        Darwin) printf 'Install with: brew install go   (or run: task check:env)\n' >&2 ;;
        Linux)  printf 'Install with: task check:env    (or https://go.dev/dl/)\n' >&2 ;;
        *)      printf 'Install Go from https://go.dev/dl/\n' >&2 ;;
    esac
    exit 1
fi

dry_run=false
for arg in "$@"; do
    case "$arg" in
        -n|--dry-run) dry_run=true ;;
    esac
done

if $dry_run; then
    tmp_bin="$(mktemp "${TMPDIR:-/tmp}/dotfiles-cli.XXXXXX")"
    trap 'rm -f "$tmp_bin"' EXIT
    (cd "$dotfiles_dir/cli" && CGO_ENABLED=0 go build -o "$tmp_bin" .)
    "$tmp_bin" setup --repo "$dotfiles_dir" "$@"
else
    bin_dir="$HOME/.local/bin"
    mkdir -p "$bin_dir"
    tmp_dotfiles="$bin_dir/.dotfiles.tmp.$$"
    (cd "$dotfiles_dir/cli" && CGO_ENABLED=0 go build -o "$tmp_dotfiles" .)
    mv -f "$tmp_dotfiles" "$bin_dir/dotfiles"
    exec "$bin_dir/dotfiles" setup --repo "$dotfiles_dir" "$@"
fi
