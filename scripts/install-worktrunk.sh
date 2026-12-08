#!/usr/bin/env bash
# Install pinned Worktrunk (wt) release binary into ~/.local/bin/wt with
# SHA-256 verification. Supports Linux and macOS on amd64 and arm64.

set -Eeuo pipefail

WT_VERSION="v0.84.0"
BASE_URL="https://github.com/max-sixty/worktrunk/releases/download/${WT_VERSION}"
BIN_DIR="${HOME}/.local/bin"
OUT_PATH="${BIN_DIR}/wt"

if [[ -x "$OUT_PATH" ]] && "$OUT_PATH" --version 2>/dev/null | grep -qF "$WT_VERSION"; then
    printf 'wt %s already installed -> %s\n' "$WT_VERSION" "$OUT_PATH"
    exit 0
fi

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}/${ARCH}" in
    Darwin/arm64|Darwin/aarch64)
        ASSET="worktrunk-aarch64-apple-darwin.tar.xz"
        SHA256="ab996216f12c57803a791cdd94b19b46bc3110c9ae09149512be82bac9f8bed6"
        INNER_DIR="worktrunk-aarch64-apple-darwin"
        ;;
    Darwin/x86_64|Darwin/amd64)
        ASSET="worktrunk-x86_64-apple-darwin.tar.xz"
        SHA256="bf025e6f29efed1186825829f78c02fb7745d88dca6368886fb503ded7b9110d"
        INNER_DIR="worktrunk-x86_64-apple-darwin"
        ;;
    Linux/aarch64|Linux/arm64)
        ASSET="worktrunk-aarch64-unknown-linux-musl.tar.xz"
        SHA256="a6435cc395fe5ac246dbf99285c7dae954f0c267cb2d8b9b3407ca882388498a"
        INNER_DIR="worktrunk-aarch64-unknown-linux-musl"
        ;;
    Linux/x86_64|Linux/amd64)
        ASSET="worktrunk-x86_64-unknown-linux-musl.tar.xz"
        SHA256="6a6b2fe1fc630f94402b931b7120c8feecd6d10761c6f36b3aa913c041c61fd5"
        INNER_DIR="worktrunk-x86_64-unknown-linux-musl"
        ;;
    *)
        printf 'Unsupported platform for worktrunk: %s/%s\n' "$OS" "$ARCH" >&2
        exit 1
        ;;
esac

tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/wt-install.XXXXXX")"
cleanup() { command rm -rf "$tmp_dir"; }
trap cleanup EXIT

archive="${tmp_dir}/${ASSET}"
curl -fsSL "${BASE_URL}/${ASSET}" -o "$archive"

if command -v sha256sum >/dev/null 2>&1; then
    printf '%s  %s\n' "$SHA256" "$archive" | sha256sum -c --status -
elif command -v shasum >/dev/null 2>&1; then
    printf '%s  %s\n' "$SHA256" "$archive" | shasum -a 256 -c --status -
else
    printf 'Neither sha256sum nor shasum found to verify %s\n' "$ASSET" >&2
    exit 1
fi

tar -xJf "$archive" -C "$tmp_dir"
mkdir -p "$BIN_DIR"
install -m 0755 "${tmp_dir}/${INNER_DIR}/wt" "$OUT_PATH"
printf 'Installed wt %s (sha256:%s) -> %s\n' "$WT_VERSION" "${SHA256:0:12}" "$OUT_PATH"
