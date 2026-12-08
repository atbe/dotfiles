package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestEnsureWorkspaceLinksQuiet_CreatesBacksUpAndIsIdempotent(t *testing.T) {
	repo := t.TempDir()
	home := t.TempDir()
	t.Setenv("DOTFILES_BACKUP_DIR", filepath.Join(home, "backups"))

	for _, m := range workspaceLinkMappings() {
		src := filepath.Join(repo, m.Src)
		if strings.HasSuffix(m.Src, "/skills/ws") {
			if err := os.MkdirAll(src, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(src, "SKILL.md"), []byte("# ws\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(src), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(src, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Pre-populate a conflicting regular file to verify backup-before-replace.
	conflictDst := filepath.Join(home, ".config", "worktrunk", "config.toml")
	if err := os.MkdirAll(filepath.Dir(conflictDst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conflictDst, []byte("old = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	changed := ensureWorkspaceLinksQuiet(repo, home)
	if changed != len(workspaceLinkMappings()) {
		t.Fatalf("expected %d symlinks created, got %d", len(workspaceLinkMappings()), changed)
	}

	// Verify skill symlinks exist for all 3 harnesses (agy, claude, codex).
	for _, rel := range []string{".agents/skills/ws/SKILL.md", ".claude/skills/ws/SKILL.md", ".codex/skills/ws/SKILL.md"} {
		if !fileExists(filepath.Join(home, rel)) {
			t.Fatalf("expected ws skill linked at %s", rel)
		}
	}

	// Conflicting file must be backed up.
	backupFile := filepath.Join(home, "backups", ".config", "worktrunk", "config.toml")
	if !fileExists(backupFile) {
		t.Fatalf("expected conflicting config to be backed up at %s", backupFile)
	}

	// Re-run must be a 0-change no-op.
	changed2 := ensureWorkspaceLinksQuiet(repo, home)
	if changed2 != 0 {
		t.Fatalf("expected 0 changes on second run, got %d", changed2)
	}
}

func TestEnsureWorktrunkInstalled_NoOpWhenPinnedVersionPresentAndRunsScriptWhenMissing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}

	repo := t.TempDir()
	home := t.TempDir()
	binDir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Stub installer script that drops a fake wt binary reporting pinnedWorktrunkVersion.
	scriptDir := filepath.Join(repo, "scripts")
	if err := os.MkdirAll(scriptDir, 0o755); err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(scriptDir, "install-worktrunk.sh")
	stubScript := "#!/usr/bin/env bash\nset -e\nmkdir -p \"$HOME/.local/bin\"\ncat <<'EOF' > \"$HOME/.local/bin/wt\"\n#!/usr/bin/env bash\nif [[ \"$1\" == \"--version\" ]]; then echo \"wt " + pinnedWorktrunkVersion + "\"; fi\nEOF\nchmod +x \"$HOME/.local/bin/wt\"\n"
	if err := os.WriteFile(scriptPath, []byte(stubScript), 0o755); err != nil {
		t.Fatal(err)
	}

	// Dry-run plans install without creating wt.
	planned, _, err := ensureWorktrunkInstalled(repo, home, true)
	if err != nil || !planned {
		t.Fatalf("expected dry-run plan, got planned=%v err=%v", planned, err)
	}
	if fileExists(filepath.Join(binDir, "wt")) {
		t.Fatalf("dry-run must not create wt binary")
	}

	// Real run invokes stub installer.
	installed, _, err := ensureWorktrunkInstalled(repo, home, false)
	if err != nil || !installed {
		t.Fatalf("expected install to succeed, got installed=%v err=%v", installed, err)
	}

	// Second run is a fast no-op because pinned version is already installed.
	installed2, _, err := ensureWorktrunkInstalled(repo, home, false)
	if err != nil || installed2 {
		t.Fatalf("expected fast no-op on second run, got installed=%v err=%v", installed2, err)
	}
}

func TestEnsureWorktrunkPlugins_FindsNvmBunCLIsAndIsIdempotent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}

	home := t.TempDir()
	t.Setenv("PATH", "/usr/bin:/bin")

	// Place agy in ~/.local/bin, claude in ~/.nvm/versions/node/v24.19.0/bin, codex in ~/.bun/bin.
	localBin := filepath.Join(home, ".local", "bin")
	nvmBin := filepath.Join(home, ".nvm", "versions", "node", "v24.19.0", "bin")
	bunBin := filepath.Join(home, ".bun", "bin")
	for _, d := range []string{localBin, nvmBin, bunBin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{
		filepath.Join(localBin, "agy"),
		filepath.Join(nvmBin, "claude"),
		filepath.Join(bunBin, "codex"),
	} {
		if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Fake wt binary that creates the expected marker files for each plugin.
	wtPath := filepath.Join(localBin, "wt")
	fakeWT := `#!/usr/bin/env bash
set -e
case "$3" in
  antigravity)
    mkdir -p "$HOME/.gemini/config/plugins/worktrunk"
    ;;
  claude)
    command -v claude >/dev/null
    mkdir -p "$HOME/.claude/plugins"
    echo '{"plugins":{"worktrunk@worktrunk":[]}}' > "$HOME/.claude/plugins/installed_plugins.json"
    ;;
  codex)
    command -v codex >/dev/null
    mkdir -p "$HOME/.codex"
    printf '[plugins."worktrunk@worktrunk"]\n[plugins."worktrunk-markers@worktrunk"]\n' > "$HOME/.codex/config.toml"
    ;;
esac
`
	if err := os.WriteFile(wtPath, []byte(fakeWT), 0o755); err != nil {
		t.Fatal(err)
	}

	n, warns := ensureWorktrunkPlugins(wtPath, home, false)
	if len(warns) != 0 {
		t.Fatalf("unexpected warnings: %v", warns)
	}
	if n != 3 {
		t.Fatalf("expected 3 plugins installed (antigravity, claude, codex), got %d", n)
	}

	// Second call must detect all 3 installed and do 0 work.
	n2, warns2 := ensureWorktrunkPlugins(wtPath, home, false)
	if len(warns2) != 0 || n2 != 0 {
		t.Fatalf("expected 0 plugins on second run, got n=%d warns=%v", n2, warns2)
	}
}
