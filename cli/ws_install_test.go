package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestEnsureWorkspaceLinksQuiet_CreatesBacksUpAndIsIdempotent(t *testing.T) {
	repo := t.TempDir()
	home := t.TempDir()
	t.Setenv("DOTFILES_BACKUP_DIR", filepath.Join(home, "backups"))

	for _, m := range workspaceLinkMappings() {
		src := filepath.Join(repo, m.Src)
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
