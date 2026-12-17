package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureRexConfigSelfHealRepairsDriftedRegularFile(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "dotfiles")
	home := filepath.Join(tmp, "home")

	src := filepath.Join(repo, "global", "rex", "init.lua")
	if err := os.MkdirAll(filepath.Dir(src), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("-- canonical\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	dst := filepath.Join(home, ".config", "rex", "init.lua")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("-- old copy\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Keep PATH empty so findRexCLI doesn't try to reload the host's live Rex server during unit test.
	t.Setenv("PATH", "")

	linkUpdated, reloaded := ensureRexConfigSelfHeal(repo, home, false)
	if !linkUpdated {
		t.Fatalf("expected linkUpdated=true for drifted regular file")
	}
	if reloaded {
		t.Fatalf("expected reloaded=false when rex binary is absent")
	}

	target, err := os.Readlink(dst)
	if err != nil {
		t.Fatalf("expected symlink at %s: %v", dst, err)
	}
	if target != src {
		t.Fatalf("symlink target=%q, want %q", target, src)
	}

	// Second call is an idempotent no-op.
	linkUpdated2, _ := ensureRexConfigSelfHeal(repo, home, false)
	if linkUpdated2 {
		t.Fatalf("expected idempotent no-op on already-linked init.lua")
	}
}

func TestEnsureRexConfigSelfHealReloadsOncePerContentHash(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "dotfiles")
	home := filepath.Join(tmp, "home")
	binDir := filepath.Join(tmp, "bin")
	logPath := filepath.Join(tmp, "rex.log")

	src := filepath.Join(repo, "global", "rex", "init.lua")
	if err := os.MkdirAll(filepath.Dir(src), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("-- v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(home, ".config", "rex", "init.lua")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(src, dst); err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeRex := filepath.Join(binDir, "rex")
	script := "#!/bin/sh\necho \"$*\" >> " + logPath + "\nexit 0\n"
	if err := os.WriteFile(fakeRex, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)

	// Even with gitUpdated=false and symlink already intact, unseen content hash triggers reload.
	linkUpdated, reloaded := ensureRexConfigSelfHeal(repo, home, false)
	if linkUpdated || !reloaded {
		t.Fatalf("first call: linkUpdated=%v reloaded=%v, want false/true", linkUpdated, reloaded)
	}

	// Second call with same content hash is an idempotent no-op (zero rex invocations).
	linkUpdated, reloaded = ensureRexConfigSelfHeal(repo, home, false)
	if linkUpdated || reloaded {
		t.Fatalf("second call: linkUpdated=%v reloaded=%v, want false/false", linkUpdated, reloaded)
	}

	// Changing init.lua content triggers a reload again.
	if err := os.WriteFile(src, []byte("-- v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, reloaded = ensureRexConfigSelfHeal(repo, home, false)
	if !reloaded {
		t.Fatalf("expected reload after init.lua content changed")
	}
}
