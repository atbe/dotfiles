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
