package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSSHTarget(t *testing.T) {
	tests := []struct {
		raw     string
		wantLbl string
		wantHop string
		wantTgt string
		wantErr bool
	}{
		{"box-1", "box-1", "", "box-1", false},
		{"alice@box-1", "box-1", "", "alice@box-1", false},
		{"bastion->box-2", "box-2", "bastion", "box-2", false},
		{"alice@bastion->bob@box-2", "box-2", "alice@bastion", "bob@box-2", false},
		{"-oProxyCommand=evil", "", "", "", true},
		{"bastion->-oBad", "", "", "", true},
		{"box-1;rm -rf /", "", "", "", true},
		{"a->b->c", "", "", "", true},
		{"", "", "", "", true},
	}
	for _, tc := range tests {
		got, err := parseSSHTarget(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseSSHTarget(%q): expected error, got %+v", tc.raw, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseSSHTarget(%q): unexpected err: %v", tc.raw, err)
			continue
		}
		if got.Label != tc.wantLbl || got.Hop != tc.wantHop || got.Target != tc.wantTgt {
			t.Errorf("parseSSHTarget(%q) = %+v, want label=%q hop=%q target=%q",
				tc.raw, got, tc.wantLbl, tc.wantHop, tc.wantTgt)
		}
	}
}

func TestParseGHHostsYAML(t *testing.T) {
	raw := `
github.com:
    users:
        alice:
            oauth_token: gho_SUPERSECRET_DO_NOT_LEAK
        bob:
            oauth_token: gho_ANOTHERSECRET
    git_protocol: https
    user: alice
    oauth_token: gho_SUPERSECRET_DO_NOT_LEAK
ghe.example.com:
    user: carol
    oauth_token: gho_LEGACY
`
	got := mergeAccounts(parseGHHostsYAML(raw))
	want := []GHAccount{
		{Hostname: "ghe.example.com", User: "carol", TokenKind: "oauth"},
		{Hostname: "github.com", User: "alice", TokenKind: "oauth"},
		{Hostname: "github.com", User: "bob", TokenKind: "oauth"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("idx %d: got %+v, want %+v", i, got[i], want[i])
		}
		if strings.Contains(got[i].String(), "gho_") {
			t.Fatalf("token leaked into account struct: %+v", got[i])
		}
	}
}

func TestParseGHAuthStatus(t *testing.T) {
	raw := `github.com
  ✓ Logged in to github.com account alice (/home/alice/.config/gh/hosts.yml)
  - Active account: true
  - Token: gho_****
ghe.example.com
  ✓ Logged in to ghe.example.com as bob (/home/alice/.config/gh/hosts.yml)
`
	got := mergeAccounts(parseGHAuthStatus(raw))
	want := []GHAccount{
		{Hostname: "ghe.example.com", User: "bob"},
		{Hostname: "github.com", User: "alice"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("idx %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestParseGitHubSSHAuthUser(t *testing.T) {
	if u := parseGitHubSSHAuthUser("Hi alice! You've successfully authenticated, but GitHub does not provide shell access."); u != "alice" {
		t.Fatalf("got %q, want alice", u)
	}
	if u := parseGitHubSSHAuthUser("git@github.com: Permission denied (publickey)."); u != "" {
		t.Fatalf("expected empty user on denial, got %q", u)
	}
}

func TestSelectLogoutTargets(t *testing.T) {
	fleet := []string{"local", "my-laptop.local", "box-1", "bastion->box-2"}

	// Default logout from hosts file skips local and current hostname.
	targets, skipped, err := selectLogoutTargets(fleet, false, "logout", false, "my-laptop")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if len(targets) != 2 || targets[0] != "box-1" || targets[1] != "bastion->box-2" {
		t.Fatalf("unexpected targets: %v", targets)
	}
	if len(skipped) != 2 {
		t.Fatalf("expected 2 skipped local entries, got %v", skipped)
	}

	// --include-local keeps all hosts.
	targets, skipped, err = selectLogoutTargets(fleet, false, "logout", true, "my-laptop")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if len(targets) != 4 || len(skipped) != 0 {
		t.Fatalf("expected all 4 targets, got targets=%v skipped=%v", targets, skipped)
	}

	// --status always includes local hosts.
	targets, skipped, err = selectLogoutTargets(fleet, false, "status", false, "my-laptop")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if len(targets) != 4 || len(skipped) != 0 {
		t.Fatalf("status should include local, got targets=%v skipped=%v", targets, skipped)
	}

	// Only local in hosts file without --include-local returns an error.
	if _, _, err := selectLogoutTargets([]string{"local"}, false, "logout", false, "my-laptop"); err == nil {
		t.Fatalf("expected error when no remote targets remain")
	}

	// Explicit CLI arg "local" is honored.
	targets, _, err = selectLogoutTargets([]string{"local"}, true, "logout", false, "my-laptop")
	if err != nil || len(targets) != 1 || targets[0] != "local" {
		t.Fatalf("expected explicit local to be honored, got targets=%v err=%v", targets, err)
	}
}

func TestRunLocalGHLogoutDryRunAndLogout(t *testing.T) {
	tmpHome := t.TempDir()
	binDir := filepath.Join(tmpHome, "bin")
	ghCfgDir := filepath.Join(tmpHome, ".config", "gh")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(ghCfgDir, 0o700); err != nil {
		t.Fatal(err)
	}

	hostsPath := filepath.Join(ghCfgDir, "hosts.yml")
	hostsContent := `github.com:
    users:
        alice:
            oauth_token: gho_fake_test_token
    git_protocol: https
    user: alice
`
	if err := os.WriteFile(hostsPath, []byte(hostsContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpHome, ".git-credentials"), []byte("https://alice:tok@github.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Fake gh script that reads/deletes hosts.yml in GH_CONFIG_DIR.
	fakeGH := filepath.Join(binDir, "gh")
	script := `#!/bin/sh
if [ "$1" = "auth" ] && [ "$2" = "status" ]; then
  if [ -f "$GH_CONFIG_DIR/hosts.yml" ]; then
    echo "github.com"
    echo "  ✓ Logged in to github.com account alice ($GH_CONFIG_DIR/hosts.yml)"
    exit 0
  fi
  echo "You are not logged into any GitHub hosts." >&2
  exit 1
fi
if [ "$1" = "auth" ] && [ "$2" = "logout" ]; then
  rm -f "$GH_CONFIG_DIR/hosts.yml"
  exit 0
fi
exit 1
`
	if err := os.WriteFile(fakeGH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	t.Setenv("GH_CONFIG_DIR", ghCfgDir)
	t.Setenv("GH_TOKEN", "")
	t.Setenv("GITHUB_TOKEN", "")

	// 1. Dry-run must NOT delete hosts.yml.
	dry := runLocalGHLogout(tmpHome, "test-box", "dry-run", "all", false)
	if !dry.OK || len(dry.WouldLogout) != 1 || dry.WouldLogout[0].User != "alice" {
		t.Fatalf("unexpected dry-run report: %+v", dry)
	}
	if !fileExists(hostsPath) {
		t.Fatalf("dry-run deleted hosts.yml!")
	}
	if len(dry.Warnings) == 0 || !strings.Contains(dry.Warnings[0], ".git-credentials") {
		t.Fatalf("expected .git-credentials warning, got %v", dry.Warnings)
	}

	// 2. Real logout removes hosts.yml and reports clean state.
	out := runLocalGHLogout(tmpHome, "test-box", "logout", "all", false)
	if !out.OK || len(out.LoggedOut) != 1 || len(out.AccountsAfter) != 0 {
		t.Fatalf("unexpected logout report: %+v", out)
	}
	if fileExists(hostsPath) {
		t.Fatalf("expected hosts.yml to be removed after logout")
	}

	// 3. Second logout is idempotent.
	again := runLocalGHLogout(tmpHome, "test-box", "logout", "all", false)
	if !again.OK || len(again.LoggedOut) != 0 || len(again.AccountsAfter) != 0 {
		t.Fatalf("expected clean idempotent second logout, got %+v", again)
	}
}
