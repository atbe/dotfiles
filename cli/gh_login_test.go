package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClassifyGHTokenPrefix(t *testing.T) {
	cases := map[string]string{
		"github_pat_11ABC": "fine-grained",
		"gho_12345":        "oauth",
		"ghp_12345":        "classic-pat",
		"ghu_12345":        "app-user",
		"ghs_12345":        "app-install",
		"weird_token":      "other",
		"":                 "",
	}
	for tok, want := range cases {
		if got := classifyGHTokenPrefix(tok); got != want {
			t.Errorf("classifyGHTokenPrefix(%q) = %q, want %q", tok, got, want)
		}
	}
}

func TestValidateScopedGHToken(t *testing.T) {
	ctx := context.Background()

	// Helper to spin up mock GitHub API.
	newMock := func(oauthScopes string, personalPrivateJSON string, orgStatus int, orgJSON string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if oauthScopes != "" {
				w.Header().Set("X-OAuth-Scopes", oauthScopes)
			}
			switch r.URL.Path {
			case "/user":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"login":"alice"}`))
			case "/user/repos":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(personalPrivateJSON))
			case "/orgs/acme-org/repos":
				w.WriteHeader(orgStatus)
				_, _ = w.Write([]byte(orgJSON))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
	}

	// 1. Classic OAuth token is rejected by default.
	srv := newMock("repo, read:org", `[]`, http.StatusOK, `[{"full_name":"acme-org/app"}]`)
	defer srv.Close()
	if _, err := validateScopedGHToken(ctx, srv.Client(), srv.URL, "gho_broadtoken", "acme-org", false); err == nil {
		t.Fatalf("expected gho_ token to be rejected")
	}

	// 2. Fine-grained token with personal private repo access is rejected.
	srvPersonal := newMock("", `[{"full_name":"alice/secret-personal"}]`, http.StatusOK, `[{"full_name":"acme-org/app"}]`)
	defer srvPersonal.Close()
	if _, err := validateScopedGHToken(ctx, srvPersonal.Client(), srvPersonal.URL, "github_pat_personal_leak", "acme-org", false); err == nil || !strings.Contains(err.Error(), "alice/secret-personal") {
		t.Fatalf("expected personal private repo leak rejection, got err=%v", err)
	}

	// 3. Fine-grained token without target org access is rejected.
	srvNoOrg := newMock("", `[]`, http.StatusForbidden, `{"message":"Resource not accessible"}`)
	defer srvNoOrg.Close()
	if _, err := validateScopedGHToken(ctx, srvNoOrg.Client(), srvNoOrg.URL, "github_pat_wrong_org", "acme-org", false); err == nil {
		t.Fatalf("expected missing target org access rejection")
	}

	// 4. Valid org-scoped Fine-Grained PAT passes all checks.
	srvGood := newMock("", `[]`, http.StatusOK, `[{"full_name":"acme-org/app"}]`)
	defer srvGood.Close()
	chk, err := validateScopedGHToken(ctx, srvGood.Client(), srvGood.URL, "github_pat_org_only_ok", "acme-org", false)
	if err != nil {
		t.Fatalf("expected valid org-scoped PAT to pass, got err=%v", err)
	}
	if chk.User != "alice" || chk.TokenKind != "fine-grained" || chk.PersonalPrivateRepos != 0 || !chk.TargetOrgPrivateOK {
		t.Fatalf("unexpected preflight check: %+v", chk)
	}
}

func TestRunLocalGHLoginReplacesOAuthWithFineGrained(t *testing.T) {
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
	initial := `github.com:
    users:
        alice:
            oauth_token: gho_old_broad_token
    git_protocol: https
    user: alice
`
	if err := os.WriteFile(hostsPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	fakeGH := filepath.Join(binDir, "gh")
	script := `#!/bin/sh
if [ "$1" = "auth" ] && [ "$2" = "status" ]; then
  if [ -f "$GH_CONFIG_DIR/hosts.yml" ]; then
    echo "github.com"
    echo "  ✓ Logged in to github.com account alice ($GH_CONFIG_DIR/hosts.yml)"
    exit 0
  fi
  exit 1
fi
if [ "$1" = "auth" ] && [ "$2" = "logout" ]; then
  rm -f "$GH_CONFIG_DIR/hosts.yml"
  exit 0
fi
if [ "$1" = "auth" ] && [ "$2" = "login" ]; then
  read tok
  cat > "$GH_CONFIG_DIR/hosts.yml" <<EOF
github.com:
    users:
        alice:
            oauth_token: $tok
    git_protocol: https
    user: alice
EOF
  exit 0
fi
if [ "$1" = "config" ] && [ "$2" = "set" ]; then
  exit 0
fi
exit 1
`
	if err := os.WriteFile(fakeGH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	t.Setenv("GH_CONFIG_DIR", ghCfgDir)

	// Dry-run preserves old oauth token.
	dry := runLocalGHLogin(tmpHome, "test-box", "dry-run", "github.com", nil)
	if !dry.OK || len(dry.AccountsBefore) != 1 || dry.AccountsBefore[0].TokenKind != "oauth" {
		t.Fatalf("unexpected dry-run: %+v", dry)
	}

	// Real login replaces oauth with fine-grained token from stdin.
	res := runLocalGHLogin(tmpHome, "test-box", "login", "github.com", []byte("github_pat_scoped_test"))
	if !res.OK || len(res.AccountsAfter) != 1 || res.AccountsAfter[0].TokenKind != "fine-grained" {
		t.Fatalf("unexpected login result: %+v", res)
	}
}

func TestGHProtocolDetectors(t *testing.T) {
	if !ghGlobalConfigUsesSSH("version: 1\ngit_protocol: ssh\n") {
		t.Fatalf("expected ssh in config.yml to be detected")
	}
	if !ghGlobalConfigUsesSSH("git_protocol: \"ssh\" # comment\n") {
		t.Fatalf("expected quoted ssh with comment to be detected")
	}
	if ghGlobalConfigUsesSSH("version: 1\n# git_protocol: ssh\ngit_protocol: https\n") {
		t.Fatalf("did not expect https config.yml to trigger ssh detection")
	}

	hostsYAML := `github.com:
    git_protocol: ssh
    users:
        alice:
            oauth_token: gho_test
            git_protocol: ssh
    user: alice
ghe.example.com:
    git_protocol: https
    users:
        bob:
            oauth_token: gho_test2
            git_protocol: ssh
clean.example.com:
    git_protocol: https
`
	got := ghHostsUsingSSH(hostsYAML)
	want := []string{"ghe.example.com", "github.com"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("ghHostsUsingSSH() = %v, want %v", got, want)
	}
}

func TestEnsureGHHTTPSProtocol(t *testing.T) {
	tmpHome := t.TempDir()
	binDir := filepath.Join(tmpHome, "bin")
	ghCfgDir := filepath.Join(tmpHome, ".config", "gh")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(ghCfgDir, 0o700); err != nil {
		t.Fatal(err)
	}

	configPath := filepath.Join(ghCfgDir, "config.yml")
	hostsPath := filepath.Join(ghCfgDir, "hosts.yml")
	logPath := filepath.Join(tmpHome, "gh-calls.log")

	if err := os.WriteFile(configPath, []byte("version: 1\ngit_protocol: ssh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hostsPath, []byte("github.com:\n    git_protocol: ssh\n    user: alice\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	fakeGH := filepath.Join(binDir, "gh")
	script := `#!/bin/sh
echo "$@" >> "` + logPath + `"
if [ "$1" = "config" ] && [ "$2" = "set" ] && [ "$3" = "git_protocol" ] && [ "$4" = "https" ]; then
  if [ "$5" = "-h" ] && [ "$6" = "github.com" ]; then
    printf "github.com:\n    git_protocol: https\n    user: alice\n" > "$GH_CONFIG_DIR/hosts.yml"
    exit 0
  fi
  printf "version: 1\ngit_protocol: https\n" > "$GH_CONFIG_DIR/config.yml"
  exit 0
fi
exit 1
`
	if err := os.WriteFile(fakeGH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	t.Setenv("GH_CONFIG_DIR", ghCfgDir)

	// 1. Dry-run reports both without executing gh.
	plan, err := ensureGHHTTPSProtocol(tmpHome, true)
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if strings.Join(plan, ",") != "global,github.com" {
		t.Fatalf("dry-run targets = %v, want [global github.com]", plan)
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not invoke gh")
	}

	// 2. Real run heals both global and github.com.
	healed, err := ensureGHHTTPSProtocol(tmpHome, false)
	if err != nil {
		t.Fatalf("heal failed: %v", err)
	}
	if strings.Join(healed, ",") != "global,github.com" {
		t.Fatalf("healed = %v, want [global github.com]", healed)
	}

	// 3. Re-running is a zero-subprocess no-op.
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	again, err := ensureGHHTTPSProtocol(tmpHome, false)
	if err != nil {
		t.Fatalf("second heal failed: %v", err)
	}
	if len(again) != 0 {
		t.Fatalf("expected no-op on second run, got %v", again)
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("second run should not invoke gh when already https")
	}
}

func TestEnsureGHConfigLinkSelfHeal(t *testing.T) {
	tmpRoot := t.TempDir()
	repo := filepath.Join(tmpRoot, "dotfiles")
	home := filepath.Join(tmpRoot, "home")
	backupDir := filepath.Join(tmpRoot, "backups")
	t.Setenv("DOTFILES_BACKUP_DIR", backupDir)
	t.Setenv("GH_CONFIG_DIR", "")
	t.Setenv("XDG_CONFIG_HOME", "")

	src := filepath.Join(repo, "global", "gh", "config.yml")
	if err := os.MkdirAll(filepath.Dir(src), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("version: 1\ngit_protocol: https\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Fresh home gets symlink created.
	if !ensureGHConfigLinkSelfHeal(repo, home) {
		t.Fatalf("expected initial symlink creation")
	}
	dst := filepath.Join(home, ".config", "gh", "config.yml")
	if !isSameLink(src, dst) {
		t.Fatalf("expected %s to symlink to %s", dst, src)
	}

	// 2. Second call is a no-op.
	if ensureGHConfigLinkSelfHeal(repo, home) {
		t.Fatalf("expected no-op when symlink is already intact")
	}

	// 3. Drifted regular file is backed up and replaced with symlink.
	if err := os.Remove(dst); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("version: 1\ngit_protocol: ssh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !ensureGHConfigLinkSelfHeal(repo, home) {
		t.Fatalf("expected drifted config.yml to be healed")
	}
	if !isSameLink(src, dst) {
		t.Fatalf("expected %s to symlink to %s after heal", dst, src)
	}
	if _, err := os.Stat(filepath.Join(backupDir, ".config", "gh", "config.yml")); err != nil {
		t.Fatalf("expected drifted config.yml to be backed up: %v", err)
	}
}
