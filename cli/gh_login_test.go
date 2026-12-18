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
