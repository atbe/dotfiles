package xagent

import (
	"os"
	"path/filepath"
	"testing"
)

// Newer agy builds keep the OAuth token in the OS keyring, so the token file is absent
// even when agy is signed in. The health check must ask agy instead of the file.
func TestAgyAuthWithoutTokenFileUsesAgyModels(t *testing.T) {
	home, binDir := setupIsolatedCLIHome(t)
	if err := os.Remove(filepath.Join(home, ".gemini", "antigravity-cli", "antigravity-oauth-token")); err != nil {
		t.Fatalf("remove token: %v", err)
	}

	h := CheckBackendHealthMode(home, false)[BackendAgy]
	if !h.SubscriptionAuthOK {
		t.Fatalf("signed-in agy (keyring, no token file) reported not authenticated: %q", h.SubscriptionNote)
	}

	signedOut := "#!/usr/bin/env bash\necho 'Fetching available models...'\necho 'Error: Please sign in to view available models.' >&2\nexit 0\n"
	if err := os.WriteFile(filepath.Join(binDir, "agy"), []byte(signedOut), 0o755); err != nil {
		t.Fatalf("write fake agy: %v", err)
	}
	h = CheckBackendHealthMode(home, false)[BackendAgy]
	if h.SubscriptionAuthOK {
		t.Fatalf("signed-out agy reported authenticated: %q", h.SubscriptionNote)
	}
}
