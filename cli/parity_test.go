package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseHostsText(t *testing.T) {
	raw := `
# primary fleet
local
kuzco-gpu-0 # comment
kuzco-gpu-2, kuzco-linux-worker-0
local
`
	got := parseHostsText(raw)
	want := []string{"local", "kuzco-gpu-0", "kuzco-gpu-2", "kuzco-linux-worker-0"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("idx %d: got %q, want %q", i, got[i], want[i])
		}
	}
}

func TestResolveParityHostsFallback(t *testing.T) {
	t.Setenv("DOTFILES_HOSTS", "")
	home := t.TempDir()

	// No hosts file -> defaults to ["local"].
	if got := resolveParityHosts(home, nil); len(got) != 1 || got[0] != "local" {
		t.Fatalf("expected [local], got %v", got)
	}

	// ~/.config/dotfiles/hosts takes effect when present.
	cfgDir := filepath.Join(home, ".config", "dotfiles")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "hosts"), []byte("host-a\nhost-b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := resolveParityHosts(home, nil)
	if len(got) != 2 || got[0] != "host-a" || got[1] != "host-b" {
		t.Fatalf("expected [host-a host-b], got %v", got)
	}

	// Explicit args override hosts file.
	got = resolveParityHosts(home, []string{"only-one"})
	if len(got) != 1 || got[0] != "only-one" {
		t.Fatalf("expected [only-one], got %v", got)
	}
}

func makeHealthyHost(name, commit, manifest, subhopVer, rev string) ParityHostReport {
	return ParityHostReport{
		Host: name,
		Status: StatusJSON{
			RepoBranch:       "main",
			RepoCommit:       commit,
			RepoDirtyCount:   0,
			VerifyOK:         true,
			SymlinksOK:       true,
			ManifestSHA256:   manifest,
			CachedKeyPresent: true,
			SyncDaemonActive: true,
		},
		Binaries: map[string]ParityBinary{
			"dotfiles":    {Name: "dotfiles", Present: true, VCSRevision: rev},
			"agent-guard": {Name: "agent-guard", Present: true, VCSRevision: rev},
			"rex-resume":  {Name: "rex-resume", Present: true, VCSRevision: rev},
			"rex-link":    {Name: "rex-link", Present: true, VCSRevision: rev},
			"subhop":      {Name: "subhop", Present: true, Version: subhopVer},
		},
	}
}

func TestEvaluateParityCleanAndDrift(t *testing.T) {
	h1 := makeHealthyHost("box-1", "abc123def456", "1111222233334444", "v0.7.0", "abc123def456")
	h2 := makeHealthyHost("box-2", "abc123def456", "1111222233334444", "v0.7.0", "abc123def456")

	rep := evaluateParity([]ParityHostReport{h1, h2})
	if !rep.OK || len(rep.DriftIssues) != 0 {
		t.Fatalf("expected clean parity, got ok=%v drift=%v hosts=%+v", rep.OK, rep.DriftIssues, rep.Hosts)
	}

	// Introduce commit drift, subhop drift, and legacy agy-fleet artifact on box-2.
	h2.Status.RepoCommit = "deadbeef0000"
	h2.Binaries["subhop"] = ParityBinary{Name: "subhop", Present: true, Version: "v0.6.0"}
	h2.LegacyAgyFleet = true

	rep = evaluateParity([]ParityHostReport{h1, h2})
	if rep.OK {
		t.Fatalf("expected parity failure on drift + legacy agy-fleet")
	}
	if !rep.Hosts[0].OK || rep.Hosts[1].OK {
		t.Fatalf("expected box-1 ok and box-2 fail: %+v", rep.Hosts)
	}
	joinedDrift := strings.Join(rep.DriftIssues, "\n")
	if !strings.Contains(joinedDrift, "dotfiles commit drift") || !strings.Contains(joinedDrift, "subhop version drift") {
		t.Fatalf("expected commit and subhop drift, got: %v", rep.DriftIssues)
	}
	joinedIssues := strings.Join(rep.Hosts[1].Issues, "\n")
	if !strings.Contains(joinedIssues, "legacy agy-fleet") {
		t.Fatalf("expected legacy agy-fleet issue on box-2, got: %v", rep.Hosts[1].Issues)
	}
}
