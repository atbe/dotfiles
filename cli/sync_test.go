package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func runSyncGitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=test",
		"GIT_COMMITTER_EMAIL=test@example.com",
		"GIT_TERMINAL_PROMPT=0",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func seedValidWorkProfile(t *testing.T, dir, ruleLine string) {
	t.Helper()
	aiDocs := filepath.Join(dir, "ai-docs", "work")
	if err := os.MkdirAll(aiDocs, 0o700); err != nil {
		t.Fatalf("mkdir ai-docs: %v", err)
	}
	meta := "title: Work\nsummary: Work docs.\nwhen: Before work tasks.\n"
	if err := os.WriteFile(filepath.Join(aiDocs, "_meta.yaml"), []byte(meta), 0o600); err != nil {
		t.Fatalf("write _meta.yaml: %v", err)
	}
	doc := "---\ntitle: Ops\nsummary: Ops rules.\nwhen: Before prod changes.\ntags: ops\n---\n\n# Ops\n\n- " + ruleLine + "\n"
	if err := os.WriteFile(filepath.Join(aiDocs, "ops.md"), []byte(doc), 0o600); err != nil {
		t.Fatalf("write ops.md: %v", err)
	}
	agentsMD := "# Rules\n\n- " + ruleLine + "\n"
	if err := os.WriteFile(filepath.Join(dir, "AGENTS.md"), []byte(agentsMD), 0o600); err != nil {
		t.Fatalf("write AGENTS.md: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "guardrails.json"), []byte(`{"version":1}`+"\n"), 0o600); err != nil {
		t.Fatalf("write guardrails.json: %v", err)
	}
	rep, err := GenerateProfileIndexes(dir)
	if err != nil || !rep.OK() {
		t.Fatalf("GenerateProfileIndexes failed: err=%v errors=%v", err, rep.Errors)
	}
}

func setupGitSyncFixture(t *testing.T, pw []byte) (bareDir, upstreamRepo, localRepo, home string) {
	t.Helper()
	root := t.TempDir()
	bareDir = filepath.Join(root, "origin.git")
	upstreamRepo = filepath.Join(root, "upstream")
	localRepo = filepath.Join(root, "local")
	home = filepath.Join(root, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if _, err := SeedIdentity(WhoamiPath(home), ProfileWork); err != nil {
		t.Fatalf("seed whoami: %v", err)
	}

	if err := os.MkdirAll(bareDir, 0o755); err != nil {
		t.Fatalf("mkdir bare: %v", err)
	}
	runSyncGitTest(t, bareDir, "init", "--bare", "--initial-branch=main")

	if err := os.MkdirAll(upstreamRepo, 0o755); err != nil {
		t.Fatalf("mkdir upstream: %v", err)
	}
	runSyncGitTest(t, upstreamRepo, "init", "--initial-branch=main")
	runSyncGitTest(t, upstreamRepo, "remote", "add", "origin", bareDir)

	seedValidWorkProfile(t, ProfileDir(upstreamRepo, ProfileWork), "Rule v1")
	if _, err := EncryptProfile(upstreamRepo, ProfileWork, pw, true, false); err != nil {
		t.Fatalf("encrypt v1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(upstreamRepo, ".gitignore"), []byte("agents/work/\nagents/personal/\n"), 0o644); err != nil {
		t.Fatalf("write gitignore: %v", err)
	}
	runSyncGitTest(t, upstreamRepo, "add", ".gitignore", "agents/work.enc")
	runSyncGitTest(t, upstreamRepo, "commit", "-m", "v1")
	runSyncGitTest(t, upstreamRepo, "push", "-u", "origin", "main")

	cmd := exec.Command("git", "clone", bareDir, localRepo)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git clone failed: %v\n%s", err, string(out))
	}
	return bareDir, upstreamRepo, localRepo, home
}

func TestCachedPasswordPermissionsAndRoundTrip(t *testing.T) {
	home := t.TempDir()
	pw := []byte("correct-horse-battery-staple")

	if err := SaveCachedPassword(home, ProfileWork, pw); err != nil {
		t.Fatalf("SaveCachedPassword: %v", err)
	}
	keyPath := KeyCachePath(home, ProfileWork)
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 key mode, got %04o", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(filepath.Dir(keyPath))
	if err != nil {
		t.Fatalf("stat key dir: %v", err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 key dir mode, got %04o", dirInfo.Mode().Perm())
	}

	got, ok, err := LoadCachedPassword(home, ProfileWork)
	if err != nil || !ok || !bytes.Equal(got, pw) {
		t.Fatalf("LoadCachedPassword mismatch: ok=%v err=%v", ok, err)
	}

	// Refuse overly broad permissions (0644).
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, _, err := LoadCachedPassword(home, ProfileWork); err == nil {
		t.Fatalf("expected error on 0644 cached key")
	}

	// Remove cached key cleanly.
	if removed, err := RemoveCachedPassword(home, ProfileWork); err != nil || !removed {
		t.Fatalf("RemoveCachedPassword: removed=%v err=%v", removed, err)
	}
	if HasCachedPassword(home, ProfileWork) {
		t.Fatalf("expected HasCachedPassword=false after removal")
	}
}

func TestRunSyncPullDecryptAntiClobberFeatureBranchAndLock(t *testing.T) {
	pw := []byte("sync-test-secret-pw")
	_, upstreamRepo, localRepo, home := setupGitSyncFixture(t, pw)

	// Without cached key, RunSync must fail cleanly instead of hanging on stdin.
	if _, err := RunSync(SyncOptions{Repo: localRepo, Home: home, Profile: ProfileWork, NoHarnesses: true}); err == nil {
		t.Fatalf("expected error when no cached key exists")
	}

	if err := SaveCachedPassword(home, ProfileWork, pw); err != nil {
		t.Fatalf("SaveCachedPassword: %v", err)
	}

	// 1. Initial sync decrypts v1 and creates symlinks.
	res, err := RunSync(SyncOptions{Repo: localRepo, Home: home, Profile: ProfileWork, NoHarnesses: true})
	if err != nil {
		t.Fatalf("initial RunSync: %v", err)
	}
	if !res.Decrypted || res.ManifestSHA256 == "" {
		t.Fatalf("expected Decrypted=true with manifest, got %+v", res)
	}
	gotAgents, err := os.ReadFile(filepath.Join(home, ".gemini", "AGENTS.md"))
	if err != nil || !strings.Contains(string(gotAgents), "Rule v1") {
		t.Fatalf("expected symlinked AGENTS.md with Rule v1, err=%v content=%q", err, string(gotAgents))
	}
	if !fileExists(filepath.Join(home, ".config", "agent-guardrails", "policy.json")) {
		t.Fatalf("expected guardrails policy symlink to be created")
	}

	// 2. Second sync with no upstream change is a fast no-op.
	res2, err := RunSync(SyncOptions{Repo: localRepo, Home: home, Profile: ProfileWork, NoHarnesses: true})
	if err != nil {
		t.Fatalf("noop RunSync: %v", err)
	}
	if res2.Decrypted || !res2.UpToDate {
		t.Fatalf("expected UpToDate no-op, got %+v", res2)
	}

	// 3. Push v2 upstream -> RunSync pulls and atomically swaps v2.
	seedValidWorkProfile(t, ProfileDir(upstreamRepo, ProfileWork), "Rule v2")
	if _, err := EncryptProfile(upstreamRepo, ProfileWork, pw, true, false); err != nil {
		t.Fatalf("encrypt v2: %v", err)
	}
	runSyncGitTest(t, upstreamRepo, "add", "agents/work.enc")
	runSyncGitTest(t, upstreamRepo, "commit", "-m", "v2")
	runSyncGitTest(t, upstreamRepo, "push", "origin", "main")

	res3, err := RunSync(SyncOptions{Repo: localRepo, Home: home, Profile: ProfileWork, NoHarnesses: true})
	if err != nil {
		t.Fatalf("v2 RunSync: %v", err)
	}
	if !res3.GitUpdated || !res3.Decrypted {
		t.Fatalf("expected GitUpdated=true and Decrypted=true, got %+v", res3)
	}
	gotAgents, _ = os.ReadFile(filepath.Join(home, ".gemini", "AGENTS.md"))
	if !strings.Contains(string(gotAgents), "Rule v2") {
		t.Fatalf("expected Rule v2 after sync, got %q", string(gotAgents))
	}

	// 4. Local un-encrypted edit + upstream v3 -> must NOT clobber local edit.
	localAgentsPath := ProfileAgentsFile(localRepo, ProfileWork)
	origV2, _ := os.ReadFile(localAgentsPath)
	edited := string(origV2) + "\n- Unencrypted local draft\n"
	if err := os.WriteFile(localAgentsPath, []byte(edited), 0o600); err != nil {
		t.Fatalf("write local edit: %v", err)
	}

	seedValidWorkProfile(t, ProfileDir(upstreamRepo, ProfileWork), "Rule v3")
	if _, err := EncryptProfile(upstreamRepo, ProfileWork, pw, true, false); err != nil {
		t.Fatalf("encrypt v3: %v", err)
	}
	runSyncGitTest(t, upstreamRepo, "add", "agents/work.enc")
	runSyncGitTest(t, upstreamRepo, "commit", "-m", "v3")
	runSyncGitTest(t, upstreamRepo, "push", "origin", "main")

	res4, err := RunSync(SyncOptions{Repo: localRepo, Home: home, Profile: ProfileWork, NoHarnesses: true})
	if err != nil {
		t.Fatalf("anti-clobber RunSync: %v", err)
	}
	if !res4.SkippedLocalEdits || res4.Decrypted {
		t.Fatalf("expected SkippedLocalEdits=true and Decrypted=false, got %+v", res4)
	}
	afterGuard, _ := os.ReadFile(localAgentsPath)
	if !strings.Contains(string(afterGuard), "Unencrypted local draft") {
		t.Fatalf("local un-encrypted edit was clobbered!")
	}

	// ForceDecrypt overrides local draft cleanly.
	resForce, err := RunSync(SyncOptions{Repo: localRepo, Home: home, Profile: ProfileWork, NoHarnesses: true, ForceDecrypt: true})
	if err != nil || !resForce.Decrypted {
		t.Fatalf("force-decrypt failed: res=%+v err=%v", resForce, err)
	}
	gotAgents, _ = os.ReadFile(localAgentsPath)
	if !strings.Contains(string(gotAgents), "Rule v3") {
		t.Fatalf("expected Rule v3 after force-decrypt, got %q", string(gotAgents))
	}

	// 5. Feature branch test: checkout feat/other, push v4 to origin/main ->
	// branch stays feat/other while agents/work/ updates from origin/main!
	runSyncGitTest(t, localRepo, "checkout", "-b", "feat/other")
	seedValidWorkProfile(t, ProfileDir(upstreamRepo, ProfileWork), "Rule v4 feature branch")
	if _, err := EncryptProfile(upstreamRepo, ProfileWork, pw, true, false); err != nil {
		t.Fatalf("encrypt v4: %v", err)
	}
	runSyncGitTest(t, upstreamRepo, "add", "agents/work.enc")
	runSyncGitTest(t, upstreamRepo, "commit", "-m", "v4")
	runSyncGitTest(t, upstreamRepo, "push", "origin", "main")

	resFeat, err := RunSync(SyncOptions{Repo: localRepo, Home: home, Profile: ProfileWork, NoHarnesses: true})
	if err != nil {
		t.Fatalf("feature branch RunSync: %v", err)
	}
	if resFeat.GitUpdated || !resFeat.Decrypted || resFeat.BundleSource != "origin/main" {
		t.Fatalf("expected origin/main decrypt without git merge, got %+v", resFeat)
	}
	if br := runSyncGitTest(t, localRepo, "rev-parse", "--abbrev-ref", "HEAD"); br != "feat/other" {
		t.Fatalf("branch unexpectedly changed to %q", br)
	}
	gotAgents, _ = os.ReadFile(localAgentsPath)
	if !strings.Contains(string(gotAgents), "Rule v4 feature branch") {
		t.Fatalf("expected Rule v4 on feature branch host, got %q", string(gotAgents))
	}

	// 6. Pre-swap verification: corrupt upstream bundle must fail and leave v4 untouched.
	corruptAgents := filepath.Join(ProfileDir(upstreamRepo, ProfileWork), "AGENTS.md")
	if err := os.WriteFile(corruptAgents, []byte("# Broken without index block\n"), 0o600); err != nil {
		t.Fatalf("write corrupt AGENTS.md: %v", err)
	}
	if _, err := EncryptProfile(upstreamRepo, ProfileWork, pw, true, true); err != nil {
		t.Fatalf("encrypt corrupt bundle: %v", err)
	}
	runSyncGitTest(t, upstreamRepo, "add", "agents/work.enc")
	runSyncGitTest(t, upstreamRepo, "commit", "-m", "corrupt")
	runSyncGitTest(t, upstreamRepo, "push", "origin", "main")

	if _, err := RunSync(SyncOptions{Repo: localRepo, Home: home, Profile: ProfileWork, NoHarnesses: true}); err == nil {
		t.Fatalf("expected pre-swap verification failure on corrupt bundle")
	}
	stillV4, _ := os.ReadFile(localAgentsPath)
	if !strings.Contains(string(stillV4), "Rule v4 feature branch") {
		t.Fatalf("corrupt bundle touched live agents/work/!")
	}

	// 7. Concurrent lock test: holding sync.lock skips cleanly.
	unlock, busy, err := acquireSyncLock(home)
	if err != nil || busy {
		t.Fatalf("acquireSyncLock: busy=%v err=%v", busy, err)
	}
	defer unlock()
	resLocked, err := RunSync(SyncOptions{Repo: localRepo, Home: home, Profile: ProfileWork, NoHarnesses: true})
	if err != nil || !resLocked.SkippedLock {
		t.Fatalf("expected SkippedLock=true while lock held, got res=%+v err=%v", resLocked, err)
	}
}

func TestRenderDaemonTemplates(t *testing.T) {
	svc := renderSystemdService("/home/abe/.local/bin/dotfiles", "/home/abe/dotfiles")
	if !strings.Contains(svc, "ExecStart=/home/abe/.local/bin/dotfiles sync --quiet --repo /home/abe/dotfiles") {
		t.Fatalf("unexpected service unit:\n%s", svc)
	}
	tmr := renderSystemdTimer("2m")
	if !strings.Contains(tmr, "OnUnitActiveSec=2m") || !strings.Contains(tmr, "Persistent=true") {
		t.Fatalf("unexpected timer unit:\n%s", tmr)
	}
	plist := renderLaunchdPlist("/usr/local/bin/dotfiles", "/Users/abe/dotfiles", "/Users/abe", 120)
	if !strings.Contains(plist, syncLaunchLabel) || !strings.Contains(plist, "<integer>120</integer>") {
		t.Fatalf("unexpected launchd plist:\n%s", plist)
	}
}

func TestRunAgentGuardSelfHealBuildsAndInstallsHooks(t *testing.T) {
	repo, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("resolve repo: %v", err)
	}
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".gemini", "config"), 0o755); err != nil {
		t.Fatalf("mkdir .gemini/config: %v", err)
	}

	// First call: agent-guard binary missing -> builds atomically and installs hooks including Stop.
	if !runAgentGuardSelfHeal(repo, home, false) {
		t.Fatalf("expected runAgentGuardSelfHeal to report updated on initial build+install")
	}
	hooksPath := filepath.Join(home, ".gemini", "config", "hooks.json")
	data, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatalf("read installed hooks.json: %v", err)
	}
	if !strings.Contains(string(data), `"Stop"`) || !strings.Contains(string(data), "--event stop") {
		t.Fatalf("expected AGY Stop hook in hooks.json, got:\n%s", string(data))
	}

	// Second call with gitUpdated=false is a clean idempotent no-op.
	if runAgentGuardSelfHeal(repo, home, false) {
		t.Fatalf("expected second runAgentGuardSelfHeal with gitUpdated=false to be no-op")
	}
}

func TestRunRexLinkSelfHealBuildsAndLinks(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-specific symlink self-heal test")
	}
	repo, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	binDir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Simulate an old dangling rex-open -> rex symlink.
	if err := os.Symlink("rex", filepath.Join(binDir, "rex-open")); err != nil {
		t.Fatal(err)
	}

	if !runRexLinkSelfHeal(repo, home, false) {
		t.Fatalf("expected runRexLinkSelfHeal to build binary and heal rex-open symlink")
	}
	bin := filepath.Join(binDir, "rex-link")
	if !fileExists(bin) {
		t.Fatalf("expected built binary at %s", bin)
	}
	target, err := os.Readlink(filepath.Join(binDir, "rex-open"))
	if err != nil || target != bin {
		t.Fatalf("expected rex-open -> %s, got %q (err=%v)", bin, target, err)
	}
	xdgTarget, err := os.Readlink(filepath.Join(home, ".local", "bin", "xdg-open"))
	if err != nil || xdgTarget != bin {
		t.Fatalf("expected xdg-open -> %s, got %q (err=%v)", bin, xdgTarget, err)
	}

	// Second call with gitUpdated=false is an idempotent no-op.
	if runRexLinkSelfHeal(repo, home, false) {
		t.Fatalf("expected second runRexLinkSelfHeal with gitUpdated=false to be no-op")
	}
}

func TestRenderSyncDaemonTemplates(t *testing.T) {
	plist := renderLaunchdPlist("/Users/dev/.local/bin/dotfiles", "/Users/dev/dotfiles", "/Users/dev", 120)
	for _, want := range []string{
		"<key>EnvironmentVariables</key>",
		"<key>HOME</key>",
		"<string>/Users/dev</string>",
		"/Users/dev/.local/bin:/opt/homebrew/bin:",
		"/usr/local/go/bin:",
	} {
		if !strings.Contains(plist, want) {
			t.Fatalf("launchd plist missing %q:\n%s", want, plist)
		}
	}

	svc := renderSystemdService("/home/dev/.local/bin/dotfiles", "/home/dev/dotfiles")
	if !strings.Contains(svc, "/home/linuxbrew/.linuxbrew/bin:/usr/local/go/bin") {
		t.Fatalf("systemd service missing go/brew PATH:\n%s", svc)
	}
}

func TestCleanupLegacyAgyFleetIdempotent(t *testing.T) {
	home := t.TempDir()
	binDir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"agy-fleet", "agy-fleet-linux-amd64", "agy-fleet-linux-arm64"} {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unitDir, "agy-auto-resume.timer"), []byte("[Timer]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unitDir, "agy-auto-resume.service"), []byte("[Service]\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var calls int
	runner := func(name string, args ...string) error {
		calls++
		return nil
	}

	if !hasLegacyAgyFleetArtifacts(home) {
		t.Fatalf("expected legacy agy-fleet artifacts to be detected")
	}
	if !cleanupLegacyAgyFleetWithRunner(home, runner) {
		t.Fatalf("expected first cleanup to report cleaned=true")
	}
	if hasLegacyAgyFleetArtifacts(home) {
		t.Fatalf("expected all legacy agy-fleet artifacts removed")
	}
	firstCalls := calls
	if cleanupLegacyAgyFleetWithRunner(home, runner) {
		t.Fatalf("expected second cleanup to be a clean no-op")
	}
	if calls != firstCalls {
		t.Fatalf("expected zero subprocesses on clean steady state, got %d extra calls", calls-firstCalls)
	}
}

func TestRunDotfilesSelfHealRebuildsWhenStaleUnderMinimalPath(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()
	cliDir := filepath.Join(repo, "cli")
	if err := os.MkdirAll(cliDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cliDir, "go.mod"), []byte("module example.com/fake\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cliDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Simulate systemd --user minimal PATH without go, while go exists in ~/.local/bin.
	t.Setenv("PATH", "/usr/bin:/bin")
	localBin := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(localBin, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeGo := `#!/usr/bin/env bash
set -e
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-o" ]; then out="$2"; shift 2; continue; fi
  shift
done
printf '#!/bin/sh\necho rebuilt\n' > "$out"
`
	if err := os.WriteFile(filepath.Join(localBin, "go"), []byte(fakeGo), 0o755); err != nil {
		t.Fatal(err)
	}

	// Binary missing -> rebuilds even with gitUpdated=false.
	if !runDotfilesSelfHeal(repo, home, false) {
		t.Fatalf("expected runDotfilesSelfHeal to rebuild missing binary under minimal PATH")
	}
	binPath := filepath.Join(localBin, "dotfiles")
	if !fileExists(binPath) {
		t.Fatalf("expected rebuilt dotfiles binary at %s", binPath)
	}

	// Binary newer than sources -> clean no-op when gitUpdated=false.
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(binPath, future, future); err != nil {
		t.Fatal(err)
	}
	if runDotfilesSelfHeal(repo, home, false) {
		t.Fatalf("expected up-to-date binary to be skipped when gitUpdated=false")
	}

	// Source newer than binary -> rebuilds even with gitUpdated=false.
	later := future.Add(2 * time.Second)
	if err := os.Chtimes(filepath.Join(cliDir, "main.go"), later, later); err != nil {
		t.Fatal(err)
	}
	if !runDotfilesSelfHeal(repo, home, false) {
		t.Fatalf("expected stale binary to rebuild when cli/*.go is newer")
	}
}

func TestRunRexLinkSelfHealRebuildsWhenStaleUnderMinimalPath(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()
	linkDir := filepath.Join(repo, "rex-link")
	if err := os.MkdirAll(linkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(linkDir, "go.mod"), []byte("module example.com/rex-link\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(linkDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Simulate systemd --user minimal PATH without go, while go exists in ~/.local/bin.
	t.Setenv("PATH", "/usr/bin:/bin")
	localBin := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(localBin, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeGo := `#!/usr/bin/env bash
set -e
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-o" ]; then out="$2"; shift 2; continue; fi
  shift
done
printf '#!/bin/sh\nexit 0\n' > "$out"
`
	if err := os.WriteFile(filepath.Join(localBin, "go"), []byte(fakeGo), 0o755); err != nil {
		t.Fatal(err)
	}
	// Pre-create symlinks/plist so install step does not run real launchctl in test.
	binPath := filepath.Join(localBin, "rex-link")
	if runtime.GOOS == "darwin" {
		plistDir := filepath.Join(home, "Library", "LaunchAgents")
		if err := os.MkdirAll(plistDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(plistDir, "dev.atbe.rex-link.plist"), []byte("stub"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if err := buildRexLinkBinaries(repo, home); err != nil {
		t.Fatalf("buildRexLinkBinaries under minimal PATH failed: %v", err)
	}
	if !fileExists(binPath) {
		t.Fatalf("expected built rex-link binary at %s", binPath)
	}

	// Up-to-date binary -> dotfilesBinStale is false.
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(binPath, future, future); err != nil {
		t.Fatal(err)
	}
	if dotfilesBinStale(linkDir, binPath) {
		t.Fatalf("expected up-to-date rex-link binary not to be stale")
	}

	// Newer source -> dotfilesBinStale is true and runRexLinkSelfHeal rebuilds even with gitUpdated=false.
	later := future.Add(2 * time.Second)
	if err := os.Chtimes(filepath.Join(linkDir, "main.go"), later, later); err != nil {
		t.Fatal(err)
	}
	if !dotfilesBinStale(linkDir, binPath) {
		t.Fatalf("expected rex-link binary to be stale after source update")
	}
	if !runRexLinkSelfHeal(repo, home, false) {
		t.Fatalf("expected runRexLinkSelfHeal to rebuild stale rex-link binary under minimal PATH")
	}
}

func TestRunSyncFastPathHealsAntigravityToolPermission(t *testing.T) {
	pw := []byte("sync-fast-path-harness-pass")
	_, _, localRepo, home := setupGitSyncFixture(t, pw)
	if err := SaveCachedPassword(home, ProfileWork, pw); err != nil {
		t.Fatalf("SaveCachedPassword: %v", err)
	}
	// First sync decrypts and seeds sync state without harnesses.
	if _, err := RunSync(SyncOptions{Repo: localRepo, Home: home, Profile: ProfileWork, NoPull: true, NoHarnesses: true}); err != nil {
		t.Fatalf("initial RunSync: %v", err)
	}

	agyDir := filepath.Join(home, ".gemini", "antigravity-cli")
	if err := os.MkdirAll(agyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	agyPath := filepath.Join(agyDir, "settings.json")
	if err := os.WriteFile(agyPath, []byte(`{"trustedWorkspaces":["/tmp/ws"]}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Second sync hits fast path (same encSHA, NoPull) with harnesses enabled -> heals antigravity (+ claude).
	t.Setenv("PATH", "/usr/bin:/bin")
	res, err := RunSync(SyncOptions{Repo: localRepo, Home: home, Profile: ProfileWork, NoPull: true})
	if err != nil {
		t.Fatalf("fast-path RunSync: %v", err)
	}
	if !res.UpToDate || res.HarnessesChanged < 1 {
		t.Fatalf("expected fast-path UpToDate=true and HarnessesChanged>=1, got %+v", res)
	}
	got, err := os.ReadFile(agyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), `"toolPermission": "always-proceed"`) || !strings.Contains(string(got), `"/tmp/ws"`) {
		t.Fatalf("unexpected healed antigravity settings:\n%s", string(got))
	}

	// Third sync is an idempotent no-op (HarnessesChanged == 0).
	res2, err := RunSync(SyncOptions{Repo: localRepo, Home: home, Profile: ProfileWork, NoPull: true})
	if err != nil {
		t.Fatalf("idempotent RunSync: %v", err)
	}
	if res2.HarnessesChanged != 0 {
		t.Fatalf("expected idempotent HarnessesChanged=0, got %+v", res2)
	}
}

func TestLaunchdPrintHealthy(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want bool
	}{
		{
			name: "healthy exited",
			out:  "state = not running\nruns = 12\nlast exit code = 0\njob state = exited\n",
			want: true,
		},
		{
			name: "healthy running",
			out:  "state = running\nruns = 2\nlast exit code = 0\njob state = running\n",
			want: true,
		},
		{
			name: "spawn failed BTM LWCR drift",
			out:  "state = not running\nruns = 40\nlast exit code = 78: EX_CONFIG\njob state = spawn failed\n",
			want: false,
		},
		{
			name: "spawn failed without exit code line",
			out:  "job state = spawn failed\n",
			want: false,
		},
		{
			name: "ex_config exit code",
			out:  "last exit code = 78: EX_CONFIG\n",
			want: false,
		},
	}
	for _, tc := range cases {
		if got := launchdPrintHealthy(tc.out); got != tc.want {
			t.Errorf("%s: launchdPrintHealthy() = %v, want %v", tc.name, got, tc.want)
		}
	}
}
