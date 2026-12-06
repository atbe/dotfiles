package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	plaintext := []byte("Avoid em dashes. Do not use excessive prose.\n")
	pw := []byte("super-secret-passphrase")

	enc, err := Encrypt(plaintext, pw)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if !strings.Contains(string(enc), armorBegin) || !strings.Contains(string(enc), armorEnd) {
		t.Fatalf("missing armor markers:\n%s", string(enc))
	}
	if bytes.Contains(enc, []byte("Avoid em dashes")) {
		t.Fatalf("ciphertext leaked plaintext")
	}

	dec, err := Decrypt(enc, pw)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(dec, plaintext) {
		t.Fatalf("roundtrip mismatch: got %q want %q", dec, plaintext)
	}

	if _, err := Decrypt(enc, []byte("wrong-password")); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("expected ErrWrongPassword, got %v", err)
	}
	if _, err := Encrypt(plaintext, nil); !errors.Is(err, ErrEmptyPassword) {
		t.Fatalf("expected ErrEmptyPassword, got %v", err)
	}

	tampered := bytes.Replace(enc, []byte("Version: 1"), []byte("Version: 9"), 1)
	if _, err := Decrypt(tampered, pw); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("expected ErrInvalidFormat for bad version, got %v", err)
	}

	lines := strings.Split(string(enc), "\n")
	for i, l := range lines {
		if len(l) > 20 && !strings.HasPrefix(l, "-") && !strings.Contains(l, ":") {
			c := 'A'
			if l[0] == 'A' {
				c = 'B'
			}
			lines[i] = string(c) + l[1:]
			break
		}
	}
	if _, err := Decrypt([]byte(strings.Join(lines, "\n")), pw); err == nil {
		t.Fatalf("expected error on tampered ciphertext")
	}
}

func makeSeededProfile(t *testing.T, repo, profile, starterRule string) string {
	t.Helper()
	dir := ProfileDir(repo, profile)
	if err := os.MkdirAll(filepath.Join(dir, "ai-docs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(filepath.Join(dir, "AGENTS.md"), []byte(starterRule+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := GenerateProfileIndexes(dir)
	if err != nil || !rep.OK() {
		t.Fatalf("GenerateProfileIndexes(%s): err=%v errors=%v", profile, err, rep.Errors)
	}
	return dir
}

func TestDeterministicBundleAndPerProfileKeys(t *testing.T) {
	repo := t.TempDir()
	personalDir := makeSeededProfile(t, repo, ProfilePersonal, "Personal rule.")
	workDir := makeSeededProfile(t, repo, ProfileWork, "Work rule.")

	// Add a doc inside personal/ai-docs.
	if _, rep, err := ScaffoldDoc(personalDir, "notes/habits", "Habits", "Daily habits.", "When planning personal routines."); err != nil || !rep.OK() {
		t.Fatalf("ScaffoldDoc: err=%v rep=%+v", err, rep)
	}

	// Deterministic packing: two packs of the same tree produce identical bytes.
	b1, err := PackDirDeterministic(personalDir)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := PackDirDeterministic(personalDir)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("PackDirDeterministic is not deterministic")
	}

	personalPw := []byte("personal-only-key")
	workPw := []byte("work-only-key")

	// Encrypt personal; second call is a no-op; force re-encrypts.
	changed, err := EncryptProfile(repo, ProfilePersonal, personalPw, false, false)
	if err != nil || !changed {
		t.Fatalf("first EncryptProfile: changed=%v err=%v", changed, err)
	}
	changed, err = EncryptProfile(repo, ProfilePersonal, personalPw, false, false)
	if err != nil || changed {
		t.Fatalf("second EncryptProfile should be unchanged: changed=%v err=%v", changed, err)
	}
	changed, err = EncryptProfile(repo, ProfilePersonal, personalPw, true, false)
	if err != nil || !changed {
		t.Fatalf("forced EncryptProfile: changed=%v err=%v", changed, err)
	}

	// Encrypt work with a distinct key.
	if changed, err := EncryptProfile(repo, ProfileWork, workPw, false, false); err != nil || !changed {
		t.Fatalf("encrypt work: changed=%v err=%v", changed, err)
	}

	// Cross-key isolation.
	if err := DecryptProfile(repo, ProfilePersonal, workPw); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("work key should not decrypt personal: %v", err)
	}
	if err := DecryptProfile(repo, ProfileWork, personalPw); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("personal key should not decrypt work: %v", err)
	}

	// Remove plaintext dir, decrypt back, verify perms (0700/0600) and tree proofs.
	if err := removePlaintextProfile(repo, ProfilePersonal); err != nil {
		t.Fatal(err)
	}
	if dirExists(personalDir) {
		t.Fatalf("personalDir should have been removed")
	}
	if err := DecryptProfile(repo, ProfilePersonal, personalPw); err != nil {
		t.Fatalf("DecryptProfile personal: %v", err)
	}
	info, err := os.Stat(ProfileAgentsFile(repo, ProfilePersonal))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 on AGENTS.md, got %04o", perm)
	}
	if rep := VerifyProfileTree(personalDir); !rep.OK() {
		t.Fatalf("decrypted tree failed verification: %v", rep.Errors)
	}

	// Unpack atomically removes stale files that were not in the encrypted bundle.
	staleFile := filepath.Join(workDir, "ai-docs", "stale.md")
	if err := writeFileAtomic(staleFile, []byte("stale\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := DecryptProfile(repo, ProfileWork, workPw); err != nil {
		t.Fatal(err)
	}
	if fileExists(staleFile) {
		t.Fatalf("stale file should have been cleared on unpack")
	}

	// removePlaintextProfile refuses when .enc is missing.
	if err := os.Remove(EncryptedPath(repo, ProfileWork)); err != nil {
		t.Fatal(err)
	}
	if err := removePlaintextProfile(repo, ProfileWork); err == nil {
		t.Fatalf("expected error removing plaintext without .enc")
	}
}

func TestProgressiveDisclosureIndexingAndProofs(t *testing.T) {
	repo := t.TempDir()
	profDir := ProfileDir(repo, ProfileWork)
	if err := os.MkdirAll(filepath.Join(profDir, "ai-docs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(filepath.Join(profDir, "AGENTS.md"), []byte("Avoid em dashes.\n\nSee `~/.ai-docs/engineering/go/testing.md#table-tests`.\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Add _meta.yaml for engineering topic.
	engMeta := "title: Engineering\nsummary: Core engineering standards.\nwhen: When writing, reviewing, or debugging code.\n"
	if err := writeFileAtomic(filepath.Join(profDir, "ai-docs", "engineering", "_meta.yaml"), []byte(engMeta), 0o600); err != nil {
		t.Fatal(err)
	}

	// Add nested docs with valid cross-references, anchors, and a fenced code block containing fake links (must be ignored).
	testingDoc := `---
title: Go Testing
summary: Idiomatic Go test patterns.
when: When writing or refactoring Go tests.
tags: [go, testing]
---

# Go Testing

## Table Tests

Prefer table-driven tests. Also see [Style Guide](../style.md#naming) and ` + "`~/.ai-docs/writing.md`" + `.

` + "```markdown\nSee `~/.ai-docs/does-not-exist-in-code-fence.md` and [fake](./nope.md).\n```" + `
`
	styleDoc := `---
title: Code Style
summary: Naming and layout rules.
when: When naming packages, types, or functions.
---

# Code Style

## Naming

Keep identifiers short and clear.
`
	writingDoc := `---
title: Writing Rules
summary: Terse, accurate prose.
when: When drafting docs, RFCs, or PR descriptions.
---

# Writing Rules

No filler.
`
	if err := writeFileAtomic(filepath.Join(profDir, "ai-docs", "engineering", "go", "testing.md"), []byte(testingDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(filepath.Join(profDir, "ai-docs", "engineering", "style.md"), []byte(styleDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(filepath.Join(profDir, "ai-docs", "writing.md"), []byte(writingDoc), 0o600); err != nil {
		t.Fatal(err)
	}

	// Generate indexes and prove everything passes.
	rep1, err := GenerateProfileIndexes(profDir)
	if err != nil {
		t.Fatal(err)
	}
	if !rep1.OK() {
		t.Fatalf("expected clean verification, got errors: %v", rep1.Errors)
	}
	if rep1.DocCount != 3 || rep1.TopicCount != 2 || rep1.IndexCount != 3 {
		t.Fatalf("unexpected counts: %+v", rep1)
	}

	// Verify AGENTS.md block renders direct 1-hop leaf rows while preserving root INDEX.md reachability.
	agentsBytes, err := os.ReadFile(filepath.Join(profDir, "AGENTS.md"))
	if err != nil {
		t.Fatal(err)
	}
	agentsStr := string(agentsBytes)
	for _, want := range []string{
		"Read the matching doc directly before acting on its domain (full tree: `~/.ai-docs/INDEX.md`, 3 docs across 2 topics).",
		"| `~/.ai-docs/engineering/go/testing.md` | When writing or refactoring Go tests. |",
		"| `~/.ai-docs/engineering/style.md` | When naming packages, types, or functions. |",
		"| `~/.ai-docs/writing.md` | When drafting docs, RFCs, or PR descriptions. |",
	} {
		if !strings.Contains(agentsStr, want) {
			t.Fatalf("AGENTS.md missing expected 1-hop entry %q:\n%s", want, agentsStr)
		}
	}
	if strings.Contains(agentsStr, "| `~/.ai-docs/engineering/INDEX.md` |") {
		t.Fatalf("AGENTS.md table should list 1-hop leaf docs, not topic INDEX.md rows:\n%s", agentsStr)
	}

	// Determinism check: second run yields identical hash and index bytes.
	rootIdx1, _ := os.ReadFile(filepath.Join(profDir, "ai-docs", "INDEX.md"))
	rep2, err := GenerateProfileIndexes(profDir)
	if err != nil {
		t.Fatal(err)
	}
	rootIdx2, _ := os.ReadFile(filepath.Join(profDir, "ai-docs", "INDEX.md"))
	if rep1.ManifestSHA256 != rep2.ManifestSHA256 || !bytes.Equal(rootIdx1, rootIdx2) {
		t.Fatalf("indexing is not deterministic")
	}

	// Proof test A: Dangling link in a doc is caught and blocks EncryptProfile.
	brokenLink := styleDoc + "\nSee `~/.ai-docs/missing-doc.md`.\n"
	stylePath := filepath.Join(profDir, "ai-docs", "engineering", "style.md")
	if err := writeFileAtomic(stylePath, []byte(brokenLink), 0o600); err != nil {
		t.Fatal(err)
	}
	repBroken, _ := GenerateProfileIndexes(profDir)
	if repBroken.OK() || !containsSubstring(repBroken.Errors, "dangling reference") {
		t.Fatalf("expected dangling reference error, got %v", repBroken.Errors)
	}
	if _, err := EncryptProfile(repo, ProfileWork, []byte("pw"), false, false); err == nil {
		t.Fatalf("EncryptProfile must refuse to encrypt when verify fails")
	}

	// Proof test B: Broken #anchor is caught.
	brokenAnchor := styleDoc + "\nSee `~/.ai-docs/writing.md#nonexistent-heading`.\n"
	if err := writeFileAtomic(stylePath, []byte(brokenAnchor), 0o600); err != nil {
		t.Fatal(err)
	}
	repAnchor, _ := GenerateProfileIndexes(profDir)
	if repAnchor.OK() || !containsSubstring(repAnchor.Errors, "broken anchor") {
		t.Fatalf("expected broken anchor error, got %v", repAnchor.Errors)
	}

	// Restore valid styleDoc and reindex cleanly.
	if err := writeFileAtomic(stylePath, []byte(styleDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	if rep, _ := GenerateProfileIndexes(profDir); !rep.OK() {
		t.Fatalf("expected clean restore, got %v", rep.Errors)
	}

	// Proof test C: Orphan file added without running index is caught (both orphan + stale manifest).
	orphanPath := filepath.Join(profDir, "ai-docs", "unindexed.md")
	orphanDoc := "---\ntitle: Unindexed\nsummary: Not indexed yet.\nwhen: Never.\n---\n\n# Unindexed\n"
	if err := writeFileAtomic(orphanPath, []byte(orphanDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	repOrphan := VerifyProfileTree(profDir)
	if repOrphan.OK() || !containsSubstring(repOrphan.Errors, "unreachable orphan") || !containsSubstring(repOrphan.Errors, "manifest-sha256 mismatch") {
		t.Fatalf("expected orphan + manifest mismatch, got %v", repOrphan.Errors)
	}
	_ = os.Remove(orphanPath)

	// Proof test D: Dual-root reachability catches broken ai-docs/INDEX.md edge even when AGENTS.md links directly to leaf.
	rootIdxPath := filepath.Join(profDir, "ai-docs", "INDEX.md")
	tamperedRoot := strings.NewReplacer(
		"`~/.ai-docs/engineering/INDEX.md`", "removed",
		"`~/.ai-docs/engineering/style.md`", "removed",
		"`~/.ai-docs/engineering/go/testing.md`", "removed",
	).Replace(string(rootIdx1))
	if err := writeFileAtomic(rootIdxPath, []byte(tamperedRoot), 0o600); err != nil {
		t.Fatal(err)
	}
	repDual := VerifyProfileTree(profDir)
	if repDual.OK() || !containsSubstring(repDual.Errors, "unreachable from ai-docs/INDEX.md") {
		t.Fatalf("expected dual-root reachability error, got %v", repDual.Errors)
	}
	if rep, _ := GenerateProfileIndexes(profDir); !rep.OK() {
		t.Fatalf("expected clean restore after dual-root test, got %v", rep.Errors)
	}

	// Proof test E: Missing frontmatter & bad filename are caught.
	badPath := filepath.Join(profDir, "ai-docs", "Bad Name.md")
	if err := writeFileAtomic(badPath, []byte("# No Frontmatter\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	repBad := VerifyProfileTree(profDir)
	if repBad.OK() || !containsSubstring(repBad.Errors, "kebab-case") || !containsSubstring(repBad.Errors, "missing YAML frontmatter") {
		t.Fatalf("expected kebab-case + frontmatter errors, got %v", repBad.Errors)
	}
}

func containsSubstring(list []string, sub string) bool {
	for _, s := range list {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func TestWhoamiSeedReadAndSet(t *testing.T) {
	home := t.TempDir()

	id, seeded, err := EnsureIdentity(home, false, ProfilePersonal, true)
	if err != nil {
		t.Fatalf("EnsureIdentity dryRun: %v", err)
	}
	if !seeded || id.Device != ProfilePersonal || id.Name != defaultOwnerName || id.Hostname == "" {
		t.Fatalf("unexpected dryRun identity: seeded=%v id=%+v", seeded, id)
	}
	if fileExists(WhoamiPath(home)) {
		t.Fatalf("dry-run should not write ~/whoami")
	}

	id, seeded, err = EnsureIdentity(home, false, "", false)
	if err != nil {
		t.Fatalf("EnsureIdentity real: %v", err)
	}
	if !seeded || id.Device != ProfileWork || id.Name != defaultOwnerName {
		t.Fatalf("unexpected seeded identity: seeded=%v id=%+v", seeded, id)
	}

	id2, seeded2, err := EnsureIdentity(home, false, "", false)
	if err != nil {
		t.Fatalf("second EnsureIdentity: %v", err)
	}
	if seeded2 || id2.Device != ProfileWork {
		t.Fatalf("expected existing work identity, got seeded=%v id=%+v", seeded2, id2)
	}

	home2 := t.TempDir()
	if err := os.WriteFile(WhoamiPath(home2), []byte("device=personal\nemail=abe@example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	id3, seeded3, err := EnsureIdentity(home2, false, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if seeded3 || id3.Device != ProfilePersonal || id3.Extra["email"] != "abe@example.com" {
		t.Fatalf("unexpected minimal identity: seeded=%v id=%+v", seeded3, id3)
	}

	id4, err := SetIdentityDevice(WhoamiPath(home2), ProfileWork)
	if err != nil {
		t.Fatal(err)
	}
	if id4.Device != ProfileWork || id4.Extra["email"] != "abe@example.com" {
		t.Fatalf("SetIdentityDevice lost fields: %+v", id4)
	}
}

func TestLinkAgentRulesAndAiDocsBackup(t *testing.T) {
	repo := t.TempDir()
	home := t.TempDir()
	backupDir := filepath.Join(home, "dotfiles_old", "test")

	makeSeededProfile(t, repo, ProfilePersonal, "hello rules")

	existingGemini := filepath.Join(home, ".gemini", "AGENTS.md")
	if err := writeFileAtomic(existingGemini, []byte("old gemini rules\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Dry run should plan 4 links (claude, codex, agy, ~/.ai-docs) and 1 backup.
	stats, err := linkAgentRules(repo, home, ProfilePersonal, backupDir, true, colors{})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Linked != 4 || stats.BackedUp != 1 {
		t.Fatalf("dry-run stats = %+v, want Linked=4 BackedUp=1", stats)
	}
	if fileExists(filepath.Join(backupDir, ".gemini", "AGENTS.md")) {
		t.Fatalf("dry-run should not move files")
	}

	// Real link.
	stats, err = linkAgentRules(repo, home, ProfilePersonal, backupDir, false, colors{})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Linked != 4 || stats.BackedUp != 1 {
		t.Fatalf("link stats = %+v, want Linked=4 BackedUp=1", stats)
	}

	backed, err := os.ReadFile(filepath.Join(backupDir, ".gemini", "AGENTS.md"))
	if err != nil || string(backed) != "old gemini rules\n" {
		t.Fatalf("backup mismatch: content=%q err=%v", string(backed), err)
	}

	for _, tgt := range AgentTargets {
		dst := filepath.Join(home, tgt.RelHome)
		got, err := os.Readlink(dst)
		if err != nil {
			t.Fatalf("readlink %s: %v", dst, err)
		}
		want := ProfileAgentsFile(repo, ProfilePersonal)
		if tgt.IsDir {
			want = ProfileAiDocsDir(repo, ProfilePersonal)
		}
		if got != want {
			t.Fatalf("%s -> %s, want %s", dst, got, want)
		}
	}

	// Re-running is idempotent.
	stats, err = linkAgentRules(repo, home, ProfilePersonal, backupDir, false, colors{})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Linked != 0 || stats.Skipped != 4 || stats.BackedUp != 0 {
		t.Fatalf("re-run stats = %+v, want Linked=0 Skipped=4 BackedUp=0", stats)
	}

	// Absent guardrails.json does NOT create policy.json symlink.
	policyDst := filepath.Join(home, ".config", "agent-guardrails", "policy.json")
	if _, err := os.Lstat(policyDst); !os.IsNotExist(err) {
		t.Fatalf("policy.json should not be linked when guardrails.json is absent")
	}

	// Present guardrails.json links ~/.config/agent-guardrails/policy.json idempotently.
	guardSrc := ProfileGuardrailsFile(repo, ProfilePersonal)
	if err := writeFileAtomic(guardSrc, []byte(`{"mergeGatedOrgs":["example"]}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stats, err = linkAgentRules(repo, home, ProfilePersonal, backupDir, false, colors{})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Linked != 1 || stats.Skipped != 4 || stats.BackedUp != 0 {
		t.Fatalf("with guardrails.json stats = %+v, want Linked=1 Skipped=4 BackedUp=0", stats)
	}
	gotTarget, err := os.Readlink(policyDst)
	if err != nil || gotTarget != guardSrc {
		t.Fatalf("policy.json -> %q (err=%v), want %q", gotTarget, err, guardSrc)
	}
	stats, err = linkAgentRules(repo, home, ProfilePersonal, backupDir, false, colors{})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Linked != 0 || stats.Skipped != 5 || stats.BackedUp != 0 {
		t.Fatalf("re-run with guardrails.json stats = %+v, want Linked=0 Skipped=5 BackedUp=0", stats)
	}
}

func TestBuildAgentGuard(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Dir(cwd)
	home := t.TempDir()

	// Dry run creates nothing.
	buildAgentGuard(repo, home, true, colors{})
	if fileExists(filepath.Join(home, ".local", "bin", "agent-guard")) {
		t.Fatalf("dry-run should not build agent-guard")
	}

	// Real build produces native + linux amd64/arm64 binaries.
	buildAgentGuard(repo, home, false, colors{})
	for _, name := range []string{"agent-guard", "agent-guard-linux-amd64", "agent-guard-linux-arm64"} {
		p := filepath.Join(home, ".local", "bin", name)
		info, err := os.Stat(p)
		if err != nil || info.Size() == 0 {
			t.Fatalf("expected built binary %s: err=%v", p, err)
		}
	}
}

func runGitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test User",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test User",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func captureStdout(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.String()
	}()
	code := fn()
	_ = w.Close()
	os.Stdout = orig
	out := <-done
	_ = r.Close()
	return code, out
}

func TestStatusJSONSchemaAndSymlinkMtime(t *testing.T) {
	repo := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("NO_COLOR", "1")

	// Initialize a real git repo on branch main.
	runGitTest(t, repo, "init", "-b", "main")
	if err := writeFileAtomic(filepath.Join(repo, "global", "gitconfig"), []byte("[user]\n\tname = Test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(filepath.Join(repo, ".gitignore"), []byte("agents/work/\nagents/personal/\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Seed work profile, add a doc, encrypt it, and commit agents/work.enc.
	profDir := makeSeededProfile(t, repo, ProfileWork, "Be terse.")
	if _, rep, err := ScaffoldDoc(profDir, "notes/check", "Check", "Check doc.", "When running checks."); err != nil || !rep.OK() {
		t.Fatalf("ScaffoldDoc: err=%v rep=%+v", err, rep)
	}
	if changed, err := EncryptProfile(repo, ProfileWork, []byte("test-pw"), false, false); err != nil || !changed {
		t.Fatalf("EncryptProfile: changed=%v err=%v", changed, err)
	}

	runGitTest(t, repo, "add", ".gitignore", "global/gitconfig", "agents/work.enc")
	runGitTest(t, repo, "commit", "-m", "seed repo and work bundle")

	wantCommit := runGitTest(t, repo, "rev-parse", "--short=12", "HEAD")
	wantRolloutStr := runGitTest(t, repo, "log", "-1", "--format=%ct", "--", "agents/work.enc")
	wantRollout, err := strconv.ParseInt(wantRolloutStr, 10, 64)
	if err != nil {
		t.Fatalf("parse rollout ts: %v", err)
	}

	if _, err := SeedIdentity(WhoamiPath(home), ProfileWork); err != nil {
		t.Fatal(err)
	}
	if _, err := linkAgentRules(repo, home, ProfileWork, filepath.Join(home, "dotfiles_old", "test"), false, colors{}); err != nil {
		t.Fatal(err)
	}

	// Set target AGENTS.md mtime to a distinct historical timestamp so os.Stat
	// (follows symlink) and os.Lstat (symlink inode mtime = now) diverge.
	targetPath := ProfileAgentsFile(repo, ProfileWork)
	oldTime := time.Date(2025, 1, 15, 12, 0, 0, 0, time.UTC)
	if err := os.Chtimes(targetPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	code, rawJSON := captureStdout(t, func() int {
		return cmdStatus([]string{"--json", "--repo", repo})
	})
	if code != 0 {
		t.Fatalf("cmdStatus --json exit=%d output=%s", code, rawJSON)
	}

	// Verify exact required JSON schema keys.
	var keyMap map[string]any
	if err := json.Unmarshal([]byte(rawJSON), &keyMap); err != nil {
		t.Fatalf("unmarshal raw map: %v\n%s", err, rawJSON)
	}
	for _, k := range []string{
		"profile", "repo_branch", "repo_commit", "repo_dirty_count",
		"verify_ok", "verify_errors", "manifest_sha256", "doc_count",
		"symlinks_ok", "agents_md_mtime_unix", "rollout_ts_unix",
	} {
		if _, ok := keyMap[k]; !ok {
			t.Errorf("missing required JSON key %q in output:\n%s", k, rawJSON)
		}
	}

	var got StatusJSON
	if err := json.Unmarshal([]byte(rawJSON), &got); err != nil {
		t.Fatalf("unmarshal StatusJSON: %v", err)
	}
	if got.Profile != ProfileWork {
		t.Errorf("profile = %q, want %q", got.Profile, ProfileWork)
	}
	if got.RepoBranch != "main" {
		t.Errorf("repo_branch = %q, want main", got.RepoBranch)
	}
	if got.RepoCommit != wantCommit {
		t.Errorf("repo_commit = %q, want %q", got.RepoCommit, wantCommit)
	}
	if got.RepoDirtyCount != 0 {
		t.Errorf("repo_dirty_count = %d, want 0", got.RepoDirtyCount)
	}
	if !got.VerifyOK || len(got.VerifyErrors) != 0 {
		t.Errorf("verify_ok=%v errors=%v, want true []", got.VerifyOK, got.VerifyErrors)
	}
	if len(got.ManifestSHA256) != 64 {
		t.Errorf("manifest_sha256 = %q, want 64-char sha256", got.ManifestSHA256)
	}
	if got.DocCount != 1 {
		t.Errorf("doc_count = %d, want 1", got.DocCount)
	}
	if !got.SymlinksOK {
		t.Errorf("symlinks_ok = false, want true")
	}
	if got.AgentsMDMtimeUnix != oldTime.Unix() {
		t.Errorf("agents_md_mtime_unix = %d, want target mtime %d (must follow symlink via os.Stat, not os.Lstat)", got.AgentsMDMtimeUnix, oldTime.Unix())
	}
	if got.RolloutTsUnix != wantRollout {
		t.Errorf("rollout_ts_unix = %d, want %d", got.RolloutTsUnix, wantRollout)
	}

	// Update target file mtime without touching symlink; mtime must update.
	newTime := time.Date(2026, 6, 1, 8, 30, 0, 0, time.UTC)
	if err := os.Chtimes(targetPath, newTime, newTime); err != nil {
		t.Fatal(err)
	}
	got2 := collectStatusJSON(repo, home)
	if got2.AgentsMDMtimeUnix != newTime.Unix() {
		t.Errorf("after target touch, agents_md_mtime_unix = %d, want %d", got2.AgentsMDMtimeUnix, newTime.Unix())
	}

	// Dirty tree and missing symlink are detected accurately.
	if err := os.WriteFile(filepath.Join(repo, "untracked.txt"), []byte("dirty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(home, ".codex", "AGENTS.md")); err != nil {
		t.Fatal(err)
	}
	got3 := collectStatusJSON(repo, home)
	if got3.RepoDirtyCount != 1 {
		t.Errorf("dirty repo_dirty_count = %d, want 1", got3.RepoDirtyCount)
	}
	if got3.SymlinksOK {
		t.Errorf("symlinks_ok = true after removing symlink, want false")
	}

	// Human-readable output is preserved when --json is omitted.
	codeHuman, humanOut := captureStdout(t, func() int {
		return cmdStatus([]string{"--repo", repo})
	})
	if codeHuman != 0 {
		t.Fatalf("cmdStatus human exit=%d", codeHuman)
	}
	if !strings.Contains(humanOut, "Agent bundles & progressive-disclosure trees:") || !strings.Contains(humanOut, "CLI & ~/.ai-docs symlinks:") {
		t.Errorf("human status output missing expected sections:\n%s", humanOut)
	}
}
