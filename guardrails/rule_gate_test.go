package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMatchGlob(t *testing.T) {
	cases := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"**", "a/b/c.ts", true},
		{"apps/web/**", "apps/web/src/index.ts", true},
		{"apps/web/**", "apps/web/AGENTS.md", true},
		{"apps/web/**", "apps/web-other/src/index.ts", false},
		{"apps/**/src/*.tsx", "apps/src/Page.tsx", true},
		{"apps/**/src/*.tsx", "apps/ui/src/Page.tsx", true},
		{"apps/**/src/*.tsx", "apps/ui/src/nested/Page.tsx", false},
		{"drafts/**/assets/**", "drafts/assets/a.png", true},
		{"drafts/**/assets/**", "drafts/social/assets/card.png", true},
		{"drafts/**/assets/**", "drafts/social/post.md", false},
		{"docs/?.md", "docs/a.md", true},
		{"docs/?.md", "docs/ab.md", false},
	}
	for _, tc := range cases {
		if got := matchGlob(tc.pattern, tc.path); got != tc.want {
			t.Errorf("matchGlob(%q, %q) = %v, want %v", tc.pattern, tc.path, got, tc.want)
		}
	}
}

func setupRuleGateTestRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	mustMkdir := func(rel string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(repo, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(repo, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustMkdir(".git")
	mustWrite("AGENTS.md", "# Root rules\nLine 2\nLine 3\n")
	mustWrite("pkg/AGENTS.md", "# Pkg rules\nLine 2\n")
	mustWrite("pkg/web/AGENTS.md", "# Web rules\nLine 2\nLine 3\nLine 4\n")
	mustWrite("pkg/.agents/compiled/web.md", "# Compiled Web Rules\n- Rule 1\n- Rule 2\n- Rule 3\n- Rule 4\n")
	mustWrite("pkg/web/src/Page.tsx", "export function Page() { return <div/>; }\n")
	mustWrite("pkg/web/src/ui/Checkbox.tsx", "export function Checkbox() { return <input type=\"checkbox\"/>; }\n")
	mustWrite("pkg/web/src/blog/post.mdx", "# Human post\n")

	mustWrite(".agents/rule-scopes.json", `{
  "version": 1,
  "requireAncestorAgentsMd": true,
  "maxCompiledDocLines": 150,
  "feedbackRulesPath": "pkg/.agents/feedback-rules.json",
  "scopes": [
    {
      "id": "web",
      "include": ["pkg/web/**"],
      "exclude": ["pkg/web/src/ui/**"],
      "requiredDocs": [
        "pkg/web/AGENTS.md",
        "pkg/.agents/compiled/web.md"
      ]
    }
  ]
}
`)

	mustWrite("pkg/.agents/feedback-rules.json", `{
  "version": 1,
  "rules": [
    {
      "id": "WEB-001",
      "title": "No raw HTML checkbox",
      "scope": ["pkg/web/src/**"],
      "exclude": ["pkg/web/src/ui/**"],
      "tier": "mechanical",
      "status": "active",
      "source": "PR #10",
      "addedAt": "2026-12-10",
      "rule": "Use Checkbox component instead of raw HTML checkbox.",
      "check": {
        "kind": "added_line_regex",
        "pattern": "\\btype\\s*=\\s*[\"']checkbox[\"']",
        "caseInsensitive": true,
        "skipComments": true
      }
    },
    {
      "id": "WEB-002",
      "title": "Protect human blog posts",
      "scope": ["pkg/web/src/blog/**"],
      "tier": "mechanical",
      "status": "active",
      "source": "Ticket #20",
      "addedAt": "2026-12-10",
      "rule": "Human blog posts are read-only.",
      "check": {
        "kind": "block_path",
        "overrideEnv": "ALLOW_BLOG_EDIT_TEST"
      }
    },
    {
      "id": "WEB-003",
      "title": "Inactive superseded rule",
      "scope": ["pkg/web/src/**"],
      "tier": "mechanical",
      "status": "superseded",
      "source": "PR #1",
      "addedAt": "2026-12-01",
      "rule": "Old rule",
      "check": {
        "kind": "added_line_regex",
        "pattern": "export"
      }
    },
    {
      "id": "WEB-004",
      "title": "Judgment-only rule",
      "scope": ["pkg/web/src/**"],
      "tier": "judgment",
      "status": "active",
      "source": "PR #11",
      "addedAt": "2026-12-10",
      "rule": "Keep visual hierarchy calm."
    }
  ]
}
`)

	return repo
}

func makeAgyEditPayload(t *testing.T, convID, cwd, path, target, replacement string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"conversationId": convID,
		"cwd":            cwd,
		"toolCall": map[string]any{
			"name": "edit_file",
			"args": map[string]any{
				"Path":        path,
				"Target":      target,
				"Replacement": replacement,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func makeAgyReadPayload(t *testing.T, convID, cwd, path string, startLine, endLine int) string {
	t.Helper()
	args := map[string]any{"Path": path}
	if startLine > 0 {
		args["StartLine"] = startLine
	}
	if endLine > 0 {
		args["EndLine"] = endLine
	}
	b, err := json.Marshal(map[string]any{
		"conversationId": convID,
		"cwd":            cwd,
		"toolCall": map[string]any{
			"name": "read_file",
			"args": args,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRuleGateCWDIndependentFullReadAndSHAInvalidation(t *testing.T) {
	home := t.TempDir()
	repo := setupRuleGateTestRepo(t)
	now := time.Date(2026, 12, 10, 19, 0, 0, 0, time.UTC)

	targetPage := filepath.Join(repo, "pkg", "web", "src", "Page.tsx")
	pkgWebAgents := filepath.Join(repo, "pkg", "web", "AGENTS.md")
	compiledWeb := filepath.Join(repo, "pkg", ".agents", "compiled", "web.md")
	pkgCWD := filepath.Join(repo, "pkg")

	// 1. AGY started in pkg/ (ancestor AGENTS.md + pkg/AGENTS.md are pre-loaded,
	//    but pkg/web/AGENTS.md and compiled/web.md are NOT loaded).
	payload := makeAgyEditPayload(t, "conv-1", pkgCWD, targetPage, "<div/>", "<main/>")
	code, out, _ := runHookCLI(t, home, "agy", "pre-tool", payload, now)
	if code != 0 {
		t.Fatalf("unexpected code %d", code)
	}
	var resp agyDecisionOutput
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("invalid json %q: %v", out, err)
	}
	if resp.Decision != "deny" {
		t.Fatalf("expected deny before reading scoped docs, got %+v", resp)
	}
	if !strings.Contains(resp.Reason, "pkg/web/AGENTS.md") || !strings.Contains(resp.Reason, "pkg/.agents/compiled/web.md") {
		t.Fatalf("expected both unread scoped docs in reason, got: %s", resp.Reason)
	}
	// Root AGENTS.md and pkg/AGENTS.md should NOT be demanded when CWD is pkg/.
	if strings.Contains(resp.Reason, filepath.Join(repo, "AGENTS.md")) {
		t.Fatalf("did not expect pre-loaded root AGENTS.md in reason: %s", resp.Reason)
	}

	// 2. Partial read (lines 1..2 of a 5-line doc) MUST NOT satisfy the gate.
	partialRead := makeAgyReadPayload(t, "conv-1", pkgCWD, compiledWeb, 1, 2)
	runHookCLI(t, home, "agy", "post-tool", partialRead, now)
	fullAgentsRead := makeAgyReadPayload(t, "conv-1", pkgCWD, pkgWebAgents, 0, 0)
	runHookCLI(t, home, "agy", "post-tool", fullAgentsRead, now)

	_, out, _ = runHookCLI(t, home, "agy", "pre-tool", payload, now)
	if err := json.Unmarshal([]byte(out), &resp); err != nil || resp.Decision != "deny" {
		t.Fatalf("partial read should still deny, got %q", out)
	}
	if strings.Contains(resp.Reason, "pkg/web/AGENTS.md") {
		t.Fatalf("fully read AGENTS.md should no longer appear in reason: %s", resp.Reason)
	}
	if !strings.Contains(resp.Reason, "pkg/.agents/compiled/web.md") {
		t.Fatalf("partially read compiled doc must remain in reason: %s", resp.Reason)
	}

	// 3. Full read of compiled doc unlocks clean edit.
	fullCompiledRead := makeAgyReadPayload(t, "conv-1", pkgCWD, compiledWeb, 0, 0)
	runHookCLI(t, home, "agy", "post-tool", fullCompiledRead, now)

	_, out, _ = runHookCLI(t, home, "agy", "pre-tool", payload, now)
	if strings.TrimSpace(out) != `{"decision":"allow"}` {
		t.Fatalf("expected allow after full reads, got %q", out)
	}

	// 4. Updating the compiled doc with new feedback invalidates SHA-256 and re-triggers gate.
	if err := os.WriteFile(compiledWeb, []byte("# Compiled Web Rules\n- Rule 1\n- NEW FEEDBACK RULE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, out, _ = runHookCLI(t, home, "agy", "pre-tool", payload, now)
	if err := json.Unmarshal([]byte(out), &resp); err != nil || resp.Decision != "deny" || !strings.Contains(resp.Reason, "compiled/web.md") {
		t.Fatalf("expected SHA invalidation deny after feedback update, got %q", out)
	}

	// 5. AGY started completely OUTSIDE the repo (/tmp) MUST require root AGENTS.md too.
	outsidePayload := makeAgyEditPayload(t, "conv-outside", "/tmp", targetPage, "<div/>", "<main/>")
	_, out, _ = runHookCLI(t, home, "agy", "pre-tool", outsidePayload, now)
	if err := json.Unmarshal([]byte(out), &resp); err != nil || resp.Decision != "deny" {
		t.Fatalf("expected deny from /tmp, got %q", out)
	}
	if !strings.Contains(resp.Reason, filepath.Join(repo, "AGENTS.md")) || !strings.Contains(resp.Reason, "pkg/AGENTS.md") {
		t.Fatalf("expected full repo ancestor chain when started outside repo, got: %s", resp.Reason)
	}

	// 6. Self-edit of AGENTS.md never blocks on itself.
	selfPayload := makeAgyEditPayload(t, "conv-self", pkgCWD, pkgWebAgents, "Line 2", "Line 2 updated")
	// Read compiled doc (since pkg/web/** scope includes pkg/web/AGENTS.md -> compiled/web.md).
	runHookCLI(t, home, "agy", "post-tool", makeAgyReadPayload(t, "conv-self", pkgCWD, compiledWeb, 0, 0), now)
	_, out, _ = runHookCLI(t, home, "agy", "pre-tool", selfPayload, now)
	if strings.TrimSpace(out) != `{"decision":"allow"}` {
		t.Fatalf("self-edit of AGENTS.md should not require reading itself, got %q", out)
	}
}

func TestFeedbackRulesMechanicalEnforcementAndStats(t *testing.T) {
	home := t.TempDir()
	repo := setupRuleGateTestRepo(t)
	now := time.Date(2026, 12, 10, 19, 5, 0, 0, time.UTC)

	pkgCWD := filepath.Join(repo, "pkg")
	targetPage := filepath.Join(repo, "pkg", "web", "src", "Page.tsx")
	uiCheckbox := filepath.Join(repo, "pkg", "web", "src", "ui", "Checkbox.tsx")
	blogPost := filepath.Join(repo, "pkg", "web", "src", "blog", "post.mdx")
	pkgWebAgents := filepath.Join(repo, "pkg", "web", "AGENTS.md")
	compiledWeb := filepath.Join(repo, "pkg", ".agents", "compiled", "web.md")

	// Satisfy read-gate for conv-fb.
	runHookCLI(t, home, "agy", "post-tool", makeAgyReadPayload(t, "conv-fb", pkgCWD, pkgWebAgents, 0, 0), now)
	runHookCLI(t, home, "agy", "post-tool", makeAgyReadPayload(t, "conv-fb", pkgCWD, compiledWeb, 0, 0), now)

	// 1. added_line_regex blocks raw HTML checkbox in Page.tsx.
	badEdit := makeAgyEditPayload(t, "conv-fb", pkgCWD, targetPage, "<div/>", `<input type="CHECKBOX" />`)
	_, out, _ := runHookCLI(t, home, "agy", "pre-tool", badEdit, now)
	var resp agyDecisionOutput
	if err := json.Unmarshal([]byte(out), &resp); err != nil || resp.Decision != "deny" || !strings.Contains(resp.Reason, "[WEB-001]") {
		t.Fatalf("expected WEB-001 deny, got %q", out)
	}

	// 2. skipComments allows mentioning it in a comment line.
	commentEdit := makeAgyEditPayload(t, "conv-fb", pkgCWD, targetPage, "<div/>", `// avoid type="checkbox"`)
	_, out, _ = runHookCLI(t, home, "agy", "pre-tool", commentEdit, now)
	if strings.TrimSpace(out) != `{"decision":"allow"}` {
		t.Fatalf("comment line should be skipped by skipComments, got %q", out)
	}

	// 3. exclude glob allows raw checkbox inside pkg/web/src/ui/**.
	uiEdit := makeAgyEditPayload(t, "conv-fb", pkgCWD, uiCheckbox, "Checkbox", `Checkbox /* type="checkbox" */`+"\n"+`<input type="checkbox" />`)
	_, out, _ = runHookCLI(t, home, "agy", "pre-tool", uiEdit, now)
	if strings.TrimSpace(out) != `{"decision":"allow"}` {
		t.Fatalf("excluded UI primitive path should allow, got %q", out)
	}

	// 4. block_path blocks human blog edit unless overrideEnv is set.
	blogEdit := makeAgyEditPayload(t, "conv-fb", pkgCWD, blogPost, "Human post", "AI FAQ appended")
	_, out, _ = runHookCLI(t, home, "agy", "pre-tool", blogEdit, now)
	if err := json.Unmarshal([]byte(out), &resp); err != nil || resp.Decision != "deny" || !strings.Contains(resp.Reason, "[WEB-002]") {
		t.Fatalf("expected WEB-002 block_path deny, got %q", out)
	}
	t.Setenv("ALLOW_BLOG_EDIT_TEST", "1")
	_, out, _ = runHookCLI(t, home, "agy", "pre-tool", blogEdit, now)
	if strings.TrimSpace(out) != `{"decision":"allow"}` {
		t.Fatalf("expected overrideEnv to allow blog edit, got %q", out)
	}

	// 5. Verify stats recorded feedback.WEB-001 and feedback.WEB-002.
	var statsOut, statsErr bytes.Buffer
	code := run([]string{"stats", "--json"}, strings.NewReader(""), &statsOut, &statsErr, home, func() time.Time { return now })
	if code != 0 {
		t.Fatalf("stats failed: %d %s", code, statsErr.String())
	}
	var summary StatsSummary
	if err := json.Unmarshal(statsOut.Bytes(), &summary); err != nil {
		t.Fatalf("stats json invalid: %v", err)
	}
	found := map[string]int{}
	for _, b := range summary.ByRule {
		found[b.Key] = b.Count
	}
	if found["feedback.WEB-001"] != 1 || found["feedback.WEB-002"] != 1 {
		t.Fatalf("expected feedback.WEB-001 and feedback.WEB-002 in stats, got %+v", found)
	}
}

func TestClaudeDroppedRootAgentsAndKillSwitch(t *testing.T) {
	home := t.TempDir()
	repo := setupRuleGateTestRepo(t)
	now := time.Date(2026, 12, 10, 19, 10, 0, 0, time.UTC)

	// Add pkg/CLAUDE.md without root CLAUDE.md (reproduces Claude dropping root AGENTS.md).
	if err := os.WriteFile(filepath.Join(repo, "pkg", "CLAUDE.md"), []byte("symlink shim\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	pkgCWD := filepath.Join(repo, "pkg")
	targetFile := filepath.Join(repo, "pkg", "index.ts")
	claudeEdit, _ := json.Marshal(map[string]any{
		"session_id": "claude-sess-1",
		"cwd":        pkgCWD,
		"tool_name":  "Edit",
		"tool_input": map[string]any{
			"file_path":  targetFile,
			"old_string": "a",
			"new_string": "b",
		},
	})

	_, out, _ := runHookCLI(t, home, "claude", "pre-tool", string(claudeEdit), now)
	if !strings.Contains(out, `"permissionDecision":"deny"`) || !strings.Contains(out, filepath.Join(repo, "AGENTS.md")) {
		t.Fatalf("claude with child CLAUDE.md and missing root CLAUDE.md must require reading root AGENTS.md, got %q", out)
	}

	// Kill switch in policy.json disables rule gate cleanly.
	polPath := defaultPolicyPath(home)
	if err := os.MkdirAll(filepath.Dir(polPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(polPath, []byte(`{"ruleGate":{"enabled":false}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out, _ = runHookCLI(t, home, "claude", "pre-tool", string(claudeEdit), now)
	if out != "" {
		t.Fatalf("expected kill switch to allow edit, got %q", out)
	}
}
