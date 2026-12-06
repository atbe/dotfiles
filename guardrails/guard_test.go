package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func initTempGitRepo(t *testing.T, remoteURL string) string {
	t.Helper()
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("commit", "-q", "-m", "initial commit")
	if remoteURL != "" {
		runGit("remote", "add", "origin", remoteURL)
	}
	return dir
}

func runHookCLI(t *testing.T, home, cli, event, stdinJSON string, now time.Time) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(
		[]string{"hook", "--cli", cli, "--event", event},
		strings.NewReader(stdinJSON),
		&stdout,
		&stderr,
		home,
		func() time.Time { return now },
	)
	return code, stdout.String(), stderr.String()
}

func writeTestPolicy(t *testing.T, home string, p Policy) {
	t.Helper()
	path := filepath.Join(home, ".config", "agent-guardrails", "policy.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCLIEnvelopesAndFailOpen(t *testing.T) {
	home := t.TempDir()
	now := time.Unix(1700000000, 0)

	// 1. Claude allow -> empty stdout, exit 0.
	code, out, errOut := runHookCLI(t, home, "claude", "pre-tool",
		`{"tool_name":"Bash","tool_input":{"command":"git status"},"cwd":"/tmp"}`, now)
	if code != 0 || out != "" || errOut != "" {
		t.Fatalf("claude allow: code=%d out=%q err=%q", code, out, errOut)
	}

	// 2. Claude deny -> hookSpecificOutput JSON, exit 0.
	code, out, _ = runHookCLI(t, home, "claude", "pre-tool",
		`{"tool_name":"Bash","tool_input":{"command":"pkill -f demo"},"cwd":"/tmp"}`, now)
	if code != 0 {
		t.Fatalf("claude deny exit=%d, want 0", code)
	}
	var cResp struct {
		HookSpecificOutput struct {
			HookEventName            string `json:"hookEventName"`
			PermissionDecision       string `json:"permissionDecision"`
			PermissionDecisionReason string `json:"permissionDecisionReason"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal([]byte(out), &cResp); err != nil {
		t.Fatalf("claude deny invalid json %q: %v", out, err)
	}
	if cResp.HookSpecificOutput.HookEventName != "PreToolUse" ||
		cResp.HookSpecificOutput.PermissionDecision != "deny" ||
		cResp.HookSpecificOutput.PermissionDecisionReason != denyReasonPkillFull {
		t.Fatalf("unexpected claude deny response: %+v", cResp)
	}

	// 3. Codex with arguments.command (and JSON-string arguments + []string command).
	for _, payload := range []string{
		`{"tool_name":"Bash","tool_input":{"command":"rm -rf \"$DIR\""},"cwd":"/tmp"}`,
		`{"tool_name":"shell","arguments":{"command":"rm -rf \"$DIR\""},"cwd":"/tmp"}`,
		`{"tool_name":"exec_command","arguments":"{\"command\":\"rm -rf $DIR\"}","cwd":"/tmp"}`,
		`{"tool_name":"shell","tool_input":{"command":["bash","-lc","rm -rf \"$DIR\""]},"cwd":"/tmp"}`,
	} {
		code, out, _ = runHookCLI(t, home, "codex", "pre-tool", payload, now)
		if code != 0 || !strings.Contains(out, `"permissionDecision":"deny"`) || !strings.Contains(out, denyReasonRM) {
			t.Fatalf("codex deny failed for %s: code=%d out=%q", payload, code, out)
		}
	}
	code, out, _ = runHookCLI(t, home, "codex", "pre-tool",
		`{"tool_name":"shell","arguments":{"command":"ls -la"},"cwd":"/tmp"}`, now)
	if code != 0 || out != "" {
		t.Fatalf("codex allow: code=%d out=%q", code, out)
	}

	// 4. AGY allow & deny & post-tool.
	code, out, _ = runHookCLI(t, home, "agy", "pre-tool",
		`{"toolCall":{"name":"run_command","args":{"CommandLine":"ls -la"}},"cwd":"/tmp"}`, now)
	if code != 0 || strings.TrimSpace(out) != `{"decision":"allow"}` {
		t.Fatalf("agy allow: code=%d out=%q", code, out)
	}
	code, out, _ = runHookCLI(t, home, "agy", "pre-tool",
		`{"toolCall":{"name":"run_command","args":{"CommandLine":"diff -u <(ls a) <(ls b)"}},"cwd":"/tmp"}`, now)
	if code != 0 {
		t.Fatalf("agy deny code=%d", code)
	}
	var aResp agyDecisionOutput
	if err := json.Unmarshal([]byte(out), &aResp); err != nil {
		t.Fatalf("agy deny json %q: %v", out, err)
	}
	if aResp.Decision != "deny" || aResp.Reason != denyReasonProcSubst {
		t.Fatalf("unexpected agy deny: %+v", aResp)
	}
	code, out, _ = runHookCLI(t, home, "agy", "post-tool",
		`{"toolCall":{"name":"call_mcp_tool","args":{"ServerName":"slack","ToolName":"slack_read_channel","Arguments":{"channel_id":"C1"}}},"cwd":"/tmp"}`, now)
	if code != 0 || strings.TrimSpace(out) != `{}` {
		t.Fatalf("agy post-tool: code=%d out=%q", code, out)
	}

	// 5. Fail open on malformed JSON and unparseable Bash syntax.
	for _, cli := range []string{"claude", "codex", "agy"} {
		code, out, errOut = runHookCLI(t, home, cli, "pre-tool", `{not valid json`, now)
		if code != 0 || errOut == "" {
			t.Fatalf("%s malformed json should fail open with warning: code=%d out=%q err=%q", cli, code, out, errOut)
		}
		if cli == "agy" && strings.TrimSpace(out) != `{"decision":"allow"}` {
			t.Fatalf("agy malformed json out=%q, want allow", out)
		}
		if cli != "agy" && out != "" {
			t.Fatalf("%s malformed json out=%q, want empty", cli, out)
		}
	}

	code, out, errOut = runHookCLI(t, home, "agy", "pre-tool",
		`{"toolCall":{"name":"run_command","args":{"CommandLine":"if then fi (("}},"cwd":"/tmp"}`, now)
	if code != 0 || strings.TrimSpace(out) != `{"decision":"allow"}` || errOut == "" {
		t.Fatalf("AST parse error should fail open with warning: code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestShellSafetyASTRules(t *testing.T) {
	ctx := &EvalContext{CWD: t.TempDir()}

	tests := []struct {
		name       string
		cmd        string
		wantAllow  bool
		wantReason string
	}{
		// Rule A1: rm with ParamExp or CmdSubst
		{name: "rm var unquoted", cmd: `rm -rf $DIR`, wantAllow: false, wantReason: denyReasonRM},
		{name: "rm var double quoted", cmd: `rm -rf "$DIR/sub"`, wantAllow: false, wantReason: denyReasonRM},
		{name: "rm braced var", cmd: `rm -f "${HOME}/tmp"`, wantAllow: false, wantReason: denyReasonRM},
		{name: "rm cmdsubst", cmd: `rm -f $(mktemp)`, wantAllow: false, wantReason: denyReasonRM},
		{name: "rm backtick cmdsubst", cmd: "rm -f `echo /tmp/x`", wantAllow: false, wantReason: denyReasonRM},
		{name: "rm wrapped command", cmd: `command rm -f "$FOO"`, wantAllow: false, wantReason: denyReasonRM},
		{name: "rm wrapped env", cmd: `env -u BAR FOO=1 rm -rf "$DIR"`, wantAllow: false, wantReason: denyReasonRM},
		{name: "rm wrapped sudo", cmd: `sudo -u root rm -rf "$DIR"`, wantAllow: false, wantReason: denyReasonRM},
		{name: "rm wrapped nohup", cmd: `nohup rm -rf "$DIR"`, wantAllow: false, wantReason: denyReasonRM},
		{name: "rm wrapped timeout", cmd: `timeout -k 5s 10s rm -rf "$DIR"`, wantAllow: false, wantReason: denyReasonRM},
		{name: "rm wrapped infisical", cmd: `infisical run --env=dev -- rm -rf "$DIR"`, wantAllow: false, wantReason: denyReasonRM},
		{name: "rm literal path allowed", cmd: `command rm -f /tmp/literal-file`, wantAllow: true},
		{name: "rm single quoted literal allowed", cmd: `rm -f '$LITERAL'`, wantAllow: true},
		{name: "rm inside echo string allowed", cmd: `echo "rm -rf $DIR"`, wantAllow: true},
		{name: "command -v rm lookup allowed", cmd: `command -v rm`, wantAllow: true},

		// Rule A2: cat / tee heredoc + file output redirect
		{name: "cat heredoc redirect out", cmd: "cat > /tmp/out.txt <<'EOF'\nhello\nEOF", wantAllow: false, wantReason: denyReasonCatHeredoc},
		{name: "cat heredoc append out", cmd: "cat >> /tmp/out.txt <<EOF\nhello\nEOF", wantAllow: false, wantReason: denyReasonCatHeredoc},
		{name: "cat heredoc after", cmd: "cat <<'EOF' > /tmp/out.txt\nhello\nEOF", wantAllow: false, wantReason: denyReasonCatHeredoc},
		{name: "sudo cat heredoc out", cmd: "sudo cat > /tmp/out.txt <<'EOF'\nhello\nEOF", wantAllow: false, wantReason: denyReasonCatHeredoc},
		{name: "tee heredoc redirect out", cmd: "tee > /tmp/out.txt <<'EOF'\nhello\nEOF", wantAllow: false, wantReason: denyReasonCatHeredoc},
		{name: "tee heredoc file arg", cmd: "tee /tmp/out.txt <<'EOF'\nhello\nEOF", wantAllow: false, wantReason: denyReasonCatHeredoc},
		{name: "cat heredoc pipe jq allowed", cmd: "cat <<'EOF' | jq .\n{\"a\":1}\nEOF", wantAllow: true},
		{name: "cat heredoc dev null allowed", cmd: "cat <<'EOF' > /dev/null\nhello\nEOF", wantAllow: true},
		{name: "tee heredoc dev null allowed", cmd: "tee /dev/null <<'EOF'\nhello\nEOF", wantAllow: true},
		{name: "cat without heredoc allowed", cmd: "cat /tmp/a > /tmp/b", wantAllow: true},
		{name: "cat heredoc in echo allowed", cmd: `echo "cat > /tmp/x <<'EOF'"`, wantAllow: true},

		// Rule A3: ProcSubst
		{name: "diff procsubst", cmd: `diff -u <(ls a) <(ls b)`, wantAllow: false, wantReason: denyReasonProcSubst},
		{name: "output procsubst", cmd: `echo hi > >(cat)`, wantAllow: false, wantReason: denyReasonProcSubst},
		{name: "quoted procsubst single allowed", cmd: `echo '<(ls a)'`, wantAllow: true},
		{name: "quoted procsubst double allowed", cmd: `echo "<(ls a)"`, wantAllow: true},
		{name: "git diff no-index allowed", cmd: `git diff --no-index a b`, wantAllow: true},

		// Rule A4: pkill -f / --full / combined short flag
		{name: "pkill -f", cmd: `pkill -f myproc`, wantAllow: false, wantReason: denyReasonPkillFull},
		{name: "pkill --full", cmd: `pkill --full myproc`, wantAllow: false, wantReason: denyReasonPkillFull},
		{name: "pkill -9f", cmd: `pkill -9f myproc`, wantAllow: false, wantReason: denyReasonPkillFull},
		{name: "pkill -ef wrapped", cmd: `sudo pkill -ef myproc`, wantAllow: false, wantReason: denyReasonPkillFull},
		{name: "pkill exact name allowed", cmd: `pkill myproc`, wantAllow: true},
		{name: "pkill -9 allowed", cmd: `pkill -9 myproc`, wantAllow: true},
		{name: "pkill -F pidfile allowed", cmd: `pkill -F /var/run/demo.pid`, wantAllow: true},
		{name: "pkill -u fred allowed", cmd: `pkill -u fred myproc`, wantAllow: true},
		{name: "pkill -SIGPROF allowed", cmd: `pkill -SIGPROF myproc`, wantAllow: true},
		{name: "pkill after -- allowed", cmd: `pkill -- -f`, wantAllow: true},
		{name: "pkill in echo allowed", cmd: `echo "pkill -f demo"`, wantAllow: true},

		// Rule A5: local nested bash/sh/zsh -c / -lc
		{name: "bash -c pipe", cmd: `bash -c 'ls | wc -l'`, wantAllow: false, wantReason: denyReasonNestedShell},
		{name: "sh -c heredoc", cmd: "sh -c 'cat <<EOF\nhi\nEOF'", wantAllow: false, wantReason: denyReasonNestedShell},
		{name: "zsh -lc cd &&", cmd: `zsh -lc 'cd /tmp && ls'`, wantAllow: false, wantReason: denyReasonNestedShell},
		{name: "bash -c cd ;", cmd: `bash -c 'cd /tmp; ls'`, wantAllow: false, wantReason: denyReasonNestedShell},
		{name: "bash -c chain cd &&", cmd: `bash -c 'echo ok && cd /tmp && ls'`, wantAllow: false, wantReason: denyReasonNestedShell},
		{name: "infisical run bash -c pipe", cmd: `infisical run --env=dev -- bash -c 'env | grep FOO'`, wantAllow: false, wantReason: denyReasonNestedShell},
		{name: "bash -c nested rm var", cmd: `bash -c 'rm -rf "$DIR"'`, wantAllow: false, wantReason: denyReasonRM},
		{name: "bash -c simple allowed", cmd: `bash -c 'echo hello'`, wantAllow: true},
		{name: "bash script file allowed", cmd: `bash /tmp/run.sh`, wantAllow: true},
		{name: "ssh bash -c allowed", cmd: `ssh host bash -c 'cd /app && ls | wc -l'`, wantAllow: true},
		{name: "kubectl exec bash -c allowed", cmd: `kubectl exec my-pod -- bash -c 'cd /app && ls | wc -l'`, wantAllow: true},
		{name: "docker exec sh -c allowed", cmd: `docker exec -it web sh -c 'cd /app && ls | wc -l'`, wantAllow: true},
		{name: "quoted bash -c allowed", cmd: `echo "bash -c 'a | b'"`, wantAllow: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dec := EvaluateCommand(ctx, tc.cmd)
			if dec.Allow != tc.wantAllow {
				t.Fatalf("cmd=%q: got allow=%v (reason=%q), want allow=%v", tc.cmd, dec.Allow, dec.Reason, tc.wantAllow)
			}
			if !tc.wantAllow && tc.wantReason != "" && dec.Reason != tc.wantReason {
				t.Fatalf("cmd=%q: got reason=%q, want %q", tc.cmd, dec.Reason, tc.wantReason)
			}
		})
	}
}

func TestGitResetHardRule(t *testing.T) {
	repo := initTempGitRepo(t, "")
	ctx := &EvalContext{CWD: repo}

	// Clean repo: git reset --hard is allowed.
	if dec := EvaluateCommand(ctx, `git reset --hard HEAD`); !dec.Allow {
		t.Fatalf("clean repo should allow git reset --hard, got deny: %q", dec.Reason)
	}

	// Dirty repo (modified file): git reset --hard is denied.
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("dirty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if dec := EvaluateCommand(ctx, `git reset --hard`); dec.Allow || dec.Reason != denyReasonGitReset {
		t.Fatalf("dirty repo should deny git reset --hard, got: %+v", dec)
	}

	// git -C <dirtyRepo> reset --hard from another cwd is also denied.
	otherCtx := &EvalContext{CWD: t.TempDir()}
	if dec := EvaluateCommand(otherCtx, "git -C "+repo+" reset --hard HEAD"); dec.Allow || dec.Reason != denyReasonGitReset {
		t.Fatalf("git -C dirty repo should deny git reset --hard, got: %+v", dec)
	}

	// Soft reset over dirty repo is allowed.
	if dec := EvaluateCommand(ctx, `git reset --soft HEAD`); !dec.Allow {
		t.Fatalf("git reset --soft should be allowed, got: %+v", dec)
	}
}

func TestEmDashScanner(t *testing.T) {
	repo := initTempGitRepo(t, "")
	ctx := &EvalContext{CWD: repo}

	msgFile := filepath.Join(repo, "bad-msg.txt")
	if err := os.WriteFile(msgFile, []byte("feat: title\n\nbody \u2014 bad\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cleanFile := filepath.Join(repo, "clean-msg.txt")
	cleanBody := "feat: clean\n\n" +
		"# comment \u2014 ignored\n" +
		"> blockquote \u2014 ignored\n" +
		"```\ncode fence \u2014 ignored\n```\n" +
		"inline `\u2014` code ok\n" +
		"# ------------------------ >8 ------------------------\n" +
		"diff content \u2014 ignored\n"
	if err := os.WriteFile(cleanFile, []byte(cleanBody), 0o644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		cmd       string
		wantAllow bool
	}{
		// Denied cases
		{name: "git commit -m", cmd: "git commit -m 'feat: x \u2014 y'", wantAllow: false},
		{name: "git commit -am", cmd: "git commit -am \"feat: x \u2014 y\"", wantAllow: false},
		{name: "git commit --amend -m", cmd: "git commit --amend -m 'fix: a \u2014 b'", wantAllow: false},
		{name: "git commit -F bad file", cmd: "git commit -F " + msgFile, wantAllow: false},
		{name: "git commit cmdsubst heredoc", cmd: "git commit -m \"$(cat <<'EOF'\nfeat: x\n\nbody \u2014 bad\nEOF\n)\"", wantAllow: false},
		{name: "gh pr create -t", cmd: "gh pr create -t 'feat \u2014 bad' -b 'clean'", wantAllow: false},
		{name: "gh pr create -b", cmd: "gh pr create --title 'clean' --body 'desc \u2014 bad'", wantAllow: false},
		{name: "gh pr edit -b", cmd: "gh pr edit 12 -b 'edit \u2014 bad'", wantAllow: false},
		{name: "gh pr comment -b", cmd: "gh pr comment 12 -b 'comment \u2014 bad'", wantAllow: false},
		{name: "gh pr review -b", cmd: "gh pr review 12 --comment -b 'review \u2014 bad'", wantAllow: false},
		{name: "gh pr merge -b", cmd: "gh pr merge 12 --body 'merge \u2014 bad'", wantAllow: false},
		{name: "gh issue create -t", cmd: "gh issue create -t 'issue \u2014 bad'", wantAllow: false},
		{name: "gh issue edit -b", cmd: "gh issue edit 5 -b 'edit \u2014 bad'", wantAllow: false},
		{name: "gh issue comment -F", cmd: "gh issue comment 5 -F " + msgFile, wantAllow: false},

		// Allowed / skipped cases
		{name: "git commit clean", cmd: "git commit -m 'feat: clean title'", wantAllow: true},
		{name: "git commit --amend --no-edit", cmd: "git commit --amend --no-edit", wantAllow: true},
		{name: "git commit Merge subject", cmd: "git commit -m 'Merge branch foo \u2014 bar'", wantAllow: true},
		{name: "git commit Revert single quoted", cmd: `git commit -m 'Revert "feat: old ` + "\u2014" + ` thing"'`, wantAllow: true},
		{name: "git commit Revert double quoted", cmd: `git commit -m "Revert \"feat: old ` + "\u2014" + ` thing\""`, wantAllow: true},
		{name: "git commit -F clean with skips", cmd: "git commit -F " + cleanFile, wantAllow: true},
		{name: "gh pr create inline code ok", cmd: "gh pr create -t 'ok' -b 'uses `\u2014` in code'", wantAllow: true},
		{name: "gh pr create blockquote ok", cmd: "gh pr create -t 'ok' -b '> quoted \u2014 text'", wantAllow: true},
		{name: "gh pr create fence ok", cmd: "gh pr create -t 'ok' -b \"```txt\ncode \u2014 ok\n```\"", wantAllow: true},
		{name: "git commit -Skey with m", cmd: "git commit -Smykey -m 'clean'", wantAllow: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dec := EvaluateCommand(ctx, tc.cmd)
			if dec.Allow != tc.wantAllow {
				t.Fatalf("cmd=%q: got allow=%v (reason=%q), want %v", tc.cmd, dec.Allow, dec.Reason, tc.wantAllow)
			}
		})
	}

	// MERGE_HEAD and REVERT_HEAD in git dir skip scanning.
	for _, headFile := range []string{"MERGE_HEAD", "REVERT_HEAD"} {
		p := filepath.Join(repo, ".git", headFile)
		if err := os.WriteFile(p, []byte("0123456789abcdef0123456789abcdef01234567\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if dec := EvaluateCommand(ctx, "git commit -m 'custom \u2014 msg'"); !dec.Allow {
			t.Fatalf("%s present should skip em-dash check, got deny: %q", headFile, dec.Reason)
		}
		_ = os.Remove(p)
	}
}

func TestPolicyPreMergeGateAndStamps(t *testing.T) {
	baseTime := time.Unix(1700000000, 0)

	// 1. Absent policy.json -> complete no-op.
	homeNoPolicy := t.TempDir()
	code, out, _ := runHookCLI(t, homeNoPolicy, "claude", "pre-tool",
		`{"tool_name":"Bash","tool_input":{"command":"gh pr merge 10 -R acme-org/monorepo --squash"},"cwd":"/tmp"}`, baseTime)
	if code != 0 || out != "" {
		t.Fatalf("absent policy should be no-op: code=%d out=%q", code, out)
	}
	code, _, _ = runHookCLI(t, homeNoPolicy, "agy", "post-tool",
		`{"toolCall":{"name":"call_mcp_tool","args":{"ServerName":"slack","ToolName":"slack_read_channel","Arguments":{"channel_id":"C01234567"}}},"cwd":"/tmp"}`, baseTime)
	if code != 0 {
		t.Fatalf("post-tool without policy failed: code=%d", code)
	}
	if _, err := os.Stat(defaultCachePath(homeNoPolicy)); !os.IsNotExist(err) {
		t.Fatalf("post-tool without policy should not create stamp file")
	}

	// 2. With policy configured.
	home := t.TempDir()
	policy := Policy{
		MergeGatedOrgs:         []string{"acme-org"},
		MergeBlocksChannelID:   "C01234567",
		MergeBlocksChannelName: "#merge-blocks",
		MergeBlocksTTLSec:      900,
		NoSquashRepos:          []string{"acme-org/monorepo"},
	}
	writeTestPolicy(t, home, policy)

	repoSSH := initTempGitRepo(t, "git@github.com:acme-org/service.git")
	repoHTTPS := initTempGitRepo(t, "https://github.com/other-org/service.git")

	// Missing stamp blocks gh pr merge, gh api REST merge, GraphQL mergePullRequest, and inside bash -c.
	blockedCmds := []struct {
		name string
		cmd  string
		cwd  string
	}{
		{"gh pr merge -R", `gh pr merge 42 -R acme-org/service --merge`, "/tmp"},
		{"gh pr merge origin", `gh pr merge 42 --merge`, repoSSH},
		{"gh pr merge URL", `gh pr merge https://github.com/acme-org/service/pull/42`, "/tmp"},
		{"gh api REST", `gh api -X PUT repos/acme-org/service/pulls/42/merge`, "/tmp"},
		{"gh api GraphQL", `gh api graphql -f query='mutation { mergePullRequest(input:{pullRequestId:"PR_1"}) { clientMutationId } }'`, repoSSH},
		{"bash -c gh pr merge", `bash -c 'gh pr merge 42 -R acme-org/service --merge'`, "/tmp"},
	}
	for _, tc := range blockedCmds {
		t.Run("missing-stamp/"+tc.name, func(t *testing.T) {
			payload, _ := json.Marshal(map[string]any{
				"tool_name":  "Bash",
				"tool_input": map[string]any{"command": tc.cmd},
				"cwd":        tc.cwd,
			})
			code, out, _ := runHookCLI(t, home, "claude", "pre-tool", string(payload), baseTime)
			if code != 0 || !strings.Contains(out, `"permissionDecision":"deny"`) {
				t.Fatalf("expected deny for %q, got code=%d out=%q", tc.cmd, code, out)
			}
			if !strings.Contains(out, "#merge-blocks") || !strings.Contains(out, "C01234567") {
				t.Fatalf("deny reason must name channel name and ID, got: %s", out)
			}
		})
	}

	// Non-gated org is allowed even without stamp.
	payloadOther, _ := json.Marshal(map[string]any{
		"tool_name":  "Bash",
		"tool_input": map[string]any{"command": "gh pr merge 10 --squash"},
		"cwd":        repoHTTPS,
	})
	code, out, _ = runHookCLI(t, home, "claude", "pre-tool", string(payloadOther), baseTime)
	if code != 0 || out != "" {
		t.Fatalf("non-gated org should be allowed: code=%d out=%q", code, out)
	}

	// PostToolUse on unrelated channel or error does NOT stamp.
	_, _, _ = runHookCLI(t, home, "claude", "post-tool",
		`{"tool_name":"mcp__slack__slack_read_channel","tool_input":{"channel_id":"C99999999"},"cwd":"/tmp"}`, baseTime)
	if _, err := os.Stat(defaultCachePath(home)); !os.IsNotExist(err) {
		t.Fatalf("unrelated channel should not create stamp")
	}
	_, _, _ = runHookCLI(t, home, "agy", "post-tool",
		`{"toolCall":{"name":"call_mcp_tool","args":{"ServerName":"slack","ToolName":"slack_read_channel","Arguments":{"channel_id":"C01234567"}}},"error":"rate limited","cwd":"/tmp"}`, baseTime)
	if _, err := os.Stat(defaultCachePath(home)); !os.IsNotExist(err) {
		t.Fatalf("errored PostToolUse should not create stamp")
	}

	// PostToolUse across Claude, Codex, and AGY stamps with 0600 permissions.
	postPayloads := []struct {
		cli     string
		payload string
	}{
		{"claude", `{"tool_name":"mcp__slack__slack_read_channel","tool_input":{"channel_id":"C01234567"},"cwd":"/tmp"}`},
		{"codex", `{"tool_name":"mcp__slack__slack_search_public_and_private","arguments":{"query":"in:#merge-blocks"},"cwd":"/tmp"}`},
		{"agy", `{"toolCall":{"name":"call_mcp_tool","args":{"ServerName":"slack","ToolName":"slack_read_channel","Arguments":{"channel_id":"C01234567"}}},"cwd":"/tmp"}`},
	}
	for i, pp := range postPayloads {
		ts := baseTime.Add(time.Duration(i) * time.Second)
		code, _, _ := runHookCLI(t, home, pp.cli, "post-tool", pp.payload, ts)
		if code != 0 {
			t.Fatalf("%s post-tool failed: code=%d", pp.cli, code)
		}
		info, err := os.Stat(defaultCachePath(home))
		if err != nil {
			t.Fatalf("%s did not create stamp: %v", pp.cli, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("stamp perm=%04o, want 0600", perm)
		}
		stamp, err := ReadMergeBlocksStamp(defaultCachePath(home))
		if err != nil || stamp.CLI != pp.cli || stamp.CheckedAtUnix != ts.Unix() {
			t.Fatalf("unexpected stamp for %s: %+v err=%v", pp.cli, stamp, err)
		}
	}

	// With fresh stamp: merge into gated org is ALLOWED.
	freshTime := baseTime.Add(300 * time.Second)
	code, out, _ = runHookCLI(t, home, "claude", "pre-tool",
		`{"tool_name":"Bash","tool_input":{"command":"gh pr merge 42 -R acme-org/service --merge"},"cwd":"/tmp"}`, freshTime)
	if code != 0 || out != "" {
		t.Fatalf("fresh stamp should allow merge: code=%d out=%q", code, out)
	}

	// Even with fresh stamp, noSquashRepos denies --squash and -s, allows --merge.
	for _, cmd := range []string{
		`gh pr merge 10 -R acme-org/monorepo --squash`,
		`gh pr merge 10 -R acme-org/monorepo -s`,
		`gh api -X PUT repos/acme-org/monorepo/pulls/10/merge -f merge_method=squash`,
	} {
		payload, _ := json.Marshal(map[string]any{
			"tool_name":  "Bash",
			"tool_input": map[string]any{"command": cmd},
			"cwd":        "/tmp",
		})
		code, out, _ = runHookCLI(t, home, "claude", "pre-tool", string(payload), freshTime)
		if code != 0 || !strings.Contains(out, "--merge") {
			t.Fatalf("noSquashRepos should deny %q requiring --merge, got code=%d out=%q", cmd, code, out)
		}
	}
	code, out, _ = runHookCLI(t, home, "claude", "pre-tool",
		`{"tool_name":"Bash","tool_input":{"command":"gh pr merge 10 -R acme-org/monorepo --merge"},"cwd":"/tmp"}`, freshTime)
	if code != 0 || out != "" {
		t.Fatalf("noSquashRepos with --merge and fresh stamp should allow: code=%d out=%q", code, out)
	}

	// Expired stamp (past 900s TTL) denies again.
	expiredTime := baseTime.Add(1000 * time.Second)
	code, out, _ = runHookCLI(t, home, "claude", "pre-tool",
		`{"tool_name":"Bash","tool_input":{"command":"gh pr merge 42 -R acme-org/service --merge"},"cwd":"/tmp"}`, expiredTime)
	if code != 0 || !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("expired stamp should deny: code=%d out=%q", code, out)
	}

	// CLI `stamp merge-blocks --ttl 2m` creates manual stamp valid for 2m.
	var stdout, stderr bytes.Buffer
	code = run([]string{"stamp", "merge-blocks", "--ttl", "2m"}, strings.NewReader(""), &stdout, &stderr, home, func() time.Time { return expiredTime })
	if code != 0 {
		t.Fatalf("stamp merge-blocks failed: code=%d stderr=%s", code, stderr.String())
	}
	code, out, _ = runHookCLI(t, home, "claude", "pre-tool",
		`{"tool_name":"Bash","tool_input":{"command":"gh pr merge 42 -R acme-org/service --merge"},"cwd":"/tmp"}`, expiredTime.Add(60*time.Second))
	if code != 0 || out != "" {
		t.Fatalf("manual stamp should allow within 2m: code=%d out=%q", code, out)
	}
	code, out, _ = runHookCLI(t, home, "claude", "pre-tool",
		`{"tool_name":"Bash","tool_input":{"command":"gh pr merge 42 -R acme-org/service --merge"},"cwd":"/tmp"}`, expiredTime.Add(180*time.Second))
	if code != 0 || !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("manual 2m stamp should expire after 3m: code=%d out=%q", code, out)
	}
}

func TestInstallHooksBackupPreserveAndIdempotency(t *testing.T) {
	home := t.TempDir()
	now := func() time.Time { return time.Date(2026, 12, 6, 9, 30, 0, 0, time.UTC) }

	// Seed pre-existing Claude settings.json with office.sh hooks and extra keys.
	claudePath := filepath.Join(home, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(claudePath), 0o755); err != nil {
		t.Fatal(err)
	}
	origClaude := `{
  "model": "opus",
  "effortLevel": "high",
  "enabledPlugins": {
    "slack@plugin": true
  },
  "hooks": {
    "Notification": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/home/user/.office-bin/office.sh hook claude-code"
          }
        ]
      }
    ],
    "PreToolUse": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/home/user/.office-bin/office.sh hook claude-code"
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/home/user/.office-bin/office.sh hook claude-code"
          }
        ]
      }
    ]
  }
}
`
	if err := os.WriteFile(claudePath, []byte(origClaude), 0o644); err != nil {
		t.Fatal(err)
	}

	// Seed pre-existing AGY hooks.json with another named hook.
	agyPath := filepath.Join(home, ".gemini", "config", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(agyPath), 0o755); err != nil {
		t.Fatal(err)
	}
	origAgy := "{\n  \"lint-checker\": {\n    \"PostToolUse\": []\n  }\n}\n"
	if err := os.WriteFile(agyPath, []byte(origAgy), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Dry run modifies nothing and writes no backups.
	var stdout, stderr bytes.Buffer
	code := run([]string{"install-hooks", "--dry-run", "--home", home}, strings.NewReader(""), &stdout, &stderr, home, now)
	if code != 0 {
		t.Fatalf("dry-run failed: code=%d err=%s", code, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(home, ".codex", "hooks.json")); !os.IsNotExist(err) {
		t.Fatalf("dry-run should not create codex hooks.json")
	}
	if _, err := os.Stat(claudePath + ".bak-20261206-093000"); !os.IsNotExist(err) {
		t.Fatalf("dry-run should not create backups")
	}

	// 2. Real install merges, preserves existing keys/hooks, and creates backups.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"install-hooks", "--home", home}, strings.NewReader(""), &stdout, &stderr, home, now)
	if code != 0 {
		t.Fatalf("install-hooks failed: code=%d err=%s", code, stderr.String())
	}

	// Check Claude backup and merged content.
	claudeBak, err := os.ReadFile(claudePath + ".bak-20261206-093000")
	if err != nil || string(claudeBak) != origClaude {
		t.Fatalf("claude backup mismatch: err=%v", err)
	}
	claudeBytes, err := os.ReadFile(claudePath)
	if err != nil {
		t.Fatal(err)
	}
	var claudeDoc map[string]any
	if err := json.Unmarshal(claudeBytes, &claudeDoc); err != nil {
		t.Fatalf("merged claude settings invalid json: %v", err)
	}
	if claudeDoc["model"] != "opus" || claudeDoc["effortLevel"] != "high" {
		t.Fatalf("claude top-level keys lost: %+v", claudeDoc)
	}
	hooksMap := claudeDoc["hooks"].(map[string]any)
	if _, ok := hooksMap["Notification"]; !ok {
		t.Fatalf("claude Notification hook lost")
	}
	preList := hooksMap["PreToolUse"].([]any)
	if len(preList) != 2 {
		t.Fatalf("expected 2 PreToolUse groups (office.sh + agent-guard), got %d", len(preList))
	}
	if !strings.Contains(string(claudeBytes), "office.sh hook claude-code") ||
		!strings.Contains(string(claudeBytes), "agent-guard hook --cli claude --event pre-tool") ||
		!strings.Contains(string(claudeBytes), "agent-guard hook --cli claude --event post-tool") {
		t.Fatalf("claude settings missing expected hooks:\n%s", string(claudeBytes))
	}

	// Check AGY backup and preservation of lint-checker.
	if _, err := os.Stat(agyPath + ".bak-20261206-093000"); err != nil {
		t.Fatalf("missing agy backup: %v", err)
	}
	agyBytes, err := os.ReadFile(agyPath)
	if err != nil {
		t.Fatal(err)
	}
	var agyDoc map[string]any
	if err := json.Unmarshal(agyBytes, &agyDoc); err != nil {
		t.Fatal(err)
	}
	if _, ok := agyDoc["lint-checker"]; !ok {
		t.Fatalf("agy lint-checker hook lost")
	}
	if _, ok := agyDoc["agent-guard"]; !ok {
		t.Fatalf("agy agent-guard hook missing")
	}

	// Check Codex hooks.json created cleanly.
	codexPath := filepath.Join(home, ".codex", "hooks.json")
	codexBytes, err := os.ReadFile(codexPath)
	if err != nil {
		t.Fatalf("missing codex hooks.json: %v", err)
	}
	if !strings.Contains(string(codexBytes), "agent-guard hook --cli codex --event pre-tool") ||
		!strings.Contains(string(codexBytes), "agent-guard hook --cli codex --event post-tool") {
		t.Fatalf("codex hooks.json missing expected hooks:\n%s", string(codexBytes))
	}

	// 3. Re-running install-hooks is 100% idempotent (unchanged, no extra backups, no duplicate entries).
	later := func() time.Time { return time.Date(2026, 12, 6, 9, 31, 0, 0, time.UTC) }
	results, err := InstallHooks(home, "", false, later)
	if err != nil {
		t.Fatalf("second InstallHooks: %v", err)
	}
	for _, r := range results {
		if r.Status != "unchanged" || r.BackupPath != "" {
			t.Fatalf("second run should be unchanged with no backup, got: %+v", r)
		}
	}
	if _, err := os.Stat(claudePath + ".bak-20261206-093100"); !os.IsNotExist(err) {
		t.Fatalf("idempotent re-run should not create second backup")
	}

	// 4. Corrupted JSON is refused without clobbering.
	badHome := t.TempDir()
	badPath := filepath.Join(badHome, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(badPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badPath, []byte("{corrupt"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallHooks(badHome, "", false, now); err == nil {
		t.Fatalf("expected error on corrupt JSON")
	}
	afterBad, _ := os.ReadFile(badPath)
	if string(afterBad) != "{corrupt" {
		t.Fatalf("corrupt file was clobbered: %q", string(afterBad))
	}
}
