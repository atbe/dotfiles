package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestACPForkOverPipesSuccessAndNotifications(t *testing.T) {
	origID := "11111111-1111-4111-8111-111111111111"
	forkID := "22222222-2222-4222-8222-222222222222"

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()

	var sawClose bool
	go func() {
		defer s2cW.Close()
		scanner := bufio.NewScanner(c2sR)
		for scanner.Scan() {
			var req struct {
				ID     int            `json:"id"`
				Method string         `json:"method"`
				Params map[string]any `json:"params"`
			}
			if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
				return
			}
			switch req.Method {
			case "initialize":
				// Send an unsolicited notification first to confirm notifications are skipped.
				_, _ = io.WriteString(s2cW, `{"jsonrpc":"2.0","method":"session/update","params":{}}`+"\n")
				_, _ = io.WriteString(s2cW, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"sessionCapabilities":{"fork":{},"close":{}}}}}`+"\n")
			case "session/fork":
				if req.Params["sessionId"] != origID {
					_, _ = io.WriteString(s2cW, `{"jsonrpc":"2.0","id":2,"error":{"code":-32602,"message":"wrong sessionId"}}`+"\n")
					return
				}
				_, _ = io.WriteString(s2cW, `{"jsonrpc":"2.0","id":2,"result":{"sessionId":"`+forkID+`"}}`+"\n")
			case "session/close":
				if req.Params["sessionId"] == forkID {
					sawClose = true
				}
				_, _ = io.WriteString(s2cW, `{"jsonrpc":"2.0","id":3,"result":{}}`+"\n")
				return
			}
		}
	}()

	got, err := acpForkOverPipes(context.Background(), c2sW, s2cR, origID, "/tmp/work")
	_ = c2sW.Close()
	if err != nil {
		t.Fatalf("acpForkOverPipes error: %v", err)
	}
	if got != forkID {
		t.Fatalf("got %q, want %q", got, forkID)
	}
	if !sawClose {
		t.Fatalf("expected session/close to be called for forked session")
	}
}

func TestACPForkOverPipesRejectsMissingCapabilityAndSameID(t *testing.T) {
	origID := "11111111-1111-4111-8111-111111111111"

	t.Run("missing fork capability", func(t *testing.T) {
		c2sR, c2sW := io.Pipe()
		s2cR, s2cW := io.Pipe()
		go func() {
			defer s2cW.Close()
			sc := bufio.NewScanner(c2sR)
			if sc.Scan() {
				_, _ = io.WriteString(s2cW, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"sessionCapabilities":{"resume":{}}}}}`+"\n")
			}
		}()
		_, err := acpForkOverPipes(context.Background(), c2sW, s2cR, origID, "/tmp")
		_ = c2sW.Close()
		if err == nil || !strings.Contains(err.Error(), "session/fork") {
			t.Fatalf("expected missing capability error, got %v", err)
		}
	})

	t.Run("same session id rejected", func(t *testing.T) {
		c2sR, c2sW := io.Pipe()
		s2cR, s2cW := io.Pipe()
		go func() {
			defer s2cW.Close()
			sc := bufio.NewScanner(c2sR)
			for sc.Scan() {
				if strings.Contains(sc.Text(), `"initialize"`) {
					_, _ = io.WriteString(s2cW, `{"jsonrpc":"2.0","id":1,"result":{"agentCapabilities":{"sessionCapabilities":{"fork":{}}}}}`+"\n")
				} else if strings.Contains(sc.Text(), `"session/fork"`) {
					_, _ = io.WriteString(s2cW, `{"jsonrpc":"2.0","id":2,"result":{"sessionId":"`+origID+`"}}`+"\n")
					return
				}
			}
		}()
		_, err := acpForkOverPipes(context.Background(), c2sW, s2cR, origID, "/tmp")
		_ = c2sW.Close()
		if err == nil || !strings.Contains(err.Error(), "same sessionId") {
			t.Fatalf("expected same sessionId error, got %v", err)
		}
	})
}

func TestFilterForkArgs(t *testing.T) {
	t.Run("agy strips log-file and overrides model", func(t *testing.T) {
		raw := []string{"agy", "--dangerously-skip-permissions", "--log-file", "/tmp/a.log", "--model", "old-model", "--conversation=abc"}
		kept, ok, reason := filterForkArgs(agentAgy, raw, "new-model")
		if !ok {
			t.Fatalf("unexpected reject: %s", reason)
		}
		joined := strings.Join(kept, " ")
		if strings.Contains(joined, "log-file") || strings.Contains(joined, "old-model") || strings.Contains(joined, "conversation") {
			t.Fatalf("unexpected retained flags: %v", kept)
		}
		if !strings.Contains(joined, "--dangerously-skip-permissions") || !strings.Contains(joined, "--model new-model") {
			t.Fatalf("missing expected flags: %v", kept)
		}
	})

	t.Run("agy rejects remote-agent", func(t *testing.T) {
		raw := []string{"agy", "--remote-agent", "--conversation=abc"}
		_, ok, reason := filterForkArgs(agentAgy, raw, "")
		if ok || !strings.Contains(reason, "remote-agent") {
			t.Fatalf("expected remote-agent rejection, got ok=%v reason=%q", ok, reason)
		}
	})

	t.Run("claude strips debug-file and name and overrides model", func(t *testing.T) {
		raw := []string{"claude", "--dangerously-skip-permissions", "--name", "orig", "--debug-file=/tmp/d.log", "--model=sonnet", "--effort", "high"}
		kept, ok, reason := filterForkArgs(agentClaude, raw, "opus")
		if !ok {
			t.Fatalf("unexpected reject: %s", reason)
		}
		joined := strings.Join(kept, " ")
		if strings.Contains(joined, "debug-file") || strings.Contains(joined, "orig") || strings.Contains(joined, "sonnet") {
			t.Fatalf("unexpected retained flags: %v", kept)
		}
		if !strings.Contains(joined, "--effort high") || !strings.Contains(joined, "--model opus") {
			t.Fatalf("missing expected flags: %v", kept)
		}
	})

	t.Run("codex replaces -m with --model", func(t *testing.T) {
		raw := []string{"codex", "--full-auto", "-m", "old-m"}
		kept, ok, _ := filterForkArgs(agentCodex, raw, "gpt-6.3-astra")
		if !ok {
			t.Fatalf("expected ok")
		}
		joined := strings.Join(kept, " ")
		if strings.Contains(joined, "old-m") || !strings.Contains(joined, "--full-auto") || !strings.Contains(joined, "--model gpt-6.3-astra") {
			t.Fatalf("unexpected kept flags: %v", kept)
		}
	})
}

func TestBuildForkLaunchCommand(t *testing.T) {
	u := "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"

	agyCmd := buildForkLaunchCommand(agentAgy, u, "/tmp/my dir", []string{"--effort", "high"}, nil, "should not be in -i")
	if !strings.HasPrefix(agyCmd, "cd '/tmp/my dir' && agy '--effort' 'high' '--conversation="+u+"'") {
		t.Fatalf("unexpected agy cmd: %s", agyCmd)
	}
	if strings.Contains(agyCmd, "should not be in -i") {
		t.Fatalf("agy launch cmd must not pass prompt via -i: %s", agyCmd)
	}

	claudeCmd := buildForkLaunchCommand(agentClaude, u, "/work/app", []string{"--dangerously-skip-permissions"}, map[string]string{"CLAUDE_CONFIG_DIR": "/alt/claude"}, "fix tests")
	wantClaude := "cd '/work/app' && CLAUDE_CONFIG_DIR='/alt/claude' claude '--dangerously-skip-permissions' '--resume=" + u + "' --fork-session -- 'fix tests'"
	if claudeCmd != wantClaude {
		t.Fatalf("got:\n%s\nwant:\n%s", claudeCmd, wantClaude)
	}

	codexCmd := buildForkLaunchCommand(agentCodex, u, "/work/app", []string{"--full-auto"}, map[string]string{"CODEX_HOME": "/alt/codex"}, "review diff")
	wantCodex := "cd '/work/app' && CODEX_HOME='/alt/codex' codex fork '--full-auto' '" + u + "' 'review diff'"
	if codexCmd != wantCodex {
		t.Fatalf("got:\n%s\nwant:\n%s", codexCmd, wantCodex)
	}
}

func TestFindForegroundAgentInBlockIgnoresUnrelatedDescendants(t *testing.T) {
	pt := newProcTable([]procEntry{
		{pid: 100, ppid: 1, comm: "zsh", args: []string{"-zsh"}},
		{pid: 200, ppid: 100, comm: "nvim", args: []string{"nvim", "README.md"}},
		// Unrelated background subagent under the shell must NOT be picked when nvim is foreground.
		{pid: 300, ppid: 100, comm: "claude", args: []string{"claude"}},
	})
	proc := rexBlockProcess{
		Child:      &rexProcessEntry{PID: 100, Name: "zsh", Argv0: "-zsh"},
		Foreground: &rexProcessEntry{PID: 200, Name: "nvim", Argv0: "nvim"},
		Ancestors:  []rexProcessEntry{{PID: 100, Name: "zsh"}},
	}
	agent, pid, _ := findForegroundAgentInBlock(proc, pt)
	if agent != "" || pid != 0 {
		t.Fatalf("expected no foreground agent while nvim is active, got agent=%q pid=%d", agent, pid)
	}

	// Mid-turn tool command under agy MUST still resolve agy via Ancestors.
	pt2 := newProcTable([]procEntry{
		{pid: 100, ppid: 1, comm: "zsh", args: []string{"-zsh"}},
		{pid: 250, ppid: 100, comm: "agy", args: []string{"agy"}},
		{pid: 260, ppid: 250, comm: "go", args: []string{"go", "test", "./..."}},
	})
	proc2 := rexBlockProcess{
		Child:      &rexProcessEntry{PID: 100, Name: "zsh", Argv0: "-zsh"},
		Foreground: &rexProcessEntry{PID: 260, Name: "go", Argv0: "go"},
		Ancestors: []rexProcessEntry{
			{PID: 250, Name: "agy"},
			{PID: 100, Name: "zsh"},
		},
	}
	agent, pid, _ = findForegroundAgentInBlock(proc2, pt2)
	if agent != agentAgy || pid != 250 {
		t.Fatalf("expected mid-turn ancestor agy pid=250, got agent=%q pid=%d", agent, pid)
	}
}

func TestBlockForkLockAndDebounce(t *testing.T) {
	t.Setenv("REX_RESUME_STATE_DIR", t.TempDir())
	t0 := time.Now()

	unlock, debounced, err := acquireBlockForkLock("block:abc", "right|false||", t0)
	if err != nil || debounced {
		t.Fatalf("first lock failed: debounced=%v err=%v", debounced, err)
	}

	// Concurrent call while held is suppressed.
	_, debounced2, err2 := acquireBlockForkLock("block:abc", "right|false||", t0.Add(100*time.Millisecond))
	if err2 != nil || !debounced2 {
		t.Fatalf("expected concurrent call debounced, got debounced=%v err=%v", debounced2, err2)
	}
	unlock()

	// Immediate double-tap with identical key within debounce window is suppressed.
	_, debounced3, err3 := acquireBlockForkLock("block:abc", "right|false||", t0.Add(500*time.Millisecond))
	if err3 != nil || !debounced3 {
		t.Fatalf("expected double-tap debounced, got debounced=%v err=%v", debounced3, err3)
	}

	// After debounce window passes, lock succeeds again.
	unlock4, debounced4, err4 := acquireBlockForkLock("block:abc", "right|false||", t0.Add(forkDebounceWindow+100*time.Millisecond))
	if err4 != nil || debounced4 {
		t.Fatalf("expected post-window lock to succeed, got debounced=%v err=%v", debounced4, err4)
	}
	unlock4()
}

func TestForkHistoryRoundTripAndParentLookup(t *testing.T) {
	t.Setenv("REX_RESUME_STATE_DIR", t.TempDir())
	appendForkRecord(ForkRecord{
		NewBlockID:      "block:child1",
		SourceBlockID:   "block:parent1",
		SourceSessionID: "session:s1",
		Agent:           agentAgy,
		SourceUUID:      "11111111-1111-4111-8111-111111111111",
		NewUUID:         "22222222-2222-4222-8222-222222222222",
		CreatedAt:       time.Now().UTC().Format(time.RFC3339),
	})
	rec := lookupParentForkRecord("block:child1")
	if rec == nil || rec.SourceBlockID != "block:parent1" || rec.SourceSessionID != "session:s1" {
		t.Fatalf("unexpected lookup result: %+v", rec)
	}
	if lookupParentForkRecord("block:unknown") != nil {
		t.Fatalf("expected nil for unknown block")
	}
}

func TestCreateForkWorktreePreservesSubdir(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "myrepo")
	sub := filepath.Join(repo, "apps", "web")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(sub, "index.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "init")

	// Force fallback git worktree path by clearing wt from PATH so test doesn't depend on external wt config.
	gitPath, _ := exec.LookPath("git")
	t.Setenv("PATH", filepath.Dir(gitPath))

	wtCWD, branch, err := createForkWorktree(sub, "feat/fork-test")
	if err != nil {
		t.Fatalf("createForkWorktree failed: %v", err)
	}
	if branch != "feat/fork-test" {
		t.Fatalf("branch=%q want feat/fork-test", branch)
	}
	if !strings.HasSuffix(wtCWD, filepath.Join("apps", "web")) {
		t.Fatalf("expected subdir apps/web preserved in %q", wtCWD)
	}
	if _, err := os.Stat(filepath.Join(wtCWD, "index.txt")); err != nil {
		t.Fatalf("expected committed file in worktree subdir: %v", err)
	}
}

func TestRunForkWithClientIdleShellSplitFallback(t *testing.T) {
	t.Setenv("REX_RESUME_STATE_DIR", t.TempDir())
	var calls [][]string
	rex := &rexClient{
		bin: "rex",
		runner: func(args ...string) ([]byte, error) {
			calls = append(calls, append([]string(nil), args...))
			joined := strings.Join(args, " ")
			if strings.Contains(joined, "block call -b block:src process") {
				return []byte(`{"child":{"pid":999999,"name":"zsh","argv0":"-zsh","cwd":"/tmp/demo"},"foreground":{"pid":999999,"name":"zsh","argv0":"-zsh","cwd":"/tmp/demo"}}`), nil
			}
			if strings.Contains(joined, "split --split=right") {
				return []byte(`{"block_id":"block:new1"}`), nil
			}
			return []byte(`{}`), nil
		},
	}

	code := runForkWithClient(rex, ForkOptions{
		BlockID:   "block:src",
		SessionID: "session:s1",
		Split:     "right",
		Focus:     true,
		JSONOut:   true,
	}, nil)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	foundSplit := false
	for _, c := range calls {
		joined := strings.Join(c, " ")
		if strings.Contains(joined, "split --split=right --json -b block:src -s session:s1 --cwd /tmp/demo") {
			foundSplit = true
		}
	}
	if !foundSplit {
		t.Fatalf("expected rex split call with cwd /tmp/demo, got calls: %v", calls)
	}
}
