package xagent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type ExecMode string

const (
	ModeRead  ExecMode = "read"
	ModeWrite ExecMode = "write"

	// MaxInlineAgyPromptBytes prevents hitting OS ARG_MAX on agy --print=<prompt>.
	MaxInlineAgyPromptBytes = 32 * 1024
)

func ParseMode(raw string) (ExecMode, error) {
	switch normalizeKey(raw) {
	case "", "read", "readonly", "read-only":
		return ModeRead, nil
	case "write", "edit":
		return ModeWrite, nil
	default:
		return "", fmt.Errorf("unknown mode %q (expected read or write)", raw)
	}
}

type RunRequest struct {
	Model        string
	CallerFamily string
	Tier         string
	Effort       string
	Mode         ExecMode
	AuthMode     string // subscription (default), api-key, auto
	Cwd          string
	Prompt       string
	Worktree     bool
	UnsafeYolo   bool
	CodexProfile string
	Timeout      time.Duration
	Retries      int  // retries per candidate on transient errors (default 1 when 0; negative disables)
	NoFallback   bool // disable fallback backend / intra-family sibling self-healing
	ResumeID     string
	ParentRunID  string
	IsFanout     bool
	BaseEnv      []string // optional override for base environment (defaults to os.Environ())
}

type AttemptRecord struct {
	Attempt     int        `json:"attempt"`
	Canonical   string     `json:"canonical_model"`
	NativeModel string     `json:"native_model"`
	Backend     Backend    `json:"backend"`
	AuthSource  AuthSource `json:"auth_source,omitempty"`
	ExitCode    int        `json:"exit_code"`
	DurationMS  int64      `json:"duration_ms"`
	OK          bool       `json:"ok"`
	Transient   bool       `json:"transient,omitempty"`
	Error       string     `json:"error,omitempty"`
}

type RunRecord struct {
	RunID             string          `json:"run_id"`
	Status            string          `json:"status"` // running, completed, failed, timed_out, interrupted
	PID               int             `json:"pid,omitempty"`
	CreatedAt         time.Time       `json:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at"`
	Canonical         string          `json:"canonical_model"`
	NativeModel       string          `json:"native_model"`
	Family            Family          `json:"family"`
	Tier              Tier            `json:"tier,omitempty"`
	Backend           Backend         `json:"backend"`
	Effort            string          `json:"effort"`
	Mode              ExecMode        `json:"mode"`
	IsFanout          bool            `json:"is_fanout,omitempty"`
	IsResume          bool            `json:"is_resume,omitempty"`
	PromptBytes       int             `json:"prompt_bytes,omitempty"`
	OutputBytes       int             `json:"output_bytes,omitempty"`
	AuthModeRequested AuthMode        `json:"auth_mode_requested"`
	AuthSourceUsed    AuthSource      `json:"auth_source_used,omitempty"`
	StrippedEnvVars   []string        `json:"stripped_env_vars,omitempty"`
	Cwd               string          `json:"cwd"`
	ExecDir           string          `json:"exec_dir"`
	Worktree          *WorktreeInfo   `json:"worktree,omitempty"`
	SessionID         string          `json:"session_id,omitempty"`
	ExitCode          int             `json:"exit_code"`
	DurationMS        int64           `json:"duration_ms"`
	OK                bool            `json:"ok"`
	Healed            bool            `json:"healed,omitempty"`
	Attempts          []AttemptRecord `json:"attempts,omitempty"`
	Error             string          `json:"error,omitempty"`
	Usage             UsageSummary    `json:"usage,omitempty"`
	Output            string          `json:"output"`
	GitStatus         string          `json:"git_status,omitempty"`
	GitDiffStat       string          `json:"git_diff_stat,omitempty"`
	ArtifactsDir      string          `json:"artifacts_dir"`
	ParentRunID       string          `json:"parent_run_id,omitempty"`
	CallerCLI         Backend         `json:"caller_cli,omitempty"`
	CallerFamily      Family          `json:"caller_family,omitempty"`
}

type CommandSpec struct {
	BinPath    string
	Args       []string
	Stdin      string
	LastMsgOut string
}

type executionCandidate struct {
	Spec        ModelSpec
	Backend     Backend
	BinPath     string
	Effort      string
	NativeModel string
	AuthMode    AuthMode
	AuthSource  AuthSource
}

func StateBaseDir(home string) string {
	if env := os.Getenv("XAGENT_STATE_DIR"); env != "" {
		return env
	}
	return filepath.Join(home, ".local", "state", "xagent")
}

func RunsDir(home string) string {
	return filepath.Join(StateBaseDir(home), "runs")
}

func NewRunID(now time.Time) string {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("run-%s-%s", now.UTC().Format("20060102-150405"), hex.EncodeToString(b[:]))
}

func CheckRecursionGuard(getenv func(string) string) (curDepth, maxDepth int, err error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	maxDepth = 1
	if v := strings.TrimSpace(getenv("XAGENT_MAX_DEPTH")); v != "" {
		if n, convErr := strconv.Atoi(v); convErr == nil && n >= 0 {
			maxDepth = n
		}
	}
	if v := strings.TrimSpace(getenv("XAGENT_DEPTH")); v != "" {
		if n, convErr := strconv.Atoi(v); convErr == nil && n >= 0 {
			curDepth = n
		}
	}
	if curDepth >= maxDepth {
		return curDepth, maxDepth, fmt.Errorf("recursion guard blocked delegation (XAGENT_DEPTH=%d >= XAGENT_MAX_DEPTH=%d); delegated subagents must not invoke xagent recursively", curDepth, maxDepth)
	}
	return curDepth, maxDepth, nil
}

func DelegationGuardLine(mode ExecMode) string {
	if mode == ModeRead {
		return "Delegated subagent (mode: read-only). Inspect only, do not edit files, and never invoke xagent recursively."
	}
	return "Delegated subagent (mode: write). Keep edits minimal and verified, and never invoke xagent recursively."
}

func BuildDelegationPrompt(userPrompt string, mode ExecMode, isResume bool) string {
	userPrompt = strings.TrimSpace(userPrompt)
	if isResume {
		return userPrompt
	}
	return "[" + DelegationGuardLine(mode) + "]\n\n" + userPrompt
}

// IsTransientError classifies rate limits, overloads, and temporary transport/timeout faults.
func IsTransientError(exitCode int, errMsg, stderr string) bool {
	if exitCode == 0 && errMsg == "" {
		return false
	}
	combined := strings.ToLower(errMsg + " " + stderr)
	needles := []string{
		"429", "rate limit", "rate_limit", "too many requests",
		"529", "overloaded", "capacity", "busy",
		"502", "503", "504", "bad gateway", "service unavailable",
		"temporarily unavailable", "connection reset", "econnreset",
		"etimedout", "timed out", "timeout", "deadline exceeded",
		"eof", "broken pipe", "tls handshake",
		"no such file or directory", "text file busy",
	}
	for _, n := range needles {
		if strings.Contains(combined, n) {
			return true
		}
	}
	return false
}

// BuildFallbackChain builds the ordered self-healing candidate list for a target model
// while strictly preserving the model's family (never crossing back into caller's family).
func BuildFallbackChain(primary ModelSpec, requestedEffort string, health map[Backend]BackendHealth, allowFallback bool) ([]executionCandidate, error) {
	var chain []executionCandidate
	seen := map[string]bool{}
	add := func(spec ModelSpec, b Backend) {
		h, ok := health[b]
		if !ok || !h.Available || h.BinPath == "" {
			return
		}
		eff := spec.ClampEffort(requestedEffort)
		native := spec.EffectiveNativeModel(b, eff)
		key := fmt.Sprintf("%s|%s|%s", spec.Canonical, b, native)
		if seen[key] {
			return
		}
		seen[key] = true
		authMode := h.AuthMode
		if authMode == "" {
			authMode = AuthModeSubscription
		}
		authSrc := h.AuthSource
		if authSrc == "" {
			authSrc = AuthSourceSubscription
		}
		chain = append(chain, executionCandidate{
			Spec:        spec,
			Backend:     b,
			BinPath:     h.BinPath,
			Effort:      eff,
			NativeModel: native,
			AuthMode:    authMode,
			AuthSource:  authSrc,
		})
	}

	add(primary, primary.PrimaryBackend)
	if allowFallback {
		if primary.FallbackBackend != "" {
			add(primary, primary.FallbackBackend)
		}
		if primary.SiblingModel != "" {
			if sib, _, err := ResolveModel(primary.SiblingModel); err == nil && sib.Family == primary.Family {
				add(sib, sib.PrimaryBackend)
				if sib.FallbackBackend != "" {
					add(sib, sib.FallbackBackend)
				}
			}
		}
	}

	if len(chain) == 0 {
		_, _, err := PickBackend(primary, health)
		return nil, err
	}
	return chain, nil
}

// BuildCommand constructs the exact CLI arguments for claude, codex, or agy
// using verified flags from each CLI's official reference.
func BuildCommand(backend Backend, spec ModelSpec, binPath, nativeModel, effort string, mode ExecMode, authSource AuthSource, execDir, prompt, promptFileOnDisk, resumeSessionID, lastMsgPath, codexProfile string, unsafeYolo, codexUsernsWorktreeBypass bool, timeout time.Duration) CommandSpec {
	if authSource == "" {
		authSource = AuthSourceSubscription
	}
	switch backend {
	case BackendClaude:
		args := []string{
			"-p",
			"--model", nativeModel,
			"--effort", effort,
			"--output-format", "json",
			"--permission-prompts", "none",
			"--no-chrome",
		}
		if fb := spec.ClaudeFallbackNative(); fb != "" && fb != nativeModel {
			args = append(args, "--fallback-model", fb)
		}
		if resumeSessionID == "" {
			args = append(args, "--append-system-prompt", DelegationGuardLine(mode))
		}
		if mode == ModeRead {
			args = append(args, "--permission-mode", "plan")
		} else if unsafeYolo {
			args = append(args, "--dangerously-skip-permissions")
		} else {
			args = append(args, "--permission-mode", "acceptEdits")
		}
		if resumeSessionID != "" {
			args = append(args, "--resume", resumeSessionID)
		}
		return CommandSpec{
			BinPath: binPath,
			Args:    args,
			Stdin:   prompt,
		}

	case BackendCodex:
		sandboxVal := "read-only"
		switch mode {
		case ModeRead:
			if codexUsernsWorktreeBypass {
				sandboxVal = "danger-full-access"
			}
		case ModeWrite:
			if unsafeYolo || codexUsernsWorktreeBypass {
				sandboxVal = "danger-full-access"
			} else {
				sandboxVal = "workspace-write"
			}
		}
		var args []string
		if resumeSessionID != "" {
			args = []string{
				"exec", "resume",
				"--model", nativeModel,
				"-c", fmt.Sprintf("model_reasoning_effort=%q", effort),
				"-c", fmt.Sprintf("sandbox_mode=%q", sandboxVal),
				"-c", `approval_policy="never"`,
				"--skip-git-repo-check",
				"--json",
				"-o", lastMsgPath,
			}
			// In subscription mode, force built-in OpenAI provider so a custom provider
			// in ~/.codex/config.toml cannot hijack ChatGPT subscription auth.
			if authSource == AuthSourceSubscription && codexProfile == "" {
				args = append(args, "-c", `model_provider="openai"`)
			}
			if unsafeYolo && mode == ModeWrite {
				args = append(args, "--dangerously-bypass-approvals-and-sandbox")
			}
			args = append(args, resumeSessionID, "-")
		} else {
			args = []string{
				"exec",
				"--model", nativeModel,
				"-C", execDir,
				"-c", fmt.Sprintf("model_reasoning_effort=%q", effort),
				"-c", `approval_policy="never"`,
				"--skip-git-repo-check",
				"--json",
				"-o", lastMsgPath,
			}
			if codexProfile != "" {
				args = append(args, "-p", codexProfile)
			} else if authSource == AuthSourceSubscription {
				args = append(args, "-c", `model_provider="openai"`)
			}
			if mode == ModeWrite && unsafeYolo {
				args = append(args, "--dangerously-bypass-approvals-and-sandbox")
			} else {
				args = append(args, "--sandbox", sandboxVal)
			}
			args = append(args, "-")
		}
		return CommandSpec{
			BinPath:    binPath,
			Args:       args,
			Stdin:      prompt,
			LastMsgOut: lastMsgPath,
		}

	case BackendAgy:
		settingsMap := map[string]any{
			"artifactReviewPolicy": "always-proceed",
			"notifications":        false,
		}
		if authSource == AuthSourceAPIKey {
			settingsMap["modelProvider"] = "gemini"
		}
		if mode == ModeRead {
			// Least-privilege headless read policy: allow narrow read-only inspection commands
			// while explicitly denying file edits/writes.
			settingsMap["permissions"] = map[string]any{
				"allow": []string{
					"command(ls *)", "command(ls)", "command(find *)", "command(rg *)", "command(grep *)",
					"command(cat *)", "command(head *)", "command(tail *)", "command(wc *)",
					"command(git status*)", "command(git diff*)", "command(git log*)", "command(git show*)",
					"command(git ls-files*)", "command(git rev-parse*)", "command(git branch*)",
					"command(tree *)", "command(stat *)", "command(file *)", "command(pwd)",
					"command(go list*)", "command(go doc*)",
				},
				"deny": []string{"write_file", "edit_file"},
			}
		}
		settingsBytes, _ := json.Marshal(settingsMap)
		args := []string{
			"--model", nativeModel,
			"--output-format", "json",
			"--disable-slash-commands",
			"--settings", string(settingsBytes),
		}
		if timeout > 0 {
			args = append(args, "--print-timeout", timeout.Round(time.Second).String())
		}
		if mode == ModeRead {
			args = append(args, "--sandbox")
		} else if unsafeYolo {
			args = append(args, "--dangerously-skip-permissions")
		} else {
			args = append(args, "--mode", "accept-edits")
		}
		if resumeSessionID != "" {
			args = append(args, "--resume", resumeSessionID)
		}
		printArg := prompt
		if len(prompt) > MaxInlineAgyPromptBytes && promptFileOnDisk != "" {
			printArg = fmt.Sprintf("Read and execute the full delegated task instructions in %s.", promptFileOnDisk)
		}
		args = append(args, "--print="+printArg)
		return CommandSpec{
			BinPath: binPath,
			Args:    args,
		}
	}

	return CommandSpec{BinPath: binPath}
}

func resolveCallerInfo(explicitFamily string, getenv func(string) string) (Backend, Family, error) {
	detectedCLI, detectedFam := DetectCaller(getenv)
	if strings.TrimSpace(explicitFamily) != "" {
		fam, err := ParseFamily(explicitFamily)
		if err != nil {
			return detectedCLI, "", err
		}
		return detectedCLI, fam, nil
	}
	return detectedCLI, detectedFam, nil
}

func envLookupFunc(env []string) func(string) string {
	if env == nil {
		return os.Getenv
	}
	m := make(map[string]string, len(env))
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[k] = v
		}
	}
	return func(k string) string { return m[k] }
}

func runCommandWithPgid(ctx context.Context, cmdSpec CommandSpec, execDir string, env []string) (stdout, stderr []byte, exitCode int, err error) {
	cmd := exec.CommandContext(ctx, cmdSpec.BinPath, cmdSpec.Args...)
	cmd.Dir = execDir
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if cmdSpec.Stdin != "" {
		cmd.Stdin = strings.NewReader(cmdSpec.Stdin)
	}
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	if startErr := cmd.Start(); startErr != nil {
		return nil, nil, 1, startErr
	}

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-done:
	case <-ctx.Done():
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		if waitErr = <-done; ctx.Err() != nil {
			waitErr = ctx.Err()
		}
	}

	code := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			code = ee.ExitCode()
		} else {
			code = 1
		}
	}
	return stdoutBuf.Bytes(), stderrBuf.Bytes(), code, waitErr
}

func RunSingle(ctx context.Context, home string, req RunRequest) (*RunRecord, error) {
	baseEnv := req.BaseEnv
	if baseEnv == nil {
		baseEnv = os.Environ()
	}
	getenv := envLookupFunc(baseEnv)

	curDepth, maxDepth, err := CheckRecursionGuard(getenv)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Prompt) == "" {
		return nil, fmt.Errorf("prompt is required")
	}
	if req.AuthMode != "" {
		if _, err := ParseAuthMode(req.AuthMode); err != nil {
			return nil, err
		}
	}
	if req.Mode == "" {
		req.Mode = ModeRead
	}
	if req.Timeout <= 0 {
		req.Timeout = 10 * time.Minute
	}
	retries := req.Retries
	if retries == 0 {
		retries = 1
	} else if retries < 0 {
		retries = 0
	}
	if req.Cwd == "" {
		wd, wdErr := os.Getwd()
		if wdErr != nil {
			return nil, wdErr
		}
		req.Cwd = wd
	}
	absCwd, err := filepath.Abs(req.Cwd)
	if err != nil {
		return nil, err
	}

	callerCLI, callerFam, err := resolveCallerInfo(req.CallerFamily, getenv)
	if err != nil {
		return nil, err
	}

	health := CheckBackendHealthWithAuth(home, false, req.AuthMode, getenv)

	var spec ModelSpec
	var effortHint string
	if normalizeKey(req.Model) == "" || normalizeKey(req.Model) == "alt" {
		tier, tErr := ParseTier(req.Tier)
		if tErr != nil {
			return nil, tErr
		}
		alts, aErr := SelectAlternativeModels(callerFam, tier, AvailableBackends(health))
		if aErr != nil {
			return nil, aErr
		}
		spec = alts[0]
	} else {
		spec, effortHint, err = ResolveModel(req.Model)
		if err != nil {
			return nil, err
		}
	}

	requestedEffort := req.Effort
	if requestedEffort == "" {
		requestedEffort = effortHint
	}

	allowFallback := !req.NoFallback && req.ResumeID == ""
	chain, err := BuildFallbackChain(spec, requestedEffort, health, allowFallback)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	runID := NewRunID(now)
	runDir := filepath.Join(RunsDir(home), runID)
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return nil, fmt.Errorf("create run dir: %w", err)
	}

	execDir := absCwd
	var wt *WorktreeInfo
	if req.Worktree {
		wt, err = CreateWorktree(absCwd, runDir, runID)
		if err != nil {
			return nil, err
		}
		execDir = wt.Path
	}

	fullPrompt := BuildDelegationPrompt(req.Prompt, req.Mode, req.ResumeID != "")
	promptPath := filepath.Join(runDir, "prompt.md")
	_ = os.WriteFile(promptPath, []byte(fullPrompt+"\n"), 0o600)

	// Persist durable "running" record before launching subprocesses.
	rec := &RunRecord{
		RunID:             runID,
		Status:            "running",
		PID:               os.Getpid(),
		CreatedAt:         now,
		UpdatedAt:         now,
		Canonical:         chain[0].Spec.Canonical,
		NativeModel:       chain[0].NativeModel,
		Family:            chain[0].Spec.Family,
		Tier:              chain[0].Spec.Tier,
		Backend:           chain[0].Backend,
		Effort:            chain[0].Effort,
		Mode:              req.Mode,
		IsFanout:          req.IsFanout,
		IsResume:          req.ResumeID != "" || req.ParentRunID != "",
		PromptBytes:       len(req.Prompt),
		AuthModeRequested: chain[0].AuthMode,
		AuthSourceUsed:    chain[0].AuthSource,
		Cwd:               absCwd,
		ExecDir:           execDir,
		Worktree:          wt,
		ArtifactsDir:      runDir,
		ParentRunID:       req.ParentRunID,
		CallerCLI:         callerCLI,
		CallerFamily:      callerFam,
	}
	_ = SaveRunRecord(rec)

	lastMsgPath := filepath.Join(runDir, "codex-last.md")
	totalStart := time.Now()

	var beforeReadGitStatus string
	codexGuardedReadBypass := false
	if req.Mode == ModeRead && LinuxUsernsRestricted() {
		beforeReadGitStatus, _ = CaptureGitSummary(execDir)
	}

	var finalParsed ParsedResult
	var finalCand executionCandidate
	var finalStripped []string
	var finalExit int
	var finalErrMsg string
	var finalOK bool
	var finalStdout, finalStderr []byte
	var attempts []AttemptRecord
	attemptNum := 0

Outer:
	for candIdx, cand := range chain {
		maxTries := 1 + retries
		for try := 0; try < maxTries; try++ {
			attemptNum++
			_ = os.Remove(lastMsgPath)

			// Re-resolve binary path on retry to self-heal across live CLI auto-updates.
			binPath := cand.BinPath
			if try > 0 {
				if freshPath, ok := FindBinary(string(cand.Backend), home); ok {
					binPath = freshPath
				}
			}

			// Prepare child env per candidate so subscription mode strictly strips
			// conflicting API keys and records stripped var names (never values).
			childEnv, stripped := PrepareChildEnv(baseEnv, home, curDepth+1, maxDepth, callerCLI, cand.Backend, cand.AuthSource)

			// On Linux hosts with AppArmor userns restriction, Codex's bundled bwrap fails
			// for both read-only and workspace-write. We allow guarded bypass for:
			//  - ModeRead (paired with read-only system guard + pre/post git-status tripwire)
			//  - ModeWrite only inside an isolated --worktree
			codexUsernsBypass := cand.Backend == BackendCodex && LinuxUsernsRestricted() && (req.Mode == ModeRead || (req.Mode == ModeWrite && req.Worktree))
			if codexUsernsBypass && req.Mode == ModeRead {
				codexGuardedReadBypass = true
			}
			cmdSpec := BuildCommand(
				cand.Backend, cand.Spec, binPath, cand.NativeModel, cand.Effort,
				req.Mode, cand.AuthSource, execDir, fullPrompt, promptPath, req.ResumeID, lastMsgPath,
				req.CodexProfile, req.UnsafeYolo, codexUsernsBypass, req.Timeout,
			)

			runCtx, cancel := context.WithTimeout(ctx, req.Timeout)
			attemptStart := time.Now()
			stdoutBytes, stderrBytes, code, execErr := runCommandWithPgid(runCtx, cmdSpec, execDir, childEnv)
			attemptElapsed := time.Since(attemptStart)
			cancel()

			var parsed ParsedResult
			switch cand.Backend {
			case BackendClaude:
				parsed = ParseClaudeJSON(stdoutBytes)
			case BackendCodex:
				lastMsgBytes, _ := os.ReadFile(lastMsgPath)
				parsed = ParseCodexJSONL(stdoutBytes, string(lastMsgBytes))
			case BackendAgy:
				parsed = ParseAgyJSON(stdoutBytes)
			}

			errMsg := ""
			if execErr != nil {
				errMsg = execErr.Error()
				if s := strings.TrimSpace(string(stderrBytes)); s != "" {
					if len(s) > 400 {
						s = s[:400] + "..."
					}
					errMsg = fmt.Sprintf("%s: %s", errMsg, s)
				}
			}
			if parsed.IsError && errMsg == "" {
				errMsg = "backend reported error"
				if parsed.Output != "" {
					errMsg += ": " + parsed.Output
				}
			}

			ok := execErr == nil && !parsed.IsError
			transient := !ok && IsTransientError(code, errMsg, string(stderrBytes))

			attempts = append(attempts, AttemptRecord{
				Attempt:     attemptNum,
				Canonical:   cand.Spec.Canonical,
				NativeModel: cand.NativeModel,
				Backend:     cand.Backend,
				AuthSource:  cand.AuthSource,
				ExitCode:    code,
				DurationMS:  attemptElapsed.Milliseconds(),
				OK:          ok,
				Transient:   transient,
				Error:       errMsg,
			})

			finalParsed = parsed
			finalCand = cand
			finalStripped = stripped
			finalExit = code
			finalErrMsg = errMsg
			finalOK = ok
			finalStdout = stdoutBytes
			finalStderr = stderrBytes

			if ok {
				if candIdx > 0 || try > 0 {
					rec.Healed = true
				}
				break Outer
			}
			if transient && try+1 < maxTries {
				backoff := time.Duration(2*(try+1)) * time.Second
				select {
				case <-time.After(backoff):
				case <-ctx.Done():
					break Outer
				}
				continue
			}
			// Non-transient or retries exhausted for this candidate -> try next fallback candidate if any.
			break
		}
	}

	_ = os.WriteFile(filepath.Join(runDir, "raw.stdout"), finalStdout, 0o600)
	_ = os.WriteFile(filepath.Join(runDir, "stderr.log"), finalStderr, 0o600)
	_ = os.WriteFile(filepath.Join(runDir, "output.md"), []byte(finalParsed.Output+"\n"), 0o600)

	var gitStatus, gitDiffStat string
	if req.Mode == ModeWrite || req.Worktree {
		gitStatus, gitDiffStat = CaptureGitSummary(execDir)
	} else if codexGuardedReadBypass {
		afterReadGitStatus, afterDiffStat := CaptureGitSummary(execDir)
		if afterReadGitStatus != beforeReadGitStatus {
			gitStatus = afterReadGitStatus
			gitDiffStat = afterDiffStat
			finalOK = false
			if finalErrMsg == "" {
				finalErrMsg = "read-only integrity violation: working tree changed during guarded codex read run"
			}
		}
	}

	status := "completed"
	if !finalOK {
		if strings.Contains(strings.ToLower(finalErrMsg), "deadline exceeded") {
			status = "timed_out"
		} else {
			status = "failed"
		}
	}

	rec.Status = status
	rec.UpdatedAt = time.Now()
	rec.Canonical = finalCand.Spec.Canonical
	rec.NativeModel = finalCand.NativeModel
	rec.Family = finalCand.Spec.Family
	rec.Tier = finalCand.Spec.Tier
	rec.Backend = finalCand.Backend
	rec.Effort = finalCand.Effort
	rec.AuthModeRequested = finalCand.AuthMode
	rec.AuthSourceUsed = finalCand.AuthSource
	rec.StrippedEnvVars = finalStripped
	rec.SessionID = finalParsed.SessionID
	rec.ExitCode = finalExit
	rec.DurationMS = time.Since(totalStart).Milliseconds()
	rec.OK = finalOK
	rec.Attempts = attempts
	rec.Error = finalErrMsg
	rec.Usage = finalParsed.Usage
	rec.Output = finalParsed.Output
	rec.OutputBytes = len(finalParsed.Output)
	rec.GitStatus = gitStatus
	rec.GitDiffStat = gitDiffStat

	if saveErr := SaveRunRecord(rec); saveErr != nil {
		return rec, saveErr
	}
	return rec, nil
}

func ResumeRun(ctx context.Context, home, runID, prompt string, timeout time.Duration) (*RunRecord, error) {
	prev, err := LoadRunRecord(home, runID)
	if err != nil {
		return nil, err
	}
	if prev.SessionID == "" {
		return nil, fmt.Errorf("run %s has no recorded backend session_id to resume", runID)
	}
	return RunSingle(ctx, home, RunRequest{
		Model:       prev.Canonical,
		Effort:      prev.Effort,
		Mode:        prev.Mode,
		AuthMode:    string(prev.AuthModeRequested),
		Cwd:         prev.ExecDir,
		Prompt:      prompt,
		Timeout:     timeout,
		NoFallback:  true,
		ResumeID:    prev.SessionID,
		ParentRunID: prev.RunID,
	})
}

type FanoutRequest struct {
	Models       []string
	AltAll       bool
	CallerFamily string
	Tier         string
	Effort       string
	Mode         ExecMode
	AuthMode     string
	Cwd          string
	Prompt       string
	Worktree     bool
	UnsafeYolo   bool
	CodexProfile string
	Timeout      time.Duration
	Retries      int
	NoFallback   bool
	Concurrency  int
}

func RunFanout(ctx context.Context, home string, req FanoutRequest) ([]*RunRecord, error) {
	if _, _, err := CheckRecursionGuard(os.Getenv); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Prompt) == "" {
		return nil, fmt.Errorf("prompt is required")
	}
	if req.AuthMode != "" {
		if _, err := ParseAuthMode(req.AuthMode); err != nil {
			return nil, err
		}
	}

	_, callerFam, err := resolveCallerInfo(req.CallerFamily, os.Getenv)
	if err != nil {
		return nil, err
	}

	var specs []ModelSpec
	hints := map[string]string{}
	if req.AltAll || len(req.Models) == 0 {
		tier, tErr := ParseTier(req.Tier)
		if tErr != nil {
			return nil, tErr
		}
		health := CheckBackendHealthWithAuth(home, false, req.AuthMode, os.Getenv)
		specs, err = SelectAlternativeModels(callerFam, tier, AvailableBackends(health))
		if err != nil {
			return nil, err
		}
	} else {
		specs, hints, err = ParseModelList(strings.Join(req.Models, ","))
		if err != nil {
			return nil, err
		}
	}

	conc := req.Concurrency
	if conc <= 0 || conc > len(specs) {
		conc = len(specs)
	}

	results := make([]*RunRecord, len(specs))
	errs := make([]error, len(specs))
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup

	for i, spec := range specs {
		wg.Add(1)
		go func(idx int, s ModelSpec) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			eff := req.Effort
			if eff == "" {
				eff = hints[s.Canonical]
			}
			rec, runErr := RunSingle(ctx, home, RunRequest{
				Model:        s.Canonical,
				CallerFamily: string(callerFam),
				Effort:       eff,
				Mode:         req.Mode,
				AuthMode:     req.AuthMode,
				Cwd:          req.Cwd,
				Prompt:       req.Prompt,
				Worktree:     req.Worktree,
				UnsafeYolo:   req.UnsafeYolo,
				CodexProfile: req.CodexProfile,
				Timeout:      req.Timeout,
				Retries:      req.Retries,
				NoFallback:   req.NoFallback,
				IsFanout:     true,
			})
			if runErr != nil && rec == nil {
				rec = &RunRecord{
					Canonical: s.Canonical,
					Family:    s.Family,
					Backend:   s.PrimaryBackend,
					Status:    "failed",
					OK:        false,
					Error:     runErr.Error(),
				}
			}
			results[idx] = rec
			errs[idx] = runErr
		}(i, spec)
	}
	wg.Wait()

	var failed []string
	for i, e := range errs {
		if e != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", specs[i].Canonical, e))
		}
	}
	if len(failed) == len(specs) {
		return results, fmt.Errorf("all fanout runs failed: %s", strings.Join(failed, "; "))
	}
	return results, nil
}

// SaveRunRecord persists meta.json atomically so interrupted runs never corrupt state.
func SaveRunRecord(rec *RunRecord) error {
	if rec.ArtifactsDir == "" {
		return fmt.Errorf("missing artifacts_dir")
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dst := filepath.Join(rec.ArtifactsDir, "meta.json")
	return atomicWriteFile(dst, data, 0o600)
}

func LoadRunRecord(home, runID string) (*RunRecord, error) {
	if strings.Contains(runID, "/") || strings.Contains(runID, "..") || runID == "" {
		return nil, fmt.Errorf("invalid run_id %q", runID)
	}
	path := filepath.Join(RunsDir(home), runID, "meta.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("load run %s: %w", runID, err)
	}
	var rec RunRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func ListRunRecords(home string, limit int) ([]*RunRecord, error) {
	dir := RunsDir(home)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var recs []*RunRecord
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if rec, err := LoadRunRecord(home, e.Name()); err == nil {
			recs = append(recs, rec)
		}
	}
	sort.Slice(recs, func(i, j int) bool {
		return recs[i].CreatedAt.After(recs[j].CreatedAt)
	})
	if limit > 0 && len(recs) > limit {
		recs = recs[:limit]
	}
	return recs, nil
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	return syscall.Kill(pid, 0) == nil
}

// CleanupStaleRuns finds runs whose worktree still exists from crashed/dead processes
// or completed runs older than maxAge, removes their worktrees, and marks dead runs as interrupted.
func CleanupStaleRuns(home string, maxAge time.Duration) ([]string, error) {
	recs, err := ListRunRecords(home, 0)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var cleaned []string
	for _, r := range recs {
		deadRunning := r.Status == "running" && !processAlive(r.PID)
		if deadRunning {
			r.Status = "interrupted"
			r.Error = "process exited before completion"
			r.UpdatedAt = now
			_ = SaveRunRecord(r)
		}
		if r.Worktree == nil || r.Worktree.Path == "" {
			continue
		}
		if _, statErr := os.Stat(r.Worktree.Path); os.IsNotExist(statErr) {
			continue
		}
		if deadRunning || (r.Status != "running" && now.Sub(r.CreatedAt) >= maxAge) {
			if rmErr := RemoveWorktree(r.Worktree); rmErr == nil {
				cleaned = append(cleaned, r.RunID)
			}
		}
	}
	return cleaned, nil
}
