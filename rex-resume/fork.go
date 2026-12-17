package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	forkDebounceWindow = 1500 * time.Millisecond
	maxForkHistory     = 200
)

type ForkOptions struct {
	BlockID   string
	SessionID string
	Split     string // "right", "left", "below", "above", "window"
	Worktree  bool
	Branch    string
	Model     string
	Prompt    string
	Focus     bool
	DryRun    bool
	JSONOut   bool
	Timeout   time.Duration
}

type ForkResult struct {
	Status          string `json:"status"` // "forked", "split_shell", "no_agent", "debounced", "dry_run", "failed"
	Agent           string `json:"agent,omitempty"`
	SourceBlockID   string `json:"source_block_id,omitempty"`
	SourceSessionID string `json:"source_session_id,omitempty"`
	SourceUUID      string `json:"source_uuid,omitempty"`
	SourceOrigin    string `json:"source_origin,omitempty"`
	NewBlockID      string `json:"new_block_id,omitempty"`
	NewUUID         string `json:"new_uuid,omitempty"`
	SourceCWD       string `json:"source_cwd,omitempty"`
	TargetCWD       string `json:"target_cwd,omitempty"`
	WorktreeBranch  string `json:"worktree_branch,omitempty"`
	Split           string `json:"split,omitempty"`
	Label           string `json:"label,omitempty"`
	LaunchCmd       string `json:"launch_cmd,omitempty"`
	RecoverCmd      string `json:"recover_cmd,omitempty"`
	Detail          string `json:"detail,omitempty"`
}

type ForkRecord struct {
	NewBlockID      string `json:"new_block_id,omitempty"`
	SourceBlockID   string `json:"source_block_id"`
	SourceSessionID string `json:"source_session_id,omitempty"`
	Agent           string `json:"agent"`
	SourceUUID      string `json:"source_uuid"`
	NewUUID         string `json:"new_uuid,omitempty"`
	TargetCWD       string `json:"target_cwd,omitempty"`
	WorktreeBranch  string `json:"worktree_branch,omitempty"`
	RecoverCmd      string `json:"recover_cmd,omitempty"`
	CreatedAt       string `json:"created_at"`
}

type ForkHistory struct {
	Version int          `json:"version"`
	Records []ForkRecord `json:"records"`
}

func forksHistoryPath() string { return filepath.Join(stateDir(), "forks.json") }
func forkLocksDir() string     { return filepath.Join(stateDir(), "fork-locks") }

func normalizeSplitDirection(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "right":
		return "right", nil
	case "left":
		return "left", nil
	case "below", "down":
		return "below", nil
	case "above", "up":
		return "above", nil
	case "window", "tab":
		return "window", nil
	default:
		return "", fmt.Errorf("invalid split direction %q (want right, left, below, above, or window)", s)
	}
}

func acquireBlockForkLock(blockID, key string, now time.Time) (unlock func(), debounced bool, err error) {
	if err := os.MkdirAll(forkLocksDir(), 0o700); err != nil {
		return nil, false, err
	}
	lp := filepath.Join(forkLocksDir(), sanitizeBlockFilename(blockID)+".lock")
	f, err := os.OpenFile(lp, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, true, nil
		}
		return nil, false, err
	}

	// Check short double-tap debounce stamp stored in lock file.
	if raw, rerr := os.ReadFile(lp); rerr == nil && len(raw) > 0 {
		parts := strings.SplitN(strings.TrimSpace(string(raw)), "\t", 2)
		if len(parts) == 2 {
			if ms, perr := strconv.ParseInt(parts[0], 10, 64); perr == nil {
				prev := time.UnixMilli(ms)
				if parts[1] == key && now.Sub(prev) >= 0 && now.Sub(prev) < forkDebounceWindow {
					_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
					_ = f.Close()
					return nil, true, nil
				}
			}
		}
	}

	stamp := fmt.Sprintf("%d\t%s\n", now.UnixMilli(), key)
	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
	_, _ = f.WriteString(stamp)

	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, false, nil
}

// findForegroundAgentInBlock strictly resolves the interactive foreground agent
// for a Rex block. Unlike reboot snapshot discovery, it checks Foreground,
// Ancestors, and Child only, avoiding arbitrary background/nested workers.
func findForegroundAgentInBlock(proc rexBlockProcess, pt procTable) (agent string, pid int, rootIsAgent bool) {
	rootPID := 0
	if proc.Child != nil {
		rootPID = proc.Child.PID
	}

	checkPID := func(p int) (string, bool) {
		if p <= 0 {
			return "", false
		}
		if e, ok := pt.byPID[p]; ok {
			if a := classifyAgent(e.comm, e.args); a != "" {
				return a, true
			}
		}
		args := readProcCmdline(p)
		if len(args) > 0 {
			if a := classifyAgent(filepath.Base(args[0]), args); a != "" {
				return a, true
			}
		}
		return "", false
	}

	if proc.Foreground != nil && proc.Foreground.PID > 0 {
		if a, ok := checkPID(proc.Foreground.PID); ok {
			return a, proc.Foreground.PID, proc.Foreground.PID == rootPID
		}
	}
	for _, anc := range proc.Ancestors {
		if a, ok := checkPID(anc.PID); ok {
			return a, anc.PID, anc.PID == rootPID
		}
	}
	if rootPID > 0 {
		if a, ok := checkPID(rootPID); ok {
			return a, rootPID, true
		}
	}
	return "", 0, false
}

func isPIDRelated(pt procTable, a, b int) bool {
	if a <= 0 || b <= 0 {
		return false
	}
	if a == b {
		return true
	}
	walkUp := func(start, target int) bool {
		cur := start
		for steps := 0; steps < 16 && cur > 1; steps++ {
			e, ok := pt.byPID[cur]
			if !ok {
				return false
			}
			if e.ppid == target {
				return true
			}
			if e.ppid == cur {
				return false
			}
			cur = e.ppid
		}
		return false
	}
	return walkUp(a, b) || walkUp(b, a)
}

func isHookRecordValidForPID(hr *HookRecord, wantAgent string, pid int, pt procTable) bool {
	if hr == nil || hr.Agent != wantAgent || hr.SessionUUID == "" {
		return false
	}
	if hr.UpdatedAt != "" {
		if ts, err := time.Parse(time.RFC3339, hr.UpdatedAt); err == nil {
			if time.Since(ts) > 72*time.Hour {
				return false
			}
		}
	}
	if hr.PPID > 0 && pid > 0 && len(pt.byPID) > 0 {
		if !isPIDRelated(pt, hr.PPID, pid) {
			return false
		}
	}
	return true
}

func hasRawFlag(args []string, names ...string) bool {
	for i := 1; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		name, _, _ := strings.Cut(a, "=")
		for _, want := range names {
			if name == want {
				return true
			}
		}
	}
	return false
}

// filterForkArgs filters live agent args for spawning an independent fork,
// stripping shared log/name flags and optionally overriding the model.
func filterForkArgs(agent string, rawArgs []string, modelOverride string) ([]string, bool, string) {
	if agent == agentAgy && hasRawFlag(rawArgs, "--remote-agent") {
		return nil, false, "remote-agent agy conversations cannot be forked"
	}
	kept, interactive := filterAgentArgs(agent, rawArgs)
	if !interactive {
		return nil, false, fmt.Sprintf("%s process is non-interactive", agent)
	}

	dropSingleVal := map[string]bool{}
	switch agent {
	case agentAgy:
		dropSingleVal["--log-file"] = true
		if modelOverride != "" {
			dropSingleVal["--model"] = true
		}
	case agentClaude:
		dropSingleVal["--debug-file"] = true
		dropSingleVal["--name"] = true
		dropSingleVal["-n"] = true
		if modelOverride != "" {
			dropSingleVal["--model"] = true
		}
	case agentCodex:
		if modelOverride != "" {
			dropSingleVal["--model"] = true
			dropSingleVal["-m"] = true
		}
	}

	out := make([]string, 0, len(kept)+2)
	for i := 0; i < len(kept); i++ {
		a := kept[i]
		name, _, hasEq := strings.Cut(a, "=")
		if dropSingleVal[name] {
			if !hasEq && i+1 < len(kept) {
				i++
			}
			continue
		}
		out = append(out, a)
	}
	if modelOverride != "" {
		out = append(out, "--model", modelOverride)
	}
	return out, true, ""
}

// resolveLiveAgentForFork resolves a live agent's exact session UUID using strict
// fork semantics (no CWD-based Codex SQLite guessing, no AGY DB fallback).
func resolveLiveAgentForFork(agent, blockID string, pid int, args []string, fallbackCWD string, pt procTable) (uuid, cwd string, envOverrides map[string]string, source string, err error) {
	cwd = readProcCWD(pid)
	if cwd == "" {
		cwd = fallbackCWD
	}
	envOverrides = map[string]string{}

	switch agent {
	case agentAgy:
		locks := agyPresenceLocksOnly(pid)
		if len(locks) == 1 {
			return locks[0], cwd, nil, "presence_lock", nil
		}
		if len(locks) > 1 {
			return "", cwd, nil, "", fmt.Errorf("agy pid %d holds multiple presence locks (%d); refusing ambiguous fork", pid, len(locks))
		}
		return "", cwd, nil, "", fmt.Errorf("agy pid %d holds no active presence lock (wait for conversation to finish loading)", pid)

	case agentClaude:
		envs := readProcEnvVars(pid, "CLAUDE_CONFIG_DIR")
		cfgDir := ""
		if envs != nil && envs["CLAUDE_CONFIG_DIR"] != "" {
			cfgDir = envs["CLAUDE_CONFIG_DIR"]
			envOverrides["CLAUDE_CONFIG_DIR"] = cfgDir
		}
		if sf := readClaudeSessionFile(cfgDir, pid); sf != nil {
			if sf.Kind != "" && sf.Kind != "interactive" {
				return "", cwd, nil, "", fmt.Errorf("claude pid %d is non-interactive (%s)", pid, sf.Kind)
			}
			if sf.CWD != "" {
				cwd = sf.CWD
			}
			return sf.SessionID, cwd, envOverrides, "claude_session_file", nil
		}
		if hr := readHookRecord(blockID); isHookRecordValidForPID(hr, agentClaude, pid, pt) {
			if hr.CWD != "" && cwd == "" {
				cwd = hr.CWD
			}
			return hr.SessionUUID, cwd, envOverrides, "hook", nil
		}
		if flag := extractFlagValue(args, "--resume", "-r"); flag != "" {
			return flag, cwd, envOverrides, "flag", nil
		}
		return "", cwd, nil, "", fmt.Errorf("unable to determine active claude session id for pid %d", pid)

	case agentCodex:
		envs := readProcEnvVars(pid, "CODEX_HOME")
		if envs != nil && envs["CODEX_HOME"] != "" {
			envOverrides["CODEX_HOME"] = envs["CODEX_HOME"]
		}
		if hr := readHookRecord(blockID); isHookRecordValidForPID(hr, agentCodex, pid, pt) {
			if hr.CWD != "" && cwd == "" {
				cwd = hr.CWD
			}
			return hr.SessionUUID, cwd, envOverrides, "hook", nil
		}
		if id := extractCodexResumeUUID(args); id != "" {
			return id, cwd, envOverrides, "flag", nil
		}
		return "", cwd, nil, "", fmt.Errorf("unable to determine active codex session id for pid %d (ensure rex-resume install configured codex SessionStart hook)", pid)
	}
	return "", cwd, nil, "", fmt.Errorf("unsupported agent %q", agent)
}

// buildForkLaunchCommand builds the exact shell command to open the forked
// session in a fresh interactive shell pane. For agy, prompt is NOT passed via
// -i (sent separately after verifying presence lock).
func buildForkLaunchCommand(agent, sessionUUID, targetCWD string, keptArgs []string, env map[string]string, prompt string) string {
	var cmdParts []string
	switch agent {
	case agentAgy:
		cmdParts = append(cmdParts, "agy")
		for _, a := range keptArgs {
			cmdParts = append(cmdParts, shellQuote(a))
		}
		cmdParts = append(cmdParts, shellQuote("--conversation="+sessionUUID))

	case agentClaude:
		cmdParts = append(cmdParts, "claude")
		for _, a := range keptArgs {
			cmdParts = append(cmdParts, shellQuote(a))
		}
		cmdParts = append(cmdParts, shellQuote("--resume="+sessionUUID), "--fork-session")
		if prompt != "" {
			cmdParts = append(cmdParts, "--", shellQuote(prompt))
		}

	case agentCodex:
		cmdParts = append(cmdParts, "codex", "fork")
		for _, a := range keptArgs {
			cmdParts = append(cmdParts, shellQuote(a))
		}
		cmdParts = append(cmdParts, shellQuote(sessionUUID))
		if prompt != "" {
			cmdParts = append(cmdParts, shellQuote(prompt))
		}
	}
	cmd := envPrefix(env) + strings.Join(cmdParts, " ")
	if targetCWD != "" {
		return "cd " + shellQuote(targetCWD) + " && " + cmd
	}
	return cmd
}

func formatForkLabel(agent, branch string) string {
	base := "fork:" + agent
	if branch != "" {
		label := base + " " + branch
		if len(label) > 64 {
			label = label[:64]
		}
		return label
	}
	return base
}

func sanitizeBranchName(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '/' || r == '.':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "/.-")
	if s == "" {
		return fmt.Sprintf("fork-%s", time.Now().Format("0102-150405"))
	}
	return s
}

func extractWTJSONPath(raw []byte) string {
	var payload map[string]any
	if err := json.Unmarshal(bytesTrimSpace(raw), &payload); err != nil {
		return ""
	}
	for _, k := range []string{"path", "worktree_path", "target"} {
		if v, ok := payload[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	if wt, ok := payload["worktree"].(map[string]any); ok {
		if v, ok := wt["path"].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

// createForkWorktree creates a fresh git worktree from the exact HEAD SHA of
// sourceCWD (preferring Worktrunk `wt`, falling back to `git worktree add`)
// and preserves the caller's relative subdirectory inside the repository.
func createForkWorktree(sourceCWD, requestedBranch string) (targetCWD, branch string, err error) {
	if sourceCWD == "" {
		return "", "", fmt.Errorf("cannot create worktree without a source working directory")
	}
	rootOut, err := exec.Command("git", "-C", sourceCWD, "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return "", "", fmt.Errorf("source directory %s is not inside a git repository", sourceCWD)
	}
	repoRoot := strings.TrimSpace(string(rootOut))
	headOut, err := exec.Command("git", "-C", sourceCWD, "rev-parse", "HEAD").Output()
	if err != nil {
		return "", "", fmt.Errorf("resolve git HEAD in %s: %w", sourceCWD, err)
	}
	headSHA := strings.TrimSpace(string(headOut))

	relSubdir := ""
	if rel, rerr := filepath.Rel(repoRoot, sourceCWD); rerr == nil && rel != "." && !strings.HasPrefix(rel, "..") {
		relSubdir = rel
	}

	branch = sanitizeBranchName(requestedBranch)
	var wtRoot string

	if wtBin, lookErr := exec.LookPath("wt"); lookErr == nil {
		cdFile, ferr := os.CreateTemp("", "rex-fork-wt-cd-*")
		if ferr == nil {
			cdPath := cdFile.Name()
			_ = cdFile.Close()
			defer os.Remove(cdPath)

			cmd := exec.Command(wtBin, "-C", repoRoot, "switch", "--format=json", "--base", headSHA, "--create", branch)
			cmd.Env = append(os.Environ(), "WORKTRUNK_DIRECTIVE_CD_FILE="+cdPath)
			out, werr := cmd.Output()
			if werr == nil {
				wtRoot = extractWTJSONPath(out)
				if wtRoot == "" {
					if rawCD, rerr := os.ReadFile(cdPath); rerr == nil {
						wtRoot = strings.TrimSpace(string(rawCD))
					}
				}
			}
		}
	}

	if wtRoot == "" {
		// Clean fallback: git worktree add into a sibling `<repo>.wt/<branch>` directory.
		repoName := filepath.Base(repoRoot)
		wtBase := filepath.Join(filepath.Dir(repoRoot), repoName+".wt")
		if err := os.MkdirAll(wtBase, 0o755); err != nil {
			return "", "", fmt.Errorf("mkdir worktree base %s: %w", wtBase, err)
		}
		wtRoot = filepath.Join(wtBase, strings.ReplaceAll(branch, "/", "-"))
		cmd := exec.Command("git", "-C", repoRoot, "worktree", "add", "-b", branch, wtRoot, headSHA)
		if out, gerr := cmd.CombinedOutput(); gerr != nil {
			return "", "", fmt.Errorf("git worktree add: %w (%s)", gerr, strings.TrimSpace(string(out)))
		}
	}

	targetCWD = wtRoot
	if relSubdir != "" {
		cand := filepath.Join(wtRoot, relSubdir)
		if info, serr := os.Stat(cand); serr == nil && info.IsDir() {
			targetCWD = cand
		}
	}
	return targetCWD, branch, nil
}

func loadForkHistory() ForkHistory {
	raw, err := os.ReadFile(forksHistoryPath())
	if err != nil {
		return ForkHistory{Version: 1}
	}
	var h ForkHistory
	if err := json.Unmarshal(raw, &h); err != nil {
		return ForkHistory{Version: 1}
	}
	if h.Version == 0 {
		h.Version = 1
	}
	return h
}

func appendForkRecord(rec ForkRecord) {
	h := loadForkHistory()
	h.Records = append(h.Records, rec)
	if len(h.Records) > maxForkHistory {
		h.Records = h.Records[len(h.Records)-maxForkHistory:]
	}
	_ = writeJSONAtomic(forksHistoryPath(), h)
}

func lookupParentForkRecord(blockID string) *ForkRecord {
	h := loadForkHistory()
	for i := len(h.Records) - 1; i >= 0; i-- {
		if h.Records[i].NewBlockID == blockID {
			r := h.Records[i]
			return &r
		}
	}
	return nil
}

func waitBlockIdleShell(rex *rexClient, blockID string, maxWait time.Duration) error {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		proc, err := rex.blockProcess(blockID)
		if err == nil && isBlockIdleShell(proc) {
			time.Sleep(200 * time.Millisecond)
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	// Fall back to basic process readiness so shells with slow prompt init still receive input.
	_, err := waitBlockProcessReady(rex, blockID, 2*time.Second)
	return err
}

func emitForkResult(res ForkResult, jsonOut bool) int {
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		switch res.Status {
		case "forked":
			fmt.Printf("forked %s (%s -> %s) in block %s\n", res.Agent, shortBoot(res.SourceUUID), shortBoot(res.NewUUID), res.NewBlockID)
		case "split_shell":
			fmt.Printf("opened shell split %s in %s\n", res.NewBlockID, res.TargetCWD)
		case "debounced":
			fmt.Printf("fork debounced (%s)\n", res.Detail)
		case "dry_run":
			fmt.Printf("dry-run %s: %s\n", res.Agent, res.LaunchCmd)
		case "no_agent":
			fmt.Fprintf(os.Stderr, "rex-resume fork: %s\n", res.Detail)
		default:
			fmt.Fprintf(os.Stderr, "rex-resume fork failed: %s\n", res.Detail)
			if res.RecoverCmd != "" {
				fmt.Fprintf(os.Stderr, "recover forked session with: %s\n", res.RecoverCmd)
			}
		}
	}
	if res.Status == "failed" {
		return 1
	}
	return 0
}

func runFork(opts ForkOptions) int {
	return runForkWithClient(newRexClient(), opts, acpForkSession)
}

type acpForkFunc func(ctx context.Context, agyBin, origSessionID, targetCWD string, extraFlags []string) (string, error)

func runForkWithClient(rex *rexClient, opts ForkOptions, acpFork acpForkFunc) int {
	blockID := strings.TrimSpace(opts.BlockID)
	if blockID == "" {
		blockID = strings.TrimSpace(os.Getenv("REX_BLOCK"))
	}
	if blockID == "" {
		return emitForkResult(ForkResult{
			Status: "failed",
			Detail: "missing --block (and REX_BLOCK is unset)",
		}, opts.JSONOut)
	}

	splitDir, err := normalizeSplitDirection(opts.Split)
	if err != nil {
		return emitForkResult(ForkResult{
			Status:        "failed",
			SourceBlockID: blockID,
			Detail:        err.Error(),
		}, opts.JSONOut)
	}

	sessionID := strings.TrimSpace(opts.SessionID)
	if sessionID == "" {
		sessionID = strings.TrimSpace(os.Getenv("REX_SESSION"))
	}
	if sessionID == "" {
		sessionID = rex.findSessionForBlock(blockID)
	}

	res := ForkResult{
		SourceBlockID:   blockID,
		SourceSessionID: sessionID,
		Split:           splitDir,
	}

	if !opts.DryRun {
		debounceKey := fmt.Sprintf("%s|%v|%s|%s", splitDir, opts.Worktree, opts.Model, opts.Prompt)
		unlock, debounced, lerr := acquireBlockForkLock(blockID, debounceKey, time.Now())
		if lerr != nil {
			res.Status = "failed"
			res.Detail = fmt.Sprintf("acquire fork lock: %v", lerr)
			return emitForkResult(res, opts.JSONOut)
		}
		if debounced {
			res.Status = "debounced"
			res.Detail = "duplicate fork suppressed within debounce window"
			return emitForkResult(res, opts.JSONOut)
		}
		defer unlock()
	}

	proc, err := rex.blockProcess(blockID)
	if err != nil {
		res.Status = "failed"
		res.Detail = fmt.Sprintf("inspect source block %s: %v", blockID, err)
		return emitForkResult(res, opts.JSONOut)
	}

	fallbackCWD := ""
	if proc.Foreground != nil && proc.Foreground.CWD != "" {
		fallbackCWD = proc.Foreground.CWD
	} else if proc.Child != nil && proc.Child.CWD != "" {
		fallbackCWD = proc.Child.CWD
	}

	pt := snapshotProc()
	agent, pid, _ := findForegroundAgentInBlock(proc, pt)

	// No live agent in block: idle shell gets an ordinary split/window; busy non-agent refuses cleanly.
	if agent == "" || pid <= 0 {
		if !isBlockIdleShell(proc) {
			fg := "unknown process"
			if proc.Foreground != nil && proc.Foreground.Name != "" {
				fg = proc.Foreground.Name
			}
			res.Status = "no_agent"
			res.SourceCWD = fallbackCWD
			res.Detail = fmt.Sprintf("no agy/claude/codex session in foreground (active: %s)", fg)
			return emitForkResult(res, opts.JSONOut)
		}

		targetCWD := fallbackCWD
		branch := ""
		if opts.Worktree && !opts.DryRun {
			wtCWD, wtBranch, werr := createForkWorktree(fallbackCWD, opts.Branch)
			if werr != nil {
				res.Status = "failed"
				res.Detail = werr.Error()
				return emitForkResult(res, opts.JSONOut)
			}
			targetCWD, branch = wtCWD, wtBranch
		}
		res.SourceCWD = fallbackCWD
		res.TargetCWD = targetCWD
		res.WorktreeBranch = branch
		if opts.DryRun {
			res.Status = "dry_run"
			res.Detail = "idle shell -> plain split"
			return emitForkResult(res, opts.JSONOut)
		}
		var newBlockID string
		var cerr error
		if splitDir == "window" {
			newBlockID, cerr = rex.createWindow(sessionID, targetCWD, branch, opts.Focus)
		} else {
			newBlockID, cerr = rex.createSplit(blockID, sessionID, splitDir, targetCWD, branch, opts.Focus)
		}
		if cerr != nil {
			res.Status = "failed"
			res.Detail = cerr.Error()
			return emitForkResult(res, opts.JSONOut)
		}
		res.Status = "split_shell"
		res.NewBlockID = newBlockID
		return emitForkResult(res, opts.JSONOut)
	}

	rawArgs := pt.byPID[pid].args
	if len(rawArgs) == 0 {
		rawArgs = readProcCmdline(pid)
	}
	keptArgs, okArgs, reason := filterForkArgs(agent, rawArgs, strings.TrimSpace(opts.Model))
	if !okArgs {
		res.Status = "failed"
		res.Agent = agent
		res.Detail = reason
		return emitForkResult(res, opts.JSONOut)
	}

	origUUID, sourceCWD, envOverrides, srcOrigin, err := resolveLiveAgentForFork(agent, blockID, pid, rawArgs, fallbackCWD, pt)
	if err != nil {
		res.Status = "failed"
		res.Agent = agent
		res.SourceCWD = sourceCWD
		res.Detail = err.Error()
		return emitForkResult(res, opts.JSONOut)
	}

	res.Agent = agent
	res.SourceUUID = origUUID
	res.SourceOrigin = srcOrigin
	res.SourceCWD = sourceCWD

	targetCWD := sourceCWD
	branch := ""
	if opts.Worktree {
		if opts.DryRun {
			branch = sanitizeBranchName(opts.Branch)
			targetCWD = filepath.Join(sourceCWD, "<worktree:"+branch+">")
		} else {
			wtCWD, wtBranch, werr := createForkWorktree(sourceCWD, opts.Branch)
			if werr != nil {
				res.Status = "failed"
				res.Detail = werr.Error()
				return emitForkResult(res, opts.JSONOut)
			}
			targetCWD, branch = wtCWD, wtBranch
		}
	}
	res.TargetCWD = targetCWD
	res.WorktreeBranch = branch
	res.Label = formatForkLabel(agent, branch)

	launchUUID := origUUID
	if agent == agentAgy {
		if opts.DryRun {
			launchUUID = "<acp-forked-uuid>"
		} else {
			timeout := opts.Timeout
			if timeout <= 0 {
				timeout = defaultACPForkTimeout
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			newUUID, ferr := acpFork(ctx, "", origUUID, targetCWD, extractAgyACPFlags(rawArgs))
			cancel()
			if ferr != nil {
				res.Status = "failed"
				res.Detail = fmt.Sprintf("agy ACP fork failed: %v", ferr)
				return emitForkResult(res, opts.JSONOut)
			}
			launchUUID = newUUID
			res.NewUUID = newUUID
			res.RecoverCmd = buildForkLaunchCommand(agentAgy, newUUID, targetCWD, keptArgs, envOverrides, "")
		}
	}

	launchCmd := buildForkLaunchCommand(agent, launchUUID, targetCWD, keptArgs, envOverrides, opts.Prompt)
	res.LaunchCmd = launchCmd

	if opts.DryRun {
		res.Status = "dry_run"
		res.Detail = fmt.Sprintf("would fork %s (%s) into %s", agent, shortBoot(origUUID), splitDir)
		return emitForkResult(res, opts.JSONOut)
	}

	// Create the new terminal pane unfocused so user keystrokes cannot interleave with sendLine.
	var newBlockID string
	if splitDir == "window" {
		newBlockID, err = rex.createWindow(sessionID, targetCWD, res.Label, false)
	} else {
		newBlockID, err = rex.createSplit(blockID, sessionID, splitDir, targetCWD, res.Label, false)
	}
	if err != nil {
		if res.NewUUID != "" {
			appendForkRecord(ForkRecord{
				SourceBlockID:   blockID,
				SourceSessionID: sessionID,
				Agent:           agent,
				SourceUUID:      origUUID,
				NewUUID:         res.NewUUID,
				TargetCWD:       targetCWD,
				WorktreeBranch:  branch,
				RecoverCmd:      res.RecoverCmd,
				CreatedAt:       time.Now().UTC().Format(time.RFC3339),
			})
		}
		res.Status = "failed"
		res.Detail = fmt.Sprintf("create rex %s: %v", splitDir, err)
		return emitForkResult(res, opts.JSONOut)
	}
	res.NewBlockID = newBlockID

	if splitDir == "window" && res.Label != "" {
		_ = rex.renameBlock(newBlockID, sessionID, res.Label)
	}

	if err := waitBlockIdleShell(rex, newBlockID, 5*time.Second); err != nil {
		res.Status = "failed"
		res.Detail = fmt.Sprintf("new pane %s shell not ready: %v", newBlockID, err)
		return emitForkResult(res, opts.JSONOut)
	}

	// Prefix with a single space to avoid cluttering shells configured with ignorespace.
	if err := rex.sendLine(newBlockID, " "+launchCmd); err != nil {
		res.Status = "failed"
		res.Detail = fmt.Sprintf("launch forked %s in %s: %v", agent, newBlockID, err)
		return emitForkResult(res, opts.JSONOut)
	}

	if opts.Focus {
		_ = rex.focusBlock(newBlockID, sessionID)
	}

	appendForkRecord(ForkRecord{
		NewBlockID:      newBlockID,
		SourceBlockID:   blockID,
		SourceSessionID: sessionID,
		Agent:           agent,
		SourceUUID:      origUUID,
		NewUUID:         res.NewUUID,
		TargetCWD:       targetCWD,
		WorktreeBranch:  branch,
		RecoverCmd:      res.RecoverCmd,
		CreatedAt:       time.Now().UTC().Format(time.RFC3339),
	})

	// If an optional prompt was requested for agy, wait for the new presence lock and send it safely.
	if agent == agentAgy && strings.TrimSpace(opts.Prompt) != "" && res.NewUUID != "" {
		if newPID, werr := waitForAgyLock(rex, newBlockID, res.NewUUID, 30*time.Second); werr == nil {
			time.Sleep(1500 * time.Millisecond)
			if agyHolds(newPID, res.NewUUID) {
				_ = rex.sendLine(newBlockID, opts.Prompt)
			}
		}
	}

	res.Status = "forked"
	res.Detail = fmt.Sprintf("forked %s from %s", agent, shortBoot(origUUID))
	return emitForkResult(res, opts.JSONOut)
}

func runForkParent(blockID, sessionID string, jsonOut bool) int {
	blockID = strings.TrimSpace(blockID)
	if blockID == "" {
		blockID = strings.TrimSpace(os.Getenv("REX_BLOCK"))
	}
	if blockID == "" {
		if jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"status": "failed", "detail": "missing --block"})
		} else {
			fmt.Fprintln(os.Stderr, "rex-resume fork-parent: missing --block")
		}
		return 1
	}
	rec := lookupParentForkRecord(blockID)
	if rec == nil {
		if jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"status": "not_found", "block_id": blockID})
		} else {
			fmt.Fprintf(os.Stderr, "rex-resume fork-parent: no parent fork recorded for %s\n", blockID)
		}
		return 1
	}
	targetSession := strings.TrimSpace(sessionID)
	if targetSession == "" {
		targetSession = rec.SourceSessionID
	}
	rex := newRexClient()
	if err := rex.focusBlock(rec.SourceBlockID, targetSession); err != nil {
		if jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"status": "failed", "detail": err.Error(), "parent_block_id": rec.SourceBlockID})
		} else {
			fmt.Fprintf(os.Stderr, "rex-resume fork-parent: focus %s: %v\n", rec.SourceBlockID, err)
		}
		return 1
	}
	if jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
			"status":            "focused",
			"block_id":          blockID,
			"parent_block_id":   rec.SourceBlockID,
			"parent_session_id": targetSession,
		})
	} else {
		fmt.Printf("focused parent block %s\n", rec.SourceBlockID)
	}
	return 0
}
