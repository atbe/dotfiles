package main

// Rex terminal multiplexer backend: block discovery, PID-tree mapping,
// capture/send/send-key command construction, and login/restart helpers.
//
// Every CLI call passes --autostart=false so agy-fleet never starts a Rex
// server on hosts that are not running Rex.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
)

// rexRunner executes a rex CLI invocation (args must already include --autostart=false).
// Swappable in unit tests to verify Rex discovery without a live server.
var rexRunner = func(args ...string) ([]byte, error) {
	return exec.Command("rex", args...).Output()
}

var rexLookPath = exec.LookPath

// ---- Rex CLI argument builders ---------------------------------------------

func rexArgs(args ...string) []string {
	out := make([]string, 0, len(args)+1)
	out = append(out, "--autostart=false")
	out = append(out, args...)
	return out
}

// rexBlockArgs builds `rex <cmd...> -b BLOCK [-s SESSION]`. Rex resolves -b only
// inside the default session, so a block in any other session is "not found"
// unless its session is passed too.
func rexBlockArgs(sessionID, blockID string, cmd ...string) []string {
	out := append(rexArgs(cmd...), "-b", blockID)
	if sessionID != "" {
		out = append(out, "-s", sessionID)
	}
	return out
}

func rexCaptureArgs(sessionID, blockID string) []string {
	return append(rexBlockArgs(sessionID, blockID, "capture"), "--unwrap", "--trim")
}

func rexSendArgs(sessionID, blockID, text string) []string {
	return append(rexBlockArgs(sessionID, blockID, "send"), "--", text)
}

func rexSendKeyArgs(sessionID, blockID string, keys ...string) []string {
	return append(rexBlockArgs(sessionID, blockID, "send-key"), keys...)
}

// normalizeRexKey maps common tmux-style key names to Rex's key syntax.
func normalizeRexKey(key string) string {
	switch key {
	case "Enter", "Return", "C-m":
		return "enter"
	case "Escape", "Esc":
		return "escape"
	case "Tab":
		return "tab"
	case "BSpace", "Backspace":
		return "backspace"
	case "Space":
		return "space"
	case "Up", "Down", "Left", "Right", "Home", "End":
		return strings.ToLower(key)
	}
	if strings.HasPrefix(key, "C-") && len(key) > 2 {
		return "ctrl+" + strings.ToLower(key[2:])
	}
	if strings.HasPrefix(key, "M-") && len(key) > 2 {
		return "alt+" + strings.ToLower(key[2:])
	}
	if strings.HasPrefix(key, "S-") && len(key) > 2 {
		return "shift+" + strings.ToLower(key[2:])
	}
	// Preserve bracketed physical keys such as [Slash] or ctrl+[KeyQ].
	if strings.Contains(key, "[") {
		return key
	}
	return strings.ToLower(key)
}

// ---- Rex JSON schemas & parsers --------------------------------------------

type rexSession struct {
	SessionID string `json:"session_id"`
	Label     string `json:"label"`
}

type rexWindowMeta struct {
	WindowID string
	Index    int // 1-based position in session
	Label    string
}

type rexBlock struct {
	BlockID     string `json:"block_id"`
	Label       string `json:"label"`
	CreatorName string `json:"creator_name"`
	Flavor      string `json:"flavor"`
	Placement   string `json:"placement"`
	WindowID    string `json:"window_id"`
}

type rexProcessEntry struct {
	PID   int    `json:"pid"`
	Name  string `json:"name"`
	Path  string `json:"path"`
	Argv0 string `json:"argv0"`
	CWD   string `json:"cwd"`
}

type rexBlockProcess struct {
	Child      *rexProcessEntry  `json:"child"`
	Foreground *rexProcessEntry  `json:"foreground"`
	Ancestors  []rexProcessEntry `json:"ancestors"`
}

func parseRexSessionsJSON(raw []byte) ([]rexSession, error) {
	var resp struct {
		Sessions []rexSession `json:"sessions"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &resp); err != nil {
		return nil, err
	}
	return resp.Sessions, nil
}

func parseRexWindowsJSON(raw []byte) (map[string]rexWindowMeta, error) {
	var resp struct {
		Windows []struct {
			WindowID string `json:"window_id"`
			Label    string `json:"label"`
		} `json:"windows"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &resp); err != nil {
		return nil, err
	}
	out := make(map[string]rexWindowMeta, len(resp.Windows))
	for i, w := range resp.Windows {
		if w.WindowID == "" {
			continue
		}
		out[w.WindowID] = rexWindowMeta{
			WindowID: w.WindowID,
			Index:    i + 1,
			Label:    w.Label,
		}
	}
	return out, nil
}

func parseRexBlocksJSON(raw []byte) ([]rexBlock, error) {
	var resp struct {
		Blocks []rexBlock `json:"blocks"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &resp); err != nil {
		return nil, err
	}
	return resp.Blocks, nil
}

func parseRexBlockProcessJSON(raw []byte) (rexBlockProcess, error) {
	var proc rexBlockProcess
	if err := json.Unmarshal(bytes.TrimSpace(raw), &proc); err != nil {
		return proc, err
	}
	return proc, nil
}

// parseRexCreatedBlockID extracts the first created block ID from rex new/split/run --json.
func parseRexCreatedBlockID(raw []byte) string {
	var resp struct {
		BlockID        string   `json:"block_id"`
		BlockIDs       []string `json:"block_ids"`
		InitialWindows []struct {
			BlockIDs []string `json:"block_ids"`
		} `json:"initial_windows"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &resp); err != nil {
		return ""
	}
	if resp.BlockID != "" {
		return resp.BlockID
	}
	if len(resp.BlockIDs) > 0 && resp.BlockIDs[0] != "" {
		return resp.BlockIDs[0]
	}
	for _, w := range resp.InitialWindows {
		if len(w.BlockIDs) > 0 && w.BlockIDs[0] != "" {
			return w.BlockIDs[0]
		}
	}
	return ""
}

func isRexTerminalBlock(b rexBlock) bool {
	if b.CreatorName == "com.superlogical.terminal" {
		return true
	}
	return strings.HasPrefix(b.Flavor, "com.superlogical.terminal")
}

// shortRexID matches Rex CLI's --short formatting (last 6 characters of the ID body).
func shortRexID(id string) string {
	s := id
	if _, rest, ok := strings.Cut(s, ":"); ok {
		s = rest
	}
	if len(s) > 6 {
		return s[len(s)-6:]
	}
	return s
}

func sanitizeRexLabel(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	return strings.Join(strings.Fields(s), "_")
}

// formatRexPaneName produces a compact, whitespace-free target name showing
// session, window index/label, and short block ID (e.g. "tmux0:2/fleet-capacity.c33679").
func formatRexPaneName(sessLabel, sessionID string, win rexWindowMeta, hasWin bool, blockID string) string {
	sess := sanitizeRexLabel(sessLabel)
	if sess == "" {
		sess = shortRexID(sessionID)
	}
	winPart := "detached"
	if hasWin {
		wlabel := sanitizeRexLabel(win.Label)
		if win.Index > 0 && wlabel != "" {
			winPart = fmt.Sprintf("%d/%s", win.Index, wlabel)
		} else if win.Index > 0 {
			winPart = fmt.Sprintf("%d", win.Index)
		} else if wlabel != "" {
			winPart = wlabel
		}
	}
	return fmt.Sprintf("%s:%s.%s", sess, winPart, shortRexID(blockID))
}

// ---- Rex PID-tree mapping & discovery --------------------------------------

// rexBlockAgyPIDFromProc maps a Rex terminal block's process info to its agy PID
// using the /proc snapshot. Returns (agyPID, rootPID).
func rexBlockAgyPIDFromProc(info rexBlockProcess, pt procTable) (int, int) {
	rootPID := 0
	if info.Child != nil {
		rootPID = info.Child.PID
	}
	if rootPID > 0 && pt.isAgy(rootPID) {
		return rootPID, rootPID
	}
	if info.Foreground != nil && info.Foreground.PID > 0 && pt.isAgy(info.Foreground.PID) {
		return info.Foreground.PID, rootPID
	}
	for _, anc := range info.Ancestors {
		if anc.PID > 0 && pt.isAgy(anc.PID) {
			return anc.PID, rootPID
		}
	}
	if rootPID > 0 {
		if pid := findAgyInTree(rootPID, pt); pid != 0 {
			return pid, rootPID
		}
	}
	return 0, rootPID
}

type rexBlockCandidate struct {
	sessionID string
	windowID  string
	blockID   string
	name      string
	proc      rexBlockProcess
	hasProc   bool
}

// discoverRexPanes resolves Rex terminal block candidates against pt, excluding
// any PID already claimed by another multiplexer (such as tmux).
func discoverRexPanes(cands []rexBlockCandidate, pt procTable, excludePIDs map[int]bool, selfUID int) []pane {
	seenPID := make(map[int]bool, len(excludePIDs))
	for pid := range excludePIDs {
		seenPID[pid] = true
	}
	matchedBlock := make(map[string]bool, len(cands))
	byBlockID := make(map[string]rexBlockCandidate, len(cands))
	var out []pane

	// Pass 1: exact PID-tree matching via Rex's child/foreground/ancestors + /proc.
	for _, c := range cands {
		byBlockID[c.blockID] = c
		if !c.hasProc {
			continue
		}
		agyPID, rootPID := rexBlockAgyPIDFromProc(c.proc, pt)
		if agyPID == 0 || seenPID[agyPID] {
			continue
		}
		seenPID[agyPID] = true
		matchedBlock[c.blockID] = true
		out = append(out, pane{
			source:    muxRex,
			id:        c.blockID,
			name:      c.name,
			sessionID: c.sessionID,
			windowID:  c.windowID,
			rootPID:   rootPID,
			agyPID:    agyPID,
		})
	}

	// Pass 2: fallback via REX_BLOCK in /proc/<pid>/environ for agy processes
	// not already attributed to tmux or matched in Pass 1.
	var envPIDs []int
	for pid, e := range pt.byPID {
		if seenPID[pid] || !isAgyComm(e.comm) || e.rexBlock == "" {
			continue
		}
		if e.hasUID && e.uid != selfUID {
			continue
		}
		envPIDs = append(envPIDs, pid)
	}
	sort.Ints(envPIDs)
	for _, pid := range envPIDs {
		blockID := pt.byPID[pid].rexBlock
		c, ok := byBlockID[blockID]
		if !ok || matchedBlock[blockID] {
			continue
		}
		seenPID[pid] = true
		matchedBlock[blockID] = true
		rootPID := 0
		if c.hasProc && c.proc.Child != nil {
			rootPID = c.proc.Child.PID
		}
		out = append(out, pane{
			source:    muxRex,
			id:        c.blockID,
			name:      c.name,
			sessionID: c.sessionID,
			windowID:  c.windowID,
			rootPID:   rootPID,
			agyPID:    pid,
		})
	}

	return out
}

// rexServerReachable reports whether rex is installed and a local Rex server is running.
func rexServerReachable() bool {
	if _, err := rexLookPath("rex"); err != nil {
		return false
	}
	raw, err := rexRunner(rexArgs("ls", "--json")...)
	if err != nil {
		return false
	}
	_, err = parseRexSessionsJSON(raw)
	return err == nil
}

// rexAgyPanes discovers all live agy processes hosted inside Rex terminal blocks.
// Fails gracefully (returns nil) if rex is not installed or no Rex server is running.
func rexAgyPanes(pt procTable, excludePIDs map[int]bool) []pane {
	if _, err := rexLookPath("rex"); err != nil {
		return nil
	}
	rawSess, err := rexRunner(rexArgs("ls", "--json")...)
	if err != nil {
		return nil
	}
	sessions, err := parseRexSessionsJSON(rawSess)
	if err != nil || len(sessions) == 0 {
		return nil
	}

	var cands []rexBlockCandidate
	for _, sess := range sessions {
		winMap := map[string]rexWindowMeta{}
		if rawWin, err := rexRunner(rexArgs("window", "ls", "-s", sess.SessionID, "--json")...); err == nil {
			if m, err := parseRexWindowsJSON(rawWin); err == nil {
				winMap = m
			}
		}
		rawBlocks, err := rexRunner(rexArgs("block", "ls", "-s", sess.SessionID, "--json")...)
		if err != nil {
			continue
		}
		blocks, err := parseRexBlocksJSON(rawBlocks)
		if err != nil {
			continue
		}
		for _, b := range blocks {
			if !isRexTerminalBlock(b) {
				continue
			}
			win, hasWin := winMap[b.WindowID]
			cands = append(cands, rexBlockCandidate{
				sessionID: sess.SessionID,
				windowID:  b.WindowID,
				blockID:   b.BlockID,
				name:      formatRexPaneName(sess.Label, sess.SessionID, win, hasWin, b.BlockID),
			})
		}
	}
	if len(cands) == 0 {
		return nil
	}

	// Query `rex block call -b <id> process` in parallel with bounded concurrency.
	const maxWorkers = 8
	sem := make(chan struct{}, maxWorkers)
	var wg sync.WaitGroup
	for i := range cands {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int) {
			defer wg.Done()
			defer func() { <-sem }()
			rawProc, err := rexRunner(append(rexBlockArgs(cands[idx].sessionID, cands[idx].blockID, "block", "call"), "process")...)
			if err != nil {
				return
			}
			if proc, err := parseRexBlockProcessJSON(rawProc); err == nil {
				cands[idx].proc = proc
				cands[idx].hasProc = true
			}
		}(i)
	}
	wg.Wait()

	return discoverRexPanes(cands, pt, excludePIDs, os.Getuid())
}

// rexBlockAgyPID resolves the current agy PID and root PID for one Rex block.
func rexBlockAgyPID(sessionID, blockID string, pt procTable) (int, int) {
	if _, err := rexLookPath("rex"); err != nil {
		return 0, 0
	}
	rawProc, err := rexRunner(append(rexBlockArgs(sessionID, blockID, "block", "call"), "process")...)
	if err == nil {
		if proc, err := parseRexBlockProcessJSON(rawProc); err == nil {
			agyPID, rootPID := rexBlockAgyPIDFromProc(proc, pt)
			if agyPID != 0 || rootPID != 0 {
				return agyPID, rootPID
			}
		}
	}
	// Fallback: check REX_BLOCK env var in /proc snapshot.
	selfUID := os.Getuid()
	var envPIDs []int
	for pid, e := range pt.byPID {
		if isAgyComm(e.comm) && e.rexBlock == blockID && (!e.hasUID || e.uid == selfUID) {
			envPIDs = append(envPIDs, pid)
		}
	}
	sort.Ints(envPIDs)
	if len(envPIDs) > 0 {
		return envPIDs[0], 0
	}
	return 0, 0
}

// ---- Rex restart / login helpers -------------------------------------------

// rexReplaceRootBlock creates a replacement shell block beside a rootIsAgy Rex block
// before closing the old block, returning the new block ID (or "" on failure).
func rexReplaceRootBlock(oldBlockID, sessionID, cwd string) string {
	args := append(rexBlockArgs(sessionID, oldBlockID, "split"), "--split=right", "--focus=false", "--json")
	if cwd != "" {
		args = append(args, "-c", cwd)
	}
	raw, err := rexRunner(args...)
	if err == nil {
		if id := parseRexCreatedBlockID(raw); id != "" {
			return id
		}
	}
	if sessionID != "" {
		runArgs := rexArgs("run", "-s", sessionID, "--focus=false", "--json")
		if cwd != "" {
			runArgs = append(runArgs, "-c", cwd)
		}
		runArgs = append(runArgs, "--", "sh")
		if raw2, err2 := rexRunner(runArgs...); err2 == nil {
			return parseRexCreatedBlockID(raw2)
		}
	}
	return ""
}

func rexCloseBlock(sessionID, blockID string) {
	args := rexArgs("block", "close", blockID)
	if sessionID != "" {
		args = append(args, "-s", sessionID)
	}
	_, _ = rexRunner(args...)
}

func rexHasSession(label string) bool {
	if _, err := rexLookPath("rex"); err != nil {
		return false
	}
	raw, err := rexRunner(rexArgs("ls", "--json")...)
	if err != nil {
		return false
	}
	sessions, err := parseRexSessionsJSON(raw)
	if err != nil {
		return false
	}
	for _, s := range sessions {
		if s.Label == label || s.SessionID == label {
			return true
		}
	}
	return false
}

func rexKillSession(label string) {
	_, _ = rexRunner(rexArgs("kill", label)...)
}

// rexStartLoginSession starts agy in a dedicated Rex session for OAuth login
// and returns the created block ID.
func rexStartLoginSession(label, dir, agyPath string) (string, error) {
	rexKillSession(label)
	args := rexArgs("new", label, "-c", dir, "--env", "HOME="+dir, "--shell=none", "--json", "--", agyPath)
	raw, err := rexRunner(args...)
	if err != nil {
		return "", err
	}
	blockID := parseRexCreatedBlockID(raw)
	if blockID == "" {
		// Fallback: query blocks in the newly created session.
		if rawBlocks, berr := rexRunner(rexArgs("block", "ls", "-s", label, "--json")...); berr == nil {
			if blocks, perr := parseRexBlocksJSON(rawBlocks); perr == nil && len(blocks) > 0 {
				blockID = blocks[0].BlockID
			}
		}
	}
	if blockID == "" {
		rexKillSession(label)
		return "", fmt.Errorf("rex new %s returned no block id", label)
	}
	// Best-effort wide terminal so OAuth URLs stay unwrapped.
	_, _ = rexRunner(append(rexBlockArgs(label, blockID, "block", "call"), "resize", `{"cols":500,"rows":60}`)...)
	return blockID, nil
}
