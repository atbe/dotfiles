package main

// Multiplexer target abstraction, /proc process-tree lookup, and tmux backend.

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

const (
	muxTmux = "tmux"
	muxRex  = "rex"
)

// pane represents a live terminal container running agy in either tmux or rex.
type pane struct {
	source    string // "tmux" or "rex"
	id        string // tmux pane_id (e.g. "%1") or rex block_id (e.g. "block:...")
	name      string // human-readable address (tmux "sess:win.pane" or rex "sess:win/label.shortid")
	sessionID string // rex session_id (empty for tmux)
	windowID  string // rex window_id (empty for tmux)
	rootPID   int    // container root process PID (cached at discovery)
	agyPID    int    // agy process PID (cached at discovery)
}

// procEntry holds the subset of /proc/<pid> metadata needed for PID-tree mapping.
type procEntry struct {
	pid      int
	ppid     int
	comm     string
	uid      int
	hasUID   bool
	rexBlock string
}

// procTable is a point-in-time snapshot of /proc for fast, testable PID-tree queries.
type procTable struct {
	byPID    map[int]procEntry
	children map[int][]int
}

func newProcTable(entries []procEntry) procTable {
	pt := procTable{
		byPID:    make(map[int]procEntry, len(entries)),
		children: make(map[int][]int, len(entries)),
	}
	for _, e := range entries {
		pt.byPID[e.pid] = e
		if e.ppid > 0 {
			pt.children[e.ppid] = append(pt.children[e.ppid], e.pid)
		}
	}
	for ppid := range pt.children {
		sort.Ints(pt.children[ppid])
	}
	return pt
}

func isAgyComm(comm string) bool {
	return comm == "agy" || comm == "antigravity"
}

func isAgy(pid int) bool {
	return isAgyComm(readTrim(fmt.Sprintf("/proc/%d/comm", pid)))
}

func (pt procTable) isAgy(pid int) bool {
	e, ok := pt.byPID[pid]
	return ok && isAgyComm(e.comm)
}

// parseProcStatPPID extracts the parent PID from a Linux /proc/<pid>/stat line.
func parseProcStatPPID(stat string) int {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return 0
	}
	f := strings.Fields(stat[i+1:])
	if len(f) < 2 {
		return 0
	}
	ppid, _ := strconv.Atoi(f[1])
	return ppid
}

// extractRexBlockFromEnviron extracts only REX_BLOCK from a NUL-separated environ buffer.
func extractRexBlockFromEnviron(raw []byte) string {
	const prefix = "REX_BLOCK="
	for _, kv := range bytes.Split(raw, []byte{0}) {
		if bytes.HasPrefix(kv, []byte(prefix)) {
			return strings.TrimSpace(string(kv[len(prefix):]))
		}
	}
	return ""
}

func snapshotProc() procTable {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return newProcTable(nil)
	}
	selfUID := os.Getuid()
	out := make([]procEntry, 0, len(entries))
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		comm := readTrim(fmt.Sprintf("/proc/%d/comm", pid))
		ppid := parseProcStatPPID(readTrim(fmt.Sprintf("/proc/%d/stat", pid)))
		pe := procEntry{pid: pid, ppid: ppid, comm: comm}
		if isAgyComm(comm) {
			if st, err := os.Stat("/proc/" + e.Name()); err == nil {
				if sys, ok := st.Sys().(*syscall.Stat_t); ok {
					pe.uid = int(sys.Uid)
					pe.hasUID = true
				}
			}
			if !pe.hasUID || pe.uid == selfUID {
				if envRaw, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid)); err == nil {
					pe.rexBlock = extractRexBlockFromEnviron(envRaw)
				}
			}
		}
		out = append(out, pe)
	}
	return newProcTable(out)
}

// findAgyInTree performs a BFS from root in pt and returns the shallowest agy PID.
// Direct root match comes first, then direct children, then deeper wrappers.
func findAgyInTree(root int, pt procTable) int {
	if root <= 0 {
		return 0
	}
	if pt.isAgy(root) {
		return root
	}
	visited := map[int]bool{root: true}
	queue := []int{root}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, child := range pt.children[cur] {
			if visited[child] {
				continue
			}
			visited[child] = true
			if pt.isAgy(child) {
				return child
			}
			queue = append(queue, child)
		}
	}
	return 0
}

// ---- tmux backend ----------------------------------------------------------

type tmuxPaneRow struct {
	id   string
	name string
	pid  int
}

func parseTmuxPanesOutput(raw string) []tmuxPaneRow {
	var rows []tmuxPaneRow
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		row := tmuxPaneRow{id: f[0], name: f[1]}
		if len(f) >= 3 {
			row.pid, _ = strconv.Atoi(f[2])
		}
		rows = append(rows, row)
	}
	return rows
}

func tmuxPanePID(id string) int {
	n, _ := strconv.Atoi(output("tmux", "display", "-p", "-t", id, "#{pane_pid}"))
	return n
}

func tmuxAgyPanesFromRows(rows []tmuxPaneRow, pt procTable) []pane {
	var ps []pane
	seenPID := map[int]bool{}
	for _, r := range rows {
		root := r.pid
		if root == 0 {
			continue
		}
		pid := findAgyInTree(root, pt)
		if pid == 0 || seenPID[pid] {
			continue
		}
		seenPID[pid] = true
		ps = append(ps, pane{
			source:  muxTmux,
			id:      r.id,
			name:    r.name,
			rootPID: root,
			agyPID:  pid,
		})
	}
	return ps
}

func tmuxAgyPanes(pt procTable) []pane {
	out := output("tmux", "list-panes", "-a", "-F", "#{pane_id} #{session_name}:#{window_index}.#{pane_index} #{pane_pid}")
	if out == "" {
		return nil
	}
	return tmuxAgyPanesFromRows(parseTmuxPanesOutput(out), pt)
}

func tmuxCaptureArgs(target string) []string {
	return []string{"capture-pane", "-t", target, "-p", "-J"}
}

func tmuxSendTextArgs(target, text string) []string {
	return []string{"send-keys", "-t", target, "-l", text}
}

func tmuxSendKeyArgs(target, key string) []string {
	return []string{"send-keys", "-t", target, key}
}

// ---- dual-multiplexer dispatch (tmux + rex) --------------------------------

// agyPanes lists every tmux pane and rex block currently running agy.
// Tmux panes are discovered first and their agy PIDs are excluded from Rex
// attribution so a tmux session running inside a Rex terminal is never double-counted.
func agyPanes() []pane {
	pt := snapshotProc()
	tmuxPanes := tmuxAgyPanes(pt)
	seenPID := make(map[int]bool, len(tmuxPanes))
	for _, p := range tmuxPanes {
		if p.agyPID != 0 {
			seenPID[p.agyPID] = true
		}
	}
	rexPanes := rexAgyPanes(pt, seenPID)
	out := make([]pane, 0, len(tmuxPanes)+len(rexPanes))
	out = append(out, tmuxPanes...)
	out = append(out, rexPanes...)
	return out
}

// paneRootPID dynamically resolves the current root PID of a tmux pane or rex block.
func paneRootPID(p pane) int {
	if p.source == muxRex {
		_, root := rexBlockAgyPID(p.sessionID, p.id, snapshotProc())
		return root
	}
	return tmuxPanePID(p.id)
}

// paneAgyPID dynamically resolves the current agy PID running inside p.
func paneAgyPID(p pane) int {
	pt := snapshotProc()
	if p.source == muxRex {
		pid, _ := rexBlockAgyPID(p.sessionID, p.id, pt)
		return pid
	}
	return findAgyInTree(tmuxPanePID(p.id), pt)
}

// capturePane returns the captured terminal screen for p.
func capturePane(p pane) string {
	if p.source == muxRex {
		out, err := rexRunner(rexCaptureArgs(p.sessionID, p.id)...)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
	return output("tmux", tmuxCaptureArgs(p.id)...)
}

// sendText sends literal text to p without pressing Enter.
func sendText(p pane, text string) error {
	if p.source == muxRex {
		_, err := rexRunner(rexSendArgs(p.sessionID, p.id, text)...)
		return err
	}
	return exec.Command("tmux", tmuxSendTextArgs(p.id, text)...).Run()
}

// sendKey sends a single key name (e.g. "Enter", "C-c") to p.
func sendKey(p pane, key string) error {
	if p.source == muxRex {
		_, err := rexRunner(rexSendKeyArgs(p.sessionID, p.id, normalizeRexKey(key))...)
		return err
	}
	return exec.Command("tmux", tmuxSendKeyArgs(p.id, key)...).Run()
}

// sendLine types text into p and presses Enter.
func sendLine(p pane, text string) {
	if err := sendText(p, text); err != nil {
		say("warn  %s: send failed: %v", p.name, err)
		return
	}
	if err := sendKey(p, "Enter"); err != nil {
		say("warn  %s: enter failed: %v", p.name, err)
	}
}

// strayAgyFrom lists this user's agy PIDs from pt that are not in trackedPIDs.
func strayAgyFrom(pt procTable, trackedPIDs map[int]bool, selfPID, selfUID int) []string {
	var pids []int
	for pid, e := range pt.byPID {
		if pid == selfPID || trackedPIDs[pid] || !isAgyComm(e.comm) {
			continue
		}
		if e.hasUID && e.uid != selfUID {
			continue
		}
		pids = append(pids, pid)
	}
	sort.Ints(pids)
	out := make([]string, len(pids))
	for i, pid := range pids {
		out[i] = strconv.Itoa(pid)
	}
	return out
}

// strayAgy lists this user's agy processes that are not in any tmux pane or rex block.
func strayAgy() []string {
	pt := snapshotProc()
	inMux := map[int]bool{}
	for _, p := range tmuxAgyPanes(pt) {
		if p.agyPID != 0 {
			inMux[p.agyPID] = true
		}
	}
	for _, p := range rexAgyPanes(pt, inMux) {
		if p.agyPID != 0 {
			inMux[p.agyPID] = true
		}
	}
	return strayAgyFrom(pt, inMux, os.Getpid(), os.Getuid())
}
