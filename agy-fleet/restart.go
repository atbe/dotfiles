package main

// Restarting agy sessions in tmux on their own conversations. Model:
// spec/Restart.tla (actions named in the comments below).

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const resumeNote = "agy was restarted to pick up an account or MCP config change. Your conversation is intact; check the state of anything that was running when you stopped (commands, merges, CI), then continue exactly where you left off."

var lockRe = regexp.MustCompile(`presence/([0-9a-f-]{36})\.lock$`)

func isAgy(pid int) bool {
	c := readTrim(fmt.Sprintf("/proc/%d/comm", pid))
	return c == "agy" || c == "antigravity"
}

func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

type pane struct{ id, name string }

// agyPanes lists every tmux pane running agy, as the pane or a child of its
// shell. It goes by the process name, not tmux's pane_current_command, which
// names the wrapper when agy runs under one (qemu, a node shim).
func agyPanes() []pane {
	var ps []pane
	out := output("tmux", "list-panes", "-a", "-F", "#{pane_id} #{session_name}:#{window_index}.#{pane_index}")
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) == 2 && paneAgyPID(f[0]) != 0 {
			ps = append(ps, pane{f[0], f[1]})
		}
	}
	return ps
}

func panePID(p string) int {
	n, _ := strconv.Atoi(output("tmux", "display", "-p", "-t", p, "#{pane_pid}"))
	return n
}

// paneAgyPID is the agy process in a pane: the pane's root or a child of it.
func paneAgyPID(p string) int {
	root := panePID(p)
	if root == 0 || isAgy(root) {
		return root
	}
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		stat := readTrim(fmt.Sprintf("/proc/%d/stat", pid))
		if i := strings.LastIndexByte(stat, ')'); i > 0 {
			if f := strings.Fields(stat[i+1:]); len(f) > 1 && f[1] == strconv.Itoa(root) && isAgy(pid) {
				return pid
			}
		}
	}
	return 0
}

// heldConvs lists the conversations whose presence lock pid holds.
func heldConvs(pid int) []string {
	seen := map[string]bool{}
	var convs []string
	fds, _ := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	for _, fd := range fds {
		target, _ := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, fd.Name()))
		if m := lockRe.FindStringSubmatch(target); m != nil && !seen[m[1]] {
			seen[m[1]] = true
			convs = append(convs, m[1])
		}
	}
	return convs
}

func holds(pid int, conv string) bool {
	for _, c := range heldConvs(pid) {
		if c == conv {
			return true
		}
	}
	return false
}

func cmdline(pid int) []string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	return strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
}

func flagValue(args []string, names ...string) string {
	for _, a := range args {
		for _, n := range names {
			if v, ok := strings.CutPrefix(a, "--"+n+"="); ok {
				return v
			}
		}
	}
	return ""
}

// paneConv is the pane's conversation: its --conversation/--resume flag if it
// holds that lock, else its only held lock; "" when it cannot tell.
func paneConv(pid int) string {
	flag, held := flagValue(cmdline(pid), "conversation", "resume"), heldConvs(pid)
	if flag != "" && holds(pid, flag) {
		return flag
	}
	if len(held) == 1 {
		return held[0]
	}
	return ""
}

func hostSessions() int {
	bad := 0
	for _, p := range agyPanes() {
		pid := paneAgyPID(p.id)
		if pid == 0 {
			continue
		}
		conv, want := paneConv(pid), flagValue(cmdline(pid), "conversation")
		cwd, _ := os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
		if want == "" || want == conv {
			fmt.Printf("ok    %s %s %s\n", p.name, conv, cwd)
		} else {
			fmt.Printf("WRONG %s launched=%s holding=%s\n", p.name, want, orQ(conv))
			bad++
		}
	}
	return min(bad, 1)
}

func orQ(s string) string {
	if s == "" {
		return "?"
	}
	return s
}

// relaunchArgs keeps a session's own flags and drops the ones that pick or
// seed a conversation; there is no -i: a prompt queued during startup can land
// in a new conversation.
func relaunchArgs(old []string, conv string) []string {
	var args []string
	for i := 0; i < len(old); i++ {
		a := old[i]
		switch {
		case strings.HasPrefix(a, "--conversation="), strings.HasPrefix(a, "--resume="),
			strings.HasPrefix(a, "--prompt-interactive="), a == "-c", a == "--continue":
		case a == "--conversation", a == "--resume", a == "-r", a == "-i", a == "--prompt-interactive":
			i++ // and its value
		default:
			args = append(args, a)
		}
	}
	return append(args, "--conversation="+conv)
}

type session struct {
	pane
	pid       int
	conv, cwd string
	rootIsAgy bool
	cmd       string // typed into the pane's shell
	exec      string // the pane's own command when agy was the pane
}

func say(format string, a ...any) {
	outMu.Lock()
	defer outMu.Unlock()
	fmt.Printf(format+"\n", a...)
}

// hostRestart restarts every agy pane on its own conversation.
func hostRestart() int { return restartWith(nil) }

// restartWith stops every agy pane, runs between (if any) while nothing is
// running, then relaunches each pane and verifies it. Stopping all first keeps
// running sessions from rewriting the files between changes (LoginMigrate.tla).
func restartWith(between func() error) int {
	os.MkdirAll(cacheDir, 0o700)
	manifest := filepath.Join(cacheDir, "sessions-"+time.Now().Format("20060102-150405")+".txt")
	var ss []*session
	bad := 0
	for _, p := range agyPanes() {
		pid := paneAgyPID(p.id)
		if pid == 0 {
			continue
		}
		s := &session{pane: p, pid: pid, conv: paneConv(pid)}
		if s.conv == "" {
			say("skip  %s: cannot tell its conversation (locks: %s)", p.name, strings.Join(heldConvs(pid), " "))
			bad++
			continue
		}
		s.cwd, _ = os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
		s.rootIsAgy = panePID(p.id) == pid
		quoted := []string{"agy"}
		for _, a := range relaunchArgs(cmdline(pid)[1:], s.conv) {
			quoted = append(quoted, shellQuote(a))
		}
		s.cmd = "cd " + shellQuote(s.cwd) + " && " + strings.Join(quoted, " ")
		// exec, so agy stays the pane's process and is found next time.
		s.exec = "cd " + shellQuote(s.cwd) + " && exec " + strings.Join(quoted, " ")
		// Record: the manifest line goes down before anything is stopped.
		f, err := os.OpenFile(manifest, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			say("ERROR cannot write %s: %v; nothing restarted", manifest, err)
			return 1
		}
		fmt.Fprintf(f, "%s %s %s %s\n", s.name, s.conv, s.cwd, s.cmd)
		f.Close()
		observe("Restart", "Record", []string{s.id}, nil)
		ss = append(ss, s)
	}

	parallel(ss, stopPane)
	if between != nil {
		observe("LoginMigrate", "StopAll", nil, nil)
	}
	if pids := strayAgy(); len(pids) > 0 {
		say("warn  agy running outside tmux (pid %s) can still rewrite sign-ins", strings.Join(pids, ", "))
	}
	if between != nil {
		if err := between(); err != nil {
			say("ERROR %v", err)
			bad++
		}
	}
	var mu sync.Mutex
	parallel(ss, func(s *session) {
		if !launchPane(s, manifest) {
			mu.Lock()
			bad++
			mu.Unlock()
		}
	})
	if between != nil {
		observe("LoginMigrate", "Launch", nil, nil)
	}
	return min(bad, 1)
}

func parallel(ss []*session, f func(*session)) {
	var wg sync.WaitGroup
	for _, s := range ss {
		wg.Add(1)
		go func(s *session) { defer wg.Done(); f(s) }(s)
	}
	wg.Wait()
}

// stopPane (Stop) ends the pane's agy and waits for it to let go of its lock.
// A pane whose root is agy gets a placeholder so the pane itself survives.
func stopPane(s *session) {
	if s.rootIsAgy {
		exec.Command("tmux", "respawn-pane", "-k", "-t", s.id, "-c", s.cwd,
			"printf 'agy-fleet: restarting agy…\\n'; exec sleep 3600").Run()
	} else {
		syscall.Kill(s.pid, syscall.SIGTERM)
	}
	for i := 0; i < 20 && alive(s.pid); i++ {
		time.Sleep(time.Second)
	}
	syscall.Kill(s.pid, syscall.SIGKILL)
	for i := 0; i < 10 && alive(s.pid); i++ {
		time.Sleep(200 * time.Millisecond)
	}
	observe("Restart", "Stop", []string{s.id}, nil)
}

// strayAgy lists this user's agy processes that are not in a tmux pane.
func strayAgy() []string {
	inPane := map[int]bool{}
	for _, p := range agyPanes() {
		inPane[paneAgyPID(p.id)] = true
	}
	var pids []string
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() || inPane[pid] || !isAgy(pid) {
			continue
		}
		if st, err := os.Stat("/proc/" + e.Name()); err == nil {
			if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) == os.Getuid() {
				pids = append(pids, e.Name())
			}
		}
	}
	return pids
}

// heldAs is what the trace logs for a pane's lock: its own conversation,
// "Fresh" for any other, "None" for no agy or no lock.
func heldAs(pid int, want string) string {
	switch {
	case pid != 0 && holds(pid, want):
		return want
	case pid != 0 && len(heldConvs(pid)) > 0:
		return "Fresh"
	}
	return "None"
}

func sendLine(p, text string) {
	exec.Command("tmux", "send-keys", "-t", p, "-l", text).Run()
	exec.Command("tmux", "send-keys", "-t", p, "Enter").Run()
}

// launchPane (Launch, Check, Nudge, Verify) relaunches agy on the pane's
// conversation and reports ok only if it is still on it after the resume note.
func launchPane(s *session, manifest string) bool {
	if s.rootIsAgy {
		exec.Command("tmux", "respawn-pane", "-k", "-t", s.id, "-c", s.cwd, s.exec).Run()
	} else {
		sendLine(s.id, s.cmd)
	}
	newPID := 0
	for i := 0; i < 60; i++ { // Launch: wait for a new agy to take a lock
		time.Sleep(time.Second)
		newPID = paneAgyPID(s.id)
		if newPID != 0 && newPID != s.pid && len(heldConvs(newPID)) > 0 {
			break
		}
	}
	observe("Restart", "Launch", []string{s.id}, map[string]any{"held": map[string]any{s.id: heldAs(newPID, s.conv), "...": 0}})
	time.Sleep(settle())
	pid := paneAgyPID(s.id)
	if !holds(pid, s.conv) { // Check
		observe("Restart", "Check", []string{s.id}, map[string]any{"report": map[string]any{s.id: "wrong", "...": 0}})
		say("WRONG %s: did not reopen %s (manifest: %s)", s.name, s.conv, manifest)
		return false
	}
	observe("Restart", "Check", []string{s.id}, nil)
	sendLine(s.id, resumeNote)
	time.Sleep(settle() + settle()/4)
	pid = paneAgyPID(s.id)
	observe("Restart", "Nudge", []string{s.id}, map[string]any{"held": map[string]any{s.id: heldAs(pid, s.conv), "...": 0}})
	if holds(pid, s.conv) { // Verify
		observe("Restart", "Verify", []string{s.id}, map[string]any{"report": map[string]any{s.id: "ok", "...": 0}})
		say("ok    %s %s", s.name, s.conv)
		return true
	}
	observe("Restart", "Verify", []string{s.id}, map[string]any{"report": map[string]any{s.id: "wrong", "...": 0}})
	say("WRONG %s: left %s after the resume note (manifest: %s)", s.name, s.conv, manifest)
	return false
}
