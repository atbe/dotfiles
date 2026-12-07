package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseRexCLIOutputs(t *testing.T) {
	sessJSON := []byte(`{
  "sessions": [
    {"session_id": "session:01a24a98-05fe-7e63-8b18-de47b0ab977c", "label": "work"},
    {"session_id": "session:01a24a98-05fe-7e63-8b18-de47b0112233", "label": ""}
  ]
}`)
	sessions, err := parseRexSessionsJSON(sessJSON)
	if err != nil || len(sessions) != 2 {
		t.Fatalf("parseRexSessionsJSON = %+v, %v", sessions, err)
	}
	if sessions[0].Label != "work" || shortRexID(sessions[0].SessionID) != "ab977c" {
		t.Fatalf("unexpected session[0]: %+v", sessions[0])
	}

	winJSON := []byte(`{
  "session_id": "session:01a24a98-05fe-7e63-8b18-de47b0ab977c",
  "windows": [
    {"window_id": "window:01a24a96-5f88-7a5d-9781-219bcd344bf9", "label": "htop"},
    {"window_id": "window:01a24a98-0608-7dd8-a52d-c11c08d973cc", "label": "api dev"},
    {"window_id": "window:01a24a98-062e-7c87-84d3-376e27ad65f7", "label": ""}
  ]
}`)
	wins, err := parseRexWindowsJSON(winJSON)
	if err != nil || len(wins) != 3 {
		t.Fatalf("parseRexWindowsJSON = %+v, %v", wins, err)
	}
	if w := wins["window:01a24a98-0608-7dd8-a52d-c11c08d973cc"]; w.Index != 2 || w.Label != "api dev" {
		t.Fatalf("unexpected window 2: %+v", w)
	}

	blocksJSON := []byte(`{
  "blocks": [
    {
      "block_id": "block:01a24a98-05fe-7f40-9b5f-e8a17fc33679",
      "label": "shell",
      "creator_name": "com.superlogical.terminal",
      "flavor": "com.superlogical.terminal.shell",
      "placement": "placed",
      "window_id": "window:01a24a98-0608-7dd8-a52d-c11c08d973cc"
    },
    {
      "block_id": "block:01a24a98-0625-7681-ba8f-53a0a7a0f5f6",
      "label": "fs",
      "creator_name": "com.superlogical.fs",
      "flavor": "com.superlogical.fs",
      "placement": "detached",
      "window_id": ""
    }
  ]
}`)
	blocks, err := parseRexBlocksJSON(blocksJSON)
	if err != nil || len(blocks) != 2 {
		t.Fatalf("parseRexBlocksJSON = %+v, %v", blocks, err)
	}
	if !isRexTerminalBlock(blocks[0]) {
		t.Fatalf("expected terminal block: %+v", blocks[0])
	}
	if isRexTerminalBlock(blocks[1]) {
		t.Fatalf("expected non-terminal fs block to be skipped: %+v", blocks[1])
	}

	procJSON := []byte(`{
  "last_exit": null,
  "child": {"pid": 2206629, "name": "zsh", "path": "/usr/bin/zsh", "argv0": "-zsh", "cwd": "/tmp"},
  "foreground": {"pid": 2259116, "name": "antigravity", "path": "/usr/local/bin/antigravity", "argv0": "antigravity", "cwd": "/tmp"},
  "ancestors": [{"pid": 2206629, "name": "zsh"}]
}`)
	proc, err := parseRexBlockProcessJSON(procJSON)
	if err != nil || proc.Child == nil || proc.Child.PID != 2206629 || proc.Foreground == nil || proc.Foreground.PID != 2259116 {
		t.Fatalf("unexpected parseRexBlockProcessJSON: %+v, %v", proc, err)
	}

	// formatRexPaneName cases: labeled window with spaces, unlabeled window, detached, unlabeled session.
	w2 := wins["window:01a24a98-0608-7dd8-a52d-c11c08d973cc"]
	w3 := wins["window:01a24a98-062e-7c87-84d3-376e27ad65f7"]
	if got := formatRexPaneName("work", sessions[0].SessionID, w2, true, blocks[0].BlockID); got != "work:2/api_dev.c33679" {
		t.Fatalf("got %q want %q", got, "work:2/api_dev.c33679")
	}
	if got := formatRexPaneName("work", sessions[0].SessionID, w3, true, blocks[0].BlockID); got != "work:3.c33679" {
		t.Fatalf("got %q want %q", got, "work:3.c33679")
	}
	if got := formatRexPaneName("", sessions[1].SessionID, rexWindowMeta{}, false, blocks[0].BlockID); got != "112233:detached.c33679" {
		t.Fatalf("got %q want %q", got, "112233:detached.c33679")
	}

	// parseRexCreatedBlockID variants.
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{`{"block_id":"block:aaa"}`, "block:aaa"},
		{`{"block_ids":["block:bbb","block:ccc"]}`, "block:bbb"},
		{`{"session_id":"session:s1","initial_windows":[{"window_id":"window:w1","block_ids":["block:ddd"]}]}`, "block:ddd"},
		{`{"session_id":"session:s1"}`, ""},
	} {
		if got := parseRexCreatedBlockID([]byte(tc.raw)); got != tc.want {
			t.Errorf("parseRexCreatedBlockID(%s) = %q want %q", tc.raw, got, tc.want)
		}
	}
}

func TestRexPIDTreeAndEnvironMapping(t *testing.T) {
	// Verify Linux /proc/<pid>/stat parsing even when comm contains spaces and parens.
	if ppid := parseProcStatPPID("1234 (my (weird) proc) S 999 1234 1234"); ppid != 999 {
		t.Fatalf("parseProcStatPPID = %d want 999", ppid)
	}
	envRaw := []byte("PATH=/usr/bin\x00SECRET_TOKEN=do-not-read\x00REX_BLOCK=block:01a24a98-05fe-7f40-9b5f-e8a17fc33679\x00TERM=xterm-rex\x00")
	if got := extractRexBlockFromEnviron(envRaw); got != "block:01a24a98-05fe-7f40-9b5f-e8a17fc33679" {
		t.Fatalf("extractRexBlockFromEnviron = %q", got)
	}

	pt := newProcTable([]procEntry{
		// Case 1: rootIsAgy (agy is block's direct child PID 100)
		{pid: 100, ppid: 1, comm: "antigravity", uid: 1000, hasUID: true},
		// Case 2: zsh (200) -> antigravity (201) -> go test (202) (subprocess in foreground!)
		{pid: 200, ppid: 1, comm: "zsh", uid: 1000, hasUID: true},
		{pid: 201, ppid: 200, comm: "antigravity", uid: 1000, hasUID: true},
		{pid: 202, ppid: 201, comm: "go", uid: 1000, hasUID: true},
		// Case 3: zsh (300) -> node wrapper (301) -> agy (302) -> sub-agy (303)
		{pid: 300, ppid: 1, comm: "zsh", uid: 1000, hasUID: true},
		{pid: 301, ppid: 300, comm: "node", uid: 1000, hasUID: true},
		{pid: 302, ppid: 301, comm: "agy", uid: 1000, hasUID: true},
		{pid: 303, ppid: 302, comm: "agy", uid: 1000, hasUID: true},
		// Case 4: zsh (400) -> claude (401) (no agy)
		{pid: 400, ppid: 1, comm: "zsh", uid: 1000, hasUID: true},
		{pid: 401, ppid: 400, comm: "claude", uid: 1000, hasUID: true},
		// Case 5: reparented / missing block process info, matched via REX_BLOCK env
		{pid: 505, ppid: 1, comm: "antigravity", uid: 1000, hasUID: true, rexBlock: "block:env-fallback"},
	})

	// Case 1: rootIsAgy
	if agyPID, rootPID := rexBlockAgyPIDFromProc(rexBlockProcess{
		Child:      &rexProcessEntry{PID: 100, Name: "antigravity"},
		Foreground: &rexProcessEntry{PID: 100, Name: "antigravity"},
	}, pt); agyPID != 100 || rootPID != 100 {
		t.Fatalf("case 1: got (%d, %d) want (100, 100)", agyPID, rootPID)
	}

	// Case 2: agy running foreground subprocess (foreground is "go", agy is in ancestors & tree)
	if agyPID, rootPID := rexBlockAgyPIDFromProc(rexBlockProcess{
		Child:      &rexProcessEntry{PID: 200, Name: "zsh"},
		Foreground: &rexProcessEntry{PID: 202, Name: "go"},
		Ancestors:  []rexProcessEntry{{PID: 201, Name: "antigravity"}, {PID: 200, Name: "zsh"}},
	}, pt); agyPID != 201 || rootPID != 200 {
		t.Fatalf("case 2: got (%d, %d) want (201, 200)", agyPID, rootPID)
	}

	// Case 3: wrapper chain + nested sub-agy -> BFS picks shallowest (302, not 303)
	if agyPID, rootPID := rexBlockAgyPIDFromProc(rexBlockProcess{
		Child:      &rexProcessEntry{PID: 300, Name: "zsh"},
		Foreground: &rexProcessEntry{PID: 301, Name: "node"},
	}, pt); agyPID != 302 || rootPID != 300 {
		t.Fatalf("case 3: got (%d, %d) want (302, 300)", agyPID, rootPID)
	}

	// Case 4: non-agy block -> (0, 400)
	if agyPID, rootPID := rexBlockAgyPIDFromProc(rexBlockProcess{
		Child:      &rexProcessEntry{PID: 400, Name: "zsh"},
		Foreground: &rexProcessEntry{PID: 401, Name: "claude"},
	}, pt); agyPID != 0 || rootPID != 400 {
		t.Fatalf("case 4: got (%d, %d) want (0, 400)", agyPID, rootPID)
	}

	// Case 5: REX_BLOCK env fallback when block process RPC failed (hasProc=false)
	cands := []rexBlockCandidate{
		{sessionID: "session:s1", windowID: "window:w1", blockID: "block:env-fallback", name: "s1:1.llback", hasProc: false},
	}
	got := discoverRexPanes(cands, pt, nil, 1000)
	if len(got) != 1 || got[0].agyPID != 505 || got[0].source != muxRex || got[0].id != "block:env-fallback" {
		t.Fatalf("case 5 env fallback: got %+v", got)
	}
}

func TestMixedRexAndTmuxNoDoubleCounting(t *testing.T) {
	// Simulate a host running BOTH tmux and rex, including a tmux pane whose
	// agy inherited REX_BLOCK from a Rex terminal, plus a genuine stray agy.
	pt := newProcTable([]procEntry{
		// Tmux pane %1: zsh (1000) -> agy (1001), which also has inherited REX_BLOCK=block:rex-shell-hosting-tmux
		{pid: 1000, ppid: 50, comm: "zsh", uid: 1000, hasUID: true},
		{pid: 1001, ppid: 1000, comm: "antigravity", uid: 1000, hasUID: true, rexBlock: "block:rex-shell-hosting-tmux"},
		// Rex block hosting tmux client (2000 -> tmux client 2001, NOT agy)
		{pid: 2000, ppid: 60, comm: "zsh", uid: 1000, hasUID: true},
		{pid: 2001, ppid: 2000, comm: "tmux", uid: 1000, hasUID: true},
		// Rex block directly hosting agy: zsh (3000) -> antigravity (3001)
		{pid: 3000, ppid: 60, comm: "zsh", uid: 1000, hasUID: true},
		{pid: 3001, ppid: 3000, comm: "antigravity", uid: 1000, hasUID: true, rexBlock: "block:rex-agy-000001"},
		// Genuine stray agy (4001) outside both tmux and rex
		{pid: 4001, ppid: 1, comm: "antigravity", uid: 1000, hasUID: true},
		// Another user's agy (5001) -> excluded from stray
		{pid: 5001, ppid: 1, comm: "antigravity", uid: 2000, hasUID: true},
	})

	tmuxRows := parseTmuxPanesOutput("%1 main:0.0 1000\n")
	tmuxPanes := tmuxAgyPanesFromRows(tmuxRows, pt)
	if len(tmuxPanes) != 1 || tmuxPanes[0].agyPID != 1001 || tmuxPanes[0].source != muxTmux {
		t.Fatalf("unexpected tmux panes: %+v", tmuxPanes)
	}

	exclude := map[int]bool{tmuxPanes[0].agyPID: true}
	rexCands := []rexBlockCandidate{
		{
			sessionID: "session:s1",
			windowID:  "window:w1",
			blockID:   "block:rex-shell-hosting-tmux",
			name:      "work:1/tmux.g-tmux",
			proc: rexBlockProcess{
				Child:      &rexProcessEntry{PID: 2000, Name: "zsh"},
				Foreground: &rexProcessEntry{PID: 2001, Name: "tmux"},
			},
			hasProc: true,
		},
		{
			sessionID: "session:s1",
			windowID:  "window:w2",
			blockID:   "block:rex-agy-000001",
			name:      "work:2/agent.000001",
			proc: rexBlockProcess{
				Child:      &rexProcessEntry{PID: 3000, Name: "zsh"},
				Foreground: &rexProcessEntry{PID: 3001, Name: "antigravity"},
			},
			hasProc: true,
		},
	}
	rexPanes := discoverRexPanes(rexCands, pt, exclude, 1000)
	if len(rexPanes) != 1 || rexPanes[0].agyPID != 3001 || rexPanes[0].source != muxRex || rexPanes[0].id != "block:rex-agy-000001" {
		t.Fatalf("expected only PID 3001 under rex (no double-count of tmux PID 1001), got %+v", rexPanes)
	}

	inMux := map[int]bool{1001: true, 3001: true}
	strays := strayAgyFrom(pt, inMux, 99999, 1000)
	if !reflect.DeepEqual(strays, []string{"4001"}) {
		t.Fatalf("expected only genuine stray [4001], got %v", strays)
	}
}

func TestRexAgyPanesMockRunnerAndGracefulFallback(t *testing.T) {
	origRunner := rexRunner
	origLookPath := rexLookPath
	t.Cleanup(func() {
		rexRunner = origRunner
		rexLookPath = origLookPath
	})

	pt := newProcTable([]procEntry{
		{pid: 700, ppid: 1, comm: "zsh", uid: os.Getuid(), hasUID: true},
		{pid: 701, ppid: 700, comm: "antigravity", uid: os.Getuid(), hasUID: true},
	})

	// 1. Graceful fallback when rex is not installed.
	rexLookPath = func(file string) (string, error) { return "", errors.New("not found") }
	if got := rexAgyPanes(pt, nil); len(got) != 0 {
		t.Fatalf("expected empty when rex missing, got %+v", got)
	}
	if rexServerReachable() {
		t.Fatalf("expected rexServerReachable=false when rex missing")
	}

	// 2. Graceful fallback when rex is installed but no server is running.
	rexLookPath = func(file string) (string, error) { return "/usr/bin/rex", nil }
	rexRunner = func(args ...string) ([]byte, error) {
		if len(args) == 0 || args[0] != "--autostart=false" {
			t.Errorf("rex called without --autostart=false: %v", args)
		}
		return nil, errors.New("no Rex server is running")
	}
	if got := rexAgyPanes(pt, nil); len(got) != 0 {
		t.Fatalf("expected empty when rex server stopped, got %+v", got)
	}
	if rexServerReachable() {
		t.Fatalf("expected rexServerReachable=false when server stopped")
	}

	// 3. Full mocked discovery across sessions/windows/blocks.
	var mu sync.Mutex
	var calls [][]string
	rexRunner = func(args ...string) ([]byte, error) {
		mu.Lock()
		calls = append(calls, append([]string(nil), args...))
		mu.Unlock()
		if len(args) == 0 || args[0] != "--autostart=false" {
			return nil, fmt.Errorf("missing --autostart=false: %v", args)
		}
		joined := strings.Join(args[1:], " ")
		switch joined {
		case "ls --json":
			return []byte(`{"sessions":[{"session_id":"session:01a2-ab977c","label":"main"}]}`), nil
		case "window ls -s session:01a2-ab977c --json":
			return []byte(`{"windows":[{"window_id":"window:01a2-d973cc","label":"dev"}]}`), nil
		case "block ls -s session:01a2-ab977c --json":
			return []byte(`{"blocks":[
				{"block_id":"block:01a2-c33679","creator_name":"com.superlogical.terminal","flavor":"com.superlogical.terminal.shell","window_id":"window:01a2-d973cc"},
				{"block_id":"block:01a2-fs0001","creator_name":"com.superlogical.fs","flavor":"com.superlogical.fs","window_id":""}
			]}`), nil
		case "block call -b block:01a2-c33679 -s session:01a2-ab977c process":
			return []byte(`{"child":{"pid":700,"name":"zsh"},"foreground":{"pid":701,"name":"antigravity"}}`), nil
		default:
			return nil, fmt.Errorf("unexpected rex args: %s", joined)
		}
	}

	if !rexServerReachable() {
		t.Fatalf("expected rexServerReachable=true")
	}
	got := rexAgyPanes(pt, nil)
	if len(got) != 1 {
		t.Fatalf("expected 1 rex pane, got %+v", got)
	}
	want := pane{
		source:    muxRex,
		id:        "block:01a2-c33679",
		name:      "main:1/dev.c33679",
		sessionID: "session:01a2-ab977c",
		windowID:  "window:01a2-d973cc",
		rootPID:   700,
		agyPID:    701,
	}
	if got[0] != want {
		t.Fatalf("got %+v want %+v", got[0], want)
	}
}

func TestParityRexStaleSessionAttribution(t *testing.T) {
	agyRoot := t.TempDir()
	rolloutTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	preTime := rolloutTime.Add(-3 * time.Hour)
	postTime := rolloutTime.Add(30 * time.Minute)
	const mb = 1024 * 1024

	writeConvFixture(t, agyRoot, "conv-rex-stale", preTime, nil, 6*mb, 0)
	writeConvFixture(t, agyRoot, "conv-rex-fresh", postTime, nil, 6*mb, 0)
	writeConvFixture(t, agyRoot, "conv-tmux-stale", preTime, nil, 6*mb, 0)
	writeConvFixture(t, agyRoot, "conv-stray-stale", preTime, nil, 6*mb, 0)

	panes := []pane{
		{
			source:    muxRex,
			id:        "block:01a24a98-05fe-7f40-9b5f-e8a17fc33679",
			name:      "work:2/fleet.c33679",
			sessionID: "session:01a24a98-05fe-7e63-8b18-de47b0ab977c",
			windowID:  "window:01a24a98-0608-7dd8-a52d-c11c08d973cc",
			rootPID:   2000,
			agyPID:    2001,
		},
		{
			source:    muxRex,
			id:        "block:01a24a98-067d-78c0-8148-d1bc95dff774",
			name:      "work:4/ci.dff774",
			sessionID: "session:01a24a98-05fe-7e63-8b18-de47b0ab977c",
			windowID:  "window:01a24a98-0689-71be-ba03-284f9a488a49",
			rootPID:   2100,
			agyPID:    2101,
		},
		{
			source:  muxTmux,
			id:      "%1",
			name:    "main:0.0",
			rootPID: 3000,
			agyPID:  3001,
		},
	}
	convsByPID := map[int][]string{
		2001: {"conv-rex-stale"},
		2101: {"conv-rex-fresh"},
		3001: {"conv-tmux-stale"},
		4001: {"conv-stray-stale"},
	}

	sessions := collectLiveSessionsFrom(agyRoot, panes, []int{4001}, func(pid int) []string {
		return convsByPID[pid]
	}, rolloutTime.Unix(), 5.0)

	if len(sessions) != 4 {
		t.Fatalf("expected 4 sessions, got %d: %+v", len(sessions), sessions)
	}

	byConv := map[string]SessionAudit{}
	for _, s := range sessions {
		byConv[s.ConvID] = s
	}

	rexStale := byConv["conv-rex-stale"]
	if rexStale.Source != "rex" || !rexStale.Stale || rexStale.Pane != "work:2/fleet.c33679" ||
		rexStale.BlockID != "block:01a24a98-05fe-7f40-9b5f-e8a17fc33679" ||
		rexStale.SessionID != "session:01a24a98-05fe-7e63-8b18-de47b0ab977c" ||
		rexStale.WindowID != "window:01a24a98-0608-7dd8-a52d-c11c08d973cc" {
		t.Fatalf("unexpected rex stale session: %+v", rexStale)
	}
	if byConv["conv-rex-fresh"].Source != "rex" || byConv["conv-rex-fresh"].Stale {
		t.Fatalf("post-rollout rex session should not be stale: %+v", byConv["conv-rex-fresh"])
	}
	tmuxStale := byConv["conv-tmux-stale"]
	if tmuxStale.Source != "tmux" || !tmuxStale.Stale || tmuxStale.BlockID != "" || tmuxStale.SessionID != "" {
		t.Fatalf("unexpected tmux stale session: %+v", tmuxStale)
	}
	strayStale := byConv["conv-stray-stale"]
	if strayStale.Source != "stray" || !strayStale.Stale || strayStale.Pane != "" {
		t.Fatalf("unexpected stray stale session: %+v", strayStale)
	}

	// Verify JSON serialization omits rex IDs for tmux/stray and includes them for rex.
	rawJSON, err := json.Marshal(sessions)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawJSON), `"source":"rex"`) || !strings.Contains(string(rawJSON), `"block_id":"block:01a24a98-05fe-7f40-9b5f-e8a17fc33679"`) {
		t.Fatalf("missing rex attribution in JSON: %s", rawJSON)
	}

	host := makeCleanHost("rex-box", "linux", "amd64", "0123456789abcdef0123456789abcdef01234567", "bbbbbbbb")
	host.Dotfiles.AgentsMDMtimeUnix = rolloutTime.Unix()
	host.Dotfiles.RolloutTsUnix = rolloutTime.Unix()
	host.Sessions = sessions

	res := evaluateParity([]HostParity{host}, 5.0, true)
	if res.ExitCode != 1 || len(res.Stale) != 3 {
		t.Fatalf("expected strict-stale exit 1 with 3 stale sessions, got exit=%d stale=%+v", res.ExitCode, res.Stale)
	}
	var buf bytes.Buffer
	renderParity(&buf, res)
	rendered := buf.String()
	if !strings.Contains(rendered, "rex") || !strings.Contains(rendered, "work:2/fleet.c33679") {
		t.Fatalf("rendered parity output missing rex session attribution:\n%s", rendered)
	}
}

func TestRexCaptureSendAndSendKeyCommands(t *testing.T) {
	// Rex resolves -b only in the default session: every block call must carry -s.
	if got := rexCaptureArgs("session:s1", "block:abc"); !reflect.DeepEqual(got, []string{"--autostart=false", "capture", "-b", "block:abc", "-s", "session:s1", "--unwrap", "--trim"}) {
		t.Fatalf("rexCaptureArgs = %q", got)
	}
	if got := rexSendArgs("session:s1", "block:abc", "-dash-prefixed text"); !reflect.DeepEqual(got, []string{"--autostart=false", "send", "-b", "block:abc", "-s", "session:s1", "--", "-dash-prefixed text"}) {
		t.Fatalf("rexSendArgs = %q", got)
	}
	if got := rexSendKeyArgs("session:s1", "block:abc", "enter"); !reflect.DeepEqual(got, []string{"--autostart=false", "send-key", "-b", "block:abc", "-s", "session:s1", "enter"}) {
		t.Fatalf("rexSendKeyArgs = %q", got)
	}
	if got := rexSendArgs("", "block:abc", "x"); !reflect.DeepEqual(got, []string{"--autostart=false", "send", "-b", "block:abc", "--", "x"}) {
		t.Fatalf("rexSendArgs without session = %q", got)
	}

	for _, tc := range []struct{ in, want string }{
		{"Enter", "enter"},
		{"Return", "enter"},
		{"C-m", "enter"},
		{"C-c", "ctrl+c"},
		{"M-x", "alt+x"},
		{"S-Left", "shift+left"},
		{"Escape", "escape"},
		{"Tab", "tab"},
		{"BSpace", "backspace"},
		{"[Slash]", "[Slash]"},
		{"ctrl+[KeyQ]", "ctrl+[KeyQ]"},
	} {
		if got := normalizeRexKey(tc.in); got != tc.want {
			t.Errorf("normalizeRexKey(%q) = %q want %q", tc.in, got, tc.want)
		}
	}

	origRunner := rexRunner
	t.Cleanup(func() { rexRunner = origRunner })
	var recorded [][]string
	rexRunner = func(args ...string) ([]byte, error) {
		recorded = append(recorded, append([]string(nil), args...))
		if len(args) >= 2 && args[1] == "capture" {
			return []byte("screen text\n"), nil
		}
		return nil, nil
	}

	target := pane{source: muxRex, id: "block:01a2-c33679"}
	if screen := capturePane(target); screen != "screen text" {
		t.Fatalf("capturePane = %q want %q", screen, "screen text")
	}
	sendLine(target, "--resume=abc")
	if err := sendKey(target, "C-c"); err != nil {
		t.Fatalf("sendKey error: %v", err)
	}

	wantCalls := [][]string{
		{"--autostart=false", "capture", "-b", "block:01a2-c33679", "--unwrap", "--trim"},
		{"--autostart=false", "send", "-b", "block:01a2-c33679", "--", "--resume=abc"},
		{"--autostart=false", "send-key", "-b", "block:01a2-c33679", "enter"},
		{"--autostart=false", "send-key", "-b", "block:01a2-c33679", "ctrl+c"},
	}
	if !reflect.DeepEqual(recorded, wantCalls) {
		t.Fatalf("recorded calls = %q\nwant = %q", recorded, wantCalls)
	}
}

func TestRexLoginAndRootReplaceHelpers(t *testing.T) {
	origRunner := rexRunner
	t.Cleanup(func() { rexRunner = origRunner })

	var recorded [][]string
	rexRunner = func(args ...string) ([]byte, error) {
		recorded = append(recorded, append([]string(nil), args...))
		if len(args) < 2 {
			return nil, errors.New("short args")
		}
		switch args[1] {
		case "new":
			return []byte(`{"session_id":"session:login1","initial_windows":[{"window_id":"window:w1","block_ids":["block:login-blk"]}]}`), nil
		case "split":
			return []byte(`{"block_ids":["block:replacement-blk"]}`), nil
		default:
			return nil, nil
		}
	}

	bid, err := rexStartLoginSession("agy-fleet-login", "/tmp/login-home", "/usr/local/bin/agy")
	if err != nil || bid != "block:login-blk" {
		t.Fatalf("rexStartLoginSession = (%q, %v)", bid, err)
	}
	repID := rexReplaceRootBlock("block:old-root", "session:s1", "/tmp/work")
	if repID != "block:replacement-blk" {
		t.Fatalf("rexReplaceRootBlock = %q", repID)
	}

	if len(recorded) != 4 {
		t.Fatalf("expected 4 rex calls (kill, new, resize, split), got %d: %q", len(recorded), recorded)
	}
	for i, c := range recorded {
		if len(c) == 0 || c[0] != "--autostart=false" {
			t.Errorf("call %d missing --autostart=false: %q", i, c)
		}
	}
	if recorded[1][1] != "new" || recorded[2][1] != "block" || recorded[3][1] != "split" {
		t.Fatalf("unexpected call sequence: %q", recorded)
	}
	if !slices.Contains(recorded[3], "session:s1") || !slices.Contains(recorded[2], "agy-fleet-login") {
		t.Fatalf("split/resize must be session-scoped: %q", recorded)
	}
}

// Restart types its relaunch line and resume note through sendLine and reads the
// screen through capturePane. With more than one Rex session, every one of those
// calls must name the block's session, or rex answers "block target not found"
// and the relaunch is silently never typed (13/13 WRONG on 2026-12-06).
func TestRexPaneIOIsSessionScoped(t *testing.T) {
	origRunner := rexRunner
	t.Cleanup(func() { rexRunner = origRunner })

	const sess, blk = "session:other", "block:01a2-c33679"
	var calls [][]string
	rexRunner = func(args ...string) ([]byte, error) {
		calls = append(calls, append([]string(nil), args...))
		i := slices.Index(args, "-s")
		if i < 0 || i+1 >= len(args) || args[i+1] != sess {
			return nil, fmt.Errorf("block target %q not found", blk)
		}
		return []byte("screen"), nil
	}

	p := pane{source: muxRex, id: blk, name: "work:2/x.c33679", sessionID: sess}
	sendLine(p, "cd /w && agy --conversation=c1")
	if got := capturePane(p); got != "screen" {
		t.Fatalf("capturePane = %q", got)
	}
	if len(calls) != 3 {
		t.Fatalf("expected send, send-key, capture; got %q", calls)
	}
	for _, c := range calls {
		if !slices.Contains(c, sess) || !slices.Contains(c, blk) {
			t.Fatalf("rex call not scoped to its session and block: %q", c)
		}
	}
	if calls[0][1] != "send" || calls[1][1] != "send-key" || calls[1][len(calls[1])-1] != "enter" {
		t.Fatalf("unexpected call sequence: %q", calls)
	}

	// A failed send must not press Enter on whatever is in the block.
	calls = nil
	p.sessionID = ""
	sendLine(p, "text")
	if len(calls) != 1 || calls[0][1] != "send" {
		t.Fatalf("sendLine pressed Enter after a failed send: %q", calls)
	}
}
