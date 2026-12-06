package main

// End-to-end tests: the real agy-fleet binary against real tmux, with a fake
// agy (testdata/fakeagy) in a scratch HOME and a private tmux server. Each run
// records a trace, and everystate checks it against the spec (spec/README.md).

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type env struct {
	t                     *testing.T
	dir, home, bin, trace string
	vars                  []string
}

var builtDir string // agy-fleet and fake agy, built once per test run

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "agy-fleet-bin")
	if err != nil {
		panic(err)
	}
	for _, b := range [][]string{{"agy-fleet", "."}, {"agy", "./testdata/fakeagy"}} {
		if out, err := exec.Command("go", "build", "-o", filepath.Join(dir, b[0]), b[1]).CombinedOutput(); err != nil {
			panic(string(out))
		}
	}
	builtDir = dir
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func setup(t *testing.T) *env {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux not installed")
	}
	dir := t.TempDir()
	e := &env{t: t, dir: dir, home: filepath.Join(dir, "home"), bin: builtDir, trace: filepath.Join(dir, "trace")}
	for _, d := range []string{e.home, e.trace, filepath.Join(dir, "tmux")} {
		os.MkdirAll(d, 0o700)
	}
	e.vars = append(os.Environ(), "HOME="+e.home, "TMUX_TMPDIR="+filepath.Join(dir, "tmux"), "TMUX=",
		"REX_SERVER=unix://"+filepath.Join(dir, "rex", "server.sock"), "REX_BLOCK=",
		"PATH="+builtDir+":"+os.Getenv("PATH"), "AGY_FLEET_TRACE="+e.trace, "AGY_FLEET_SETTLE=0.5",
		"AGY_FLEET_HOSTS=local", "SHELL=/bin/sh")
	t.Cleanup(func() { e.cmd("tmux", "kill-server").Run() })
	return e
}

func (e *env) cmd(name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.Env, c.Dir = e.vars, e.home
	return c
}

// run runs agy-fleet and returns its output and exit code.
func (e *env) run(args ...string) (string, int) {
	out, err := e.cmd(filepath.Join(e.bin, "agy-fleet"), args...).CombinedOutput()
	code := 0
	if x, ok := err.(*exec.ExitError); ok {
		code = x.ExitCode()
	} else if err != nil {
		e.t.Fatal(err)
	}
	return string(out), code
}

func (e *env) tmux(args ...string) string {
	out, err := e.cmd("tmux", args...).CombinedOutput()
	if err != nil {
		e.t.Fatalf("tmux %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (e *env) write(rel, content string) {
	p := filepath.Join(e.home, rel)
	os.MkdirAll(filepath.Dir(p), 0o700)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) read(rel string) string {
	b, _ := os.ReadFile(filepath.Join(e.home, rel))
	return string(b)
}

// waitFor polls cond for up to 15s.
func (e *env) waitFor(what string, cond func() bool) {
	for end := time.Now().Add(15 * time.Second); !cond(); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			e.t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// conform checks the recorded trace of spec against module (with cfg).
// It returns everystate's exit code and output.
func (e *env) conform(spec, module, mc, cfg string, hidden int) (int, string) {
	if _, err := exec.LookPath("everystate"); err != nil {
		e.t.Skip("everystate not installed (brew install mattzcarey/tap/everystate)")
	}
	dir := e.t.TempDir()
	files, _ := filepath.Glob("spec/*.tla")
	for _, f := range files {
		b, _ := os.ReadFile(f)
		os.WriteFile(filepath.Join(dir, filepath.Base(f)), b, 0o644)
	}
	if mc != "" {
		os.WriteFile(filepath.Join(dir, module+".tla"), []byte(mc), 0o644)
	}
	os.WriteFile(filepath.Join(dir, "conform.cfg"), []byte(cfg), 0o644)
	c := exec.Command("everystate", "conform", "-trace", filepath.Join(e.trace, spec+".jsonl"),
		"-hidden", strconv.Itoa(hidden), "-config", "conform.cfg", module+".tla")
	c.Dir = dir
	out, err := c.CombinedOutput()
	code := 0
	if x, ok := err.(*exec.ExitError); ok {
		code = x.ExitCode()
		trace, _ := os.ReadFile(filepath.Join(e.trace, spec+".jsonl"))
		out = append(out, "\ntrace:\n"+string(trace)...)
	}
	return code, string(out)
}

func tlaStrings(ss ...string) string {
	q := make([]string, len(ss))
	for i, s := range ss {
		q[i] = strconv.Quote(s)
	}
	return "{" + strings.Join(q, ", ") + "}"
}

const (
	conv1 = "11111111-1111-1111-1111-111111111111"
	conv2 = "22222222-2222-2222-2222-222222222222"
)

// startSessions opens two agy panes: one where agy is the pane itself, one
// where it runs inside a shell. It returns their pane ids.
func (e *env) startSessions() (string, string) {
	e.tmux("new-session", "-d", "-s", "work", "-x", "200", "-y", "50", "-c", e.home,
		"exec agy --dangerously-skip-permissions --conversation="+conv1)
	e.tmux("split-window", "-t", "work", "-c", e.home, "exec sh") // agy is then a child of the pane, as under a login shell
	panes := strings.Fields(e.tmux("list-panes", "-t", "work", "-F", "#{pane_id}"))
	e.tmux("send-keys", "-t", panes[1], "-l", "agy --model fast --conversation="+conv2)
	e.tmux("send-keys", "-t", panes[1], "Enter")
	e.waitFor("both sessions holding their locks", func() bool {
		return len(agyPanesIn(e)) == 2 && e.holder(panes[0]) == conv1 && e.holder(panes[1]) == conv2
	})
	return panes[0], panes[1]
}

func agyPanesIn(e *env) []string {
	var ps []string
	for _, l := range strings.Split(e.tmux("list-panes", "-a", "-F", "#{pane_id} #{pane_current_command}"), "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[1] == "agy" {
			ps = append(ps, f[0])
		}
	}
	return ps
}

// holder is the conversation the agy in pane holds (via agy-fleet's own lookup).
func (e *env) holder(pane string) string {
	out, _ := e.cmd("tmux", "display", "-p", "-t", pane, "#{pane_pid}").Output()
	root, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	for _, pid := range append([]int{root}, children(root)...) {
		if isAgy(pid) {
			if c := heldConvs(pid); len(c) == 1 {
				return c[0]
			}
		}
	}
	return ""
}

func children(pid int) []int {
	var kids []int
	entries, _ := os.ReadDir("/proc")
	for _, en := range entries {
		p, err := strconv.Atoi(en.Name())
		if err != nil {
			continue
		}
		stat := readTrim(fmt.Sprintf("/proc/%d/stat", p))
		if i := strings.LastIndexByte(stat, ')'); i > 0 {
			if f := strings.Fields(stat[i+1:]); len(f) > 1 && f[1] == strconv.Itoa(pid) {
				kids = append(kids, p)
			}
		}
	}
	return kids
}

func restartModule(p1, p2 string) string {
	return fmt.Sprintf("---- MODULE MCConform ----\nEXTENDS Restart\nWantDef == [p \\in Panes |-> IF p = %q THEN %q ELSE %q]\n====\n", p1, conv1, conv2)
}

func restartCfg(p1, p2 string, verify bool) string {
	return fmt.Sprintf("SPECIFICATION Spec\nCONSTANTS\n  Panes = %s\n  Want <- WantDef\n  Fresh = Fresh\n  None = None\n  VerifyAfterNudge = %s\nINVARIANTS TypeOK NoFalseOK RecordedBeforeStop OneHolder\nCHECK_DEADLOCK FALSE\n",
		tlaStrings(p1, p2), strings.ToUpper(strconv.FormatBool(verify)))
}

func TestRestart(t *testing.T) {
	e := setup(t)
	p1, p2 := e.startSessions()

	out, code := e.run("restart", "-y")
	if code != 0 || !strings.Contains(out, "== 2 ok, 0 need attention") {
		t.Fatalf("restart: exit %d\n%s", code, out)
	}
	if e.holder(p1) != conv1 || e.holder(p2) != conv2 {
		t.Fatalf("panes not back on their conversations: %q %q", e.holder(p1), e.holder(p2))
	}
	if m, _ := filepath.Glob(filepath.Join(e.home, ".cache/agy-fleet/sessions-*.txt")); len(m) != 1 {
		t.Fatalf("want one manifest, got %v", m)
	}
	if rc, rep := e.conform("Restart", "MCConform", restartModule(p1, p2), restartCfg(p1, p2, true), 0); rc != 0 {
		t.Fatalf("trace does not conform to Restart (exit %d):\n%s", rc, rep)
	}
	sessions, code := e.run("sessions")
	if code != 0 || strings.Count(sessions, "] ok") != 2 {
		t.Fatalf("sessions: exit %d\n%s", code, sessions)
	}

	t.Run("drift is reported WRONG", func(t *testing.T) {
		os.Remove(filepath.Join(e.trace, "Restart.jsonl"))
		e.write(".fake-agy-drift", "")
		out, code := e.run("restart", "-y")
		if code == 0 || strings.Count(out, "WRONG") != 2 || strings.Contains(out, "] ok") {
			t.Fatalf("want both panes WRONG: exit %d\n%s", code, out)
		}
		if rc, rep := e.conform("Restart", "MCConform", restartModule(p1, p2), restartCfg(p1, p2, true), 0); rc != 0 {
			t.Fatalf("drift trace does not conform to Restart (exit %d):\n%s", rc, rep)
		}
		// The same run against the broken model (no check after the note) does not conform:
		// the trace tells the two apart.
		if rc, _ := e.conform("Restart", "MCConform", restartModule(p1, p2), restartCfg(p1, p2, false), 0); rc != 20 {
			t.Fatalf("drift trace should not match the no-verify model, everystate exit %d", rc)
		}
	})
}

func freePort(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
}

func (e *env) slackHelper(port, mode string) *exec.Cmd {
	c := e.cmd(filepath.Join(e.bin, "agy"), "--fake-slack-helper", port, mode)
	if err := c.Start(); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	return c
}

// approve logs the user approving the link (Approve in SlackRelay.tla).
func (e *env) approve() {
	f, _ := os.OpenFile(filepath.Join(e.trace, "SlackRelay.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	f.WriteString(`{"action":"Approve"}` + "\n")
	f.Close()
}

// slackConfig writes agy's Slack MCP entry the way the Slack plugin installs it.
func (e *env) slackConfig(port string) {
	e.write(".gemini/config/mcp_config.json", `{"mcpServers": {"slack": {"command": "npx", "args": ["-y", "mcp-remote@0.17.2",
		"https://mcp.slack.com/mcp", "`+port+`", "--callback-path", "/callback",
		"--static-oauth-client-info", "{\"client_id\":\"123.456\"}", "--auth-timeout", "300"]}}}`)
}

func slackCfg(flows ...string) string {
	return "SPECIFICATION Spec\nCONSTANTS\n  Flows = " + tlaStrings(flows...) +
		"\n  None = None\n  WaitsForListener = TRUE\n  TrustPage = FALSE\nINVARIANTS TypeOK NoFalseOK LinkRedeemable\nCHECK_DEADLOCK FALSE\n"
}

func TestSlack(t *testing.T) {
	e := setup(t)
	port := freePort(t)
	e.slackConfig(port)
	e.slackHelper(port, "ok")

	out, code := e.run("--here", "slack-url")
	if code != 0 {
		t.Fatalf("slack-url: exit %d\n%s", code, out)
	}
	u, err := url.Parse(strings.TrimSpace(out))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	sum := sha256.Sum256([]byte("fake-verifier"))
	state := q.Get("state")
	verifier, _ := filepath.Glob(filepath.Join(e.home, ".mcp-auth/mcp-remote-v1/*_code_verifier_"+state+".txt"))
	switch {
	case u.Host != "slack.com" || u.Path != "/oauth/v2_user/authorize":
		t.Errorf("endpoint %s", u.Host+u.Path)
	case q.Get("client_id") != "123.456":
		t.Errorf("client_id %q", q.Get("client_id"))
	case q.Get("redirect_uri") != "http://localhost:"+port+"/callback":
		t.Errorf("redirect_uri %q", q.Get("redirect_uri"))
	case q.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(sum[:]):
		t.Errorf("code_challenge does not match the saved verifier")
	case len(verifier) != 1:
		t.Errorf("state %q names no saved flow", state)
	case q.Get("scope") != "chat:write users:read" || q.Get("resource") != "https://mcp.slack.com":
		t.Errorf("scope/resource %q %q", q.Get("scope"), q.Get("resource"))
	}

	for _, bad := range []string{"http://evil.com/callback?code=a&state=" + state,
		"http://localhost:" + port + "/callback?code=a;rm&state=../../x",
		"http://localhost:" + port + "/callback?error=access_denied&state=" + state} {
		if out, code := e.run("slack-finish", "local", bad); code == 0 || !strings.Contains(out, "FAILED") {
			t.Errorf("accepted %q: %s", bad, out)
		}
	}

	cb := "http://localhost:" + port + "/callback?code=1.2.abc&state=" + state
	e.approve()
	out, code = e.run("slack-finish", "local", cb)
	if code != 0 || !strings.Contains(out, "ok    Slack signed in") {
		t.Fatalf("slack-finish: exit %d\n%s", code, out)
	}
	if rc, rep := e.conform("SlackRelay", "SlackRelay", "", slackCfg(state), 0); rc != 0 {
		t.Fatalf("trace does not conform to SlackRelay (exit %d):\n%s", rc, rep)
	}

	t.Run("refused code is not reported ok", func(t *testing.T) {
		os.Remove(filepath.Join(e.trace, "SlackRelay.jsonl"))
		port := freePort(t)
		e.slackConfig(port)
		e.slackHelper(port, "refuse")
		out, code := e.run("--here", "slack-url")
		if code != 0 {
			t.Fatalf("slack-url: exit %d\n%s", code, out)
		}
		u, _ := url.Parse(strings.TrimSpace(out))
		state := u.Query().Get("state")
		e.approve()
		out, code = e.run("slack-finish", "local", "http://localhost:"+port+"/callback?code=1.2.abc&state="+state)
		if code == 0 || !strings.Contains(out, "saved no token") {
			t.Fatalf("want a refusal: exit %d\n%s", code, out)
		}
		if rc, rep := e.conform("SlackRelay", "SlackRelay", "", slackCfg(state), 0); rc != 0 {
			t.Fatalf("trace does not conform to SlackRelay (exit %d):\n%s", rc, rep)
		}
	})
}

func loginCfg(stopFirst bool) string {
	return fmt.Sprintf("SPECIFICATION Spec\nCONSTANTS\n  StopFirst = %s\n  MaxIssued = 4\n  KeepExisting = FALSE\n  Returning = FALSE\nINVARIANTS TypeOK SignedInAfterLogin\nCHECK_DEADLOCK FALSE\n",
		strings.ToUpper(strconv.FormatBool(stopFirst)))
}

func TestLogin(t *testing.T) {
	e := setup(t)
	const linear = "uold/mcp-oauth:linear:https://mcp.linear.app/mcp"
	e.write(".gemini/antigravity-cli/antigravity-oauth-token", `{"id_token_email":"old@example.com"}`)
	e.write(".config/antigravity/credential-user-scope", "uold")
	e.write(".config/antigravity/plugin-secrets.json", `{"`+linear+`": {"token": "L"}, "uother/mcp-oauth:notion:x": {"token": "N"},
		"unew/mcp-oauth:linear:https://mcp.linear.app/mcp": {"token": "stale"}}`)
	e.tmux("new-session", "-d", "-s", "work", "-x", "200", "-y", "50", "-c", e.home, "exec agy --conversation="+conv1)
	pane := e.tmux("list-panes", "-t", "work", "-F", "#{pane_id}")
	e.waitFor("the session to hold its lock", func() bool { return e.holder(pane) == conv1 })

	t.Run("a bad code changes nothing", func(t *testing.T) {
		if out, code := e.run("--here", "login-start"); code != 0 || !strings.HasPrefix(out, "https://accounts.google.com/") {
			t.Fatalf("login-start: exit %d\n%s", code, out)
		}
		out, code := e.run("--here", "login-finish", "bad")
		if code == 0 || !strings.Contains(out, "sign-in failed (error: invalid_grant)") {
			t.Fatalf("want a failed sign-in: exit %d\n%s", code, out)
		}
		if e.read(".config/antigravity/credential-user-scope") != "uold" || e.holder(pane) != conv1 {
			t.Fatal("a failed sign-in changed something")
		}
	})

	out, code := e.run("login")
	if code != 0 || !strings.Contains(out, "1. local\nhttps://accounts.google.com/") || !strings.Contains(out, "agy-fleet finish 1=CODE") {
		t.Fatalf("login (no terminal): exit %d\n%s", code, out)
	}
	out, code = e.run("finish", "1=4/good-code")
	if code != 0 || !strings.Contains(out, "signed in as new@example.com") || !strings.Contains(out, "== 1 sessions restarted ok, 0 need attention") {
		t.Fatalf("finish: exit %d\n%s", code, out)
	}
	var secrets map[string]map[string]string
	json.Unmarshal([]byte(e.read(".config/antigravity/plugin-secrets.json")), &secrets)
	switch {
	case account(filepath.Join(e.home, ".gemini/antigravity-cli/antigravity-oauth-token")) != "new@example.com":
		t.Error("new token not installed")
	case e.read(".config/antigravity/credential-user-scope") != "unew":
		t.Error("scope not switched")
	case secrets["unew/mcp-oauth:linear:https://mcp.linear.app/mcp"]["token"] != "L" || secrets[linear]["token"] != "L":
		t.Errorf("linear sign-in not copied to the new scope: %v", secrets)
	case secrets["unew/mcp-oauth:notion:x"] != nil:
		t.Error("another account's sign-in was copied")
	case e.holder(pane) != conv1:
		t.Error("session not back on its conversation")
	}
	if b, _ := filepath.Glob(filepath.Join(e.home, ".config/antigravity/plugin-secrets.json.2*")); len(b) != 1 {
		t.Errorf("want one plugin-secrets backup, got %v", b)
	}
	if st, _ := os.Stat(filepath.Join(e.home, ".config/antigravity/plugin-secrets.json")); st.Mode().Perm() != 0o600 {
		t.Errorf("plugin-secrets.json mode %v", st.Mode().Perm())
	}
	// No unlogged steps: the fake sessions never refresh a plugin token.
	if rc, rep := e.conform("LoginMigrate", "LoginMigrate", "", loginCfg(true), 0); rc != 0 {
		t.Fatalf("trace does not conform to LoginMigrate (exit %d):\n%s", rc, rep)
	}
	if rc, _ := e.conform("LoginMigrate", "LoginMigrate", "", loginCfg(false), 0); rc != 20 {
		t.Fatalf("trace should not match the old migrate-while-running order, everystate exit %d", rc)
	}
}
