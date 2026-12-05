package main

// Finishing a Slack MCP sign-in over ssh. agy runs mcp-remote, which waits on
// localhost:<port>/callback and opens the sign-in page on this machine's own
// display. Rebuild the link it is waiting on from its saved PKCE state, then
// hand it the callback. Model: spec/SlackRelay.tla.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var mcpAuth = filepath.Join(home(), ".mcp-auth/mcp-remote-v1")

type slackConfig struct {
	port, path, clientID string
}

// slackHelper reads the callback port, path and OAuth client id from agy's
// Slack MCP entry (npx mcp-remote <url> <port> --callback-path … --static-oauth-client-info …).
func slackHelper() (slackConfig, error) {
	c := slackConfig{path: "/oauth/callback"}
	file := filepath.Join(home(), ".gemini/config/mcp_config.json")
	var cfg struct {
		MCPServers map[string]struct {
			Args []string `json:"args"`
		} `json:"mcpServers"`
	}
	b, err := os.ReadFile(file)
	if err == nil {
		err = json.Unmarshal(b, &cfg)
	}
	if err != nil {
		return c, fmt.Errorf("reading %s: %w", file, err)
	}
	args := cfg.MCPServers["slack"].Args
	for i, a := range args {
		next := ""
		if i+1 < len(args) {
			next = args[i+1]
		}
		switch {
		case strings.HasPrefix(a, "https://") && next != "" && !strings.HasPrefix(next, "-"):
			c.port = next
		case a == "--callback-path":
			c.path = next
		case a == "--static-oauth-client-info":
			var info struct {
				ClientID string `json:"client_id"`
			}
			json.Unmarshal([]byte(next), &info)
			c.clientID = info.ClientID
		}
	}
	if _, err := strconv.Atoi(c.port); err != nil || c.clientID == "" {
		return c, fmt.Errorf("%s has no mcp-remote Slack entry with a port and --static-oauth-client-info", file)
	}
	return c, nil
}

var listenPIDRe = regexp.MustCompile(`pid=(\d+)`)

// listener waits up to wait for a process listening on 127.0.0.1:port.
func listener(port string, wait time.Duration) int {
	for end := time.Now().Add(wait); ; time.Sleep(time.Second) {
		if m := listenPIDRe.FindStringSubmatch(output("ss", "-ltnpH", "sport = :"+port)); m != nil {
			pid, _ := strconv.Atoi(m[1])
			return pid
		}
		if time.Now().After(end) {
			return 0
		}
	}
}

// procStart is when pid started: starttime in /proc/pid/stat (ticks since
// boot) plus btime in /proc/stat. (The mtime of /proc/pid is when procfs first
// looked the pid up, not its start.)
// ponytail: assumes USER_HZ=100, true of every mainstream Linux build.
func procStart(pid int) (time.Time, bool) {
	stat := readTrim(fmt.Sprintf("/proc/%d/stat", pid))
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return time.Time{}, false
	}
	f := strings.Fields(stat[i+1:]) // f[0] is field 3 (state); starttime is field 22
	if len(f) < 20 {
		return time.Time{}, false
	}
	ticks, _ := strconv.ParseInt(f[19], 10, 64)
	var btime int64
	for _, l := range strings.Split(readTrim("/proc/stat"), "\n") {
		if v, ok := strings.CutPrefix(l, "btime "); ok {
			btime, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	return time.Unix(btime, 0).Add(time.Duration(ticks) * 10 * time.Millisecond), btime > 0
}

// hostSlackURL (BuildURL) prints the sign-in link for the flow the listening
// helper saved. Any saved flow works: a listener redeems any state whose
// verifier is on disk; the helper's own is the first one after it started.
func hostSlackURL() int {
	c, err := slackHelper()
	if err != nil {
		fmt.Println("FAILED", err)
		return 1
	}
	pid := listener(c.port, 30*time.Second) // agy respawns the helper; give it a moment
	if pid == 0 {
		fmt.Printf("FAILED nothing listening on :%s (is an agy session waiting on Slack?)\n", c.port)
		return 1
	}
	started, ok := procStart(pid)
	if !ok {
		fmt.Println("FAILED the helper exited; run agy-fleet slack again")
		return 1
	}
	// The helper saves its own verifier, so it is never older than the process;
	// an older one is an earlier helper's, whose listener is gone.
	started = started.Add(-10 * time.Millisecond) // start time is in 1/100 s ticks
	var verifier string
	for i := 0; i < 20 && verifier == ""; i++ { // it saves its verifier ~1s after starting
		var first time.Time
		files, _ := filepath.Glob(filepath.Join(mcpAuth, "*_code_verifier_*.txt"))
		for _, f := range files {
			if fi, err := os.Stat(f); err == nil && !fi.ModTime().Before(started) && (verifier == "" || fi.ModTime().Before(first)) {
				verifier, first = f, fi.ModTime()
			}
		}
		if verifier == "" {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if verifier == "" {
		fmt.Printf("FAILED the :%s helper has not started a sign-in\n", c.port)
		return 1
	}
	prefix, state, _ := strings.Cut(strings.TrimSuffix(verifier, ".txt"), "_code_verifier_")
	var ds struct {
		Resource struct {
			Resource string   `json:"resource"`
			Scopes   []string `json:"scopes_supported"`
		} `json:"resourceMetadata"`
		Server struct {
			AuthorizationEndpoint string `json:"authorization_endpoint"`
		} `json:"authorizationServerMetadata"`
	}
	b, err := os.ReadFile(prefix + "_discovery_state_" + state + ".json")
	if err == nil {
		err = json.Unmarshal(b, &ds)
	}
	v, err2 := os.ReadFile(verifier)
	if err != nil || err2 != nil || ds.Server.AuthorizationEndpoint == "" {
		fmt.Println("FAILED cannot read the helper's saved sign-in state:", err, err2)
		return 1
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(string(v))))
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {c.clientID},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
		"redirect_uri":          {"http://localhost:" + c.port + c.path},
		"state":                 {state},
		"scope":                 {strings.Join(ds.Resource.Scopes, " ")},
	}
	if ds.Resource.Resource != "" {
		q.Set("resource", ds.Resource.Resource)
	}
	observe("SlackRelay", "BuildURL", nil, map[string]any{"url": state})
	fmt.Println(ds.Server.AuthorizationEndpoint + "?" + q.Encode())
	return 0
}

var stateRe = regexp.MustCompile(`^[0-9a-f-]{36}$`)

// hostSlackFinish (Relay, Report, GiveUp) hands the browser's callback URL to
// the listening helper and reports ok only once a new token file appears: the
// helper shows its success page before it redeems the code.
func hostSlackFinish(raw string) int {
	c, err := slackHelper()
	if err != nil {
		fmt.Println("FAILED", err)
		return 1
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	code, state := "", ""
	if err == nil {
		code, state = u.Query().Get("code"), u.Query().Get("state")
	}
	if err != nil || u.Scheme != "http" || u.Host != "localhost:"+c.port || u.Path != c.path ||
		code == "" || strings.ContainsAny(code, " \t\n") || !stateRe.MatchString(state) || u.Query().Get("error") != "" {
		fmt.Printf("FAILED not a http://localhost:%s%s?code=…&state=… URL", c.port, c.path)
		if err == nil && u.Query().Get("error") != "" {
			fmt.Printf(" (Slack said: %s)", u.Query().Get("error"))
		}
		fmt.Println()
		return 1
	}
	verifiers, _ := filepath.Glob(filepath.Join(mcpAuth, "*_code_verifier_"+state+".txt"))
	if len(verifiers) != 1 {
		fmt.Println("FAILED no sign-in with that state on this machine (expired or already used); run agy-fleet slack again")
		return 1
	}
	prefix, _, _ := strings.Cut(verifiers[0], "_code_verifier_")
	tokens := prefix + "_tokens.json"
	var before time.Time
	if fi, err := os.Stat(tokens); err == nil {
		before = fi.ModTime()
	}
	if listener(c.port, 30*time.Second) == 0 { // a respawned helper can redeem it too
		observe("SlackRelay", "GiveUp", nil, map[string]any{"report": "failed"})
		fmt.Printf("FAILED nothing listening on :%s any more; run agy-fleet slack again\n", c.port)
		return 1
	}
	callback := "http://127.0.0.1:" + c.port + c.path + "?" + url.Values{"code": {code}, "state": {state}}.Encode()
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Get(callback)
	if err != nil { // it exited under us
		observe("SlackRelay", "GiveUp", nil, map[string]any{"report": "failed"})
		fmt.Println("FAILED the helper did not answer:", err)
		return 1
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "Authorization successful") {
		observe("SlackRelay", "Relay", nil, map[string]any{"report": "failed"})
		fmt.Printf("FAILED the helper rejected it (HTTP %d); run agy-fleet slack again\n", resp.StatusCode)
		return 1
	}
	observe("SlackRelay", "Relay", nil, map[string]any{"report": "none"})
	for i := 0; i < 20; i++ {
		if fi, err := os.Stat(tokens); err == nil && fi.ModTime().After(before) {
			observe("SlackRelay", "Report", nil, map[string]any{"report": "ok", "token": true})
			fmt.Println("ok    Slack signed in; agy sessions pick it up on their own")
			return 0
		}
		time.Sleep(500 * time.Millisecond)
	}
	observe("SlackRelay", "GiveUp", nil, map[string]any{"report": "failed"})
	fmt.Println("FAILED the helper took the code but saved no token (Slack refused it?); run agy-fleet slack again")
	return 1
}
