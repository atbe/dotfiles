// fakeagy stands in for agy (and for agy's Slack mcp-remote helper) in the
// end-to-end tests: it holds presence locks, signs in, and serves callbacks the
// way the real ones do, as far as agy-fleet can tell.
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func uuid() string {
	b := make([]byte, 16)
	rand.Read(b)
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func main() {
	home := os.Getenv("HOME")
	agy := filepath.Join(home, ".gemini/antigravity-cli")
	args := os.Args[1:]
	switch {
	case len(args) >= 2 && args[0] == "plugin" && args[1] == "list":
		fmt.Println("- linear (enabled, user)")
		return
	case len(args) >= 2 && args[0] == "mcp" && args[1] == "list":
		fmt.Println("NAME TYPE STATUS\nslack stdio enabled")
		return
	case len(args) >= 1 && args[0] == "-p":
		return
	case len(args) == 3 && args[0] == "--fake-slack-helper":
		slackHelper(home, args[1], args[2])
		return
	}
	conv := ""
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "--conversation="); ok {
			conv = v
		}
	}
	in := bufio.NewScanner(os.Stdin)
	if conv == "" { // interactive sign-in, as agy shows it in a fresh HOME
		fmt.Println("Select login method")
		in.Scan()
		fmt.Println("https://accounts.google.com/o/oauth2/auth?client_id=fake&state=s" + uuid()[:8])
		in.Scan()
		if code := strings.TrimSpace(in.Text()); code == "bad" {
			fmt.Println("error: invalid_grant Press any key to exit")
		} else {
			os.MkdirAll(agy, 0o700)
			os.MkdirAll(filepath.Join(home, ".config/antigravity"), 0o700)
			os.WriteFile(filepath.Join(agy, "antigravity-oauth-token"), []byte(`{"id_token_email":"new@example.com"}`), 0o600)
			os.WriteFile(filepath.Join(home, ".config/antigravity/credential-user-scope"), []byte("unew"), 0o600)
		}
		forever()
	}
	// A session: hold the conversation's presence lock. With ~/.fake-agy-drift,
	// the first line typed moves it to a new conversation.
	presence := filepath.Join(agy, "presence")
	os.MkdirAll(presence, 0o700)
	lock, _ := os.Create(filepath.Join(presence, conv+".lock"))
	_, drift := os.Stat(filepath.Join(home, ".fake-agy-drift"))
	for in.Scan() {
		if drift == nil {
			lock.Close()
			lock, _ = os.Create(filepath.Join(presence, uuid()+".lock"))
		}
	}
	forever()
}

// slackHelper acts like mcp-remote waiting for a sign-in: it saves a flow's
// verifier and discovery state, listens on port, and on the callback shows the
// success page, then (mode "ok") saves a token or (mode "refuse") does not.
func slackHelper(home, port, mode string) {
	dir := filepath.Join(home, ".mcp-auth/mcp-remote-v1")
	os.MkdirAll(dir, 0o700)
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	time.Sleep(1100 * time.Millisecond) // the real helper saves its verifier ~1s in
	state, prefix := uuid(), filepath.Join(dir, "0123456789abcdef0123456789abcdef")
	observe("Spawn", state) // before the verifier: agy-fleet logs BuildURL once it sees it
	os.WriteFile(prefix+"_code_verifier_"+state+".txt", []byte("fake-verifier"), 0o600)
	os.WriteFile(prefix+"_discovery_state_"+state+".json", []byte(`{
 "resourceMetadata": {"resource": "https://mcp.slack.com", "scopes_supported": ["chat:write", "users:read"]},
 "authorizationServerMetadata": {"authorization_endpoint": "https://slack.com/oauth/v2_user/authorize"}}`), 0o600)
	http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "Authorization successful! You may close this window and return to the CLI.")
		ok := mode == "ok" && r.URL.Query().Get("state") == state
		go func() {
			time.Sleep(300 * time.Millisecond) // the exchange happens after the page
			if !ok {
				observe("ExchangeFails", "")
				return
			}
			os.WriteFile(prefix+"_tokens.json", []byte(`{"access_token":"x"}`), 0o600)
			observe("Exchange", "")
		}()
	}))
}

// observe logs the helper's own steps of spec/SlackRelay.tla to the trace, so
// the conformance check needs no unlogged steps.
func observe(action, flow string) {
	dir := os.Getenv("AGY_FLEET_TRACE")
	if dir == "" {
		return
	}
	line := `{"action":"` + action + `"`
	if flow != "" {
		line += `,"params":["` + flow + `"]`
	}
	f, err := os.OpenFile(filepath.Join(dir, "SlackRelay.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		f.WriteString(line + "}\n")
		f.Close()
	}
}

func forever() {
	for {
		time.Sleep(time.Hour)
	}
}
