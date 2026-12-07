package main

// Switching this machine's agy to another Google account. Model:
// spec/LoginMigrate.tla.

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var googleURLRe = regexp.MustCompile(`https://accounts\.google\.com/o/oauth2/auth\S*state=[A-Za-z0-9_-]+`)

const loginTargetFile = "mux-target"

func writeLoginTarget(p pane) {
	_ = writeFile0600(filepath.Join(loginHome, loginTargetFile), []byte(p.source+":"+p.id))
}

func readLoginTarget() (pane, bool) {
	raw := readTrim(filepath.Join(loginHome, loginTargetFile))
	if src, id, ok := strings.Cut(raw, ":"); ok && id != "" {
		p := pane{source: src, id: id}
		if src == muxRex {
			p.sessionID = loginSession
		}
		return p, true
	}
	return pane{source: muxTmux, id: loginSession}, false
}

func killLoginSession(target pane) {
	if target.source == muxRex {
		rexKillSession(loginSession)
		return
	}
	exec.Command("tmux", "kill-session", "-t", loginSession).Run()
}

func hasLoginSession(target pane) bool {
	if target.source == muxRex {
		return rexHasSession(loginSession)
	}
	return exec.Command("tmux", "has-session", "-t", loginSession).Run() == nil
}

// chooseLoginMux selects the multiplexer for the temporary login session.
// Uses tmux when available (keeping headless sign-in out of attached Rex UIs),
// and uses Rex when AGY_FLEET_MUX=rex or when tmux is not installed and Rex is running.
func chooseLoginMux() string {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("AGY_FLEET_MUX")), muxRex) && rexServerReachable() {
		return muxRex
	}
	if _, err := exec.LookPath("tmux"); err == nil {
		return muxTmux
	}
	if rexServerReachable() {
		return muxRex
	}
	return muxTmux
}

// hostLoginStart starts agy in a scratch HOME inside a tmux or rex session and
// prints the Google sign-in link it shows.
func hostLoginStart() int {
	agy, err := exec.LookPath("agy")
	if err != nil {
		fmt.Println("ERROR agy is not installed here")
		return 1
	}
	exec.Command("tmux", "kill-session", "-t", loginSession).Run()
	if rexServerReachable() {
		rexKillSession(loginSession)
	}
	os.RemoveAll(loginHome)
	if err := os.MkdirAll(loginHome, 0o700); err != nil {
		fmt.Println("ERROR", err)
		return 1
	}

	var target pane
	if chooseLoginMux() == muxRex {
		blockID, err := rexStartLoginSession(loginSession, loginHome, agy)
		if err != nil {
			fmt.Println("ERROR cannot start rex login session:", err)
			return 1
		}
		target = pane{source: muxRex, id: blockID, sessionID: loginSession}
	} else {
		if err := exec.Command("tmux", "new-session", "-d", "-s", loginSession, "-x", "500", "-y", "60", "-c", loginHome,
			"env HOME="+shellQuote(loginHome)+" "+shellQuote(agy)).Run(); err != nil {
			fmt.Println("ERROR cannot start tmux:", err)
			return 1
		}
		target = pane{source: muxTmux, id: loginSession}
	}
	writeLoginTarget(target)

	for i := 0; i < 30; i++ {
		time.Sleep(time.Second)
		screen := strings.Join(strings.Fields(capturePane(target)), "")
		if u := googleURLRe.FindString(screen); u != "" {
			fmt.Println(u)
			return 0
		}
		if strings.Contains(screen, "Selectloginmethod") {
			_ = sendKey(target, "Enter")
		}
	}
	screen := strings.Join(strings.Fields(capturePane(target)), " ")
	if len(screen) > 300 {
		screen = screen[len(screen)-300:]
	}
	fmt.Printf("ERROR no sign-in link (screen: %s)\n", screen)
	return 1
}

var agyErrRe = regexp.MustCompile(`error: .*`)

// hostLoginFinish types the code into the pending sign-in, then installs the
// new token, scope and plugin sign-ins while every session is stopped, and
// relaunches the sessions.
func hostLoginFinish(code string) int {
	newToken := filepath.Join(loginHome, ".gemini/antigravity-cli/antigravity-oauth-token")
	newScopeFile := filepath.Join(loginHome, ".config/antigravity/credential-user-scope")
	target, _ := readLoginTarget()
	if !hasLoginSession(target) {
		fmt.Println("ERROR no pending sign-in; run agy-fleet login again")
		return 1
	}
	sendLine(target, code)
	for i := 0; i < 60 && !(nonEmpty(newToken) && nonEmpty(newScopeFile)); i++ {
		if !nonEmpty(newToken) && agyErrRe.MatchString(capturePane(target)) {
			break // agy refused the code
		}
		time.Sleep(time.Second)
	}
	if !nonEmpty(newToken) {
		why := agyErrRe.FindString(strings.Join(strings.Fields(capturePane(target)), " "))
		why, _, _ = strings.Cut(why, " Press any key")
		killLoginSession(target)
		os.RemoveAll(loginHome)
		if why == "" {
			why = "no token after 60s"
		}
		fmt.Printf("ERROR sign-in failed (%s). Nothing changed; run agy-fleet login again for a new link.\n", why)
		return 1
	}
	if !nonEmpty(newScopeFile) { // agy writes the scope on its first request
		cmd := exec.Command("timeout", "120", "agy", "-p", "Reply OK")
		cmd.Env = append(os.Environ(), "HOME="+loginHome)
		cmd.Run()
	}
	killLoginSession(target)
	newScope := readTrim(newScopeFile)
	if newScope == "" {
		fmt.Println("ERROR signed in but agy wrote no account scope; nothing changed")
		return 1
	}

	rc := restartWith(func() error { // every session is stopped here
		stamp := time.Now().Format("20060102-150405")
		tokenFile := filepath.Join(agyDir, "antigravity-oauth-token")
		copyFile(tokenFile, tokenFile+"."+stamp) // keep the old token beside it
		b, err := os.ReadFile(newToken)
		if err != nil {
			return err
		}
		if err := writeFile0600(tokenFile, b); err != nil {
			return fmt.Errorf("installing the token: %w", err)
		}
		scopeFile := filepath.Join(cfgDir, "credential-user-scope")
		oldScope := readTrim(scopeFile)
		if err := writeFile0600(scopeFile, []byte(newScope)); err != nil {
			return err
		}
		if err := migrateSecrets(filepath.Join(cfgDir, "plugin-secrets.json"), oldScope, newScope, stamp); err != nil {
			return fmt.Errorf("moving plugin sign-ins: %w", err)
		}
		say("signed in as %s", account(tokenFile))
		return nil
	})
	os.RemoveAll(loginHome)
	return rc
}

func nonEmpty(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Size() > 0
}

// migrateSecrets copies this machine's plugin sign-ins ("<scope>/<rest>") from
// oldScope to newScope, keeping any entry newScope already has, after saving
// a backup. Read and Write in LoginMigrate.tla.
func migrateSecrets(path, oldScope, newScope, stamp string) error {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	var secrets map[string]json.RawMessage
	if err := json.Unmarshal(b, &secrets); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	observe("LoginMigrate", "Read", nil, nil)
	if err := os.WriteFile(path+"."+stamp, b, 0o600); err != nil {
		return err
	}
	// The old scope's entries are the ones the sessions were using, so they
	// replace any the new account has from an earlier stint (backed up above).
	for k, v := range secrets {
		if scope, rest, ok := strings.Cut(k, "/"); ok && scope == oldScope {
			secrets[newScope+"/"+rest] = v
		}
	}
	out, err := json.MarshalIndent(secrets, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFile0600(path, out); err != nil {
		return err
	}
	observe("LoginMigrate", "Write", nil, nil)
	return nil
}
