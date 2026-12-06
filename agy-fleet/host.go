package main

// Per-host steps shared by the commands: paths, small helpers, status, check,
// and the trace the conformance tests read.

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

func home() string {
	h, err := os.UserHomeDir()
	if err != nil {
		return os.Getenv("HOME")
	}
	return h
}

var (
	agyDir    = filepath.Join(home(), ".gemini/antigravity-cli")
	cfgDir    = filepath.Join(home(), ".config/antigravity")
	cacheDir  = filepath.Join(home(), ".cache/agy-fleet")
	loginHome = filepath.Join(cacheDir, "login-home")
)

const loginSession = "agy-fleet-login"

func init() {
	// agy, tmux, and rex may live in linuxbrew or ~/.local/bin, and ssh sessions
	// do not load the shell profile: look there after the caller's PATH.
	os.Setenv("PATH", os.Getenv("PATH")+":/home/linuxbrew/.linuxbrew/bin:"+filepath.Join(home(), ".local/bin"))
}

// settle is how long a relaunched agy gets to finish starting before it is
// typed to (and again after). AGY_FLEET_SETTLE (seconds) overrides it.
func settle() time.Duration {
	if s, err := strconv.ParseFloat(os.Getenv("AGY_FLEET_SETTLE"), 64); err == nil {
		return time.Duration(s * float64(time.Second))
	}
	return 8 * time.Second
}

// output runs a command and returns its trimmed stdout ("" on failure).
func output(name string, args ...string) string {
	out, err := exec.Command(name, args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func readTrim(path string) string {
	b, _ := os.ReadFile(path)
	return strings.TrimSpace(string(b))
}

// account is the email in an agy token file, or "none".
func account(tokenFile string) string {
	var t struct {
		Email string `json:"id_token_email"`
	}
	if b, err := os.ReadFile(tokenFile); err == nil && json.Unmarshal(b, &t) == nil && t.Email != "" {
		return t.Email
	}
	return "none"
}

// writeFile0600 replaces path atomically with a private file.
func writeFile0600(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// copyFile copies src to dst keeping it private.
func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o600)
}

// ---- trace (for everystate conform; see spec/README.md) --------------------

var traceMu sync.Mutex

// observe appends one step of spec/<spec>.tla to $AGY_FLEET_TRACE/<spec>.jsonl,
// using the spec's action and variable names.
func observe(spec, action string, params []string, state map[string]any) {
	dir := os.Getenv("AGY_FLEET_TRACE")
	if dir == "" {
		return
	}
	path := filepath.Join(dir, spec+".jsonl")
	e := map[string]any{"action": action}
	if params != nil {
		e["params"] = params
	}
	if state != nil {
		e["state"] = state
	}
	line, _ := json.Marshal(e)
	traceMu.Lock()
	defer traceMu.Unlock()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	f.Write(append(line, '\n'))
}

// ---- status / check --------------------------------------------------------

func hostStatus() int {
	scope := readTrim(filepath.Join(cfgDir, "credential-user-scope"))
	if scope == "" {
		scope = "none"
	}
	enabled := map[string]bool{}
	for _, line := range strings.Split(output("agy", "plugin", "list"), "\n") {
		if name, rest, ok := strings.Cut(strings.TrimPrefix(line, "- "), " "); ok && strings.HasPrefix(line, "- ") && strings.HasPrefix(rest, "(enabled") {
			enabled[name] = true
		}
	}
	var secrets map[string]json.RawMessage
	if b, err := os.ReadFile(filepath.Join(cfgDir, "plugin-secrets.json")); err == nil {
		json.Unmarshal(b, &secrets)
	}
	signed := map[string]bool{}
	for k := range secrets { // "<scope>/mcp-oauth:<plugin>:<url>"
		if s, rest, ok := strings.Cut(k, "/"); ok && s == scope {
			if parts := strings.SplitN(rest, ":", 3); len(parts) > 1 && enabled[parts[1]] {
				signed[parts[1]] = true
			}
		}
	}
	var servers []string
	for i, line := range strings.Split(output("agy", "mcp", "list"), "\n") {
		if f := strings.Fields(line); i > 0 && len(f) >= 3 && f[2] == "enabled" {
			servers = append(servers, f[0])
		}
	}
	fmt.Printf("ok    account=%s plugin-sign-ins=%s mcp-servers=%s sessions=%d\n",
		account(filepath.Join(agyDir, "antigravity-oauth-token")), joinOr(keys(signed)), joinOr(servers), len(agyPanes()))
	return 0
}

func keys(m map[string]bool) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func joinOr(s []string) string {
	if len(s) == 0 {
		return "-"
	}
	return strings.Join(s, ",")
}

func hostCheck() int {
	const prompt = "Using only MCP tools, reply on one line exactly: LINEAR=<my linear email> NOTION=<my notion email> SLACK=<my slack user id>. Write NONE for any you cannot reach."
	cmd := exec.Command("timeout", "300", "zsh", "-lic", "agy -p "+shellQuote(prompt))
	cmd.Dir = home()
	out, _ := cmd.CombinedOutput()
	answer := ""
	for _, line := range strings.Split(string(out), "\n") {
		if i := strings.Index(line, "LINEAR="); i >= 0 {
			answer = strings.TrimSpace(line[i:])
		}
	}
	switch {
	case answer == "":
		fmt.Println("FAILED no answer from agy in 300s (an MCP server may be stuck connecting)")
		return 1
	case strings.Contains(answer, "NONE"):
		fmt.Println("FAILED " + answer)
		return 1
	}
	fmt.Println("ok    " + answer)
	return 0
}
