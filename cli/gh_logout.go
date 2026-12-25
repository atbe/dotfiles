package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"
)

const (
	ghLogoutMaxConcurrency = 8
	ghLogoutDefaultTimeout = 25 * time.Second
	ghSSHProbeTimeout      = 6 * time.Second
)

// GHAccount identifies a single logged-in GitHub CLI account (never stores tokens).
type GHAccount struct {
	Hostname  string `json:"hostname"`
	User      string `json:"user"`
	TokenKind string `json:"token_kind,omitempty"`
}

func (a GHAccount) String() string {
	base := a.Hostname
	if a.User != "" {
		base = a.Hostname + ":" + a.User
	}
	if a.TokenKind != "" {
		return base + "[" + a.TokenKind + "]"
	}
	return base
}

// classifyGHTokenPrefix returns a non-secret token category from its prefix only.
func classifyGHTokenPrefix(tok string) string {
	tok = strings.Trim(strings.TrimSpace(tok), `"'`)
	switch {
	case tok == "":
		return ""
	case strings.HasPrefix(tok, "github_pat_"):
		return "fine-grained"
	case strings.HasPrefix(tok, "gho_"):
		return "oauth"
	case strings.HasPrefix(tok, "ghp_"):
		return "classic-pat"
	case strings.HasPrefix(tok, "ghu_"):
		return "app-user"
	case strings.HasPrefix(tok, "ghs_"):
		return "app-install"
	default:
		return "other"
	}
}

// GHSSHKeyAccess records a local private SSH key that GitHub still accepts.
type GHSSHKeyAccess struct {
	Key  string `json:"key"`
	User string `json:"user"`
}

// GHLogoutHostReport holds status or logout results for a single host.
type GHLogoutHostReport struct {
	Host           string           `json:"host"`
	Via            string           `json:"via,omitempty"`
	Hostname       string           `json:"hostname,omitempty"`
	Mode           string           `json:"mode"`
	GHInstalled    bool             `json:"gh_installed"`
	AccountsBefore []GHAccount      `json:"accounts_before,omitempty"`
	LoggedOut      []GHAccount      `json:"logged_out,omitempty"`
	WouldLogout    []GHAccount      `json:"would_logout,omitempty"`
	AccountsAfter  []GHAccount      `json:"accounts_after,omitempty"`
	DefaultSSHUser string           `json:"default_ssh_user,omitempty"`
	SSHKeyAccess   []GHSSHKeyAccess `json:"ssh_key_access,omitempty"`
	Warnings       []string         `json:"warnings,omitempty"`
	Error          string           `json:"error,omitempty"`
	OK             bool             `json:"ok"`
	CollectedAtUTC string           `json:"collected_at_utc,omitempty"`
}

// GHLogoutReport aggregates per-host results.
type GHLogoutReport struct {
	Mode         string               `json:"mode"`
	Hostname     string               `json:"hostname"`
	OK           bool                 `json:"ok"`
	SkippedLocal []string             `json:"skipped_local,omitempty"`
	Hosts        []GHLogoutHostReport `json:"hosts"`
}

// SSHTarget represents either a direct host or a single-hop "hop->target" route.
type SSHTarget struct {
	Raw    string
	Label  string
	Hop    string
	Target string
}

var validSSHTokenRe = regexp.MustCompile(`^[A-Za-z0-9._:@-]+$`)

func validateSSHToken(tok string) error {
	if tok == "" {
		return errors.New("empty ssh host")
	}
	if strings.HasPrefix(tok, "-") {
		return fmt.Errorf("invalid ssh host %q: cannot start with '-'", tok)
	}
	if !validSSHTokenRe.MatchString(tok) {
		return fmt.Errorf("invalid ssh host %q: contains disallowed characters", tok)
	}
	return nil
}

// parseSSHTarget parses "host" or "hop->target" safely.
func parseSSHTarget(raw string) (SSHTarget, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return SSHTarget{}, errors.New("empty host entry")
	}
	if strings.Contains(raw, "->") {
		parts := strings.Split(raw, "->")
		if len(parts) != 2 {
			return SSHTarget{}, fmt.Errorf("invalid hop target %q (expected hop->target)", raw)
		}
		hop := strings.TrimSpace(parts[0])
		tgt := strings.TrimSpace(parts[1])
		if err := validateSSHToken(hop); err != nil {
			return SSHTarget{}, err
		}
		if err := validateSSHToken(tgt); err != nil {
			return SSHTarget{}, err
		}
		return SSHTarget{Raw: raw, Label: stripSSHUser(tgt), Hop: hop, Target: tgt}, nil
	}
	if err := validateSSHToken(raw); err != nil {
		return SSHTarget{}, err
	}
	return SSHTarget{Raw: raw, Label: stripSSHUser(raw), Target: raw}, nil
}

func stripSSHUser(h string) string {
	if idx := strings.LastIndex(h, "@"); idx >= 0 && idx+1 < len(h) {
		return h[idx+1:]
	}
	return h
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func execSSHCommand(ctx context.Context, rawHost, remoteCmd string) ([]byte, error) {
	return execSSHCommandWithStdin(ctx, rawHost, remoteCmd, nil)
}

func execSSHCommandWithStdin(ctx context.Context, rawHost, remoteCmd string, stdin []byte) ([]byte, error) {
	t, err := parseSSHTarget(rawHost)
	if err != nil {
		return nil, err
	}
	baseArgs := []string{
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=8",
		"-o", "StrictHostKeyChecking=accept-new",
	}
	var cmd *exec.Cmd
	if t.Hop == "" {
		args := append(baseArgs, t.Target, remoteCmd)
		cmd = exec.CommandContext(ctx, "ssh", args...)
	} else {
		inner := fmt.Sprintf("ssh -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=accept-new %s %s",
			t.Target, shellSingleQuote(remoteCmd))
		args := append(baseArgs, t.Hop, inner)
		cmd = exec.CommandContext(ctx, "ssh", args...)
	}
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	return cmd.CombinedOutput()
}

func isLocalHostEntry(entry, localHostname string) bool {
	t, err := parseSSHTarget(entry)
	if err != nil {
		return false
	}
	if t.Hop != "" {
		return false
	}
	lbl := strings.ToLower(t.Label)
	if lbl == "local" || lbl == "localhost" {
		return true
	}
	if localHostname == "" {
		return false
	}
	lh := strings.ToLower(localHostname)
	shortLH := strings.SplitN(lh, ".", 2)[0]
	shortLbl := strings.SplitN(lbl, ".", 2)[0]
	return lbl == lh || (shortLH != "" && shortLbl == shortLH)
}

func selectLogoutTargets(hosts []string, explicit bool, mode string, includeLocal bool, localHostname string) (targets []string, skippedLocal []string, err error) {
	for _, h := range hosts {
		if mode != "status" && !explicit && !includeLocal && isLocalHostEntry(h, localHostname) {
			skippedLocal = append(skippedLocal, h)
			continue
		}
		targets = append(targets, h)
	}
	if len(targets) == 0 {
		return nil, skippedLocal, errors.New("no target hosts selected (add remote hosts to ~/.config/dotfiles/hosts, pass HOST args, or pass --include-local)")
	}
	return targets, skippedLocal, nil
}

// parseGHHostsYAML extracts (hostname, user, tokenKind) from gh's hosts.yml without retaining tokens.
func parseGHHostsYAML(raw string) []GHAccount {
	type key struct{ host, user string }
	order := []key{}
	kinds := map[key]string{}
	hostFallbackKind := map[string]string{}
	hostHadUser := map[string]bool{}

	add := func(host, user, kind string) {
		host = strings.Trim(strings.TrimSpace(host), `"'`)
		user = strings.Trim(strings.TrimSpace(user), `"'`)
		if host == "" {
			return
		}
		k := key{host: host, user: user}
		if _, exists := kinds[k]; !exists {
			order = append(order, k)
			kinds[k] = kind
		} else if kinds[k] == "" && kind != "" {
			kinds[k] = kind
		}
	}

	var curHost, curUser string
	inUsers := false
	usersIndent := -1

	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent == 0 && strings.HasSuffix(trimmed, ":") {
			curHost = strings.TrimSuffix(trimmed, ":")
			curUser = ""
			inUsers = false
			usersIndent = -1
			continue
		}
		if curHost == "" {
			continue
		}
		if inUsers && indent <= usersIndent {
			inUsers = false
			usersIndent = -1
			curUser = ""
		}
		if !inUsers && trimmed == "users:" {
			inUsers = true
			usersIndent = indent
			curUser = ""
			continue
		}
		if inUsers && strings.HasSuffix(trimmed, ":") && (indent == usersIndent+2 || indent == usersIndent+4) {
			u := strings.TrimSuffix(trimmed, ":")
			if u != "" && u != "oauth_token" {
				curUser = u
				add(curHost, u, "")
				hostHadUser[curHost] = true
			}
			continue
		}
		if strings.HasPrefix(trimmed, "oauth_token:") {
			kind := classifyGHTokenPrefix(strings.TrimPrefix(trimmed, "oauth_token:"))
			if inUsers && curUser != "" {
				add(curHost, curUser, kind)
			} else if kind != "" {
				hostFallbackKind[curHost] = kind
			}
			continue
		}
		if !inUsers && strings.HasPrefix(trimmed, "user:") {
			u := strings.TrimSpace(strings.TrimPrefix(trimmed, "user:"))
			if u != "" {
				add(curHost, u, "")
				hostHadUser[curHost] = true
			}
		}
	}

	// Ensure host blocks without explicit user fields are still represented.
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent == 0 && strings.HasSuffix(trimmed, ":") {
			h := strings.TrimSuffix(trimmed, ":")
			if !hostHadUser[h] {
				add(h, "", hostFallbackKind[h])
			}
		}
	}

	out := make([]GHAccount, 0, len(order))
	for _, k := range order {
		tk := kinds[k]
		if tk == "" {
			tk = hostFallbackKind[k.host]
		}
		out = append(out, GHAccount{Hostname: k.host, User: k.user, TokenKind: tk})
	}
	return out
}

var ghAuthStatusLineRe = regexp.MustCompile(`Logged in to ([^\s]+) (?:account|as) ([^\s(]+)`)

func parseGHAuthStatus(raw string) []GHAccount {
	var out []GHAccount
	seen := map[GHAccount]bool{}
	for _, line := range strings.Split(raw, "\n") {
		m := ghAuthStatusLineRe.FindStringSubmatch(line)
		if len(m) == 3 {
			acc := GHAccount{Hostname: m[1], User: m[2]}
			if !seen[acc] {
				seen[acc] = true
				out = append(out, acc)
			}
		}
	}
	return out
}

func mergeAccounts(lists ...[]GHAccount) []GHAccount {
	type key struct{ host, user string }
	byKey := map[key]GHAccount{}
	hasNamedForHost := map[string]bool{}
	for _, list := range lists {
		for _, a := range list {
			if a.Hostname == "" {
				continue
			}
			if a.User != "" {
				hasNamedForHost[a.Hostname] = true
			}
		}
	}
	for _, list := range lists {
		for _, a := range list {
			if a.Hostname == "" {
				continue
			}
			if a.User == "" && hasNamedForHost[a.Hostname] {
				continue
			}
			k := key{host: a.Hostname, user: a.User}
			prev, exists := byKey[k]
			if !exists {
				byKey[k] = a
			} else if prev.TokenKind == "" && a.TokenKind != "" {
				prev.TokenKind = a.TokenKind
				byKey[k] = prev
			}
		}
	}
	out := make([]GHAccount, 0, len(byKey))
	for _, a := range byKey {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Hostname != out[j].Hostname {
			return out[i].Hostname < out[j].Hostname
		}
		return out[i].User < out[j].User
	})
	return out
}

func filterAccountsByHost(accounts []GHAccount, hostFilter string) []GHAccount {
	hostFilter = strings.TrimSpace(strings.ToLower(hostFilter))
	if hostFilter == "" || hostFilter == "all" {
		return accounts
	}
	var out []GHAccount
	for _, a := range accounts {
		if strings.ToLower(a.Hostname) == hostFilter {
			out = append(out, a)
		}
	}
	return out
}

var githubSSHHiRe = regexp.MustCompile(`Hi ([^!\s]+)! You've successfully authenticated`)

func parseGitHubSSHAuthUser(output string) string {
	m := githubSSHHiRe.FindStringSubmatch(output)
	if len(m) == 2 {
		return m[1]
	}
	return ""
}

func findGHBinary() string {
	if p, err := exec.LookPath("gh"); err == nil {
		return p
	}
	for _, cand := range []string{"/usr/bin/gh", "/opt/homebrew/bin/gh", "/usr/local/bin/gh"} {
		if fileExists(cand) {
			return cand
		}
	}
	return ""
}

func ghConfigDir(home string) string {
	if xdg := strings.TrimSpace(os.Getenv("GH_CONFIG_DIR")); xdg != "" {
		return xdg
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "gh")
	}
	return filepath.Join(home, ".config", "gh")
}

func ghConfigHostsFile(home string) string {
	return filepath.Join(ghConfigDir(home), "hosts.yml")
}

func inspectLocalGHAccounts(home, ghBin string) []GHAccount {
	var fromYAML []GHAccount
	if b, err := os.ReadFile(ghConfigHostsFile(home)); err == nil {
		fromYAML = parseGHHostsYAML(string(b))
	}
	var fromStatus []GHAccount
	if ghBin != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, ghBin, "auth", "status")
		cmd.Env = append(os.Environ(), "GH_PROMPT_DISABLED=1")
		out, _ := cmd.CombinedOutput()
		fromStatus = parseGHAuthStatus(string(out))
	}
	return mergeAccounts(fromStatus, fromYAML)
}

func inspectLocalWarnings(home string) []string {
	var warns []string
	for _, env := range []string{"GH_TOKEN", "GITHUB_TOKEN"} {
		if strings.TrimSpace(os.Getenv(env)) != "" {
			warns = append(warns, env+" env var is set (gh auth logout does not unset shell env vars)")
		}
	}
	for _, name := range []string{".git-credentials", ".netrc"} {
		p := filepath.Join(home, name)
		if b, err := os.ReadFile(p); err == nil {
			if strings.Contains(strings.ToLower(string(b)), "github.com") {
				warns = append(warns, "~/"+name+" contains github.com entry")
			}
		}
	}
	return warns
}

func isPrivateKeyFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > 65536 {
		return false
	}
	base := filepath.Base(path)
	if base == "config" || strings.HasPrefix(base, "known_hosts") || strings.HasPrefix(base, "authorized_keys") ||
		strings.HasSuffix(base, ".pub") || strings.Contains(base, ".bak-") || strings.HasSuffix(base, ".old") {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, 64)
	n, _ := f.Read(buf)
	head := string(buf[:n])
	return strings.Contains(head, "-----BEGIN ") && strings.Contains(head, "PRIVATE KEY")
}

func probeGitHubSSH(home string) (defaultUser string, keyAccess []GHSSHKeyAccess) {
	if _, err := exec.LookPath("ssh"); err != nil {
		return "", nil
	}

	var mu sync.Mutex
	var wg sync.WaitGroup

	// 1. Default ssh config behavior.
	wg.Add(1)
	go func() {
		defer wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), ghSSHProbeTimeout)
		defer cancel()
		out, _ := exec.CommandContext(ctx, "ssh",
			"-T", "-o", "BatchMode=yes",
			"-o", "ConnectTimeout=4",
			"-o", "StrictHostKeyChecking=accept-new",
			"git@github.com",
		).CombinedOutput()
		if u := parseGitHubSSHAuthUser(string(out)); u != "" {
			mu.Lock()
			defaultUser = u
			mu.Unlock()
		}
	}()

	// 2. Test individual private keys in ~/.ssh bypassing local config blocks.
	sshDir := filepath.Join(home, ".ssh")
	entries, err := os.ReadDir(sshDir)
	if err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			full := filepath.Join(sshDir, e.Name())
			if !isPrivateKeyFile(full) {
				continue
			}
			wg.Add(1)
			go func(keyPath, keyName string) {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(context.Background(), ghSSHProbeTimeout)
				defer cancel()
				out, _ := exec.CommandContext(ctx, "ssh",
					"-F", "/dev/null",
					"-T", "-o", "BatchMode=yes",
					"-o", "ConnectTimeout=4",
					"-o", "StrictHostKeyChecking=accept-new",
					"-o", "IdentitiesOnly=yes",
					"-i", keyPath,
					"git@github.com",
				).CombinedOutput()
				if u := parseGitHubSSHAuthUser(string(out)); u != "" {
					mu.Lock()
					keyAccess = append(keyAccess, GHSSHKeyAccess{Key: keyName, User: u})
					mu.Unlock()
				}
			}(full, e.Name())
		}
	}

	wg.Wait()
	sort.Slice(keyAccess, func(i, j int) bool {
		if keyAccess[i].Key != keyAccess[j].Key {
			return keyAccess[i].Key < keyAccess[j].Key
		}
		return keyAccess[i].User < keyAccess[j].User
	})
	return defaultUser, keyAccess
}

func logoutGHAccount(ghBin string, acc GHAccount) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	args := []string{"auth", "logout", "--hostname", acc.Hostname}
	if acc.User != "" {
		args = append(args, "--user", acc.User)
	}
	cmd := exec.CommandContext(ctx, ghBin, args...)
	cmd.Env = append(os.Environ(), "GH_PROMPT_DISABLED=1")
	cmd.Stdin = bytes.NewReader([]byte("Y\n"))
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	// Fallback for older gh (<2.40) that did not support --user.
	if acc.User != "" && strings.Contains(strings.ToLower(string(out)), "unknown flag") {
		ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel2()
		cmd2 := exec.CommandContext(ctx2, ghBin, "auth", "logout", "--hostname", acc.Hostname)
		cmd2.Env = append(os.Environ(), "GH_PROMPT_DISABLED=1")
		cmd2.Stdin = bytes.NewReader([]byte("Y\n"))
		out2, err2 := cmd2.CombinedOutput()
		if err2 == nil {
			return nil
		}
		return fmt.Errorf("%s: %s", err2, strings.TrimSpace(string(out2)))
	}
	return fmt.Errorf("%s: %s", err, strings.TrimSpace(string(out)))
}

func runLocalGHLogout(home, label, mode, hostFilter string, checkSSH bool) GHLogoutHostReport {
	hn, _ := os.Hostname()
	if label == "" {
		label = "local"
	}
	ghBin := findGHBinary()
	rep := GHLogoutHostReport{
		Host:           label,
		Hostname:       hn,
		Mode:           mode,
		GHInstalled:    ghBin != "",
		Warnings:       inspectLocalWarnings(home),
		CollectedAtUTC: time.Now().UTC().Format(time.RFC3339),
	}

	allBefore := inspectLocalGHAccounts(home, ghBin)
	matched := filterAccountsByHost(allBefore, hostFilter)
	rep.AccountsBefore = matched

	switch mode {
	case "status":
		rep.AccountsAfter = matched
		rep.OK = true
	case "dry-run":
		rep.WouldLogout = matched
		rep.AccountsAfter = matched
		rep.OK = true
	case "logout":
		if ghBin == "" && len(matched) == 0 {
			rep.OK = true
		} else {
			var errs []string
			for _, acc := range matched {
				if ghBin != "" {
					if err := logoutGHAccount(ghBin, acc); err != nil {
						errs = append(errs, fmt.Sprintf("%s: %v", acc.String(), err))
						continue
					}
					rep.LoggedOut = append(rep.LoggedOut, acc)
				}
			}
			// Re-verify remaining accounts.
			remaining := filterAccountsByHost(inspectLocalGHAccounts(home, ghBin), hostFilter)
			// If targeting all hosts and stale hosts.yml still lingers, remove it cleanly.
			if len(remaining) > 0 && (hostFilter == "" || strings.EqualFold(hostFilter, "all")) {
				hostsFile := ghConfigHostsFile(home)
				if fileExists(hostsFile) {
					if err := os.Remove(hostsFile); err == nil {
						rep.Warnings = append(rep.Warnings, "removed lingering "+hostsFile)
						remaining = filterAccountsByHost(inspectLocalGHAccounts(home, ghBin), hostFilter)
					} else {
						errs = append(errs, fmt.Sprintf("remove %s: %v", hostsFile, err))
					}
				}
			}
			rep.AccountsAfter = remaining
			if len(remaining) > 0 {
				errs = append(errs, fmt.Sprintf("%d account(s) still logged in after logout", len(remaining)))
			}
			if len(errs) > 0 {
				rep.Error = strings.Join(errs, "; ")
				rep.OK = false
			} else {
				rep.OK = true
			}
		}
	default:
		rep.Error = "unknown mode: " + mode
		rep.OK = false
	}

	if checkSSH {
		rep.DefaultSSHUser, rep.SSHKeyAccess = probeGitHubSSH(home)
	}
	return rep
}

func runRemoteGHLogout(rawHost, mode, hostFilter string, checkSSH bool, timeout time.Duration) GHLogoutHostReport {
	t, err := parseSSHTarget(rawHost)
	if err != nil {
		return GHLogoutHostReport{Host: rawHost, Mode: mode, Error: err.Error()}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var flagParts []string
	flagParts = append(flagParts, "--local")
	switch mode {
	case "status":
		flagParts = append(flagParts, "--status")
	case "dry-run":
		flagParts = append(flagParts, "--dry-run")
	}
	if hostFilter != "" && !strings.EqualFold(hostFilter, "all") {
		flagParts = append(flagParts, "--hostname", shellSingleQuote(hostFilter))
	}
	if !checkSSH {
		flagParts = append(flagParts, "--no-ssh-check")
	}
	flagsStr := strings.Join(flagParts, " ")

	remoteCmd := fmt.Sprintf(
		`if [ -x "$HOME/.local/bin/dotfiles" ]; then "$HOME/.local/bin/dotfiles" gh-logout %s; else dotfiles gh-logout %s; fi`,
		flagsStr, flagsStr,
	)

	out, err := execSSHCommand(ctx, rawHost, remoteCmd)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return GHLogoutHostReport{Host: t.Label, Via: t.Hop, Mode: mode, Error: msg}
	}
	var rep GHLogoutHostReport
	if err := json.Unmarshal(out, &rep); err != nil {
		return GHLogoutHostReport{
			Host:  t.Label,
			Via:   t.Hop,
			Mode:  mode,
			Error: fmt.Sprintf("invalid gh-logout json: %v (output: %s)", err, strings.TrimSpace(string(out))),
		}
	}
	rep.Host = t.Label
	rep.Via = t.Hop
	return rep
}

func formatAccountList(accs []GHAccount) string {
	if len(accs) == 0 {
		return "none"
	}
	parts := make([]string, len(accs))
	for i, a := range accs {
		parts[i] = a.String()
	}
	return strings.Join(parts, ",")
}

func formatSSHAccess(defaultUser string, keys []GHSSHKeyAccess) string {
	if defaultUser == "" && len(keys) == 0 {
		return "none"
	}
	var parts []string
	if defaultUser != "" {
		parts = append(parts, "default:"+defaultUser)
	}
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s(%s)", k.User, k.Key))
	}
	return strings.Join(parts, ",")
}

func cmdGHLogout(args []string) int {
	var (
		statusOnly   bool
		dryRun       bool
		includeLocal bool
		localOnly    bool
		jsonOut      bool
		noSSHCheck   bool
		hostFilter   = "all"
		timeoutSec   = int(ghLogoutDefaultTimeout.Seconds())
		explicitArgs []string
	)

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--status":
			statusOnly = true
		case a == "-n" || a == "--dry-run":
			dryRun = true
		case a == "--include-local":
			includeLocal = true
		case a == "--local":
			localOnly = true
		case a == "--json":
			jsonOut = true
		case a == "--no-ssh-check":
			noSSHCheck = true
		case a == "--hostname":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "error: --hostname requires a value")
				return 2
			}
			hostFilter = args[i+1]
			i++
		case strings.HasPrefix(a, "--hostname="):
			hostFilter = strings.TrimPrefix(a, "--hostname=")
		case a == "--hosts":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "error: --hosts requires a comma-separated list")
				return 2
			}
			explicitArgs = append(explicitArgs, args[i+1])
			i++
		case strings.HasPrefix(a, "--hosts="):
			explicitArgs = append(explicitArgs, strings.TrimPrefix(a, "--hosts="))
		case a == "--timeout":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "error: --timeout requires seconds")
				return 2
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n <= 0 {
				fmt.Fprintf(os.Stderr, "error: invalid --timeout %q\n", args[i+1])
				return 2
			}
			timeoutSec = n
			i++
		case strings.HasPrefix(a, "--timeout="):
			v := strings.TrimPrefix(a, "--timeout=")
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				fmt.Fprintf(os.Stderr, "error: invalid --timeout %q\n", v)
				return 2
			}
			timeoutSec = n
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(os.Stderr, "unknown flag: %s\n", a)
			return 2
		default:
			explicitArgs = append(explicitArgs, a)
		}
	}

	mode := "logout"
	if statusOnly {
		mode = "status"
	} else if dryRun {
		mode = "dry-run"
	}

	home := homeDir()
	checkSSH := !noSSHCheck

	if localOnly {
		rep := runLocalGHLogout(home, "local", mode, hostFilter, checkSSH)
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		if !rep.OK {
			return 1
		}
		return 0
	}

	rawHosts := resolveParityHosts(home, explicitArgs)
	localHN, _ := os.Hostname()
	targets, skippedLocal, err := selectLogoutTargets(rawHosts, len(explicitArgs) > 0, mode, includeLocal, localHN)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	timeout := time.Duration(timeoutSec) * time.Second
	results := make([]GHLogoutHostReport, len(targets))
	sem := make(chan struct{}, ghLogoutMaxConcurrency)
	var wg sync.WaitGroup
	for i, h := range targets {
		wg.Add(1)
		go func(idx int, rawHost string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if isLocalHostEntry(rawHost, localHN) {
				t, _ := parseSSHTarget(rawHost)
				lbl := rawHost
				if t.Label != "" {
					lbl = t.Label
				}
				results[idx] = runLocalGHLogout(home, lbl, mode, hostFilter, checkSSH)
			} else {
				results[idx] = runRemoteGHLogout(rawHost, mode, hostFilter, checkSSH, timeout)
			}
		}(i, h)
	}
	wg.Wait()

	report := GHLogoutReport{
		Mode:         mode,
		Hostname:     hostFilter,
		OK:           true,
		SkippedLocal: skippedLocal,
		Hosts:        results,
	}
	for _, r := range results {
		if !r.OK {
			report.OK = false
		}
	}

	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
		if !report.OK {
			return 1
		}
		return 0
	}

	col := getColors()
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	if checkSSH {
		fmt.Fprintln(tw, "HOST\tSTATE\tGH AUTH\tACTION\tGITHUB SSH\tNOTES")
	} else {
		fmt.Fprintln(tw, "HOST\tSTATE\tGH AUTH\tACTION\tNOTES")
	}

	for _, h := range report.Hosts {
		state := col.ok + "ok" + col.reset
		if !h.OK {
			state = col.err + "fail" + col.reset
		}
		hostCol := h.Host
		if h.Via != "" {
			hostCol = fmt.Sprintf("%s (via %s)", h.Host, h.Via)
		}
		if h.Error != "" {
			if checkSSH {
				fmt.Fprintf(tw, "%s\t%s\t-\t-\t-\t%s\n", hostCol, state, h.Error)
			} else {
				fmt.Fprintf(tw, "%s\t%s\t-\t-\t%s\n", hostCol, state, h.Error)
			}
			continue
		}

		var ghCol, actionCol string
		switch mode {
		case "status":
			ghCol = formatAccountList(h.AccountsBefore)
			actionCol = "audit"
		case "dry-run":
			ghCol = formatAccountList(h.AccountsBefore)
			if len(h.WouldLogout) == 0 {
				actionCol = "already-out"
			} else {
				actionCol = "would-logout:" + formatAccountList(h.WouldLogout)
			}
		case "logout":
			ghCol = formatAccountList(h.AccountsAfter)
			if len(h.LoggedOut) == 0 {
				actionCol = "already-out"
			} else {
				actionCol = "logged-out:" + formatAccountList(h.LoggedOut)
			}
		}

		notes := "-"
		if len(h.Warnings) > 0 {
			notes = strings.Join(h.Warnings, "; ")
		}
		if checkSSH {
			sshCol := formatSSHAccess(h.DefaultSSHUser, h.SSHKeyAccess)
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", hostCol, state, ghCol, actionCol, sshCol, notes)
		} else {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", hostCol, state, ghCol, actionCol, notes)
		}
	}
	_ = tw.Flush()

	if len(report.SkippedLocal) > 0 {
		fmt.Printf("\n%sSkipped local host(s): %s (pass --include-local to also log out here)%s\n",
			col.skip, strings.Join(report.SkippedLocal, ", "), col.reset)
	}
	if mode == "dry-run" {
		fmt.Println("\nDry run - nothing changed.")
	}

	if !report.OK {
		return 1
	}
	return 0
}
