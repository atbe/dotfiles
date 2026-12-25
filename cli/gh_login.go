package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"golang.org/x/term"
)

// GHTokenCheck summarizes preflight validation of a token before deploying it.
type GHTokenCheck struct {
	User                 string `json:"user"`
	TokenKind            string `json:"token_kind"`
	OAuthScopesHeader    string `json:"oauth_scopes_header,omitempty"`
	PersonalPrivateRepos int    `json:"personal_private_repos"`
	TargetOrg            string `json:"target_org,omitempty"`
	TargetOrgPrivateOK   bool   `json:"target_org_private_ok,omitempty"`
}

// GHLoginHostReport holds login results for a single host.
type GHLoginHostReport struct {
	Host           string      `json:"host"`
	Via            string      `json:"via,omitempty"`
	Hostname       string      `json:"hostname,omitempty"`
	Mode           string      `json:"mode"`
	AccountsBefore []GHAccount `json:"accounts_before,omitempty"`
	AccountsAfter  []GHAccount `json:"accounts_after,omitempty"`
	Error          string      `json:"error,omitempty"`
	OK             bool        `json:"ok"`
	CollectedAtUTC string      `json:"collected_at_utc,omitempty"`
}

// GHLoginReport aggregates per-host results for dotfiles gh-login.
type GHLoginReport struct {
	Mode         string              `json:"mode"`
	Hostname     string              `json:"hostname"`
	Preflight    *GHTokenCheck       `json:"preflight,omitempty"`
	OK           bool                `json:"ok"`
	SkippedLocal []string            `json:"skipped_local,omitempty"`
	Hosts        []GHLoginHostReport `json:"hosts"`
}

func resolveDefaultGHOrg(home, explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return strings.TrimSpace(explicit)
	}
	if env := strings.TrimSpace(os.Getenv("DOTFILES_GH_ORG")); env != "" {
		return env
	}
	p := filepath.Join(home, ".config", "dotfiles", "gh-org")
	if b, err := os.ReadFile(p); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if idx := strings.Index(line, "#"); idx >= 0 {
				line = line[:idx]
			}
			line = strings.TrimSpace(line)
			if line != "" {
				return line
			}
		}
	}
	return ""
}

func ghAPIBaseURL(hostname string) string {
	h := strings.TrimSpace(strings.ToLower(hostname))
	if h == "" || h == "github.com" {
		return "https://api.github.com"
	}
	return "https://" + h + "/api/v3"
}

// validateScopedGHToken proves the token is a valid fine-grained PAT with zero
// personal private repo access and (when targetOrg != "") access to targetOrg's
// private repos, before it ever touches a remote machine.
func validateScopedGHToken(ctx context.Context, client *http.Client, apiBase, token, targetOrg string, allowBroad bool) (*GHTokenCheck, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("empty token")
	}
	if client == nil {
		client = &http.Client{Timeout: 12 * time.Second}
	}
	apiBase = strings.TrimRight(apiBase, "/")

	kind := classifyGHTokenPrefix(token)
	if !allowBroad && kind != "fine-grained" {
		return nil, fmt.Errorf("refusing %s token (must be a Fine-Grained PAT starting with 'github_pat_'; pass --allow-broad to override)", kind)
	}

	doGET := func(path string) (int, http.Header, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiBase+path, nil)
		if err != nil {
			return 0, nil, nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, nil, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, resp.Header, body, err
	}

	// 1. Verify token validity, identity, and empty X-OAuth-Scopes header.
	code, hdr, body, err := doGET("/user")
	if err != nil {
		return nil, fmt.Errorf("github /user check failed: %w", err)
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("github /user returned HTTP %d (token invalid or expired)", code)
	}
	var userResp struct {
		Login string `json:"login"`
	}
	if err := json.Unmarshal(body, &userResp); err != nil || userResp.Login == "" {
		return nil, errors.New("could not determine GitHub username from /user")
	}
	oauthScopes := strings.TrimSpace(hdr.Get("X-OAuth-Scopes"))
	if !allowBroad && oauthScopes != "" {
		return nil, fmt.Errorf("token reports classic OAuth scopes (%s), which cannot be scoped to one org; use a Fine-Grained PAT or pass --allow-broad", oauthScopes)
	}

	check := &GHTokenCheck{
		User:              userResp.Login,
		TokenKind:         kind,
		OAuthScopesHeader: oauthScopes,
		TargetOrg:         targetOrg,
	}

	// 2. Verify zero access to personal private repositories.
	if !allowBroad {
		code2, _, body2, err := doGET("/user/repos?affiliation=owner&visibility=private&per_page=5")
		if err != nil {
			return nil, fmt.Errorf("personal private repo check failed: %w", err)
		}
		if code2 == http.StatusOK {
			var repos []struct {
				FullName string `json:"full_name"`
			}
			if err := json.Unmarshal(body2, &repos); err != nil {
				return nil, fmt.Errorf("parse personal private repo response: %w", err)
			}
			check.PersonalPrivateRepos = len(repos)
			if len(repos) > 0 {
				return nil, fmt.Errorf("token can access personal private repository %q; recreate the Fine-Grained PAT with Resource owner = %q (not your personal account)", repos[0].FullName, targetOrg)
			}
		} else if code2 != http.StatusForbidden && code2 != http.StatusNotFound {
			return nil, fmt.Errorf("unexpected HTTP %d checking personal private repo isolation", code2)
		}
	}

	// 3. When targetOrg is set, verify the token can actually read private org repos.
	if targetOrg != "" {
		code3, _, body3, err := doGET("/orgs/" + targetOrg + "/repos?type=private&per_page=1")
		if err != nil {
			return nil, fmt.Errorf("target org %q check failed: %w", targetOrg, err)
		}
		if code3 != http.StatusOK {
			return nil, fmt.Errorf("token cannot access private repos in org %q (HTTP %d; check Resource owner and org approval)", targetOrg, code3)
		}
		var orgRepos []struct {
			FullName string `json:"full_name"`
		}
		if err := json.Unmarshal(body3, &orgRepos); err != nil {
			return nil, fmt.Errorf("parse org repo response: %w", err)
		}
		if len(orgRepos) == 0 {
			return nil, fmt.Errorf("token returned 0 private repos in org %q (check Repository access and Contents permission)", targetOrg)
		}
		check.TargetOrgPrivateOK = true
	}

	return check, nil
}

func readTokenInput() ([]byte, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if err != nil {
			return nil, err
		}
		return bytes.TrimSpace(b), nil
	}
	fmt.Fprint(os.Stderr, "Enter Fine-Grained GitHub PAT (hidden): ")
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, err
	}
	return bytes.TrimSpace(b), nil
}

func runLocalGHLogin(home, label, mode, hostname string, token []byte) GHLoginHostReport {
	hn, _ := os.Hostname()
	if label == "" {
		label = "local"
	}
	if hostname == "" {
		hostname = "github.com"
	}
	ghBin := findGHBinary()
	rep := GHLoginHostReport{
		Host:           label,
		Hostname:       hn,
		Mode:           mode,
		CollectedAtUTC: time.Now().UTC().Format(time.RFC3339),
	}
	if ghBin == "" {
		rep.Error = "gh CLI not installed"
		return rep
	}

	before := filterAccountsByHost(inspectLocalGHAccounts(home, ghBin), hostname)
	rep.AccountsBefore = before

	if mode == "dry-run" {
		rep.AccountsAfter = before
		rep.OK = true
		return rep
	}

	if len(bytes.TrimSpace(token)) == 0 {
		rep.Error = "empty token on stdin"
		return rep
	}

	// Replace any existing accounts for this hostname so broad oauth tokens do not linger.
	for _, acc := range before {
		_ = logoutGHAccount(ghBin, acc)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, ghBin, "auth", "login", "--hostname", hostname, "--git-protocol", "https", "--with-token")
	cmd.Env = append(os.Environ(), "GH_PROMPT_DISABLED=1")
	buf := make([]byte, len(token)+1)
	copy(buf, token)
	buf[len(token)] = '\n'
	cmd.Stdin = bytes.NewReader(buf)
	out, err := cmd.CombinedOutput()
	zeroBytes(buf)
	if err != nil {
		rep.Error = fmt.Sprintf("gh auth login failed: %v: %s", err, strings.TrimSpace(string(out)))
		return rep
	}

	// Explicitly ensure git_protocol=https as well.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	cfgCmd := exec.CommandContext(ctx2, ghBin, "config", "set", "git_protocol", "https", "-h", hostname)
	cfgCmd.Env = append(os.Environ(), "GH_PROMPT_DISABLED=1")
	_ = cfgCmd.Run()

	after := filterAccountsByHost(inspectLocalGHAccounts(home, ghBin), hostname)
	rep.AccountsAfter = after
	if len(after) == 0 {
		rep.Error = "gh auth login succeeded but no active account found afterwards"
		return rep
	}
	rep.OK = true
	return rep
}

func runRemoteGHLogin(rawHost, mode, hostname string, token []byte, timeout time.Duration) GHLoginHostReport {
	t, err := parseSSHTarget(rawHost)
	if err != nil {
		return GHLoginHostReport{Host: rawHost, Mode: mode, Error: err.Error()}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	flagParts := []string{"--local", "--hostname", shellSingleQuote(hostname)}
	if mode == "dry-run" {
		flagParts = append(flagParts, "--dry-run")
	}
	flagsStr := strings.Join(flagParts, " ")
	remoteCmd := fmt.Sprintf(
		`if [ -x "$HOME/.local/bin/dotfiles" ]; then "$HOME/.local/bin/dotfiles" gh-login %s; else dotfiles gh-login %s; fi`,
		flagsStr, flagsStr,
	)

	var stdin []byte
	if mode != "dry-run" && len(token) > 0 {
		stdin = make([]byte, len(token)+1)
		copy(stdin, token)
		stdin[len(token)] = '\n'
		defer zeroBytes(stdin)
	}

	out, err := execSSHCommandWithStdin(ctx, rawHost, remoteCmd, stdin)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return GHLoginHostReport{Host: t.Label, Via: t.Hop, Mode: mode, Error: msg}
	}
	var rep GHLoginHostReport
	if err := json.Unmarshal(out, &rep); err != nil {
		return GHLoginHostReport{
			Host:  t.Label,
			Via:   t.Hop,
			Mode:  mode,
			Error: fmt.Sprintf("invalid gh-login json: %v (output: %s)", err, strings.TrimSpace(string(out))),
		}
	}
	rep.Host = t.Label
	rep.Via = t.Hop
	return rep
}

func cmdGHLogin(args []string) int {
	var (
		dryRun       bool
		includeLocal bool
		localOnly    bool
		allowBroad   bool
		jsonOut      bool
		hostname     = "github.com"
		targetOrg    string
		timeoutSec   = int(ghLogoutDefaultTimeout.Seconds())
		explicitArgs []string
	)

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-n" || a == "--dry-run":
			dryRun = true
		case a == "--include-local":
			includeLocal = true
		case a == "--local":
			localOnly = true
		case a == "--allow-broad":
			allowBroad = true
		case a == "--json":
			jsonOut = true
		case a == "--org":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "error: --org requires an organization name")
				return 2
			}
			targetOrg = args[i+1]
			i++
		case strings.HasPrefix(a, "--org="):
			targetOrg = strings.TrimPrefix(a, "--org=")
		case a == "--hostname":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "error: --hostname requires a value")
				return 2
			}
			hostname = args[i+1]
			i++
		case strings.HasPrefix(a, "--hostname="):
			hostname = strings.TrimPrefix(a, "--hostname=")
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

	mode := "login"
	if dryRun {
		mode = "dry-run"
	}
	home := homeDir()

	if localOnly {
		var tok []byte
		if mode != "dry-run" {
			var err error
			tok, err = readTokenInput()
			if err != nil {
				rep := GHLoginHostReport{Host: "local", Mode: mode, Error: err.Error()}
				_ = json.NewEncoder(os.Stdout).Encode(rep)
				return 1
			}
			defer zeroBytes(tok)
		}
		rep := runLocalGHLogin(home, "local", mode, hostname, tok)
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

	targetOrg = resolveDefaultGHOrg(home, targetOrg)

	tok, err := readTokenInput()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error reading token: %v\n", err)
		return 1
	}
	defer zeroBytes(tok)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	preflight, err := validateScopedGHToken(ctx, nil, ghAPIBaseURL(hostname), string(tok), targetOrg, allowBroad)
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "preflight failed: %v\n", err)
		return 1
	}

	timeout := time.Duration(timeoutSec) * time.Second
	results := make([]GHLoginHostReport, len(targets))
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
				results[idx] = runLocalGHLogin(home, lbl, mode, hostname, tok)
			} else {
				results[idx] = runRemoteGHLogin(rawHost, mode, hostname, tok, timeout)
			}
		}(i, h)
	}
	wg.Wait()

	report := GHLoginReport{
		Mode:         mode,
		Hostname:     hostname,
		Preflight:    preflight,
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
	orgSummary := "any"
	if preflight.TargetOrg != "" {
		orgSummary = preflight.TargetOrg + " (private OK)"
	}
	fmt.Printf("%sPreflight OK:%s user=%s kind=%s personal_private_repos=%d org=%s\n\n",
		col.ok, col.reset, preflight.User, preflight.TokenKind, preflight.PersonalPrivateRepos, orgSummary)

	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "HOST\tSTATE\tBEFORE\tAFTER\tNOTES")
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
			fmt.Fprintf(tw, "%s\t%s\t-\t-\t%s\n", hostCol, state, h.Error)
			continue
		}
		afterCol := formatAccountList(h.AccountsAfter)
		note := "-"
		if mode == "dry-run" {
			afterCol = fmt.Sprintf("would-set:%s:%s[%s]", hostname, preflight.User, preflight.TokenKind)
			note = "dry-run"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", hostCol, state, formatAccountList(h.AccountsBefore), afterCol, note)
	}
	_ = tw.Flush()

	if len(report.SkippedLocal) > 0 {
		fmt.Printf("\n%sSkipped local host(s): %s (pass --include-local to also update here)%s\n",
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

func isGitProtocolSSHLine(trimmed string) bool {
	if !strings.HasPrefix(trimmed, "git_protocol:") {
		return false
	}
	val := strings.TrimPrefix(trimmed, "git_protocol:")
	if idx := strings.Index(val, "#"); idx >= 0 {
		val = val[:idx]
	}
	val = strings.ToLower(strings.Trim(strings.TrimSpace(val), `"'`))
	return val == "ssh"
}

// ghGlobalConfigUsesSSH reports whether gh's top-level config.yml sets git_protocol: ssh.
func ghGlobalConfigUsesSSH(raw string) bool {
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent == 0 && isGitProtocolSSHLine(trimmed) {
			return true
		}
	}
	return false
}

// ghHostsUsingSSH returns the sorted hostnames in gh's hosts.yml whose block sets
// git_protocol: ssh (either at the host level or inside users:). Never reads tokens.
func ghHostsUsingSSH(raw string) []string {
	var curHost string
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent == 0 && strings.HasSuffix(trimmed, ":") {
			curHost = strings.Trim(strings.TrimSpace(strings.TrimSuffix(trimmed, ":")), `"'`)
			continue
		}
		if curHost != "" && isGitProtocolSSHLine(trimmed) {
			seen[curHost] = true
		}
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// ensureGHHTTPSProtocol switches any gh config.yml or hosts.yml entries using
// git_protocol=ssh to https via `gh config set`, without modifying tokens directly.
func ensureGHHTTPSProtocol(home string, dryRun bool) ([]string, error) {
	cfgDir := ghConfigDir(home)
	var fixGlobal bool
	if b, err := os.ReadFile(filepath.Join(cfgDir, "config.yml")); err == nil {
		fixGlobal = ghGlobalConfigUsesSSH(string(b))
	}
	var sshHosts []string
	if b, err := os.ReadFile(filepath.Join(cfgDir, "hosts.yml")); err == nil {
		sshHosts = ghHostsUsingSSH(string(b))
	}
	if !fixGlobal && len(sshHosts) == 0 {
		return nil, nil
	}

	var targets []string
	if fixGlobal {
		targets = append(targets, "global")
	}
	targets = append(targets, sshHosts...)
	if dryRun {
		return targets, nil
	}

	ghBin := findGHBinary()
	if ghBin == "" {
		return nil, nil
	}

	env := append(os.Environ(), "GH_PROMPT_DISABLED=1", "GH_CONFIG_DIR="+cfgDir)
	var changed []string
	var errs []string
	runSet := func(label string, args ...string) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, ghBin, args...)
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v (%s)", label, err, strings.TrimSpace(string(out))))
			return
		}
		changed = append(changed, label)
	}

	if fixGlobal {
		runSet("global", "config", "set", "git_protocol", "https")
	}
	for _, h := range sshHosts {
		runSet(h, "config", "set", "git_protocol", "https", "-h", h)
	}
	if len(errs) > 0 {
		return changed, errors.New(strings.Join(errs, "; "))
	}
	return changed, nil
}

func ensureGHHTTPSProtocolSetup(home string, dryRun bool, col colors) {
	changed, err := ensureGHHTTPSProtocol(home, dryRun)
	if err != nil {
		fmt.Printf("%s(gh git_protocol heal failed: %v)%s\n", col.warn, err, col.reset)
		return
	}
	if len(changed) == 0 {
		return
	}
	if dryRun {
		fmt.Printf("%s plan gh git_protocol -> https (%s)%s\n", col.ok, strings.Join(changed, ", "), col.reset)
		return
	}
	fmt.Printf("%s heal gh git_protocol -> https (%s)%s\n", col.ok, strings.Join(changed, ", "), col.reset)
}
