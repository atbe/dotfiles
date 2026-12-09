package main

// Fleet-wide subhop visibility and AGY-only account switching.
//
// Read-only status queries subhop directly over local exec or SSH (bounded
// concurrency, short ConnectTimeout) without copying binaries or mutating
// credentials. Switching is strictly AGY-only and hard-refuses Claude and
// Codex to protect single-use refresh tokens.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"
)

const (
	defaultSubhopConcurrency    = 8
	defaultSubhopConnectTimeout = 5
	defaultSubhopCmdTimeout     = 35 * time.Second
	defaultSubhopWatchInterval  = 30 * time.Second
	minSubhopWatchInterval      = 15 * time.Second
	defaultStatuslineLowBelow   = 20.0
)

const (
	secMeta    = "__AGY_SUBHOP_META__"
	secMissing = "__AGY_SUBHOP_MISSING__"
	secPrefix  = "__AGY_SUBHOP_SEC__:"
	secRCPref  = "__AGY_SUBHOP_RC__:"
	secEnd     = "__AGY_SUBHOP_END__"
)

// subhopStatusProbeScript runs all 6 read-only, cache-respecting subhop checks
// in a single SSH round-trip so unreachable hosts fail fast and reachable hosts
// avoid repeated connection setup. Never passes --refresh to claude or codex.
const subhopPathSetup = `export PATH="$HOME/.local/bin:$HOME/.bun/bin:$HOME/.npm-global/bin:/opt/homebrew/bin:/home/linuxbrew/.linuxbrew/bin:/usr/local/bin:$PATH"
for _d in "$HOME/.nvm/versions/node"/*/bin; do [ -d "$_d" ] && PATH="$PATH:$_d"; done
export PATH`

const subhopStatusProbeScript = subhopPathSetup + `
printf '__AGY_SUBHOP_META__\n'
printf 'hostname=%s\nos=%s\narch=%s\n' "$(hostname 2>/dev/null || true)" "$(uname -s 2>/dev/null || true)" "$(uname -m 2>/dev/null || true)"
if ! command -v subhop >/dev/null 2>&1; then
  printf '__AGY_SUBHOP_MISSING__\n'
  exit 0
fi
printf '__AGY_SUBHOP_SEC__:version\n'
subhop version --json 2>/dev/null || subhop version 2>&1
printf '\n__AGY_SUBHOP_RC__:%d\n' "$?"
printf '__AGY_SUBHOP_SEC__:whoami\n'
subhop whoami --json 2>&1
printf '\n__AGY_SUBHOP_RC__:%d\n' "$?"
printf '__AGY_SUBHOP_SEC__:list_agy\n'
subhop list --provider agy --json 2>&1
printf '\n__AGY_SUBHOP_RC__:%d\n' "$?"
printf '__AGY_SUBHOP_SEC__:list_codex\n'
subhop list --provider codex --json 2>&1
printf '\n__AGY_SUBHOP_RC__:%d\n' "$?"
printf '__AGY_SUBHOP_SEC__:doctor\n'
subhop doctor --json 2>&1
printf '\n__AGY_SUBHOP_RC__:%d\n' "$?"
printf '__AGY_SUBHOP_SEC__:reload\n'
subhop reload --dry-run --json 2>&1
printf '\n__AGY_SUBHOP_RC__:%d\n' "$?"
printf '__AGY_SUBHOP_END__\n'`

const subhopPathExport = subhopPathSetup + "\n"

// ---- Wire / Result Types ---------------------------------------------------

type hostCommandResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
	Err      error
}

type subhopRunner interface {
	Run(ctx context.Context, host, script string) hostCommandResult
}

type sshSubhopRunner struct {
	connectTimeoutSec int
	cmdTimeout        time.Duration
}

func (r sshSubhopRunner) Run(ctx context.Context, host, script string) hostCommandResult {
	timeout := r.cmdTimeout
	if timeout <= 0 {
		timeout = defaultSubhopCmdTimeout
	}
	connSec := r.connectTimeoutSec
	if connSec <= 0 {
		connSec = defaultSubhopConnectTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var cmd *exec.Cmd
	if host == "local" {
		cmd = exec.CommandContext(runCtx, "sh", "-c", script)
	} else {
		cmd = exec.CommandContext(runCtx, "ssh",
			"-o", fmt.Sprintf("ConnectTimeout=%d", connSec),
			"-o", "BatchMode=yes",
			"-o", "ServerAliveInterval=5",
			"-o", "ServerAliveCountMax=2",
			host, script)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	res := hostCommandResult{
		Stdout: stdout.String(),
		Stderr: stderr.String(),
		Err:    err,
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
		}
	}
	return res
}

type SubhopAccountSummary struct {
	ID                  string   `json:"id,omitempty"`
	Email               string   `json:"email"`
	Alias               string   `json:"alias,omitempty"`
	Active              bool     `json:"active"`
	Quarantined         bool     `json:"quarantined,omitempty"`
	BindingRemainingPct *float64 `json:"binding_remaining_pct,omitempty"`
	LimitingGroup       string   `json:"limiting_group,omitempty"`
	ResetAt             string   `json:"reset_at,omitempty"`
	QuotaError          string   `json:"quota_error,omitempty"`
}

type SubhopAgyStatus struct {
	LoggedIn            bool     `json:"logged_in"`
	Email               string   `json:"email,omitempty"`
	AccountID           string   `json:"account_id,omitempty"`
	BindingRemainingPct *float64 `json:"binding_remaining_pct,omitempty"`
	LimitingGroup       string   `json:"limiting_group,omitempty"`
	ResetAt             string   `json:"reset_at,omitempty"`
	ResetIn             string   `json:"reset_in,omitempty"`
	TotalAccounts       int      `json:"total_accounts"`
	QuotaError          string   `json:"quota_error,omitempty"`
}

type SubhopClaudeStatus struct {
	LoggedIn  bool     `json:"logged_in"`
	Email     string   `json:"email,omitempty"`
	AccountID string   `json:"account_id,omitempty"`
	Plan      string   `json:"plan,omitempty"`
	Status    string   `json:"status"`
	Issues    []string `json:"issues,omitempty"`
}

type SubhopCodexStatus struct {
	LoggedIn            bool     `json:"logged_in"`
	Email               string   `json:"email,omitempty"`
	AccountID           string   `json:"account_id,omitempty"`
	Plan                string   `json:"plan,omitempty"`
	BindingRemainingPct *float64 `json:"binding_remaining_pct,omitempty"`
	LimitingGroup       string   `json:"limiting_group,omitempty"`
	ResetAt             string   `json:"reset_at,omitempty"`
	ResetIn             string   `json:"reset_in,omitempty"`
	TotalAccounts       int      `json:"total_accounts"`
	QuotaError          string   `json:"quota_error,omitempty"`
	Status              string   `json:"status"`
	Issues              []string `json:"issues,omitempty"`
}

type SubhopPanesStatus struct {
	Available   bool   `json:"available"`
	Mux         string `json:"mux,omitempty"`
	Idle        int    `json:"idle"`
	Busy        int    `json:"busy"`
	Stalled     int    `json:"stalled,omitempty"`
	Self        int    `json:"self,omitempty"`
	Total       int    `json:"total"`
	WouldReload int    `json:"would_reload,omitempty"`
	Error       string `json:"error,omitempty"`
}

type SubhopDoctorStatus struct {
	Available bool     `json:"available"`
	OK        int      `json:"ok"`
	Warn      int      `json:"warn"`
	Fail      int      `json:"fail"`
	Warnings  []string `json:"warnings,omitempty"`
	Failures  []string `json:"failures,omitempty"`
	Error     string   `json:"error,omitempty"`
}

type HostSubhopStatus struct {
	Host          string                 `json:"host"`
	Hostname      string                 `json:"hostname,omitempty"`
	OS            string                 `json:"os,omitempty"`
	Arch          string                 `json:"arch,omitempty"`
	Reachable     bool                   `json:"reachable"`
	SubhopPresent bool                   `json:"subhop_present"`
	SubhopVersion string                 `json:"subhop_version,omitempty"`
	Agy           SubhopAgyStatus        `json:"agy"`
	AgyAccounts   []SubhopAccountSummary `json:"agy_accounts,omitempty"`
	Claude        SubhopClaudeStatus     `json:"claude"`
	Codex         SubhopCodexStatus      `json:"codex"`
	CodexAccounts []SubhopAccountSummary `json:"codex_accounts,omitempty"`
	Panes         SubhopPanesStatus      `json:"panes"`
	Doctor        SubhopDoctorStatus     `json:"doctor"`
	Error         string                 `json:"error,omitempty"`
}

type SubhopFleetStatus struct {
	GeneratedAt string             `json:"generated_at"`
	Hosts       []HostSubhopStatus `json:"hosts"`
	OK          bool               `json:"ok"`
}

type SubhopStatuslineSummary struct {
	GeneratedAt    string   `json:"generated_at"`
	OK             bool     `json:"ok"`
	HostsOK        int      `json:"hosts_ok"`
	HostsTotal     int      `json:"hosts_total"`
	LowBelowPct    float64  `json:"low_below_pct"`
	MinAgyPct      *float64 `json:"min_agy_pct,omitempty"`
	MinAgyHost     string   `json:"min_agy_host,omitempty"`
	LowAgyHosts    int      `json:"low_agy_hosts"`
	LowAgyNames    []string `json:"low_agy_names,omitempty"`
	MinCodexPct    *float64 `json:"min_codex_pct,omitempty"`
	MinCodexHost   string   `json:"min_codex_host,omitempty"`
	LowCodexHosts  int      `json:"low_codex_hosts"`
	CodexLoggedIn  int      `json:"codex_logged_in"`
	ClaudeLoggedIn int      `json:"claude_logged_in"`
	TotalPanes     int      `json:"total_panes"`
	IdlePanes      int      `json:"idle_panes"`
	BusyPanes      int      `json:"busy_panes"`
	DoctorWarns    int      `json:"doctor_warns"`
	DoctorFails    int      `json:"doctor_fails"`
	Unreachable    []string `json:"unreachable,omitempty"`
	Summary        string   `json:"summary"`
}

type SubhopWatchDelta struct {
	Host             string
	Messages         []string
	AgyAccountChange bool
	AgyQuotaDelta    *int
	CodexAcctChange  bool
	CodexQuotaDelta  *int
	Severity         string // "info", "gain", "warn", "crit"
}

type SubhopReloadSummary struct {
	Mux         string `json:"mux,omitempty"`
	TotalPanes  int    `json:"total_panes,omitempty"`
	AgyPanes    int    `json:"agy_panes,omitempty"`
	Reloaded    int    `json:"reloaded"`
	WouldReload int    `json:"would_reload"`
	Skipped     int    `json:"skipped"`
	Failed      int    `json:"failed"`
}

type HostSwitchResult struct {
	Host            string               `json:"host"`
	Method          string               `json:"method,omitempty"`
	Fallback        bool                 `json:"fallback,omitempty"`
	DryRun          bool                 `json:"dry_run"`
	Switched        bool                 `json:"switched"`
	AlreadyBest     bool                 `json:"already_best,omitempty"`
	From            string               `json:"from,omitempty"`
	To              string               `json:"to,omitempty"`
	BeforeRemaining *float64             `json:"before_remaining_pct,omitempty"`
	Reload          *SubhopReloadSummary `json:"reload,omitempty"`
	SkippedReason   string               `json:"skipped_reason,omitempty"`
	Error           string               `json:"error,omitempty"`
}

type SubhopSwitchReport struct {
	GeneratedAt string             `json:"generated_at"`
	Provider    string             `json:"provider"`
	Target      string             `json:"target"`
	LowBelowPct *float64           `json:"low_below_pct,omitempty"`
	Reload      bool               `json:"reload"`
	DryRun      bool               `json:"dry_run"`
	Results     []HostSwitchResult `json:"results"`
	Skipped     []HostSwitchResult `json:"skipped,omitempty"`
	OK          bool               `json:"ok"`
}

// ---- Raw subhop JSON wire schemas ------------------------------------------

type rawSubhopVersion struct {
	Version string `json:"version"`
}

type rawSubhopWhoami struct {
	OK        bool `json:"ok"`
	Providers []struct {
		Provider   string `json:"provider"`
		LoggedIn   bool   `json:"logged_in"`
		Email      string `json:"email"`
		AccountID  string `json:"account_id"`
		Plan       string `json:"plan"`
		AuthMethod string `json:"auth_method"`
		Source     string `json:"source"`
	} `json:"providers"`
}

type rawQuotaBucket struct {
	ID           string  `json:"id"`
	Group        string  `json:"group"`
	Window       string  `json:"window"`
	RemainingPct float64 `json:"remaining_pct"`
	ResetsAt     string  `json:"resets_at"`
}

type rawQuota struct {
	Provider            string           `json:"provider"`
	AccountID           string           `json:"account_id"`
	Plan                string           `json:"plan"`
	Source              string           `json:"source"`
	Buckets             []rawQuotaBucket `json:"buckets"`
	BindingRemainingPct *float64         `json:"binding_remaining_pct"`
	LimitingGroup       string           `json:"limiting_group"`
	FetchedAt           string           `json:"fetched_at"`
}

type rawSubhopList struct {
	OK       bool `json:"ok"`
	Accounts []struct {
		Number int `json:"number"`
		Record struct {
			ID          string `json:"id"`
			Provider    string `json:"provider"`
			Email       string `json:"email"`
			Alias       string `json:"alias"`
			Quarantined bool   `json:"quarantined"`
		} `json:"record"`
		Active     bool      `json:"active"`
		Quota      *rawQuota `json:"quota"`
		QuotaError string    `json:"quota_error"`
	} `json:"accounts"`
}

type rawSubhopDoctor struct {
	OK      bool `json:"ok"`
	Summary struct {
		OK   int `json:"ok"`
		Warn int `json:"warn"`
		Fail int `json:"fail"`
	} `json:"summary"`
	Checks []struct {
		Name   string `json:"name"`
		Status string `json:"status"`
		Detail string `json:"detail"`
	} `json:"checks"`
}

type rawSubhopReload struct {
	DryRun   bool   `json:"dry_run"`
	Mux      string `json:"mux"`
	OK       bool   `json:"ok"`
	Provider string `json:"provider"`
	Error    string `json:"error"`
	Results  []struct {
		PaneID string `json:"pane_id"`
		State  string `json:"state"`
		Status string `json:"status"`
	} `json:"results"`
	Summary struct {
		TotalPanes  int `json:"total_panes"`
		AgyPanes    int `json:"agy_panes"`
		Reloaded    int `json:"reloaded"`
		WouldReload int `json:"would_reload"`
		Skipped     int `json:"skipped"`
		Failed      int `json:"failed"`
	} `json:"summary"`
}

// ---- CLI Options & Argument Parsing ----------------------------------------

type subhopStatusOptions struct {
	asJSON            bool
	hosts             []string
	concurrency       int
	connectTimeoutSec int
}

type subhopWatchOptions struct {
	interval          time.Duration
	lowBelowPct       float64
	noAltScreen       bool
	hosts             []string
	concurrency       int
	connectTimeoutSec int
}

type subhopStatuslineOptions struct {
	lowBelowPct       float64
	asJSON            bool
	hosts             []string
	concurrency       int
	connectTimeoutSec int
}

type subhopSwitchOptions struct {
	target            string
	hosts             []string
	allHosts          bool
	lowBelowPct       *float64
	reload            bool
	dryRun            bool
	asJSON            bool
	concurrency       int
	connectTimeoutSec int
}

func cmdSubhop(args []string) int {
	if len(args) == 0 {
		return cmdSubhopStatus(nil)
	}
	switch args[0] {
	case "status":
		return cmdSubhopStatus(args[1:])
	case "watch":
		return cmdSubhopWatch(args[1:])
	case "statusline":
		return cmdSubhopStatusline(args[1:])
	case "switch":
		return cmdSubhopSwitch(args[1:])
	default:
		if strings.HasPrefix(args[0], "-") {
			return cmdSubhopStatus(args)
		}
		fmt.Fprintf(os.Stderr, "agy-fleet subhop: unknown subcommand %q (expected status, watch, statusline, or switch)\n", args[0])
		return 2
	}
}

func parseSubhopStatusArgs(args []string) (subhopStatusOptions, error) {
	opts := subhopStatusOptions{
		concurrency:       defaultSubhopConcurrency,
		connectTimeoutSec: defaultSubhopConnectTimeout,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--json":
			opts.asJSON = true
		case a == "--host":
			if i+1 >= len(args) {
				return opts, errors.New("--host requires a value")
			}
			opts.hosts = appendSplitHosts(opts.hosts, args[i+1])
			i++
		case strings.HasPrefix(a, "--host="):
			opts.hosts = appendSplitHosts(opts.hosts, strings.TrimPrefix(a, "--host="))
		case a == "--concurrency":
			if i+1 >= len(args) {
				return opts, errors.New("--concurrency requires a value")
			}
			v, err := strconv.Atoi(args[i+1])
			if err != nil || v < 1 {
				return opts, fmt.Errorf("invalid --concurrency %q", args[i+1])
			}
			opts.concurrency = v
			i++
		case strings.HasPrefix(a, "--concurrency="):
			raw := strings.TrimPrefix(a, "--concurrency=")
			v, err := strconv.Atoi(raw)
			if err != nil || v < 1 {
				return opts, fmt.Errorf("invalid --concurrency %q", raw)
			}
			opts.concurrency = v
		case a == "--timeout":
			if i+1 >= len(args) {
				return opts, errors.New("--timeout requires a value")
			}
			v, err := strconv.Atoi(args[i+1])
			if err != nil || v < 1 {
				return opts, fmt.Errorf("invalid --timeout %q", args[i+1])
			}
			opts.connectTimeoutSec = v
			i++
		case strings.HasPrefix(a, "--timeout="):
			raw := strings.TrimPrefix(a, "--timeout=")
			v, err := strconv.Atoi(raw)
			if err != nil || v < 1 {
				return opts, fmt.Errorf("invalid --timeout %q", raw)
			}
			opts.connectTimeoutSec = v
		case strings.HasPrefix(a, "-"):
			return opts, fmt.Errorf("unknown flag %q", a)
		default:
			opts.hosts = appendSplitHosts(opts.hosts, a)
		}
	}
	return opts, nil
}

func parseSubhopWatchArgs(args []string) (subhopWatchOptions, error) {
	opts := subhopWatchOptions{
		interval:          defaultSubhopWatchInterval,
		lowBelowPct:       defaultStatuslineLowBelow,
		concurrency:       defaultSubhopConcurrency,
		connectTimeoutSec: defaultSubhopConnectTimeout,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--no-alt-screen":
			opts.noAltScreen = true
		case a == "--interval" || a == "-n":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("%s requires a duration (e.g. 30s)", a)
			}
			d, err := parseWatchInterval(args[i+1])
			if err != nil {
				return opts, err
			}
			opts.interval = d
			i++
		case strings.HasPrefix(a, "--interval="):
			d, err := parseWatchInterval(strings.TrimPrefix(a, "--interval="))
			if err != nil {
				return opts, err
			}
			opts.interval = d
		case strings.HasPrefix(a, "-n="):
			d, err := parseWatchInterval(strings.TrimPrefix(a, "-n="))
			if err != nil {
				return opts, err
			}
			opts.interval = d
		case a == "--low-below":
			if i+1 >= len(args) {
				return opts, errors.New("--low-below requires a percentage value (e.g. 20 or 20%)")
			}
			pct, err := parsePercentFlag(args[i+1])
			if err != nil {
				return opts, fmt.Errorf("invalid --low-below %q: %w", args[i+1], err)
			}
			opts.lowBelowPct = pct
			i++
		case strings.HasPrefix(a, "--low-below="):
			raw := strings.TrimPrefix(a, "--low-below=")
			pct, err := parsePercentFlag(raw)
			if err != nil {
				return opts, fmt.Errorf("invalid --low-below %q: %w", raw, err)
			}
			opts.lowBelowPct = pct
		case a == "--host":
			if i+1 >= len(args) {
				return opts, errors.New("--host requires a value")
			}
			opts.hosts = appendSplitHosts(opts.hosts, args[i+1])
			i++
		case strings.HasPrefix(a, "--host="):
			opts.hosts = appendSplitHosts(opts.hosts, strings.TrimPrefix(a, "--host="))
		case a == "--concurrency":
			if i+1 >= len(args) {
				return opts, errors.New("--concurrency requires a value")
			}
			v, err := strconv.Atoi(args[i+1])
			if err != nil || v < 1 {
				return opts, fmt.Errorf("invalid --concurrency %q", args[i+1])
			}
			opts.concurrency = v
			i++
		case strings.HasPrefix(a, "--concurrency="):
			raw := strings.TrimPrefix(a, "--concurrency=")
			v, err := strconv.Atoi(raw)
			if err != nil || v < 1 {
				return opts, fmt.Errorf("invalid --concurrency %q", raw)
			}
			opts.concurrency = v
		case a == "--timeout":
			if i+1 >= len(args) {
				return opts, errors.New("--timeout requires a value")
			}
			v, err := strconv.Atoi(args[i+1])
			if err != nil || v < 1 {
				return opts, fmt.Errorf("invalid --timeout %q", args[i+1])
			}
			opts.connectTimeoutSec = v
			i++
		case strings.HasPrefix(a, "--timeout="):
			raw := strings.TrimPrefix(a, "--timeout=")
			v, err := strconv.Atoi(raw)
			if err != nil || v < 1 {
				return opts, fmt.Errorf("invalid --timeout %q", raw)
			}
			opts.connectTimeoutSec = v
		case strings.HasPrefix(a, "-"):
			return opts, fmt.Errorf("unknown flag %q", a)
		default:
			opts.hosts = appendSplitHosts(opts.hosts, a)
		}
	}
	return opts, nil
}

func parseWatchInterval(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("invalid --interval: empty duration")
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid --interval %q: %w", raw, err)
	}
	if d < minSubhopWatchInterval {
		return 0, fmt.Errorf("invalid --interval %q: minimum interval is %s (read-only cache-respecting floor)", raw, minSubhopWatchInterval)
	}
	return d, nil
}

func parseSubhopStatuslineArgs(args []string) (subhopStatuslineOptions, error) {
	opts := subhopStatuslineOptions{
		lowBelowPct:       defaultStatuslineLowBelow,
		concurrency:       defaultSubhopConcurrency,
		connectTimeoutSec: defaultSubhopConnectTimeout,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--json":
			opts.asJSON = true
		case a == "--low-below":
			if i+1 >= len(args) {
				return opts, errors.New("--low-below requires a percentage value (e.g. 20 or 20%)")
			}
			pct, err := parsePercentFlag(args[i+1])
			if err != nil {
				return opts, fmt.Errorf("invalid --low-below %q: %w", args[i+1], err)
			}
			opts.lowBelowPct = pct
			i++
		case strings.HasPrefix(a, "--low-below="):
			raw := strings.TrimPrefix(a, "--low-below=")
			pct, err := parsePercentFlag(raw)
			if err != nil {
				return opts, fmt.Errorf("invalid --low-below %q: %w", raw, err)
			}
			opts.lowBelowPct = pct
		case a == "--host":
			if i+1 >= len(args) {
				return opts, errors.New("--host requires a value")
			}
			opts.hosts = appendSplitHosts(opts.hosts, args[i+1])
			i++
		case strings.HasPrefix(a, "--host="):
			opts.hosts = appendSplitHosts(opts.hosts, strings.TrimPrefix(a, "--host="))
		case a == "--concurrency":
			if i+1 >= len(args) {
				return opts, errors.New("--concurrency requires a value")
			}
			v, err := strconv.Atoi(args[i+1])
			if err != nil || v < 1 {
				return opts, fmt.Errorf("invalid --concurrency %q", args[i+1])
			}
			opts.concurrency = v
			i++
		case strings.HasPrefix(a, "--concurrency="):
			raw := strings.TrimPrefix(a, "--concurrency=")
			v, err := strconv.Atoi(raw)
			if err != nil || v < 1 {
				return opts, fmt.Errorf("invalid --concurrency %q", raw)
			}
			opts.concurrency = v
		case a == "--timeout":
			if i+1 >= len(args) {
				return opts, errors.New("--timeout requires a value")
			}
			v, err := strconv.Atoi(args[i+1])
			if err != nil || v < 1 {
				return opts, fmt.Errorf("invalid --timeout %q", args[i+1])
			}
			opts.connectTimeoutSec = v
			i++
		case strings.HasPrefix(a, "--timeout="):
			raw := strings.TrimPrefix(a, "--timeout=")
			v, err := strconv.Atoi(raw)
			if err != nil || v < 1 {
				return opts, fmt.Errorf("invalid --timeout %q", raw)
			}
			opts.connectTimeoutSec = v
		case strings.HasPrefix(a, "-"):
			return opts, fmt.Errorf("unknown flag %q", a)
		default:
			opts.hosts = appendSplitHosts(opts.hosts, a)
		}
	}
	return opts, nil
}

func parseSubhopSwitchArgs(args []string) (subhopSwitchOptions, error) {
	opts := subhopSwitchOptions{
		concurrency:       defaultSubhopConcurrency,
		connectTimeoutSec: defaultSubhopConnectTimeout,
	}
	var providerFlag string
	var positional []string

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--reload":
			opts.reload = true
		case a == "--dry-run":
			opts.dryRun = true
		case a == "--json":
			opts.asJSON = true
		case a == "--all":
			opts.allHosts = true
		case a == "--claude":
			return opts, refuseNonAgyProvider("claude")
		case a == "--codex":
			return opts, refuseNonAgyProvider("codex")
		case a == "--provider" || a == "-p":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("%s requires a value", a)
			}
			providerFlag = args[i+1]
			i++
		case strings.HasPrefix(a, "--provider="):
			providerFlag = strings.TrimPrefix(a, "--provider=")
		case strings.HasPrefix(a, "-p="):
			providerFlag = strings.TrimPrefix(a, "-p=")
		case a == "--host":
			if i+1 >= len(args) {
				return opts, errors.New("--host requires a value")
			}
			opts.hosts = appendSplitHosts(opts.hosts, args[i+1])
			i++
		case strings.HasPrefix(a, "--host="):
			opts.hosts = appendSplitHosts(opts.hosts, strings.TrimPrefix(a, "--host="))
		case a == "--low-below":
			if i+1 >= len(args) {
				return opts, errors.New("--low-below requires a percentage value (e.g. 15 or 15%)")
			}
			pct, err := parsePercentFlag(args[i+1])
			if err != nil {
				return opts, fmt.Errorf("invalid --low-below %q: %w", args[i+1], err)
			}
			opts.lowBelowPct = &pct
			i++
		case strings.HasPrefix(a, "--low-below="):
			raw := strings.TrimPrefix(a, "--low-below=")
			pct, err := parsePercentFlag(raw)
			if err != nil {
				return opts, fmt.Errorf("invalid --low-below %q: %w", raw, err)
			}
			opts.lowBelowPct = &pct
		case a == "--concurrency":
			if i+1 >= len(args) {
				return opts, errors.New("--concurrency requires a value")
			}
			v, err := strconv.Atoi(args[i+1])
			if err != nil || v < 1 {
				return opts, fmt.Errorf("invalid --concurrency %q", args[i+1])
			}
			opts.concurrency = v
			i++
		case strings.HasPrefix(a, "--concurrency="):
			raw := strings.TrimPrefix(a, "--concurrency=")
			v, err := strconv.Atoi(raw)
			if err != nil || v < 1 {
				return opts, fmt.Errorf("invalid --concurrency %q", raw)
			}
			opts.concurrency = v
		case a == "--timeout":
			if i+1 >= len(args) {
				return opts, errors.New("--timeout requires a value")
			}
			v, err := strconv.Atoi(args[i+1])
			if err != nil || v < 1 {
				return opts, fmt.Errorf("invalid --timeout %q", args[i+1])
			}
			opts.connectTimeoutSec = v
			i++
		case strings.HasPrefix(a, "--timeout="):
			raw := strings.TrimPrefix(a, "--timeout=")
			v, err := strconv.Atoi(raw)
			if err != nil || v < 1 {
				return opts, fmt.Errorf("invalid --timeout %q", raw)
			}
			opts.connectTimeoutSec = v
		case strings.HasPrefix(a, "-"):
			return opts, fmt.Errorf("unknown flag %q", a)
		default:
			positional = append(positional, a)
		}
	}

	target, err := validateSubhopSwitchTarget(providerFlag, positional)
	if err != nil {
		return opts, err
	}
	opts.target = target

	if len(opts.hosts) == 0 && opts.lowBelowPct == nil && !opts.allHosts {
		return opts, errors.New("specify target scope: --host <name>, --low-below <pct>, or --all")
	}
	return opts, nil
}

func appendSplitHosts(dst []string, raw string) []string {
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			dst = append(dst, part)
		}
	}
	return dst
}

func parsePercentFlag(raw string) (float64, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimSuffix(s, "%")
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("empty percentage")
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, errors.New("must be a finite number")
	}
	if v < 0 || v > 100 {
		return 0, errors.New("must be between 0 and 100")
	}
	return v, nil
}

func refuseNonAgyProvider(provider string) error {
	return fmt.Errorf(
		"agy-fleet subhop switch is AGY-ONLY: refusing provider %q (Claude and Codex refresh tokens are single-use and must never be switched or cloned across machines via fleet automation)",
		provider,
	)
}

// validateSubhopSwitchTarget enforces the strict AGY-ONLY boundary on switch
// invocations and returns the normalized target (<email|alias|id> or "best").
func validateSubhopSwitchTarget(providerFlag string, positional []string) (string, error) {
	if p := strings.ToLower(strings.TrimSpace(providerFlag)); p != "" && p != "agy" {
		return "", refuseNonAgyProvider(providerFlag)
	}
	for _, arg := range positional {
		lower := strings.ToLower(strings.TrimSpace(arg))
		if lower == "claude" || strings.HasPrefix(lower, "claude:") || strings.HasPrefix(lower, "claude/") {
			return "", refuseNonAgyProvider("claude")
		}
		if lower == "codex" || strings.HasPrefix(lower, "codex:") || strings.HasPrefix(lower, "codex/") {
			return "", refuseNonAgyProvider("codex")
		}
	}
	if len(positional) == 0 {
		return "", errors.New("missing target: expected <agy-email-or-best>")
	}
	if len(positional) == 2 && strings.EqualFold(strings.TrimSpace(positional[0]), "agy") {
		positional = positional[1:]
	}
	if len(positional) != 1 {
		return "", fmt.Errorf("expected a single target (<agy-email-or-best>), got %q", strings.Join(positional, " "))
	}
	target := strings.TrimSpace(positional[0])
	if target == "" {
		return "", errors.New("empty target: expected <agy-email-or-best>")
	}
	if strings.EqualFold(target, "agy") {
		return "", errors.New("missing target after \"agy\": expected <agy-email-or-best>")
	}
	if strings.EqualFold(target, "best") {
		return "best", nil
	}
	return target, nil
}

// ---- Command Entrypoints ---------------------------------------------------

func resolveSubhopHosts(explicit []string) []string {
	if len(explicit) > 0 {
		return dedupe(explicit)
	}
	hs, _ := hosts()
	return hs
}

func cmdSubhopStatus(args []string) int {
	opts, err := parseSubhopStatusArgs(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agy-fleet subhop status: %v\n", err)
		return 2
	}
	hs := resolveSubhopHosts(opts.hosts)
	runner := sshSubhopRunner{
		connectTimeoutSec: opts.connectTimeoutSec,
		cmdTimeout:        defaultSubhopCmdTimeout,
	}
	report := querySubhopFleet(context.Background(), runner, hs, opts.concurrency, time.Now().UTC())

	if opts.asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(os.Stderr, "agy-fleet subhop status: encode json: %v\n", err)
			return 1
		}
	} else {
		renderSubhopStatusTable(os.Stdout, report)
	}
	if !report.OK {
		return 1
	}
	return 0
}

func cmdSubhopWatch(args []string) int {
	opts, err := parseSubhopWatchArgs(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agy-fleet subhop watch: %v\n", err)
		return 2
	}
	hs := resolveSubhopHosts(opts.hosts)
	runner := sshSubhopRunner{
		connectTimeoutSec: opts.connectTimeoutSec,
		cmdTimeout:        defaultSubhopCmdTimeout,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	tty := isTTY(os.Stdout)
	cfg := subhopWatchConfig{
		runner:       runner,
		hosts:        hs,
		opts:         opts,
		out:          os.Stdout,
		useAltScreen: tty && !opts.noAltScreen,
		useColor:     tty && os.Getenv("NO_COLOR") == "",
		now:          time.Now,
		waitTick:     waitForWatchTick,
	}
	if err := runSubhopWatch(ctx, cfg); err != nil {
		fmt.Fprintf(os.Stderr, "agy-fleet subhop watch: %v\n", err)
		return 1
	}
	return 0
}

func cmdSubhopStatusline(args []string) int {
	opts, err := parseSubhopStatuslineArgs(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agy-fleet subhop statusline: %v\n", err)
		return 2
	}
	hs := resolveSubhopHosts(opts.hosts)
	runner := sshSubhopRunner{
		connectTimeoutSec: opts.connectTimeoutSec,
		cmdTimeout:        defaultSubhopCmdTimeout,
	}
	report := querySubhopFleet(context.Background(), runner, hs, opts.concurrency, time.Now().UTC())
	summary := summarizeSubhopStatusline(report, opts.lowBelowPct)

	if opts.asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(summary); err != nil {
			fmt.Fprintf(os.Stderr, "agy-fleet subhop statusline: encode json: %v\n", err)
			return 1
		}
	} else {
		fmt.Fprintln(os.Stdout, summary.Summary)
	}
	if !summary.OK {
		return 1
	}
	return 0
}

func cmdSubhopSwitch(args []string) int {
	opts, err := parseSubhopSwitchArgs(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agy-fleet subhop switch: %v\n", err)
		return 2
	}
	hs := resolveSubhopHosts(opts.hosts)
	runner := sshSubhopRunner{
		connectTimeoutSec: opts.connectTimeoutSec,
		cmdTimeout:        defaultSubhopCmdTimeout,
	}
	report := runSubhopSwitch(context.Background(), runner, hs, opts, time.Now().UTC())

	if opts.asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(os.Stderr, "agy-fleet subhop switch: encode json: %v\n", err)
			return 1
		}
	} else {
		renderSubhopSwitchTable(os.Stdout, report)
	}
	if !report.OK {
		return 1
	}
	return 0
}

// ---- Fleet Query & Switch Orchestration ------------------------------------

func querySubhopFleet(ctx context.Context, runner subhopRunner, hs []string, concurrency int, now time.Time) SubhopFleetStatus {
	if concurrency < 1 {
		concurrency = 1
	}
	results := make([]HostSubhopStatus, len(hs))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for i, h := range hs {
		wg.Add(1)
		go func(i int, h string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			res := runner.Run(ctx, h, subhopStatusProbeScript)
			results[i] = parseProbeOutput(h, res, now)
		}(i, h)
	}
	wg.Wait()

	allOK := len(results) > 0
	for _, r := range results {
		if !isHostSubhopOK(r) {
			allOK = false
			break
		}
	}
	return SubhopFleetStatus{
		GeneratedAt: now.UTC().Format(time.RFC3339),
		Hosts:       results,
		OK:          allOK,
	}
}

func isHostSubhopOK(r HostSubhopStatus) bool {
	return r.Reachable && r.SubhopPresent && r.Error == "" && (!r.Doctor.Available || r.Doctor.Fail == 0)
}

type subhopWatchConfig struct {
	runner       subhopRunner
	hosts        []string
	opts         subhopWatchOptions
	out          io.Writer
	useAltScreen bool
	useColor     bool
	now          func() time.Time
	waitTick     func(ctx context.Context, d time.Duration) bool
}

func waitForWatchTick(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func runSubhopWatch(ctx context.Context, cfg subhopWatchConfig) error {
	if cfg.opts.interval < minSubhopWatchInterval {
		return fmt.Errorf("interval %s is below minimum %s", cfg.opts.interval, minSubhopWatchInterval)
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	if cfg.waitTick == nil {
		cfg.waitTick = waitForWatchTick
	}
	if cfg.useAltScreen {
		// Enter alternate screen buffer and hide cursor; always restore on exit.
		_, _ = io.WriteString(cfg.out, "\x1b[?1049h\x1b[?25l")
		defer func() {
			_, _ = io.WriteString(cfg.out, "\x1b[?25h\x1b[?1049l")
		}()
	}

	var prev *SubhopFleetStatus
	var prevAt time.Time
	var lastDeltas []SubhopWatchDelta
	var lastChangeAt time.Time

	for frame := 0; ; frame++ {
		if ctx.Err() != nil {
			return nil
		}
		now := cfg.now()
		report := querySubhopFleet(ctx, cfg.runner, cfg.hosts, cfg.opts.concurrency, now.UTC())
		if ctx.Err() != nil {
			return nil
		}

		var deltas []SubhopWatchDelta
		if prev != nil {
			deltas = diffSubhopFleet(*prev, report)
			if len(deltas) > 0 {
				lastDeltas = deltas
				lastChangeAt = now
			}
		}

		var buf bytes.Buffer
		if cfg.useAltScreen {
			buf.WriteString("\x1b[H\x1b[2J")
		} else if frame > 0 {
			buf.WriteString("\n")
		}
		renderSubhopWatchFrame(&buf, watchFrameInput{
			report:       report,
			now:          now,
			prevAt:       prevAt,
			interval:     cfg.opts.interval,
			lowBelowPct:  cfg.opts.lowBelowPct,
			deltas:       deltas,
			lastDeltas:   lastDeltas,
			lastChangeAt: lastChangeAt,
			hasPrev:      prev != nil,
			useColor:     cfg.useColor,
		})
		if _, err := cfg.out.Write(buf.Bytes()); err != nil {
			return err
		}

		snapshot := report
		prev = &snapshot
		prevAt = now

		if !cfg.waitTick(ctx, cfg.opts.interval) {
			return nil
		}
	}
}

func summarizeSubhopStatusline(report SubhopFleetStatus, lowBelowPct float64) SubhopStatuslineSummary {
	s := SubhopStatuslineSummary{
		GeneratedAt: report.GeneratedAt,
		OK:          report.OK,
		HostsTotal:  len(report.Hosts),
		LowBelowPct: lowBelowPct,
	}

	for _, h := range report.Hosts {
		if isHostSubhopOK(h) {
			s.HostsOK++
		}
		if !h.Reachable {
			s.Unreachable = append(s.Unreachable, h.Host)
			continue
		}
		if !h.SubhopPresent {
			continue
		}
		if h.Claude.LoggedIn {
			s.ClaudeLoggedIn++
		}
		if h.Codex.LoggedIn {
			s.CodexLoggedIn++
			if h.Codex.BindingRemainingPct != nil {
				v := *h.Codex.BindingRemainingPct
				if s.MinCodexPct == nil || v < *s.MinCodexPct {
					cp := v
					s.MinCodexPct = &cp
					s.MinCodexHost = h.Host
				}
				if v < lowBelowPct {
					s.LowCodexHosts++
				}
			}
		}
		if h.Agy.LoggedIn && h.Agy.BindingRemainingPct != nil {
			v := *h.Agy.BindingRemainingPct
			if s.MinAgyPct == nil || v < *s.MinAgyPct {
				cp := v
				s.MinAgyPct = &cp
				s.MinAgyHost = h.Host
			}
			if v < lowBelowPct {
				s.LowAgyHosts++
				s.LowAgyNames = append(s.LowAgyNames, h.Host)
			}
		}
		if h.Panes.Available {
			s.TotalPanes += h.Panes.Total
			s.IdlePanes += h.Panes.Idle
			s.BusyPanes += h.Panes.Busy
		}
		if h.Doctor.Available {
			s.DoctorWarns += h.Doctor.Warn
			s.DoctorFails += h.Doctor.Fail
		}
	}

	s.Summary = formatSubhopStatusline(s)
	return s
}

func formatSubhopStatusline(s SubhopStatuslineSummary) string {
	hostPart := fmt.Sprintf("fleet: %d/%d ok", s.HostsOK, s.HostsTotal)
	if s.HostsOK < s.HostsTotal {
		var issues []string
		if len(s.Unreachable) > 0 {
			issues = append(issues, fmt.Sprintf("%d down", len(s.Unreachable)))
		}
		if s.DoctorFails > 0 {
			issues = append(issues, fmt.Sprintf("%d fail", s.DoctorFails))
		}
		if len(issues) > 0 {
			hostPart += " (" + strings.Join(issues, ", ") + ")"
		}
	}

	agyPart := "min agy n/a"
	if s.MinAgyPct != nil {
		if s.LowAgyHosts > 0 {
			agyPart = fmt.Sprintf("min agy %.0f%% (%d low)", *s.MinAgyPct, s.LowAgyHosts)
		} else {
			agyPart = fmt.Sprintf("min agy %.0f%%", *s.MinAgyPct)
		}
	}

	parts := []string{hostPart, agyPart}
	if s.MinCodexPct != nil {
		if s.LowCodexHosts > 0 {
			parts = append(parts, fmt.Sprintf("codex %.0f%% (%d low)", *s.MinCodexPct, s.LowCodexHosts))
		} else {
			parts = append(parts, fmt.Sprintf("codex %.0f%%", *s.MinCodexPct))
		}
	}

	paneUnit := "panes"
	if s.TotalPanes == 1 {
		paneUnit = "pane"
	}
	parts = append(parts, fmt.Sprintf("%d %s", s.TotalPanes, paneUnit))
	return strings.Join(parts, " \u00b7 ")
}

func diffSubhopFleet(prev, cur SubhopFleetStatus) []SubhopWatchDelta {
	prevByHost := make(map[string]HostSubhopStatus, len(prev.Hosts))
	for _, h := range prev.Hosts {
		prevByHost[h.Host] = h
	}

	var deltas []SubhopWatchDelta
	for _, curH := range cur.Hosts {
		prevH, ok := prevByHost[curH.Host]
		if !ok {
			continue
		}
		d := SubhopWatchDelta{Host: curH.Host, Severity: "info"}
		bumpSeverity := func(lvl string) {
			rank := map[string]int{"info": 0, "gain": 1, "warn": 2, "crit": 3}
			if rank[lvl] > rank[d.Severity] {
				d.Severity = lvl
			}
		}

		if prevH.Reachable != curH.Reachable {
			if curH.Reachable {
				d.Messages = append(d.Messages, "back online")
				bumpSeverity("gain")
			} else {
				d.Messages = append(d.Messages, "unreachable")
				bumpSeverity("crit")
			}
		}
		if curH.Reachable && prevH.Reachable {
			if prevH.SubhopPresent != curH.SubhopPresent {
				if curH.SubhopPresent {
					d.Messages = append(d.Messages, "subhop installed")
					bumpSeverity("gain")
				} else {
					d.Messages = append(d.Messages, "subhop missing")
					bumpSeverity("crit")
				}
			}
			if prevH.SubhopPresent && curH.SubhopPresent {
				if prevH.SubhopVersion != curH.SubhopVersion {
					d.Messages = append(d.Messages, fmt.Sprintf("version %s -> %s", emptyDash(prevH.SubhopVersion), emptyDash(curH.SubhopVersion)))
					bumpSeverity("info")
				}

				prevAgy := providerIdentity(prevH.Agy.LoggedIn, prevH.Agy.Email, prevH.Agy.AccountID)
				curAgy := providerIdentity(curH.Agy.LoggedIn, curH.Agy.Email, curH.Agy.AccountID)
				if prevAgy != curAgy {
					d.AgyAccountChange = true
					d.Messages = append(d.Messages, fmt.Sprintf("agy account %s -> %s", prevAgy, curAgy))
					bumpSeverity("warn")
				}
				if msg, delta, changed := diffQuotaPct("agy", prevH.Agy.BindingRemainingPct, curH.Agy.BindingRemainingPct); changed {
					d.AgyQuotaDelta = delta
					d.Messages = append(d.Messages, msg)
					if delta != nil && *delta > 0 {
						bumpSeverity("gain")
					} else {
						bumpSeverity("warn")
					}
				}

				prevClaude := providerIdentity(prevH.Claude.LoggedIn, prevH.Claude.Email, prevH.Claude.AccountID)
				curClaude := providerIdentity(curH.Claude.LoggedIn, curH.Claude.Email, curH.Claude.AccountID)
				if prevClaude != curClaude {
					d.Messages = append(d.Messages, fmt.Sprintf("claude account %s -> %s", prevClaude, curClaude))
					bumpSeverity("warn")
				} else if curH.Claude.LoggedIn && prevH.Claude.Status != curH.Claude.Status {
					d.Messages = append(d.Messages, fmt.Sprintf("claude status %s -> %s", prevH.Claude.Status, curH.Claude.Status))
					if curH.Claude.Status == "fail" {
						bumpSeverity("crit")
					} else {
						bumpSeverity("warn")
					}
				}

				prevCodex := providerIdentity(prevH.Codex.LoggedIn, prevH.Codex.Email, prevH.Codex.AccountID)
				curCodex := providerIdentity(curH.Codex.LoggedIn, curH.Codex.Email, curH.Codex.AccountID)
				if prevCodex != curCodex {
					d.CodexAcctChange = true
					d.Messages = append(d.Messages, fmt.Sprintf("codex account %s -> %s", prevCodex, curCodex))
					bumpSeverity("warn")
				}
				if msg, delta, changed := diffQuotaPct("codex", prevH.Codex.BindingRemainingPct, curH.Codex.BindingRemainingPct); changed {
					d.CodexQuotaDelta = delta
					d.Messages = append(d.Messages, msg)
					if delta != nil && *delta > 0 {
						bumpSeverity("gain")
					} else {
						bumpSeverity("warn")
					}
				}

				if prevH.Doctor.Available && curH.Doctor.Available && prevH.Doctor.Fail != curH.Doctor.Fail {
					d.Messages = append(d.Messages, fmt.Sprintf("doctor fail %d -> %d", prevH.Doctor.Fail, curH.Doctor.Fail))
					if curH.Doctor.Fail > prevH.Doctor.Fail {
						bumpSeverity("crit")
					} else {
						bumpSeverity("gain")
					}
				}
			}
		}

		if len(d.Messages) > 0 {
			deltas = append(deltas, d)
		}
	}
	return deltas
}

func providerIdentity(loggedIn bool, email, accountID string) string {
	if !loggedIn {
		return "(not logged in)"
	}
	if email != "" {
		return email
	}
	return emptyDash(accountID)
}

func roundPctPtr(p *float64) (int, bool) {
	if p == nil {
		return 0, false
	}
	return int(math.Round(*p)), true
}

func diffQuotaPct(label string, prev, cur *float64) (string, *int, bool) {
	pv, pok := roundPctPtr(prev)
	cv, cok := roundPctPtr(cur)
	switch {
	case !pok && !cok:
		return "", nil, false
	case pok && cok:
		if pv == cv {
			return "", nil, false
		}
		delta := cv - pv
		return fmt.Sprintf("%s %d%% -> %d%% (%+d%%)", label, pv, cv, delta), &delta, true
	case !pok && cok:
		return fmt.Sprintf("%s ?%% -> %d%%", label, cv), nil, true
	default:
		return fmt.Sprintf("%s %d%% -> ?%%", label, pv), nil, true
	}
}

func runSubhopSwitch(ctx context.Context, runner subhopRunner, hs []string, opts subhopSwitchOptions, now time.Time) SubhopSwitchReport {
	report := SubhopSwitchReport{
		GeneratedAt: now.UTC().Format(time.RFC3339),
		Provider:    "agy",
		Target:      opts.target,
		LowBelowPct: opts.lowBelowPct,
		Reload:      opts.reload,
		DryRun:      opts.dryRun,
		Results:     []HostSwitchResult{},
		OK:          true,
	}

	type switchPlanItem struct {
		host     string
		preState *HostSubhopStatus
	}

	var plan []switchPlanItem
	if opts.lowBelowPct != nil {
		fleet := querySubhopFleet(ctx, runner, hs, opts.concurrency, now)
		matched, skipped := filterLowBelowHosts(fleet.Hosts, *opts.lowBelowPct)
		for i := range matched {
			st := matched[i]
			plan = append(plan, switchPlanItem{host: st.Host, preState: &st})
		}
		report.Skipped = skipped
	} else {
		for _, h := range hs {
			plan = append(plan, switchPlanItem{host: h})
		}
	}

	if len(plan) == 0 {
		return report
	}

	concurrency := opts.concurrency
	if concurrency < 1 {
		concurrency = 1
	}
	results := make([]HostSwitchResult, len(plan))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for i, item := range plan {
		wg.Add(1)
		go func(i int, item switchPlanItem) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = executeHostSwitch(ctx, runner, item.host, item.preState, opts)
		}(i, item)
	}
	wg.Wait()

	report.Results = results
	for _, r := range results {
		if r.Error != "" {
			report.OK = false
			break
		}
	}
	return report
}

func filterLowBelowHosts(hosts []HostSubhopStatus, threshold float64) (matched []HostSubhopStatus, skipped []HostSwitchResult) {
	for _, h := range hosts {
		if !h.Reachable {
			skipped = append(skipped, HostSwitchResult{
				Host:          h.Host,
				SkippedReason: "unreachable",
			})
			continue
		}
		if !h.SubhopPresent {
			skipped = append(skipped, HostSwitchResult{
				Host:          h.Host,
				SkippedReason: "subhop not installed",
			})
			continue
		}
		if !h.Agy.LoggedIn {
			skipped = append(skipped, HostSwitchResult{
				Host:          h.Host,
				SkippedReason: "agy not logged in",
			})
			continue
		}
		if h.Agy.BindingRemainingPct == nil {
			skipped = append(skipped, HostSwitchResult{
				Host:          h.Host,
				From:          h.Agy.Email,
				SkippedReason: "agy quota unknown",
			})
			continue
		}
		pct := *h.Agy.BindingRemainingPct
		if pct < threshold {
			matched = append(matched, h)
		} else {
			p := pct
			skipped = append(skipped, HostSwitchResult{
				Host:            h.Host,
				From:            h.Agy.Email,
				BeforeRemaining: &p,
				SkippedReason:   fmt.Sprintf("above threshold (%.0f%% >= %.0f%%)", pct, threshold),
			})
		}
	}
	return matched, skipped
}

func executeHostSwitch(ctx context.Context, runner subhopRunner, host string, preState *HostSubhopStatus, opts subhopSwitchOptions) HostSwitchResult {
	res := HostSwitchResult{
		Host:   host,
		DryRun: opts.dryRun,
	}
	if preState != nil {
		res.From = preState.Agy.Email
		res.BeforeRemaining = preState.Agy.BindingRemainingPct
	}

	if opts.target == "best" {
		return executeHostSwitchBest(ctx, runner, host, preState, opts, res)
	}
	return executeHostSwitchTarget(ctx, runner, host, opts.target, opts.reload, opts.dryRun, "subhop-use", false, res)
}

func buildSubhopUseCommand(target string, reload, dryRun bool) string {
	parts := []string{"subhop", "use", "--provider", "agy", "--json"}
	if reload {
		parts = append(parts, "--reload")
	}
	if dryRun {
		parts = append(parts, "--dry-run")
	}
	parts = append(parts, shellQuote(target))
	return subhopPathExport + strings.Join(parts, " ")
}

func buildSubhopBestCommand(reload, dryRun bool) string {
	parts := []string{"subhop", "best", "--provider", "agy", "--json"}
	if reload {
		parts = append(parts, "--reload")
	}
	if dryRun {
		parts = append(parts, "--dry-run")
	}
	return subhopPathExport + strings.Join(parts, " ")
}

func executeHostSwitchBest(ctx context.Context, runner subhopRunner, host string, preState *HostSubhopStatus, opts subhopSwitchOptions, base HostSwitchResult) HostSwitchResult {
	cmd := buildSubhopBestCommand(opts.reload, opts.dryRun)
	out := runner.Run(ctx, host, cmd)
	combined := strings.TrimSpace(out.Stdout + "\n" + out.Stderr)

	if out.Err == nil || !isUnknownBestCommand(combined) {
		parsed := parseSubhopSwitchOutput(out, base, "subhop-best", false)
		if parsed.Error == "" || !isUnknownBestCommand(combined) {
			return parsed
		}
	}

	// Clean fallback for subhop < v0.3.0 (no native "subhop best" command yet):
	// pick highest-headroom healthy agy account from "subhop list --provider agy --json".
	var accounts []SubhopAccountSummary
	if preState != nil && len(preState.AgyAccounts) > 0 {
		accounts = preState.AgyAccounts
	} else {
		listCmd := subhopPathExport + "subhop list --provider agy --json"
		listRes := runner.Run(ctx, host, listCmd)
		if listRes.Err != nil && strings.TrimSpace(listRes.Stdout) == "" {
			base.Method = "fallback-list-use"
			base.Fallback = true
			base.Error = summarizeCmdError("subhop list --provider agy", listRes)
			return base
		}
		var raw rawSubhopList
		if err := decodeJSONFragment(listRes.Stdout, &raw); err != nil {
			base.Method = "fallback-list-use"
			base.Fallback = true
			base.Error = fmt.Sprintf("fallback parse agy list: %v", err)
			return base
		}
		accounts = summarizeAgyAccounts(raw)
	}

	best, ok := selectBestAgyAccount(accounts)
	if !ok {
		base.Method = "fallback-list-use"
		base.Fallback = true
		base.Error = "fallback best: no eligible healthy agy accounts with quota"
		return base
	}
	if best.Active && !opts.reload {
		base.Method = "fallback-list-use"
		base.Fallback = true
		base.From = best.Email
		base.To = best.Email
		base.AlreadyBest = true
		base.Switched = false
		return base
	}
	res := executeHostSwitchTarget(ctx, runner, host, best.Email, opts.reload, opts.dryRun, "fallback-list-use", true, base)
	if res.Error == "" && best.Active && !res.Switched {
		res.AlreadyBest = true
	}
	return res
}

func executeHostSwitchTarget(ctx context.Context, runner subhopRunner, host, target string, reload, dryRun bool, method string, fallback bool, base HostSwitchResult) HostSwitchResult {
	cmd := buildSubhopUseCommand(target, reload, dryRun)
	out := runner.Run(ctx, host, cmd)
	return parseSubhopSwitchOutput(out, base, method, fallback)
}

func isUnknownBestCommand(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, "unknown command") && strings.Contains(lower, "best")
}

// selectBestAgyAccount chooses the highest-headroom healthy agy account.
// Skips quarantined accounts and accounts missing quota or with quota errors.
// Deterministic tie-breakers: highest binding_remaining_pct -> soonest reset ->
// already active -> email lexicographical.
func selectBestAgyAccount(accounts []SubhopAccountSummary) (SubhopAccountSummary, bool) {
	var candidates []SubhopAccountSummary
	for _, a := range accounts {
		if a.Quarantined || a.QuotaError != "" || a.BindingRemainingPct == nil {
			continue
		}
		if a.Email == "" && a.ID == "" {
			continue
		}
		candidates = append(candidates, a)
	}
	if len(candidates) == 0 {
		return SubhopAccountSummary{}, false
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		ap, bp := *a.BindingRemainingPct, *b.BindingRemainingPct
		if math.Abs(ap-bp) > 1e-6 {
			return ap > bp
		}
		ar, br := parseResetUnix(a.ResetAt), parseResetUnix(b.ResetAt)
		if ar != br {
			if ar == 0 {
				return false
			}
			if br == 0 {
				return true
			}
			return ar < br
		}
		if a.Active != b.Active {
			return a.Active
		}
		return a.Email < b.Email
	})
	return candidates[0], true
}

func parseResetUnix(raw string) int64 {
	if raw == "" {
		return 0
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return 0
	}
	return t.Unix()
}

// ---- Pure Parsing ----------------------------------------------------------

func parseProbeOutput(host string, res hostCommandResult, now time.Time) HostSubhopStatus {
	st := HostSubhopStatus{
		Host: host,
		Claude: SubhopClaudeStatus{
			Status: "unknown",
		},
		Codex: SubhopCodexStatus{
			Status: "unknown",
		},
	}

	if res.Err != nil && !strings.Contains(res.Stdout, secMeta) {
		st.Reachable = false
		st.Error = summarizeCmdError("ssh/exec", res)
		return st
	}

	st.Reachable = true
	meta, sections, missing := splitProbeSections(res.Stdout)
	st.Hostname = meta["hostname"]
	st.OS = strings.ToLower(meta["os"])
	st.Arch = normalizeArch(meta["arch"])

	if missing {
		st.SubhopPresent = false
		st.Error = "subhop not found in PATH"
		return st
	}
	st.SubhopPresent = true

	// 1. version
	if sec, ok := sections["version"]; ok {
		st.SubhopVersion = parseSubhopVersion(sec.body)
	}

	// 2. whoami
	if sec, ok := sections["whoami"]; ok {
		var w rawSubhopWhoami
		if err := decodeJSONFragment(sec.body, &w); err == nil {
			for _, p := range w.Providers {
				switch strings.ToLower(p.Provider) {
				case "agy":
					st.Agy.LoggedIn = p.LoggedIn
					st.Agy.Email = p.Email
					st.Agy.AccountID = p.AccountID
				case "claude":
					st.Claude.LoggedIn = p.LoggedIn
					st.Claude.Email = p.Email
					st.Claude.AccountID = p.AccountID
					st.Claude.Plan = p.Plan
				case "codex":
					st.Codex.LoggedIn = p.LoggedIn
					st.Codex.Email = p.Email
					st.Codex.AccountID = p.AccountID
					st.Codex.Plan = p.Plan
				}
			}
		} else if st.Error == "" {
			st.Error = fmt.Sprintf("whoami parse: %v", err)
		}
	}

	// 3. list --provider agy
	if sec, ok := sections["list_agy"]; ok {
		var l rawSubhopList
		if err := decodeJSONFragment(sec.body, &l); err == nil {
			st.AgyAccounts = summarizeAgyAccounts(l)
			st.Agy.TotalAccounts = len(st.AgyAccounts)
			for _, acct := range st.AgyAccounts {
				if acct.Active || (st.Agy.AccountID != "" && acct.ID == st.Agy.AccountID) {
					st.Agy.LoggedIn = true
					if st.Agy.Email == "" {
						st.Agy.Email = acct.Email
					}
					if st.Agy.AccountID == "" {
						st.Agy.AccountID = acct.ID
					}
					st.Agy.BindingRemainingPct = acct.BindingRemainingPct
					st.Agy.LimitingGroup = acct.LimitingGroup
					st.Agy.ResetAt = acct.ResetAt
					st.Agy.ResetIn = formatResetCountdown(acct.ResetAt, now)
					st.Agy.QuotaError = acct.QuotaError
					break
				}
			}
		} else if st.Agy.QuotaError == "" {
			st.Agy.QuotaError = fmt.Sprintf("list parse: %v", err)
		}
	}

	// 4. list --provider codex (read-only, cache-respecting)
	if sec, ok := sections["list_codex"]; ok {
		var l rawSubhopList
		if err := decodeJSONFragment(sec.body, &l); err == nil {
			st.CodexAccounts = summarizeAgyAccounts(l)
			st.Codex.TotalAccounts = len(st.CodexAccounts)
			for _, acct := range st.CodexAccounts {
				if acct.Active || (st.Codex.AccountID != "" && acct.ID == st.Codex.AccountID) {
					st.Codex.LoggedIn = true
					if st.Codex.Email == "" {
						st.Codex.Email = acct.Email
					}
					if st.Codex.AccountID == "" {
						st.Codex.AccountID = acct.ID
					}
					st.Codex.BindingRemainingPct = acct.BindingRemainingPct
					st.Codex.LimitingGroup = acct.LimitingGroup
					st.Codex.ResetAt = acct.ResetAt
					st.Codex.ResetIn = formatResetCountdown(acct.ResetAt, now)
					st.Codex.QuotaError = acct.QuotaError
					break
				}
			}
		} else if st.Codex.LoggedIn && st.Codex.QuotaError == "" {
			st.Codex.QuotaError = fmt.Sprintf("list parse: %v", err)
		}
	}

	// 5. doctor
	if sec, ok := sections["doctor"]; ok {
		var d rawSubhopDoctor
		if err := decodeJSONFragment(sec.body, &d); err == nil {
			st.Doctor.Available = true
			st.Doctor.OK = d.Summary.OK
			st.Doctor.Warn = d.Summary.Warn
			st.Doctor.Fail = d.Summary.Fail
			var claudeWarn, claudeFail bool
			var codexWarn, codexFail bool
			for _, c := range d.Checks {
				status := strings.ToLower(c.Status)
				switch status {
				case "warn":
					st.Doctor.Warnings = append(st.Doctor.Warnings, c.Name)
					if strings.HasPrefix(c.Name, "claude.") {
						claudeWarn = true
						st.Claude.Issues = append(st.Claude.Issues, c.Name)
					} else if strings.HasPrefix(c.Name, "codex.") {
						codexWarn = true
						st.Codex.Issues = append(st.Codex.Issues, c.Name)
					}
				case "fail":
					st.Doctor.Failures = append(st.Doctor.Failures, c.Name)
					if strings.HasPrefix(c.Name, "claude.") {
						claudeFail = true
						st.Claude.Issues = append(st.Claude.Issues, c.Name)
					} else if strings.HasPrefix(c.Name, "codex.") {
						codexFail = true
						st.Codex.Issues = append(st.Codex.Issues, c.Name)
					}
				}
			}
			st.Claude.Status = resolveProviderDoctorStatus(st.Claude.LoggedIn, claudeWarn, claudeFail)
			st.Codex.Status = resolveProviderDoctorStatus(st.Codex.LoggedIn, codexWarn, codexFail)
		} else {
			st.Doctor.Error = fmt.Sprintf("doctor parse: %v", err)
			st.Claude.Status = fallbackProviderDoctorStatus(st.Claude.LoggedIn)
			st.Codex.Status = fallbackProviderDoctorStatus(st.Codex.LoggedIn)
		}
	} else {
		st.Claude.Status = fallbackProviderDoctorStatus(st.Claude.LoggedIn)
		st.Codex.Status = fallbackProviderDoctorStatus(st.Codex.LoggedIn)
	}

	// 6. reload --dry-run
	if sec, ok := sections["reload"]; ok {
		var r rawSubhopReload
		if err := decodeJSONFragment(sec.body, &r); err == nil {
			st.Panes.Available = true
			st.Panes.Mux = r.Mux
			st.Panes.WouldReload = r.Summary.WouldReload
			for _, p := range r.Results {
				switch strings.ToLower(p.State) {
				case "idle":
					st.Panes.Idle++
				case "stalled":
					st.Panes.Stalled++
					st.Panes.Idle++
				case "busy":
					st.Panes.Busy++
				case "self":
					st.Panes.Self++
				case "":
					if p.Status == "would_reload" {
						st.Panes.Idle++
					}
				}
			}
			st.Panes.Total = r.Summary.AgyPanes
			if st.Panes.Total == 0 && (st.Panes.Idle+st.Panes.Busy+st.Panes.Self) > 0 {
				st.Panes.Total = st.Panes.Idle + st.Panes.Busy + st.Panes.Self
			}
			if !r.OK && r.Error != "" {
				st.Panes.Error = r.Error
			}
		} else {
			st.Panes.Error = strings.TrimSpace(sec.body)
			if st.Panes.Error == "" {
				st.Panes.Error = fmt.Sprintf("reload parse: %v", err)
			}
		}
	}

	return st
}

type probeSection struct {
	body string
	rc   int
}

func splitProbeSections(raw string) (meta map[string]string, sections map[string]probeSection, missing bool) {
	meta = map[string]string{}
	sections = map[string]probeSection{}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")

	inMeta := false
	curName := ""
	var curLines []string

	flush := func(rc int) {
		if curName == "" {
			return
		}
		sections[curName] = probeSection{
			body: strings.TrimSpace(strings.Join(curLines, "\n")),
			rc:   rc,
		}
		curName = ""
		curLines = nil
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == secMeta:
			inMeta = true
		case trimmed == secMissing:
			missing = true
			inMeta = false
		case strings.HasPrefix(trimmed, secPrefix):
			inMeta = false
			flush(0)
			curName = strings.TrimPrefix(trimmed, secPrefix)
		case strings.HasPrefix(trimmed, secRCPref):
			rc, _ := strconv.Atoi(strings.TrimPrefix(trimmed, secRCPref))
			flush(rc)
		case trimmed == secEnd:
			inMeta = false
			flush(0)
		default:
			if inMeta {
				if k, v, ok := strings.Cut(trimmed, "="); ok {
					meta[k] = v
				}
			} else if curName != "" {
				curLines = append(curLines, line)
			}
		}
	}
	flush(0)
	return meta, sections, missing
}

func normalizeArch(raw string) string {
	if mapped := archNames[strings.TrimSpace(raw)]; mapped != "" {
		return mapped
	}
	return strings.TrimSpace(raw)
}

func parseSubhopVersion(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	var v rawSubhopVersion
	if err := decodeJSONFragment(s, &v); err == nil && strings.TrimSpace(v.Version) != "" {
		return strings.TrimSpace(v.Version)
	}
	for _, line := range strings.Split(s, "\n") {
		fields := strings.Fields(line)
		for _, f := range fields {
			if strings.HasPrefix(f, "v") && len(f) > 1 && f[1] >= '0' && f[1] <= '9' {
				return f
			}
		}
	}
	fields := strings.Fields(s)
	if len(fields) > 0 {
		return fields[len(fields)-1]
	}
	return s
}

func summarizeAgyAccounts(l rawSubhopList) []SubhopAccountSummary {
	out := make([]SubhopAccountSummary, 0, len(l.Accounts))
	for _, a := range l.Accounts {
		s := SubhopAccountSummary{
			ID:          a.Record.ID,
			Email:       a.Record.Email,
			Alias:       a.Record.Alias,
			Active:      a.Active,
			Quarantined: a.Record.Quarantined,
			QuotaError:  a.QuotaError,
		}
		if a.Quota != nil {
			if a.Quota.BindingRemainingPct != nil {
				v := *a.Quota.BindingRemainingPct
				s.BindingRemainingPct = &v
			}
			s.LimitingGroup = a.Quota.LimitingGroup
			if b, ok := findBindingBucket(a.Quota); ok {
				if s.BindingRemainingPct == nil {
					v := b.RemainingPct
					s.BindingRemainingPct = &v
				}
				s.ResetAt = b.ResetsAt
			}
		}
		out = append(out, s)
	}
	return out
}

func findBindingBucket(q *rawQuota) (rawQuotaBucket, bool) {
	if q == nil || len(q.Buckets) == 0 {
		return rawQuotaBucket{}, false
	}
	var pool []rawQuotaBucket
	if q.LimitingGroup != "" {
		for _, b := range q.Buckets {
			if strings.EqualFold(b.Group, q.LimitingGroup) {
				pool = append(pool, b)
			}
		}
	}
	if len(pool) == 0 {
		pool = q.Buckets
	}

	best := pool[0]
	bestScore := math.MaxFloat64
	for _, b := range pool {
		var score float64
		if q.BindingRemainingPct != nil {
			score = math.Abs(b.RemainingPct - *q.BindingRemainingPct)
		} else {
			score = b.RemainingPct
		}
		if score+1e-6 < bestScore {
			best = b
			bestScore = score
		} else if math.Abs(score-bestScore) <= 1e-6 {
			// On ties, prefer bucket with a reset timestamp (and soonest reset).
			if best.ResetsAt == "" && b.ResetsAt != "" {
				best = b
			} else if best.ResetsAt != "" && b.ResetsAt != "" && parseResetUnix(b.ResetsAt) < parseResetUnix(best.ResetsAt) {
				best = b
			}
		}
	}
	return best, true
}

func formatResetCountdown(resetAt string, now time.Time) string {
	if strings.TrimSpace(resetAt) == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339Nano, resetAt)
	if err != nil {
		return ""
	}
	d := t.Sub(now)
	if d <= 0 {
		return "now"
	}
	totalMins := int(math.Ceil(d.Minutes()))
	if totalMins < 60 {
		return fmt.Sprintf("%dm", totalMins)
	}
	totalHours := totalMins / 60
	mins := totalMins % 60
	if totalHours < 24 {
		if mins == 0 {
			return fmt.Sprintf("%dh", totalHours)
		}
		return fmt.Sprintf("%dh%dm", totalHours, mins)
	}
	days := totalHours / 24
	hours := totalHours % 24
	if hours == 0 {
		return fmt.Sprintf("%dd", days)
	}
	return fmt.Sprintf("%dd%dh", days, hours)
}

func parseSubhopSwitchOutput(out hostCommandResult, base HostSwitchResult, method string, fallback bool) HostSwitchResult {
	base.Method = method
	base.Fallback = fallback

	var raw struct {
		OK          bool   `json:"ok"`
		DryRun      bool   `json:"dry_run"`
		AlreadyBest bool   `json:"already_best"`
		Switched    bool   `json:"switched"`
		From        string `json:"from"`
		To          string `json:"to"`
		Error       string `json:"error"`
		Result      *struct {
			Provider    string `json:"provider"`
			Switched    bool   `json:"switched"`
			AlreadyBest bool   `json:"already_best"`
			From        string `json:"from"`
			To          string `json:"to"`
		} `json:"result"`
		Selected *struct {
			Email string `json:"email"`
		} `json:"selected"`
		Best *struct {
			Email   string `json:"email"`
			Account *struct {
				Email string `json:"email"`
			} `json:"account"`
		} `json:"best"`
		Reload *struct {
			Mux     string `json:"mux"`
			Summary *struct {
				TotalPanes  int `json:"total_panes"`
				AgyPanes    int `json:"agy_panes"`
				Reloaded    int `json:"reloaded"`
				WouldReload int `json:"would_reload"`
				Skipped     int `json:"skipped"`
				Failed      int `json:"failed"`
			} `json:"summary"`
			Report *struct {
				Mux     string `json:"mux"`
				Summary struct {
					TotalPanes  int `json:"total_panes"`
					AgyPanes    int `json:"agy_panes"`
					Reloaded    int `json:"reloaded"`
					WouldReload int `json:"would_reload"`
					Skipped     int `json:"skipped"`
					Failed      int `json:"failed"`
				} `json:"summary"`
			} `json:"report"`
		} `json:"reload"`
	}

	if err := decodeJSONFragment(out.Stdout, &raw); err != nil {
		if out.Err != nil {
			base.Error = summarizeCmdError(method, out)
			return base
		}
		base.Error = fmt.Sprintf("parse %s output: %v", method, err)
		return base
	}

	base.AlreadyBest = raw.AlreadyBest
	base.Switched = raw.Switched
	if raw.From != "" {
		base.From = raw.From
	}
	if raw.To != "" {
		base.To = raw.To
	}
	if raw.Result != nil {
		base.Switched = raw.Result.Switched
		if raw.Result.AlreadyBest {
			base.AlreadyBest = true
		}
		if raw.Result.From != "" {
			base.From = raw.Result.From
		}
		if raw.Result.To != "" {
			base.To = raw.Result.To
		}
	}
	if base.To == "" && raw.Selected != nil && raw.Selected.Email != "" {
		base.To = raw.Selected.Email
	}
	if base.To == "" && raw.Best != nil {
		if raw.Best.Email != "" {
			base.To = raw.Best.Email
		} else if raw.Best.Account != nil && raw.Best.Account.Email != "" {
			base.To = raw.Best.Account.Email
		}
	}
	if raw.Reload != nil {
		if raw.Reload.Report != nil {
			s := raw.Reload.Report.Summary
			base.Reload = &SubhopReloadSummary{
				Mux:         raw.Reload.Report.Mux,
				TotalPanes:  s.TotalPanes,
				AgyPanes:    s.AgyPanes,
				Reloaded:    s.Reloaded,
				WouldReload: s.WouldReload,
				Skipped:     s.Skipped,
				Failed:      s.Failed,
			}
		} else if raw.Reload.Summary != nil {
			s := raw.Reload.Summary
			base.Reload = &SubhopReloadSummary{
				Mux:         raw.Reload.Mux,
				TotalPanes:  s.TotalPanes,
				AgyPanes:    s.AgyPanes,
				Reloaded:    s.Reloaded,
				WouldReload: s.WouldReload,
				Skipped:     s.Skipped,
				Failed:      s.Failed,
			}
		}
	}

	if !raw.OK {
		if raw.Error != "" {
			base.Error = raw.Error
		} else if out.Err != nil {
			base.Error = summarizeCmdError(method, out)
		} else {
			base.Error = "subhop returned ok=false"
		}
	} else if out.Err != nil {
		base.Error = summarizeCmdError(method, out)
	}

	return base
}

func decodeJSONFragment(raw string, dst any) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return errors.New("empty output")
	}
	if err := json.Unmarshal([]byte(s), dst); err == nil {
		return nil
	}
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start >= 0 && end > start {
		return json.Unmarshal([]byte(s[start:end+1]), dst)
	}
	return errors.New("no JSON object found")
}

func summarizeCmdError(label string, res hostCommandResult) string {
	msg := strings.TrimSpace(res.Stderr)
	if msg == "" {
		msg = strings.TrimSpace(res.Stdout)
	}
	if msg != "" {
		lines := strings.Split(msg, "\n")
		first := strings.TrimSpace(lines[0])
		if len(first) > 160 {
			first = first[:160] + "..."
		}
		return first
	}
	if res.Err != nil {
		return fmt.Sprintf("%s: %v", label, res.Err)
	}
	return fmt.Sprintf("%s failed (exit %d)", label, res.ExitCode)
}

// ---- Pure Table Rendering --------------------------------------------------

func resolveProviderDoctorStatus(loggedIn, warn, fail bool) string {
	if !loggedIn {
		return "not logged in"
	}
	if fail {
		return "fail"
	}
	if warn {
		return "warn"
	}
	return "ok"
}

func fallbackProviderDoctorStatus(loggedIn bool) string {
	if !loggedIn {
		return "not logged in"
	}
	return "logged-in"
}

func renderSubhopStatusTable(w io.Writer, report SubhopFleetStatus) {
	renderSubhopStatusTableWithDeltas(w, report, nil)
}

func renderSubhopStatusTableWithDeltas(w io.Writer, report SubhopFleetStatus, deltas map[string]SubhopWatchDelta) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "HOST\tSUBHOP\tACTIVE AGY\tACTIVE CLAUDE (RO)\tACTIVE CODEX (RO)\tAGY PANES (I/B/T)\tDOCTOR (OK/W/F)")
	var notes []string
	for _, h := range report.Hosts {
		delta, hasDelta := deltas[h.Host]
		hostLabel := h.Host
		if hasDelta {
			hostLabel = "* " + h.Host
		}
		if !h.Reachable {
			fmt.Fprintf(tw, "%s\t-\t(unreachable)\t-\t-\t-\t-\n", hostLabel)
			notes = append(notes, fmt.Sprintf("%s: unreachable (%s)", h.Host, emptyDash(h.Error)))
			continue
		}
		if !h.SubhopPresent {
			fmt.Fprintf(tw, "%s\tmissing\t-\t-\t-\t-\t-\n", hostLabel)
			notes = append(notes, fmt.Sprintf("%s: subhop binary missing", h.Host))
			continue
		}
		ver := emptyDash(h.SubhopVersion)
		agyCell := formatAgyCell(h.Agy)
		if hasDelta {
			agyCell = appendCellDelta(agyCell, delta.AgyAccountChange, delta.AgyQuotaDelta)
		}
		claudeCell := formatClaudeCell(h.Claude)
		codexCell := formatCodexCell(h.Codex)
		if hasDelta {
			codexCell = appendCellDelta(codexCell, delta.CodexAcctChange, delta.CodexQuotaDelta)
		}
		panesCell := formatPanesCell(h.Panes)
		docCell := formatDoctorCell(h.Doctor)
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", hostLabel, ver, agyCell, claudeCell, codexCell, panesCell, docCell)

		if h.Error != "" {
			notes = append(notes, fmt.Sprintf("%s: error: %s", h.Host, h.Error))
		}
		if len(h.Doctor.Failures) > 0 {
			notes = append(notes, fmt.Sprintf("%s: doctor fail: %s", h.Host, strings.Join(h.Doctor.Failures, ", ")))
		}
		if len(h.Doctor.Warnings) > 0 {
			notes = append(notes, fmt.Sprintf("%s: doctor warn: %s", h.Host, strings.Join(h.Doctor.Warnings, ", ")))
		}
	}
	tw.Flush()

	if len(notes) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintf(w, "NOTES (%d):\n", len(notes))
		for _, n := range notes {
			fmt.Fprintf(w, "  - %s\n", n)
		}
	}
}

func appendCellDelta(cell string, acctChanged bool, quotaDelta *int) string {
	var tags []string
	if acctChanged {
		tags = append(tags, "acct!")
	}
	if quotaDelta != nil {
		tags = append(tags, fmt.Sprintf("%+d%%", *quotaDelta))
	}
	if len(tags) == 0 {
		return cell
	}
	return fmt.Sprintf("%s [%s]", cell, strings.Join(tags, " "))
}

type watchFrameInput struct {
	report       SubhopFleetStatus
	now          time.Time
	prevAt       time.Time
	interval     time.Duration
	lowBelowPct  float64
	deltas       []SubhopWatchDelta
	lastDeltas   []SubhopWatchDelta
	lastChangeAt time.Time
	hasPrev      bool
	useColor     bool
}

func renderSubhopWatchFrame(w io.Writer, in watchFrameInput) {
	ts := in.now.Format("2006-01-02 15:04:05 MST")
	header := fmt.Sprintf("agy-fleet subhop watch  |  %s  |  every %s  |  read-only (cache)  |  Ctrl-C to quit", ts, in.interval)
	if in.useColor {
		fmt.Fprintf(w, "\x1b[1m%s\x1b[0m\n", header)
	} else {
		fmt.Fprintln(w, header)
	}

	summary := summarizeSubhopStatusline(in.report, in.lowBelowPct)
	fmt.Fprintln(w, summary.Summary)
	fmt.Fprintln(w)

	deltaMap := make(map[string]SubhopWatchDelta, len(in.deltas))
	for _, d := range in.deltas {
		deltaMap[d.Host] = d
	}
	renderSubhopStatusTableWithDeltas(w, in.report, deltaMap)

	if len(in.deltas) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintf(w, "CHANGES SINCE %s (%d):\n", in.prevAt.Format("15:04:05"), len(in.deltas))
		for _, d := range in.deltas {
			line := fmt.Sprintf("  * %s: %s", d.Host, strings.Join(d.Messages, "; "))
			fmt.Fprintln(w, colorizeWatchDelta(line, d.Severity, in.useColor))
		}
	} else if in.hasPrev {
		fmt.Fprintln(w)
		if len(in.lastDeltas) > 0 {
			fmt.Fprintf(w, "CHANGES SINCE %s: none (last change at %s):\n", in.prevAt.Format("15:04:05"), in.lastChangeAt.Format("15:04:05"))
			for _, d := range in.lastDeltas {
				fmt.Fprintf(w, "  - %s: %s\n", d.Host, strings.Join(d.Messages, "; "))
			}
		} else {
			fmt.Fprintf(w, "CHANGES SINCE %s: none\n", in.prevAt.Format("15:04:05"))
		}
	}
}

func colorizeWatchDelta(line, severity string, useColor bool) string {
	if !useColor {
		return line
	}
	switch severity {
	case "crit":
		return "\x1b[31m" + line + "\x1b[0m"
	case "warn":
		return "\x1b[33m" + line + "\x1b[0m"
	case "gain":
		return "\x1b[32m" + line + "\x1b[0m"
	default:
		return "\x1b[36m" + line + "\x1b[0m"
	}
}

func formatAgyCell(a SubhopAgyStatus) string {
	if !a.LoggedIn {
		return "(not logged in)"
	}
	name := a.Email
	if name == "" {
		name = emptyDash(a.AccountID)
	}
	if a.BindingRemainingPct == nil {
		if a.QuotaError != "" {
			return fmt.Sprintf("%s (quota err)", name)
		}
		return fmt.Sprintf("%s (?%%)", name)
	}
	pct := fmt.Sprintf("%.0f%%", *a.BindingRemainingPct)
	if a.ResetIn != "" {
		return fmt.Sprintf("%s (%s, %s)", name, pct, a.ResetIn)
	}
	return fmt.Sprintf("%s (%s)", name, pct)
}

func formatClaudeCell(c SubhopClaudeStatus) string {
	if !c.LoggedIn {
		return "(not logged in)"
	}
	name := c.Email
	if name == "" {
		name = emptyDash(c.AccountID)
	}
	if c.Status == "" {
		return name
	}
	return fmt.Sprintf("%s (%s)", name, c.Status)
}

func formatCodexCell(c SubhopCodexStatus) string {
	if !c.LoggedIn {
		return "(not logged in)"
	}
	name := c.Email
	if name == "" {
		name = emptyDash(c.AccountID)
	}
	if c.BindingRemainingPct == nil {
		if c.QuotaError != "" {
			return fmt.Sprintf("%s (quota err)", name)
		}
		if c.Status != "" && c.Status != "unknown" {
			return fmt.Sprintf("%s (%s)", name, c.Status)
		}
		return fmt.Sprintf("%s (?%%)", name)
	}
	pct := fmt.Sprintf("%.0f%%", *c.BindingRemainingPct)
	if c.ResetIn != "" {
		return fmt.Sprintf("%s (%s, %s)", name, pct, c.ResetIn)
	}
	return fmt.Sprintf("%s (%s)", name, pct)
}

func formatPanesCell(p SubhopPanesStatus) string {
	if !p.Available {
		return "-"
	}
	return fmt.Sprintf("%d/%d/%d", p.Idle, p.Busy, p.Total)
}

func formatDoctorCell(d SubhopDoctorStatus) string {
	if !d.Available {
		return "-"
	}
	return fmt.Sprintf("%d/%d/%d", d.OK, d.Warn, d.Fail)
}

func renderSubhopSwitchTable(w io.Writer, report SubhopSwitchReport) {
	modeLabel := "APPLY"
	if report.DryRun {
		modeLabel = "DRY-RUN"
	}
	if len(report.Results) == 0 {
		if report.LowBelowPct != nil {
			fmt.Fprintf(w, "[%s] 0 host(s) below %.0f%% active agy remaining; no switches needed.\n", modeLabel, *report.LowBelowPct)
		} else {
			fmt.Fprintf(w, "[%s] 0 host(s) targeted.\n", modeLabel)
		}
	} else {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "HOST\tMETHOD\tFROM\tTO\tREMAINING\tRELOAD\tSTATUS")
		for _, r := range report.Results {
			rem := "-"
			if r.BeforeRemaining != nil {
				rem = fmt.Sprintf("%.0f%%", *r.BeforeRemaining)
			}
			reloadCell := "-"
			if r.Reload != nil {
				if report.DryRun {
					reloadCell = fmt.Sprintf("would:%d skip:%d", r.Reload.WouldReload, r.Reload.Skipped)
				} else {
					reloadCell = fmt.Sprintf("ok:%d skip:%d fail:%d", r.Reload.Reloaded, r.Reload.Skipped, r.Reload.Failed)
				}
			}
			statusCell := formatSwitchStatusCell(r, report.DryRun)
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				r.Host, emptyDash(r.Method), emptyDash(r.From), emptyDash(r.To), rem, reloadCell, statusCell)
		}
		tw.Flush()
	}

	if len(report.Skipped) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintf(w, "SKIPPED (%d):\n", len(report.Skipped))
		for _, s := range report.Skipped {
			fmt.Fprintf(w, "  - %s: %s\n", s.Host, s.SkippedReason)
		}
	}
}

func formatSwitchStatusCell(r HostSwitchResult, dryRun bool) string {
	if r.Error != "" {
		return "ERROR: " + r.Error
	}
	if r.AlreadyBest {
		if dryRun {
			return "dry-run (already best)"
		}
		return "already best"
	}
	if dryRun {
		if r.From != "" && r.To != "" && r.From == r.To {
			return "dry-run (no-op)"
		}
		return "dry-run (would switch)"
	}
	if r.Switched {
		return "switched"
	}
	return "ok (no-op)"
}
