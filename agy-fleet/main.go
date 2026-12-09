// agy-fleet manages the Antigravity CLI (agy) across machines: switch the
// Google account everywhere, restart sessions on their own conversations,
// check and repair MCP sign-ins.
package main

import (
	"fmt"
	"os"
	"strings"
)

type command struct {
	name, args, short, long string
	run                     func(args []string) int
}

var commands []command

func init() {
	commands = []command{
		{"login", "", "switch the Google account on every machine",
			`Prints one numbered Google sign-in link per machine, then reads the codes.
Paste them all at once as "1. CODE" lines, or one per prompt in order; an
empty line stops. Each machine then installs its new token, moves its plugin
sign-ins (Linear, Notion, …) to the new account and restarts its sessions.
Without a terminal it prints the links and the finish command to run.

Each machine gets its own Google sign-in: no shared tokens, no passwords.`, cmdLogin},
		{"finish", "N=CODE…", "finish a login started earlier",
			`N is the link number "login" printed, or a host name.

Example:
  agy-fleet finish 1=4/0Ab… gpu-box=4/0Cd…`, cmdFinish},
		{"status", "", "account, plugin sign-ins and sessions per machine", "", each("status")},
		{"sessions", "", "each session's conversation; flags WRONG ones",
			`A session is WRONG when it holds a different conversation than the one
it was launched with (--conversation=…).`, each("sessions")},
		{"check", "", "ask a fresh agy on each machine for its Linear/Notion/Slack identity",
			`Starts "agy -p" in a login shell on every machine (up to 5 min) and asks it
to name the identity each MCP server sees. NONE means that server is not
signed in or not reachable.`, cmdCheck},
		{"restart", "[-y] [HOST…]", "restart sessions on their own conversations",
			`Every agy session in tmux or rex is stopped and relaunched on the conversation
it held, with its other flags kept, then told it was restarted. Each target's
conversation is recorded in ~/.cache/agy-fleet/sessions-*.txt first.

  -y   do not ask for confirmation`, cmdRestart},
		{"slack", "[HOST]", "fix Slack MCP stuck \"initializing\" over ssh",
			`agy's Slack sign-in helper (mcp-remote) waits on localhost:3118 and opens
the sign-in page on the remote machine's own display, so over ssh it never
finishes. This prints the link it is waiting on (rebuilt from its saved PKCE
state), then reads back the localhost:3118/callback?code=… URL your browser
fails to load and hands it to the helper on HOST (default: local).

The callback URL holds a one-time code: paste it here, nowhere else.`, cmdSlack},
		{"slack-finish", "HOST URL", "finish a Slack sign-in started with \"slack\"",
			`For use without a terminal, or when "slack" was interrupted.

Example:
  agy-fleet slack-finish local 'http://localhost:3118/callback?code=…&state=…'`, cmdSlackFinish},
		{"hosts", "", "list the machines and where the list comes from", "", cmdHosts},
		{"parity", "[--json] [--stale-mb=5] [--strict-stale] [HOST…]", "read-only audit of dotfiles, binaries, harness knobs, and stale sessions",
			`Fans out in parallel across machines and checks cross-host parity without
killing, compacting, or restarting any session.

Checks:
  - ~/dotfiles git branch (main), commit match, dirty count == 0
  - dotfiles status --json verification, symlinks, manifest SHA-256
  - ~/.local/bin/{dotfiles,xagent,subhop,agy-fleet,agent-guard} buildinfo vcs_revision
    (cross-arch), vcs_modified == false, and sha256_12 (within each goos/goarch)
  - agy --version and non-secret Claude/Codex/Gemini harness knobs
  - live AGY sessions started before latest rollout (size >= stale-mb or daemon cron)

Flags:
  --json          emit raw JSON parity report
  --stale-mb=N    session size threshold in MB for stale warning (default 5)
  --strict-stale  exit 1 when stale sessions are detected`, cmdParity},
		{"auto-resume", "[tick|status|install|uninstall] [FLAGS] [HOST…]", "auto-resume quota/rate-limited agy sessions when their limit resets",
			`Monitors live agy sessions in tmux and rex (including sessions started before
Stop hooks were installed) and resumes them automatically once their quota or
rate-limit reset window passes.

Subcommands:
  tick [--dry-run] [--json]
    Run one local inspection/resume pass (invoked every 30s by the timer).

  status [--json] [HOST...]
    Show timer health, live agy panes, pending quota waits, and 24h resumes
    across all configured fleet hosts (default when no subcommand is given).

  install [--interval 30s] [--dry-run] [--all | HOST...]
    Install and enable the systemd user timer (Linux) or LaunchAgent (macOS).
    Defaults to local host; pass --all or host names to install fleet-wide.

  uninstall [--all | HOST...]
    Disable and remove the auto-resume timer.

Kill switch: set AGY_AUTO_RESUME_DISABLE=1 (or AGENT_GUARD_DISABLE_AUTO_RESUME=1).`, cmdAutoResume},
		{"subhop", "[status|watch|statusline|switch] [FLAGS]", "fleet-wide subhop status, watch, statusline, and AGY-only switching",
			`Inspect subhop state across all fleet hosts or switch AGY accounts across
targeted or low-headroom hosts.

Subcommands:
  status [--json] [--host H] [--concurrency N] [--timeout SEC] [HOST...]
    Default when running "agy-fleet subhop". Queries fleet hosts read-only in
    parallel via subhop version, whoami, list --provider agy, list --provider
    codex, doctor, and reload --dry-run in one batched SSH probe per host.

  watch [--interval 30s] [--low-below 20] [--no-alt-screen] [--host H] [HOST...]
    Live read-only fleet dashboard (alt-screen on TTY) polling on --interval
    (default 30s, minimum 15s, cache-respecting, never passes --refresh).
    Shows timestamp, compact statusline, and delta highlights when active
    accounts or quotas change. Handles SIGINT/SIGTERM cleanly.

  statusline [--low-below 20] [--json] [--host H] [--concurrency N] [HOST...]
    Compact 1-line fleet health summary for status bars and tmux
    (e.g. "fleet: 8/8 ok · min agy 15% (2 low) · codex 48% · 45 panes").

  switch <agy-email-or-best> [--host H | --low-below PCT | --all] [--reload] [--dry-run] [--json]
    Strictly AGY-ONLY: hard-refuses claude and codex to protect single-use
    refresh tokens. Pass an AGY email/alias or "best" (uses "subhop best agy"
    on v0.3.0+, with automatic list+use fallback on v0.2.x).

Examples:
  agy-fleet subhop
  agy-fleet subhop status --json
  agy-fleet subhop watch --interval 30s
  agy-fleet subhop statusline --low-below 20
  agy-fleet subhop switch best --low-below 15% --reload --dry-run
  agy-fleet subhop switch user@gmail.com --host gpu-box --reload`, cmdSubhop},
	}
}

func usage() string {
	var b strings.Builder
	b.WriteString(`agy-fleet manages the Antigravity CLI (agy) across machines.

Usage: agy-fleet COMMAND [ARGS]

Commands:
`)
	for _, c := range commands {
		fmt.Fprintf(&b, "  %-28s %s\n", strings.TrimSpace(c.name+" "+c.args), c.short)
	}
	b.WriteString(`
Machines: $AGY_FLEET_HOSTS, else ~/.config/agy-fleet/hosts (one per line,
# comments), else this machine only. "local" means this machine.

Run "agy-fleet COMMAND --help" for details.
`)
	return b.String()
}

func helpFor(c command) string {
	s := fmt.Sprintf("Usage: agy-fleet %s\n\n%s.\n", strings.TrimSpace(c.name+" "+c.args), capitalize(c.short))
	if c.long != "" {
		s += "\n" + c.long + "\n"
	}
	return s
}

func capitalize(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

func wantsHelp(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "help" {
			return true
		}
	}
	return false
}

func main() {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "--here" { // a per-host step, run on the target machine
		os.Exit(runHere(args[1:]))
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		if len(args) == 2 { // agy-fleet help COMMAND
			args = []string{args[1], "--help"}
		} else {
			fmt.Print(usage())
			if len(args) == 0 {
				os.Exit(2)
			}
			return
		}
	}
	for _, c := range commands {
		if c.name == args[0] {
			if wantsHelp(args[1:]) {
				fmt.Print(helpFor(c))
				return
			}
			os.Exit(c.run(args[1:]))
		}
	}
	fmt.Fprintf(os.Stderr, "agy-fleet: unknown command %q\n\n%s", args[0], usage())
	os.Exit(2)
}

// runHere dispatches a per-host step; the controller runs these locally or over ssh.
func runHere(args []string) int {
	if len(args) == 0 {
		return 2
	}
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	switch args[0] {
	case "status":
		return hostStatus()
	case "sessions":
		return hostSessions()
	case "restart":
		return hostRestart()
	case "check":
		return hostCheck()
	case "login-start":
		return hostLoginStart()
	case "login-finish":
		return hostLoginFinish(arg(1))
	case "slack-url":
		return hostSlackURL()
	case "slack-finish":
		return hostSlackFinish(arg(1))
	case "parity":
		return hostParity(args[1:])
	case "auto-resume-tick":
		return hostAutoResumeTick(args[1:])
	case "auto-resume-status":
		return hostAutoResumeStatus(args[1:])
	case "auto-resume-install":
		return hostAutoResumeInstall(args[1:])
	case "auto-resume-uninstall":
		return hostAutoResumeUninstall(args[1:])
	}
	fmt.Printf("ERROR unknown step %q (is this machine running an older agy-fleet?)\n", args[0])
	return 2
}
