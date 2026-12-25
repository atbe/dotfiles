// dotfiles manages machine setup, ~/whoami identity, dotfile symlinks,
// progressive-disclosure ~/.ai-docs indexing/verification, and per-profile
// password-encrypted agent rule bundles (CLAUDE.md / AGENTS.md / ~/.ai-docs).
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/term"
)

type colors struct {
	ok, skip, warn, err, bold, reset string
}

func getColors() colors {
	if os.Getenv("NO_COLOR") == "" && term.IsTerminal(int(os.Stdout.Fd())) {
		return colors{
			ok:    "\033[32m",
			skip:  "\033[2m",
			warn:  "\033[33m",
			err:   "\033[31m",
			bold:  "\033[1m",
			reset: "\033[0m",
		}
	}
	return colors{}
}

type command struct {
	name, args, short, long string
	run                     func(args []string) int
}

var commands []command

func init() {
	commands = []command{
		{
			name:  "setup",
			args:  "[--dry-run] [--skip-agents] [--profile personal|work]",
			short: "link dotfiles, seed ~/whoami, decrypt & link agent rules + ~/.ai-docs",
			long: `Replaces makesymlinks.sh. Safe to re-run (idempotent, backs up conflicts
to ~/dotfiles_old/<timestamp>/).

Steps:
  1. Reads ~/whoami (seeds it with name, hostname, os, arch, device if missing).
  2. Symlinks OS and global dotfiles into $HOME.
  3. Decrypts agents/<profile>.enc -> agents/<profile>/, verifies index integrity,
     and links:
       ~/.claude/CLAUDE.md   -> agents/<profile>/AGENTS.md   (claude)
       ~/.codex/AGENTS.md    -> agents/<profile>/AGENTS.md   (codex)
       ~/.gemini/AGENTS.md   -> agents/<profile>/AGENTS.md   (agy)
       ~/.ai-docs            -> agents/<profile>/ai-docs     (progressive docs)
  4. Runs best-effort post-steps: k9s namespace lock, subhop/xagent/ws installs,
     agent-guard & rex-resume builds, macOS LaunchAgents reload, and git pre-commit hook install.

Flags:
  -n, --dry-run                show planned changes without modifying files
      --skip-agents            skip decrypting and linking agent rules
      --profile personal|work  override device profile from ~/whoami
      --repo PATH              dotfiles repository path`,
			run: cmdSetup,
		},
		{
			name:  "index",
			args:  "[personal|work|all]",
			short: "deterministically regenerate ai-docs/**/INDEX.md & AGENTS.md index",
			long: `Scans agents/<profile>/ai-docs/, generates deterministic INDEX.md files
for every directory (with manifest SHA-256 hashes), updates the progressive
disclosure block in AGENTS.md, and runs all verification proofs.`,
			run: cmdIndex,
		},
		{
			name:  "verify",
			args:  "[personal|work|all]",
			short: "prove ~/.ai-docs schema, links, anchors, reachability, & index hashes",
			long: `Runs deterministic correctness proofs on decrypted profile tree(s):
  1. AGENTS.md progressive-disclosure block present and byte-for-byte fresh
  2. Filename & directory kebab-case hygiene (no stray files or empty dirs)
  3. Required YAML frontmatter (title, summary, when) on every leaf doc
  4. Zero dangling references (~/.ai-docs/... and relative links) + #anchors
  5. 100% reachability from AGENTS.md (zero orphan markdown files)
  6. Every INDEX.md matches deterministic generator output byte-for-byte
  7. Embedded manifest-sha256 matches canonical tree content hash`,
			run: cmdVerify,
		},
		{
			name:  "new",
			args:  "<relpath> [--profile personal|work] [--title T] [--summary S] [--when W]",
			short: "scaffold a new doc under ai-docs/ with frontmatter and reindex",
			long: `Creates agents/<profile>/ai-docs/<relpath>.md with valid frontmatter and
immediately regenerates & verifies all indexes.

Example:
  dotfiles new engineering/code-review --profile work \
    --title "Code Review" \
    --summary "Checklist for reviewing PRs." \
    --when "When reviewing a pull request or diff."`,
			run: cmdNew,
		},
		{
			name:  "encrypt",
			args:  "[personal|work|all] [--force] [--no-verify] [--prompt] [--no-save-key]",
			short: "verify, pack, and encrypt agents/<profile>/ into agents/<profile>.enc",
			long: `Verifies tree integrity, creates a deterministic tar.gz bundle of
agents/<profile>/, and encrypts it with Argon2id + AES-256-GCM.
Each profile (personal, work) has its own independent encryption password.

Unchanged bundles (where existing .enc decrypts to identical canonical archive
bytes with the given password) are left untouched to keep git diffs clean.
On success, caches the verified password at ~/.config/dotfiles/keys/<profile>.key (0600)
so future encrypt/decrypt/sync calls run automatically without re-prompting.

Flags:
  -f, --force        re-encrypt even if bundle matches existing .enc
      --no-verify    skip deterministic index/reference verification before encrypting
      --prompt       ignore cached key and prompt for a new password
      --no-save-key  do not persist the verified password to ~/.config/dotfiles/keys/
      --repo PATH    dotfiles repository path

Environment:
  DOTFILES_PASSWORD_PERSONAL  password for personal profile (optional)
  DOTFILES_PASSWORD_WORK      password for work profile (optional)
  DOTFILES_PASSWORD           fallback password (optional)`,
			run: cmdEncrypt,
		},
		{
			name:  "decrypt",
			args:  "[personal|work|all] [--no-link] [--no-save-key]",
			short: "decrypt agents/<profile>.enc -> agents/<profile>/ (0600) and link",
			long: `Decrypts agents/<profile>.enc into agents/<profile>/ (0700 dirs, 0600 files),
runs verification proofs, caches the verified password under
~/.config/dotfiles/keys/<profile>.key (0600) for automatic future pulls,
and links ~/.claude/CLAUDE.md, ~/.codex/AGENTS.md, ~/.gemini/AGENTS.md,
~/.ai-docs, and ~/.config/agent-guardrails/policy.json for the active profile.

Flags:
      --no-link      do not create/update CLI & ~/.ai-docs symlinks
      --link         force linking the decrypted profile
      --no-save-key  do not persist the verified password to ~/.config/dotfiles/keys/
      --repo PATH    dotfiles repository path

Environment:
  DOTFILES_PASSWORD_PERSONAL  password for personal profile (optional)
  DOTFILES_PASSWORD_WORK      password for work profile (optional)
  DOTFILES_PASSWORD           fallback password (optional)`,
			run: cmdDecrypt,
		},
		{
			name:  "sync",
			args:  "[--profile personal|work] [--no-pull] [--no-harnesses] [--force-decrypt] [--dry-run] [--quiet] [--json]",
			short: "fetch origin/main, auto-decrypt updated rules with cached key, and heal symlinks",
			long: `Safely syncs ~/dotfiles and agent rules for unattended background updates:
  1. Acquires an exclusive non-blocking flock (~/.cache/dotfiles/sync.lock).
  2. Runs 'git fetch origin main'; fast-forwards only when on clean 'main'.
  3. On feature branches, reads origin/main:agents/<profile>.enc without touching git state.
  4. Uses the cached key (~/.config/dotfiles/keys/<profile>.key) to decrypt when .enc changed.
  5. Refuses to clobber un-encrypted local edits in agents/<profile>/ unless --force-decrypt.
  6. Runs full verification BEFORE swapping agents/<profile>/ atomically.
  7. Ensures symlinks (CLAUDE.md, AGENTS.md, ~/.ai-docs, guardrails policy) and ponytail guard.

Flags:
      --profile P      override ~/whoami profile (personal|work)
      --no-pull        skip git fetch/merge and sync from local agents/<profile>.enc
      --no-harnesses   skip sync-harnesses and patch-ponytail checks
      --force-decrypt  overwrite local un-encrypted edits in agents/<profile>/
  -n, --dry-run        show planned sync actions without modifying files
  -q, --quiet          suppress output when already up to date
      --json           emit machine-readable JSON result
      --repo PATH      dotfiles repository path`,
			run: cmdSync,
		},
		{
			name:  "sync-daemon",
			args:  "install|uninstall|status [--interval 2m] [--dry-run] [--json]",
			short: "manage the durable background auto-sync timer (systemd --user / launchd)",
			long: `Installs, inspects, or removes a persistent background timer that runs
'dotfiles sync --quiet' automatically and survives reboots.

Subcommands:
  dotfiles sync-daemon install [--interval 2m] [--dry-run]
  dotfiles sync-daemon uninstall
  dotfiles sync-daemon status [--json]`,
			run: cmdSyncDaemon,
		},
		{
			name:  "edit",
			args:  "[personal|work] [ai-docs-relpath]",
			short: "decrypt (if needed), edit AGENTS.md or a doc, reindex, re-encrypt",
			long: `Opens agents/<profile>/AGENTS.md (or agents/<profile>/ai-docs/<relpath>)
in $VISUAL / $EDITOR / nvim / vim, then runs index + verify and re-encrypts
agents/<profile>.enc.`,
			run: cmdEdit,
		},
		{
			name:  "whoami",
			args:  "[init|set personal|work]",
			short: "show, initialize, or update ~/whoami machine identity",
			long: `Subcommands:
  dotfiles whoami                 print ~/whoami and resolved profile
  dotfiles whoami init [--force]  seed ~/whoami if missing (--force overwrites)
  dotfiles whoami set personal    set device=personal in ~/whoami
  dotfiles whoami set work        set device=work in ~/whoami`,
			run: cmdWhoami,
		},
		{
			name:  "status",
			args:  "[--json]",
			short: "show identity, encrypted bundles, verification proof, symlinks, hooks",
			long: `Shows machine identity, encrypted bundles, verification status, symlinks, and git hook state.

Flags:
      --json        emit machine-readable JSON status for the active profile
      --repo PATH   dotfiles repository path`,
			run: cmdStatus,
		},
		{
			name:  "lock",
			args:  "[personal|work|all|--inactive] [--purge-keys]",
			short: "remove decrypted plaintext agents/<profile>/ dirs (keeps .enc safe)",
			long: `Deletes decrypted plaintext agents/<profile>/ directories after confirming
the corresponding .enc bundle exists.

  dotfiles lock                 remove all decrypted profile directories
  dotfiles lock --inactive      keep only the active ~/whoami profile directory
  dotfiles lock personal        remove agents/personal/
  dotfiles lock --purge-keys    also remove cached keys from ~/.config/dotfiles/keys/`,
			run: cmdLock,
		},
		{
			name:  "sync-harnesses",
			args:  "[--dry-run] [--home DIR]",
			short: "reconcile non-secret defaults across claude, codex, and antigravity configs",
			long: `Declaratively reconciles shared, non-secret harness defaults while strictly
preserving per-host OAuth tokens, credentials, trustedWorkspaces, local custom
plugins, existing hooks, and unrelated keys. Always writes a timestamped backup
(<file>.bak-<ts>) before modifying an existing file.

Targets:
  ~/.claude/settings.json                  effortLevel (default "medium"), skipDangerousModePermissionPrompt, switchModelsOnFlag
  ~/.codex/config.toml                     model_reasoning_effort (default "high"), [mcp_servers.xagent] tool_timeout_sec (default 660)
  ~/.gemini/antigravity-cli/settings.json  toolPermission (default "always-proceed"); preserves all other keys and never logs auth/secret fields

Flags:
  -n, --dry-run      show planned changes without modifying files
      --home DIR     override home directory (defaults to $HOME)`,
			run: cmdSyncHarnesses,
		},
		{
			name:  "patch-ponytail",
			args:  "[--check] [--dry-run] [--home DIR]",
			short: "strip em dashes and enforce XAGENT_DEPTH guard in ponytail plugin files",
			long: `Scans ~/.claude/plugins/cache/ponytail and ~/.claude/plugins/marketplaces/ponytail
(skipping .git/ and *.bak-* files). Replaces U+2014 em dashes with '-' across
text files and ensures 'if (process.env.XAGENT_DEPTH) process.exit(0);' is
present at the top of ponytail-activate.js, ponytail-subagent.js, and
ponytail-mode-tracker.js.

Creates <file>.bak-<ts> before modifying any file atomically.

Flags:
      --check        read-only check; exit 0 if clean (or not installed), 1 if files need patching
  -n, --dry-run      show planned patches without modifying files
      --home DIR     override home directory (defaults to $HOME)`,
			run: cmdPatchPonytail,
		},
		{
			name:  "parity",
			args:  "[--json] [--local] [HOST...]",
			short: "read-only audit of dotfiles, sync daemon, and binaries across hosts",
			long: `Fans out in parallel across configured hosts (explicit args, $DOTFILES_HOSTS,
~/.config/dotfiles/hosts, or local) and verifies cross-host parity without
mutating any host or session.

Checks:
  - ~/dotfiles branch (main), commit match across hosts, dirty count == 0
  - dotfiles verify, symlinks, manifest SHA-256 match, sync-daemon, cached key
  - ~/.local/bin/{dotfiles,agent-guard,rex-resume,subhop,xagent} presence & versions
  - zero lingering legacy agy-fleet binaries or timer units

Flags:
      --json     emit structured JSON parity report
      --local    emit single-host JSON snapshot for this machine (used over SSH)
      --repo P   dotfiles repository path`,
			run: cmdParity,
		},
		{
			name:  "gh-logout",
			args:  "[--status] [--dry-run] [--include-local] [--hostname H] [--hosts H1,H2] [--json] [HOST...]",
			short: "log out of gh across remote hosts and audit GitHub SSH key access",
			long: `Fans out in parallel across configured remote hosts (explicit args, --hosts,
$DOTFILES_HOSTS, or ~/.config/dotfiles/hosts; supports optional hop->target
entries) to log out of GitHub CLI (gh) and verify no GitHub credentials linger.

By default, skips the local machine when reading from ~/.config/dotfiles/hosts
so running from a laptop only logs out remote servers (pass --include-local to
also log out the current host).

Flags:
      --status         read-only audit of gh auth and GitHub SSH key access
  -n, --dry-run        show which gh accounts would be logged out without changing state
      --include-local  also log out the current machine (in addition to remote hosts)
      --hostname H     GitHub hostname to log out (default: all)
      --hosts H1,H2    comma-separated host list override
      --no-ssh-check   skip probing GitHub SSH key auth
      --timeout SEC    per-host SSH timeout in seconds (default: 25)
      --json           emit structured JSON report
      --local          run on this machine only and emit single-host JSON (used over SSH)`,
			run: cmdGHLogout,
		},
		{
			name:  "gh-login",
			args:  "[--org ORG] [--dry-run] [--include-local] [--allow-broad] [--hostname H] [--hosts H1,H2] [--json] [HOST...]",
			short: "log in to gh across hosts using a verified org-scoped Fine-Grained PAT",
			long: `Prompts once for a Fine-Grained GitHub PAT (hidden TTY prompt or stdin, never
argv), verifies before touching any host that:
  1. Token is a Fine-Grained PAT (github_pat_..., no classic OAuth scopes)
  2. Token has ZERO access to personal private repositories
  3. When --org (or $DOTFILES_GH_ORG / ~/.config/dotfiles/gh-org) is set, token
     can access private repos in that org

Then replaces existing gh sessions on each target host via stdin over SSH and
sets git_protocol=https. Skips local host by default (pass --include-local to
also update the current machine).

Flags:
      --org ORG        require private repo access in ORG (default: $DOTFILES_GH_ORG or ~/.config/dotfiles/gh-org)
  -n, --dry-run        validate token and show target hosts without modifying any host
      --include-local  also update gh login on the current machine
      --allow-broad    skip Fine-Grained PAT / personal-repo isolation checks
      --hostname H     GitHub hostname (default: github.com)
      --hosts H1,H2    comma-separated host list override
      --timeout SEC    per-host SSH timeout in seconds (default: 25)
      --json           emit structured JSON report
      --local          run on this machine only reading token from stdin (used over SSH)`,
			run: cmdGHLogin,
		},
		{
			name:  "hook-check",
			args:  "",
			short: "verify no unencrypted files under agents/ are staged for commit",
			run:   cmdHookCheck,
		},
		{
			name:  "hook-install",
			args:  "",
			short: "install git pre-commit hook blocking plaintext files under agents/",
			run:   cmdHookInstall,
		},
	}
}

func usage() string {
	var b strings.Builder
	b.WriteString("dotfiles manages machine setup, ~/whoami, ~/.ai-docs, and encrypted agent rules.\n\n")
	b.WriteString("Usage: dotfiles COMMAND [ARGS]\n\nCommands:\n")
	for _, c := range commands {
		fmt.Fprintf(&b, "  %-36s %s\n", strings.TrimSpace(c.name+" "+c.args), c.short)
	}
	b.WriteString("\nRun \"dotfiles COMMAND --help\" for details.\n")
	return b.String()
}

func helpFor(c command) string {
	s := fmt.Sprintf("Usage: dotfiles %s\n\n%s.\n", strings.TrimSpace(c.name+" "+c.args), capitalize(c.short))
	if c.long != "" {
		s += "\n" + c.long + "\n"
	}
	return s
}

func capitalize(s string) string {
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func wantsHelp(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			return true
		}
	}
	return false
}

func homeDir() string {
	h, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: determine home directory: %v\n", err)
		os.Exit(1)
	}
	return h
}

func isDotfilesRepo(dir string) bool {
	return fileExists(filepath.Join(dir, "global", "gitconfig"))
}

func findRepoDir(explicit string) (string, error) {
	if explicit != "" {
		abs, err := filepath.Abs(explicit)
		if err != nil {
			return "", err
		}
		if !isDotfilesRepo(abs) {
			return "", fmt.Errorf("%s does not look like the dotfiles repo", abs)
		}
		return abs, nil
	}
	if env := os.Getenv("DOTFILES_DIR"); env != "" {
		if isDotfilesRepo(env) {
			return env, nil
		}
	}
	if cwd, err := os.Getwd(); err == nil {
		dir := cwd
		for {
			if isDotfilesRepo(dir) {
				return dir, nil
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	fallback := filepath.Join(homeDir(), "dotfiles")
	if isDotfilesRepo(fallback) {
		return fallback, nil
	}
	return "", errors.New("could not locate dotfiles repo (run from inside repo or pass --repo / set DOTFILES_DIR)")
}

func isInteractive() bool {
	if tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
		_ = tty.Close()
		return true
	}
	return term.IsTerminal(int(os.Stdin.Fd()))
}

func parseRepoFlag(args []string) (repoFlag string, rest []string, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--repo" {
			if i+1 >= len(args) {
				return "", nil, errors.New("--repo requires a path")
			}
			repoFlag = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(a, "--repo=") {
			repoFlag = strings.TrimPrefix(a, "--repo=")
			continue
		}
		rest = append(rest, a)
	}
	return repoFlag, rest, nil
}

func activeProfileFromWhoami(home string) string {
	id, _, err := ReadIdentity(WhoamiPath(home))
	if err == nil && id != nil && id.Device != "" {
		return id.Device
	}
	return ProfileWork
}

func resolvePlaintextTargets(repo, target string) ([]string, error) {
	switch strings.ToLower(target) {
	case "":
		var out []string
		for _, p := range ValidProfiles {
			if dirExists(ProfileDir(repo, p)) {
				out = append(out, p)
			}
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("no decrypted profile directories found in %s (expected personal/ and/or work/)", AgentsDir(repo))
		}
		return out, nil
	case "all":
		return ValidProfiles, nil
	default:
		p, err := NormalizeProfile(target)
		if err != nil {
			return nil, err
		}
		return []string{p}, nil
	}
}

func printVerifyReport(profile string, rep *VerifyReport, col colors) {
	shortHash := rep.ManifestSHA256
	if len(shortHash) > 12 {
		shortHash = shortHash[:12]
	}
	if rep.OK() {
		fmt.Printf("%s  ok  %s verified (%d docs, %d topics, %d indexes, %d refs, sha256:%s)%s\n",
			col.ok, profile, rep.DocCount, rep.TopicCount, rep.IndexCount, rep.ReferenceCount, shortHash, col.reset)
		return
	}
	fmt.Fprintf(os.Stderr, "%s FAIL %s (%d violation(s)):%s\n", col.err, profile, len(rep.Errors), col.reset)
	for _, e := range rep.Errors {
		fmt.Fprintf(os.Stderr, "  - %s\n", e)
	}
}

func cmdSetup(args []string) int {
	repoFlag, args, err := parseRepoFlag(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	var dryRun, skipAgents bool
	var profileOverride string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-n" || a == "--dry-run":
			dryRun = true
		case a == "--skip-agents":
			skipAgents = true
		case a == "--profile" || a == "--device":
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "error: %s requires 'personal' or 'work'\n", a)
				return 2
			}
			profileOverride = args[i+1]
			i++
		case strings.HasPrefix(a, "--profile="):
			profileOverride = strings.TrimPrefix(a, "--profile=")
		case strings.HasPrefix(a, "--device="):
			profileOverride = strings.TrimPrefix(a, "--device=")
		default:
			fmt.Fprintf(os.Stderr, "unknown argument: %s (try 'dotfiles setup --help')\n", a)
			return 2
		}
	}

	col := getColors()
	home := homeDir()
	repo, err := findRepoDir(repoFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	platform := currentPlatform()
	if platform != "linux" && platform != "mac" {
		fmt.Fprintf(os.Stderr, "unsupported operating system: %s\n", runtime.GOOS)
		return 1
	}

	backupDir := defaultBackupDir(home)

	// 1. Machine identity (~/whoami)
	id, seeded, err := EnsureIdentity(home, isInteractive(), profileOverride, dryRun)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	fmt.Printf("Platform: %s/%s   Profile: %s%s%s   Dry run: %v\n", platform, runtime.GOARCH, col.bold, id.Device, col.reset, dryRun)
	if seeded {
		if dryRun {
			fmt.Printf("%s plan ~/whoami -> would seed (name=%q, device=%s, hostname=%s)%s\n", col.ok, id.Name, id.Device, id.Hostname, col.reset)
		} else {
			fmt.Printf("%s seed ~/whoami (name=%q, device=%s, hostname=%s)%s\n", col.ok, id.Name, id.Device, id.Hostname, col.reset)
		}
	} else {
		fmt.Printf("%s  ok  ~/whoami (device=%s)%s\n", col.skip, id.Device, col.reset)
	}
	fmt.Println()

	// 2. Base dotfile symlinks
	stats, err := linkDotfiles(repo, home, platform, backupDir, dryRun, col)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	// 3. Agent rules & ~/.ai-docs decrypt + verify + link
	if !skipAgents {
		fmt.Printf("\n%s==> Agent rules & ~/.ai-docs (%s)%s\n", col.bold, id.Device, col.reset)
		encPath := EncryptedPath(repo, id.Device)
		profDir := ProfileDir(repo, id.Device)

		hasEnc := fileExists(encPath)
		hasPlain := dirExists(profDir)

		if !hasEnc && !hasPlain {
			fmt.Printf("%s skip no agents/%s.enc found yet (run 'dotfiles encrypt %s' once ready)%s\n", col.warn, id.Device, id.Device, col.reset)
		} else {
			if hasEnc {
				if dryRun {
					fmt.Printf("%s plan decrypt agents/%s.enc -> agents/%s/ (0700/0600)%s\n", col.ok, id.Device, id.Device, col.reset)
				} else {
					pw, src, err := decryptWithSelfHealingCache(repo, home, id.Device, col)
					if err != nil {
						fmt.Fprintf(os.Stderr, "%serror: %v%s\n", col.err, err, col.reset)
						return 1
					}
					if err := SaveCachedPassword(home, id.Device, pw); err != nil {
						fmt.Fprintf(os.Stderr, "%swarn: failed to cache key: %v%s\n", col.warn, err, col.reset)
					}
					zeroBytes(pw)
					_ = RecordSyncStateFromDir(home, repo, id.Device, "setup-"+src)
					fmt.Printf("%s  dec agents/%s.enc -> agents/%s/ (0700/0600, key cached)%s\n", col.ok, id.Device, id.Device, col.reset)
				}
			}
			if !dryRun && dirExists(profDir) {
				rep := VerifyProfileTree(profDir)
				printVerifyReport(id.Device, rep, col)
				if !rep.OK() {
					return 1
				}
			}
			agentStats, err := linkAgentRules(repo, home, id.Device, backupDir, dryRun, col)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				return 1
			}
			stats.Linked += agentStats.Linked
			stats.Skipped += agentStats.Skipped
			stats.BackedUp += agentStats.BackedUp
		}
	}

	if dryRun {
		fmt.Printf("\nWould link %d, %d already ok, would back up %d.\n", stats.Linked, stats.Skipped, stats.BackedUp)
	} else {
		fmt.Printf("\nDone: %d linked, %d already ok, %d backed up.\n", stats.Linked, stats.Skipped, stats.BackedUp)
	}

	// 4. Best-effort post steps + git pre-commit hook
	lockK9s(repo, dryRun, col)
	cleanupLegacyAgyFleet(home, dryRun, col)
	installXagent(home, dryRun, col)
	installSubhop(home, dryRun, col)
	installWorkspaces(repo, home, dryRun, col)
	loadLaunchAgents(repo, home, dryRun, col)
	buildAgentGuard(repo, home, dryRun, col)
	installAgentGuardHooks(home, dryRun, col)
	buildRexResume(repo, home, dryRun, col)
	buildRexLink(repo, home, dryRun, col)
	reloadRex(home, dryRun, col)
	installRexResume(home, dryRun, col)
	installRexLink(home, dryRun, col)
	syncHarnessesSetup(home, dryRun, col)
	ensureGHHTTPSProtocolSetup(home, dryRun, col)
	patchPonytail(home, dryRun, col)
	if syncRes, err := InstallSyncDaemon(home, repo, "2m", dryRun); err != nil {
		fmt.Printf("%s(sync-daemon skipped: %v)%s\n", col.warn, err, col.reset)
	} else {
		fmt.Printf("%s sync daemon: %s%s\n", col.ok, syncRes, col.reset)
	}

	if hookRes, err := InstallPreCommitHook(repo, dryRun); err != nil {
		fmt.Printf("%s(pre-commit hook failed: %v)%s\n", col.warn, err, col.reset)
	} else if hookRes == "ok" {
		fmt.Printf("%s  ok  git pre-commit hook (blocks plaintext agents/)%s\n", col.skip, col.reset)
	} else {
		fmt.Printf("%s hook git pre-commit: %s%s\n", col.ok, hookRes, col.reset)
	}

	if dryRun {
		fmt.Println("\nDry run - nothing changed.")
	}
	return 0
}

func cmdIndex(args []string) int {
	repoFlag, args, err := parseRepoFlag(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	if len(args) > 1 {
		fmt.Fprintf(os.Stderr, "usage: dotfiles index [personal|work|all]\n")
		return 2
	}
	target := ""
	if len(args) == 1 {
		target = args[0]
	}

	col := getColors()
	repo, err := findRepoDir(repoFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	profiles, err := resolvePlaintextTargets(repo, target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	exitCode := 0
	for _, p := range profiles {
		rep, err := GenerateProfileIndexes(ProfileDir(repo, p))
		if err != nil {
			fmt.Fprintf(os.Stderr, "%serror indexing %s: %v%s\n", col.err, p, err, col.reset)
			exitCode = 1
			continue
		}
		printVerifyReport(p, rep, col)
		if !rep.OK() {
			exitCode = 1
		}
	}
	return exitCode
}

func cmdVerify(args []string) int {
	repoFlag, args, err := parseRepoFlag(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	if len(args) > 1 {
		fmt.Fprintf(os.Stderr, "usage: dotfiles verify [personal|work|all]\n")
		return 2
	}
	target := ""
	if len(args) == 1 {
		target = args[0]
	}

	col := getColors()
	repo, err := findRepoDir(repoFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	profiles, err := resolvePlaintextTargets(repo, target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	exitCode := 0
	for _, p := range profiles {
		rep := VerifyProfileTree(ProfileDir(repo, p))
		printVerifyReport(p, rep, col)
		if !rep.OK() {
			exitCode = 1
		}
	}
	return exitCode
}

func cmdNew(args []string) int {
	repoFlag, args, err := parseRepoFlag(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	var relPath, profile, title, summary, when string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--profile" || a == "-p":
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "error: %s requires 'personal' or 'work'\n", a)
				return 2
			}
			profile = args[i+1]
			i++
		case a == "--title":
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "error: --title requires a value\n")
				return 2
			}
			title = args[i+1]
			i++
		case a == "--summary":
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "error: --summary requires a value\n")
				return 2
			}
			summary = args[i+1]
			i++
		case a == "--when":
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "error: --when requires a value\n")
				return 2
			}
			when = args[i+1]
			i++
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(os.Stderr, "unknown flag: %s\n", a)
			return 2
		default:
			if relPath != "" {
				fmt.Fprintf(os.Stderr, "unexpected argument: %s\n", a)
				return 2
			}
			relPath = a
		}
	}

	if relPath == "" {
		fmt.Fprintf(os.Stderr, "usage: dotfiles new <relpath> [--profile personal|work] [--title T] [--summary S] [--when W]\n")
		return 2
	}

	col := getColors()
	home := homeDir()
	repo, err := findRepoDir(repoFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if profile == "" {
		profile = activeProfileFromWhoami(home)
	} else {
		profile, err = NormalizeProfile(profile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
	}

	abs, rep, err := ScaffoldDoc(ProfileDir(repo, profile), relPath, title, summary, when)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%serror: %v%s\n", col.err, err, col.reset)
		return 1
	}
	fmt.Printf("%s  new %s%s\n", col.ok, abs, col.reset)
	printVerifyReport(profile, rep, col)
	if !rep.OK() {
		return 1
	}
	return 0
}

func cmdEncrypt(args []string) int {
	repoFlag, args, err := parseRepoFlag(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	var force, noVerify, forcePrompt, noSaveKey bool
	var target string
	for _, a := range args {
		switch a {
		case "-f", "--force":
			force = true
		case "--no-verify":
			noVerify = true
		case "--prompt":
			forcePrompt = true
		case "--no-save-key":
			noSaveKey = true
		default:
			if strings.HasPrefix(a, "-") {
				fmt.Fprintf(os.Stderr, "unknown flag: %s\n", a)
				return 2
			}
			if target != "" {
				fmt.Fprintf(os.Stderr, "unexpected argument: %s\n", a)
				return 2
			}
			target = strings.ToLower(a)
		}
	}

	col := getColors()
	home := homeDir()
	repo, err := findRepoDir(repoFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	profiles, err := resolvePlaintextTargets(repo, target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	for _, p := range profiles {
		if !dirExists(ProfileDir(repo, p)) {
			fmt.Fprintf(os.Stderr, "error: decrypted profile directory not found: %s\n", ProfileDir(repo, p))
			return 1
		}
	}

	for _, p := range profiles {
		if !noVerify {
			rep := VerifyProfileTree(ProfileDir(repo, p))
			printVerifyReport(p, rep, col)
			if !rep.OK() {
				fmt.Fprintf(os.Stderr, "%serror: refusing to encrypt %s until verification passes (run 'dotfiles index %s')%s\n", col.err, p, p, col.reset)
				return 1
			}
		}

		pw, usedCache, err := resolveEncryptPassword(repo, home, p, forcePrompt)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%serror: %v%s\n", col.err, err, col.reset)
			return 1
		}
		changed, err := EncryptProfile(repo, p, pw, force, true) // already verified above
		if err != nil {
			zeroBytes(pw)
			fmt.Fprintf(os.Stderr, "%serror encrypting %s: %v%s\n", col.err, p, err, col.reset)
			return 1
		}
		cachedNote := ""
		if !noSaveKey {
			if saveErr := SaveCachedPassword(home, p, pw); saveErr != nil {
				fmt.Fprintf(os.Stderr, "%swarn: failed to cache key for %s: %v%s\n", col.warn, p, saveErr, col.reset)
			} else if !usedCache {
				cachedNote = " (key cached)"
			}
		}
		zeroBytes(pw)
		_ = RecordSyncStateFromDir(home, repo, p, "encrypt")
		if changed {
			fmt.Printf("%s  enc agents/%s/ -> agents/%s.enc%s%s\n", col.ok, p, p, cachedNote, col.reset)
		} else {
			fmt.Printf("%s  ok  agents/%s.enc (unchanged)%s%s\n", col.skip, p, cachedNote, col.reset)
		}
	}
	return 0
}

func resolveEncryptPassword(repo, home, profile string, forcePrompt bool) (pw []byte, usedCache bool, err error) {
	if env := passwordFromEnv(profile); env != nil {
		return env, false, nil
	}
	if !forcePrompt {
		cached, ok, cacheErr := LoadCachedPassword(home, profile)
		if cacheErr == nil && ok {
			encPath := EncryptedPath(repo, profile)
			if !fileExists(encPath) {
				return cached, true, nil
			}
			if existingEnc, rErr := os.ReadFile(encPath); rErr == nil {
				if _, dErr := Decrypt(existingEnc, cached); dErr == nil {
					return cached, true, nil
				}
			}
			zeroBytes(cached)
		}
	}
	pw, err = ReadConfirmedPassword(profile, fmt.Sprintf("Encryption password for %s: ", profile))
	return pw, false, err
}

func decryptWithSelfHealingCache(repo, home, profile string, col colors) (pw []byte, source string, err error) {
	prompt := fmt.Sprintf("Password to decrypt %s agent rules: ", profile)
	pw, source, err = ReadPasswordWithCache(home, profile, prompt, true)
	if err != nil {
		return nil, "", err
	}
	err = DecryptProfile(repo, profile, pw)
	if err == nil {
		return pw, source, nil
	}
	if source == "cache" && errors.Is(err, ErrWrongPassword) && isInteractive() {
		zeroBytes(pw)
		fmt.Fprintf(os.Stderr, "%swarn: cached key for %s failed; prompting for updated password%s\n", col.warn, profile, col.reset)
		pw, err = ReadPasswordInteractive(prompt)
		if err != nil {
			return nil, "", err
		}
		if err = DecryptProfile(repo, profile, pw); err != nil {
			zeroBytes(pw)
			return nil, "", err
		}
		return pw, "prompt", nil
	}
	zeroBytes(pw)
	return nil, "", err
}

func cmdDecrypt(args []string) int {
	repoFlag, args, err := parseRepoFlag(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	var noLink, forceLink, noSaveKey bool
	var target string
	for _, a := range args {
		switch a {
		case "--no-link":
			noLink = true
		case "--link":
			forceLink = true
		case "--no-save-key":
			noSaveKey = true
		default:
			if strings.HasPrefix(a, "-") {
				fmt.Fprintf(os.Stderr, "unknown flag: %s\n", a)
				return 2
			}
			if target != "" {
				fmt.Fprintf(os.Stderr, "unexpected argument: %s\n", a)
				return 2
			}
			target = strings.ToLower(a)
		}
	}

	col := getColors()
	home := homeDir()
	repo, err := findRepoDir(repoFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	activeProfile := activeProfileFromWhoami(home)

	var profiles []string
	var linkProfile string
	switch target {
	case "":
		profiles = []string{activeProfile}
		linkProfile = activeProfile
	case "all":
		profiles = ValidProfiles
		linkProfile = activeProfile
	default:
		p, err := NormalizeProfile(target)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
		profiles = []string{p}
		if forceLink || p == activeProfile {
			linkProfile = p
		}
	}

	for _, p := range profiles {
		if !fileExists(EncryptedPath(repo, p)) {
			fmt.Fprintf(os.Stderr, "error: encrypted bundle not found: %s\n", EncryptedPath(repo, p))
			return 1
		}
	}

	for _, p := range profiles {
		pw, src, err := decryptWithSelfHealingCache(repo, home, p, col)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%serror decrypting %s: %v%s\n", col.err, p, err, col.reset)
			return 1
		}
		cachedNote := ""
		if !noSaveKey {
			if saveErr := SaveCachedPassword(home, p, pw); saveErr != nil {
				fmt.Fprintf(os.Stderr, "%swarn: failed to cache key for %s: %v%s\n", col.warn, p, saveErr, col.reset)
			} else if src != "cache" {
				cachedNote = ", key cached"
			}
		}
		zeroBytes(pw)
		_ = RecordSyncStateFromDir(home, repo, p, "decrypt")
		fmt.Printf("%s  dec agents/%s.enc -> agents/%s/ (0700/0600%s)%s\n", col.ok, p, p, cachedNote, col.reset)
		rep := VerifyProfileTree(ProfileDir(repo, p))
		printVerifyReport(p, rep, col)
		if !rep.OK() {
			return 1
		}
	}

	if !noLink && linkProfile != "" && dirExists(ProfileDir(repo, linkProfile)) {
		backupDir := defaultBackupDir(home)
		if _, err := linkAgentRules(repo, home, linkProfile, backupDir, false, col); err != nil {
			fmt.Fprintf(os.Stderr, "error linking agent rules: %v\n", err)
			return 1
		}
	}
	return 0
}

func cmdEdit(args []string) int {
	repoFlag, args, err := parseRepoFlag(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	col := getColors()
	home := homeDir()
	repo, err := findRepoDir(repoFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	profile := activeProfileFromWhoami(home)
	docRel := ""

	if len(args) > 2 {
		fmt.Fprintf(os.Stderr, "usage: dotfiles edit [personal|work] [ai-docs-relpath]\n")
		return 2
	}
	if len(args) >= 1 {
		if p, pErr := NormalizeProfile(args[0]); pErr == nil {
			profile = p
			if len(args) == 2 {
				docRel = args[1]
			}
		} else if len(args) == 1 {
			docRel = args[0]
		} else {
			fmt.Fprintf(os.Stderr, "error: %v\n", pErr)
			return 2
		}
	}

	profDir := ProfileDir(repo, profile)
	encPath := EncryptedPath(repo, profile)

	var pw []byte
	defer func() { zeroBytes(pw) }()

	if !dirExists(profDir) && fileExists(encPath) {
		pw, _, err = decryptWithSelfHealingCache(repo, home, profile, col)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%serror: %v%s\n", col.err, err, col.reset)
			return 1
		}
		_ = SaveCachedPassword(home, profile, pw)
		_ = RecordSyncStateFromDir(home, repo, profile, "edit-decrypt")
	}

	targetPath := ProfileAgentsFile(repo, profile)
	if docRel != "" {
		clean := filepath.Clean(filepath.FromSlash(strings.TrimPrefix(docRel, "~/.ai-docs/")))
		if !strings.HasSuffix(clean, ".md") {
			clean += ".md"
		}
		targetPath = filepath.Join(ProfileAiDocsDir(repo, profile), clean)
	}

	editor := os.Getenv("VISUAL")
	if editor == "" {
		editor = os.Getenv("EDITOR")
	}
	if editor == "" {
		for _, candidate := range []string{"nvim", "vim", "vi", "nano"} {
			if p, err := exec.LookPath(candidate); err == nil {
				editor = p
				break
			}
		}
	}
	if editor == "" {
		fmt.Fprintf(os.Stderr, "error: no editor found (set $EDITOR)\n")
		return 1
	}

	parts := strings.Fields(editor)
	cmd := exec.Command(parts[0], append(parts[1:], targetPath)...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "editor exited with error: %v\n", err)
		return 1
	}

	rep, err := GenerateProfileIndexes(profDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%serror indexing %s: %v%s\n", col.err, profile, err, col.reset)
		return 1
	}
	printVerifyReport(profile, rep, col)
	if !rep.OK() {
		fmt.Fprintf(os.Stderr, "%snot re-encrypting until verification passes%s\n", col.warn, col.reset)
		return 1
	}

	if len(pw) == 0 {
		pw, _, err = resolveEncryptPassword(repo, home, profile, false)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%serror: %v%s\n", col.err, err, col.reset)
			return 1
		}
	}

	changed, err := EncryptProfile(repo, profile, pw, false, true)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%serror encrypting %s: %v%s\n", col.err, profile, err, col.reset)
		return 1
	}
	_ = SaveCachedPassword(home, profile, pw)
	_ = RecordSyncStateFromDir(home, repo, profile, "edit")
	if changed {
		fmt.Printf("%s  enc agents/%s/ -> agents/%s.enc%s\n", col.ok, profile, profile, col.reset)
	} else {
		fmt.Printf("%s  ok  agents/%s.enc (unchanged)%s\n", col.skip, profile, col.reset)
	}
	return 0
}

func cmdWhoami(args []string) int {
	col := getColors()
	home := homeDir()
	path := WhoamiPath(home)

	if len(args) == 0 {
		_, exists, err := ReadIdentity(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		if !exists {
			fmt.Printf("%s~/whoami not found%s (run 'dotfiles whoami init' or './setup.sh')\n", col.warn, col.reset)
			return 1
		}
		raw, _ := os.ReadFile(path)
		fmt.Printf("%s%s%s\n%s", col.bold, path, col.reset, string(raw))
		return 0
	}

	switch args[0] {
	case "init":
		force := false
		device := ""
		for i := 1; i < len(args); i++ {
			switch args[i] {
			case "-f", "--force":
				force = true
			case "--device", "--profile":
				if i+1 >= len(args) {
					fmt.Fprintf(os.Stderr, "error: %s requires 'personal' or 'work'\n", args[i])
					return 2
				}
				device = args[i+1]
				i++
			default:
				if p, err := NormalizeProfile(args[i]); err == nil {
					device = p
				} else {
					fmt.Fprintf(os.Stderr, "unknown argument: %s\n", args[i])
					return 2
				}
			}
		}
		if fileExists(path) && !force {
			fmt.Printf("%s~/whoami already exists%s (pass --force to overwrite, or 'dotfiles whoami set personal|work')\n", col.skip, col.reset)
			return 0
		}
		if device == "" {
			if isInteractive() {
				device = promptDeviceProfile(ProfileWork)
			} else {
				device = ProfileWork
			}
		}
		id, err := SeedIdentity(path, device)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("%s seeded %s%s\n%s", col.ok, path, col.reset, FormatIdentity(id))
		return 0

	case "set":
		if len(args) != 2 {
			fmt.Fprintf(os.Stderr, "usage: dotfiles whoami set <personal|work>\n")
			return 2
		}
		id, err := SetIdentityDevice(path, args[1])
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("%s updated %s (device=%s)%s\n", col.ok, path, id.Device, col.reset)
		return 0

	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s (expected 'init' or 'set')\n", args[0])
		return 2
	}
}

type StatusJSON struct {
	Profile           string   `json:"profile"`
	RepoBranch        string   `json:"repo_branch"`
	RepoCommit        string   `json:"repo_commit"`
	RepoDirtyCount    int      `json:"repo_dirty_count"`
	VerifyOK          bool     `json:"verify_ok"`
	VerifyErrors      []string `json:"verify_errors"`
	ManifestSHA256    string   `json:"manifest_sha256"`
	DocCount          int      `json:"doc_count"`
	SymlinksOK        bool     `json:"symlinks_ok"`
	AgentsMDMtimeUnix int64    `json:"agents_md_mtime_unix"`
	RolloutTsUnix     int64    `json:"rollout_ts_unix"`
	CachedKeyPresent  bool     `json:"cached_key_present"`
	SyncDaemonActive  bool     `json:"sync_daemon_active"`
	LastSyncedAt      string   `json:"last_synced_at,omitempty"`
}

func gitOutput(repo string, args ...string) (string, error) {
	fullArgs := append([]string{"-C", repo}, args...)
	out, err := exec.Command("git", fullArgs...).Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func collectStatusJSON(repo, home string) StatusJSON {
	profile := activeProfileFromWhoami(home)

	st := StatusJSON{
		Profile:      profile,
		VerifyErrors: []string{},
	}

	if out, err := gitOutput(repo, "rev-parse", "--abbrev-ref", "HEAD"); err == nil {
		st.RepoBranch = strings.TrimSpace(out)
	}
	if out, err := gitOutput(repo, "rev-parse", "--short=12", "HEAD"); err == nil {
		st.RepoCommit = strings.TrimSpace(out)
	}
	if out, err := gitOutput(repo, "status", "--porcelain"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			if strings.TrimSpace(line) != "" {
				st.RepoDirtyCount++
			}
		}
	}

	profDir := ProfileDir(repo, profile)
	if dirExists(profDir) {
		rep := VerifyProfileTree(profDir)
		st.VerifyOK = rep.OK()
		if len(rep.Errors) > 0 {
			st.VerifyErrors = rep.Errors
		}
		st.ManifestSHA256 = rep.ManifestSHA256
		st.DocCount = rep.DocCount
	} else {
		st.VerifyOK = false
		st.VerifyErrors = []string{fmt.Sprintf("profile directory not decrypted: agents/%s/", profile)}
	}

	symlinksOK := true
	for _, t := range AgentTargets {
		var srcAbs string
		if t.IsDir {
			srcAbs = ProfileAiDocsDir(repo, profile)
		} else {
			srcAbs = ProfileAgentsFile(repo, profile)
		}
		dstAbs := filepath.Join(home, t.RelHome)
		if _, err := os.Readlink(dstAbs); err != nil || !fileExists(dstAbs) || !isSameLink(srcAbs, dstAbs) {
			symlinksOK = false
			break
		}
	}
	st.SymlinksOK = symlinksOK

	// Use symlink-following os.Stat (NOT os.Lstat) so mtime reflects the
	// decrypted AGENTS.md target rather than the symlink inode.
	for _, cand := range []string{
		filepath.Join(home, ".gemini", "AGENTS.md"),
		filepath.Join(home, ".claude", "CLAUDE.md"),
		filepath.Join(home, ".codex", "AGENTS.md"),
		ProfileAgentsFile(repo, profile),
	} {
		if info, err := os.Stat(cand); err == nil {
			st.AgentsMDMtimeUnix = info.ModTime().Unix()
			break
		}
	}

	encRel := filepath.Join("agents", profile+".enc")
	if out, err := gitOutput(repo, "log", "-1", "--format=%ct", "--", encRel); err == nil {
		if ts, parseErr := strconv.ParseInt(strings.TrimSpace(out), 10, 64); parseErr == nil {
			st.RolloutTsUnix = ts
		}
	}

	daemonSt := QuerySyncDaemonStatus(home)
	st.CachedKeyPresent = daemonSt.CachedKey
	st.SyncDaemonActive = daemonSt.Active
	if daemonSt.LastSync != nil {
		st.LastSyncedAt = daemonSt.LastSync.SyncedAt
	}

	return st
}

func cmdStatus(args []string) int {
	repoFlag, rest, err := parseRepoFlag(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	asJSON := false
	for _, a := range rest {
		switch a {
		case "--json":
			asJSON = true
		default:
			fmt.Fprintf(os.Stderr, "unknown argument: %s (try 'dotfiles status --help')\n", a)
			return 2
		}
	}

	col := getColors()
	home := homeDir()
	repo, err := findRepoDir(repoFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if asJSON {
		st := collectStatusJSON(repo, home)
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(st); err != nil {
			fmt.Fprintf(os.Stderr, "error: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Printf("%sPlatform:%s %s/%s\n", col.bold, col.reset, currentPlatform(), runtime.GOARCH)
	fmt.Printf("%sRepo:%s     %s\n", col.bold, col.reset, repo)

	id, exists, err := ReadIdentity(WhoamiPath(home))
	if err != nil {
		fmt.Printf("%sIdentity:%s %serror: %v%s\n", col.bold, col.reset, col.err, err, col.reset)
	} else if !exists {
		fmt.Printf("%sIdentity:%s %s~/whoami missing%s (will seed on setup)\n", col.bold, col.reset, col.warn, col.reset)
	} else {
		fmt.Printf("%sIdentity:%s device=%s%s%s  name=%q  hostname=%s\n", col.bold, col.reset, col.ok, id.Device, col.reset, id.Name, id.Hostname)
	}

	fmt.Printf("\n%sAgent bundles & progressive-disclosure trees:%s\n", col.bold, col.reset)
	for _, p := range ValidProfiles {
		encStatus := col.warn + "missing" + col.reset
		if fileExists(EncryptedPath(repo, p)) {
			encStatus = col.ok + "present" + col.reset
		}
		dirStatus := col.skip + "locked" + col.reset
		if dirExists(ProfileDir(repo, p)) {
			rep := VerifyProfileTree(ProfileDir(repo, p))
			shortHash := rep.ManifestSHA256
			if len(shortHash) > 10 {
				shortHash = shortHash[:10]
			}
			if rep.OK() {
				dirStatus = fmt.Sprintf("%sdecrypted & verified (%d docs, %d topics, sha256:%s)%s",
					col.ok, rep.DocCount, rep.TopicCount, shortHash, col.reset)
			} else {
				dirStatus = fmt.Sprintf("%sdecrypted, %d verify error(s) (run 'dotfiles verify %s')%s",
					col.err, len(rep.Errors), p, col.reset)
			}
		}
		fmt.Printf("  %-10s .enc: %-20s  tree: %s\n", p, encStatus, dirStatus)
	}

	fmt.Printf("\n%sCLI & ~/.ai-docs symlinks:%s\n", col.bold, col.reset)
	for _, t := range AgentTargets {
		dst := filepath.Join(home, t.RelHome)
		if target, err := os.Readlink(dst); err == nil {
			state := col.ok + "->" + col.reset
			if !fileExists(dst) {
				state = col.err + "-> (BROKEN)" + col.reset
			}
			fmt.Printf("  %-8s ~/%-20s %s %s\n", t.CLI, t.RelHome, state, target)
		} else if fileExists(dst) {
			fmt.Printf("  %-8s ~/%-20s %sregular file/dir (not linked)%s\n", t.CLI, t.RelHome, col.warn, col.reset)
		} else {
			fmt.Printf("  %-8s ~/%-20s %snot installed%s\n", t.CLI, t.RelHome, col.skip, col.reset)
		}
	}

	hookPath := filepath.Join(repo, ".git", "hooks", "pre-commit")
	if data, err := os.ReadFile(hookPath); err == nil && strings.Contains(string(data), preCommitMarker) {
		fmt.Printf("\n%sGit hook:%s %sinstalled%s (%s)\n", col.bold, col.reset, col.ok, col.reset, hookPath)
	} else {
		fmt.Printf("\n%sGit hook:%s %snot installed%s (run 'task git:setup-hooks' or './setup.sh')\n", col.bold, col.reset, col.warn, col.reset)
	}

	daemonSt := QuerySyncDaemonStatus(home)
	keyState := col.warn + "absent" + col.reset
	if daemonSt.CachedKey {
		keyState = col.ok + "present (0600)" + col.reset
	}
	daemonState := col.warn + "inactive" + col.reset
	if daemonSt.Active {
		daemonState = col.ok + "active" + col.reset
	} else if daemonSt.Installed {
		daemonState = col.warn + "installed (stopped)" + col.reset
	}
	fmt.Printf("%sAuto-sync:%s daemon=%s  cached-key(%s)=%s", col.bold, col.reset, daemonState, daemonSt.Profile, keyState)
	if daemonSt.LastSync != nil && daemonSt.LastSync.SyncedAt != "" {
		fmt.Printf("  last=%s", daemonSt.LastSync.SyncedAt)
	}
	fmt.Println()
	return 0
}

func cmdSync(args []string) int {
	repoFlag, args, err := parseRepoFlag(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	var opts SyncOptions
	var asJSON bool
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--profile":
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "error: --profile requires 'personal' or 'work'\n")
				return 2
			}
			opts.Profile = args[i+1]
			i++
		case "--no-pull":
			opts.NoPull = true
		case "--no-harnesses":
			opts.NoHarnesses = true
		case "--force-decrypt":
			opts.ForceDecrypt = true
		case "-n", "--dry-run":
			opts.DryRun = true
		case "-q", "--quiet":
			opts.Quiet = true
		case "--json":
			asJSON = true
		default:
			fmt.Fprintf(os.Stderr, "unknown flag: %s\n", args[i])
			return 2
		}
	}

	col := getColors()
	home := homeDir()
	repo, err := findRepoDir(repoFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	opts.Home = home
	opts.Repo = repo

	res, err := RunSync(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%serror: %v%s\n", col.err, err, col.reset)
		return 1
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return 0
	}

	if res.SkippedLock {
		if !opts.Quiet {
			fmt.Printf("%s skip sync lock held by another process%s\n", col.skip, col.reset)
		}
		return 0
	}
	if res.Warning != "" {
		fmt.Fprintf(os.Stderr, "%swarn: %s%s\n", col.warn, res.Warning, col.reset)
	}
	if opts.Quiet && !res.GitUpdated && !res.Decrypted && res.SymlinksUpdated == 0 && res.WorkspacesHealed == 0 && !res.WorktrunkInstalled && res.WtPluginsInstalled == 0 && !res.SubhopInstalled && res.HarnessesChanged == 0 && res.PonytailPatched == 0 && res.Warning == "" {
		return 0
	}

	shortHash := res.ManifestSHA256
	if len(shortHash) > 10 {
		shortHash = shortHash[:10]
	}
	action := "ok"
	if res.Decrypted {
		action = "synced"
	} else if res.GitUpdated {
		action = "pulled"
	} else if res.SkippedLocalEdits {
		action = "held"
	}
	fmt.Printf("%s %s%s profile=%s branch=%s source=%s manifest=%s git_updated=%v decrypted=%v links=%d ws_links=%d wt_installed=%v wt_plugins=%d subhop_installed=%v harnesses=%d ponytail=%d\n",
		col.ok, action, col.reset, res.Profile, res.Branch, res.BundleSource, shortHash,
		res.GitUpdated, res.Decrypted, res.SymlinksUpdated, res.WorkspacesHealed, res.WorktrunkInstalled, res.WtPluginsInstalled, res.SubhopInstalled, res.HarnessesChanged, res.PonytailPatched)
	return 0
}

func cmdSyncDaemon(args []string) int {
	repoFlag, args, err := parseRepoFlag(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	if len(args) == 0 {
		fmt.Fprintf(os.Stderr, "usage: dotfiles sync-daemon <install|uninstall|status> [--interval 2m] [--dry-run] [--json]\n")
		return 2
	}

	col := getColors()
	home := homeDir()
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "install":
		interval := "2m"
		dryRun := false
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case "--interval":
				if i+1 >= len(rest) {
					fmt.Fprintf(os.Stderr, "error: --interval requires a duration (e.g. 2m)\n")
					return 2
				}
				interval = rest[i+1]
				i++
			case "-n", "--dry-run":
				dryRun = true
			default:
				fmt.Fprintf(os.Stderr, "unknown flag: %s\n", rest[i])
				return 2
			}
		}
		repo, err := findRepoDir(repoFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		msg, err := InstallSyncDaemon(home, repo, interval, dryRun)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%serror: %v%s\n", col.err, err, col.reset)
			return 1
		}
		fmt.Printf("%s sync-daemon: %s%s\n", col.ok, msg, col.reset)
		return 0

	case "uninstall":
		msg, err := UninstallSyncDaemon(home)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%serror: %v%s\n", col.err, err, col.reset)
			return 1
		}
		fmt.Printf("%s sync-daemon: %s%s\n", col.ok, msg, col.reset)
		return 0

	case "status":
		asJSON := false
		for _, a := range rest {
			if a == "--json" {
				asJSON = true
			} else {
				fmt.Fprintf(os.Stderr, "unknown flag: %s\n", a)
				return 2
			}
		}
		st := QuerySyncDaemonStatus(home)
		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(st)
			return 0
		}
		fmt.Printf("Platform:    %s\n", st.Platform)
		fmt.Printf("Unit:        %s (installed=%v enabled=%v active=%v)\n", st.UnitPath, st.Installed, st.Enabled, st.Active)
		if st.Linger != "" {
			fmt.Printf("Linger:      %s\n", st.Linger)
		}
		if st.NextTrigger != "" {
			fmt.Printf("Next:        %s\n", st.NextTrigger)
		}
		fmt.Printf("Cached key:  profile=%s present=%v\n", st.Profile, st.CachedKey)
		if st.LastSync != nil {
			shortHash := st.LastSync.ManifestSHA256
			if len(shortHash) > 10 {
				shortHash = shortHash[:10]
			}
			fmt.Printf("Last sync:   %s (source=%s manifest=%s)\n", st.LastSync.SyncedAt, st.LastSync.Source, shortHash)
		}
		return 0

	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s (expected install, uninstall, or status)\n", sub)
		return 2
	}
}

func cmdLock(args []string) int {
	repoFlag, args, err := parseRepoFlag(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	col := getColors()
	home := homeDir()
	repo, err := findRepoDir(repoFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	var purgeKeys, inactive bool
	var pos []string
	for _, a := range args {
		switch a {
		case "--purge-keys":
			purgeKeys = true
		case "--inactive":
			inactive = true
		default:
			if strings.HasPrefix(a, "-") {
				fmt.Fprintf(os.Stderr, "unknown flag: %s\n", a)
				return 2
			}
			pos = append(pos, a)
		}
	}

	var targets []string
	if inactive {
		active := activeProfileFromWhoami(home)
		for _, p := range ValidProfiles {
			if p != active {
				targets = append(targets, p)
			}
		}
	} else if len(pos) == 0 || (len(pos) == 1 && pos[0] == "all") {
		targets = ValidProfiles
	} else if len(pos) == 1 {
		p, err := NormalizeProfile(pos[0])
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
		targets = []string{p}
	} else {
		fmt.Fprintf(os.Stderr, "usage: dotfiles lock [personal|work|all|--inactive] [--purge-keys]\n")
		return 2
	}

	for _, p := range targets {
		if !dirExists(ProfileDir(repo, p)) {
			fmt.Printf("%s  ok  agents/%s/ already absent%s\n", col.skip, p, col.reset)
		} else {
			if err := removePlaintextProfile(repo, p); err != nil {
				fmt.Fprintf(os.Stderr, "%serror: %v%s\n", col.err, err, col.reset)
				return 1
			}
			fmt.Printf("%s lock removed agents/%s/ (kept agents/%s.enc)%s\n", col.ok, p, p, col.reset)
		}
		if purgeKeys {
			if removed, err := RemoveCachedPassword(home, p); err != nil {
				fmt.Fprintf(os.Stderr, "%serror removing cached key for %s: %v%s\n", col.err, p, err, col.reset)
				return 1
			} else if removed {
				fmt.Printf("%s lock removed cached key for %s%s\n", col.ok, p, col.reset)
			}
		}
	}
	return 0
}

func cmdHookCheck(args []string) int {
	repoFlag, _, err := parseRepoFlag(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	repo, err := findRepoDir(repoFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if err := CheckStagedFiles(repo); err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		return 1
	}
	return 0
}

func cmdHookInstall(args []string) int {
	repoFlag, _, err := parseRepoFlag(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	col := getColors()
	repo, err := findRepoDir(repoFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	res, err := InstallPreCommitHook(repo, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%serror: %v%s\n", col.err, err, col.reset)
		return 1
	}
	fmt.Printf("%s hook git pre-commit: %s%s\n", col.ok, res, col.reset)
	return 0
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		if len(args) == 2 && args[0] == "help" {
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
	fmt.Fprintf(os.Stderr, "unknown command: %s\n\n%s", args[0], usage())
	os.Exit(2)
}
