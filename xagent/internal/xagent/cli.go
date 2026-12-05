package xagent

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"
)

// RunCLI executes the xagent command-line interface and returns a process exit code.
func RunCLI(args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printHelp()
		return 0
	}
	if args[0] == "version" || args[0] == "--version" || args[0] == "-v" {
		return cmdVersion(args[1:])
	}

	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: resolve home dir: %v\n", err)
		return 1
	}
	if _, err := LoadUserConfig(home); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not load %s: %v\n", UserConfigPath(home), err)
	}

	switch args[0] {
	case "init":
		return cmdInit(home, args[1:])
	case "doctor":
		return cmdDoctor(home, args[1:])
	case "models":
		return cmdModels(args[1:])
	case "run":
		return cmdRun(home, args[1:])
	case "fanout":
		return cmdFanout(home, args[1:])
	case "resume":
		return cmdResume(home, args[1:])
	case "list":
		return cmdList(home, args[1:])
	case "show":
		return cmdShow(home, args[1:])
	case "stats":
		return cmdStats(home, args[1:])
	case "cleanup":
		return cmdCleanup(home, args[1:])
	case "install-mcp":
		return cmdInstallMCP(home, args[1:])
	case "config":
		return cmdConfig(home, args[1:])
	case "upgrade", "update":
		return cmdUpgrade(args[1:])
	case "verify":
		return cmdVerify(args[1:])
	case "completion":
		return cmdCompletion(args[1:])
	case "mcp":
		return runMCPCommand(home)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", args[0])
		printHelp()
		return 2
	}
}

func printHelp() {
	fmt.Printf(`xagent (%s) - cross-model subagent delegation for Claude Code, Codex, Antigravity, and OpenCode

Default auth mode: subscription (strips conflicting API keys from child processes to prevent accidental API billing).
Use --auth api-key or --auth auto (subscription-first) when you want API key billing.

Default 3x3 model roster (tier: flagship / balanced [default] / simple; effort capped at high):
  Anthropic (claude):  claude-fable-5.2 (flagship) | claude-opus-5.5 (balanced) | claude-haiku-5.5 (simple)
  OpenAI (codex):      gpt-6.2-astra (flagship)    | gpt-6.2-sol (balanced)     | gpt-6-luna (simple)
  Google (agy):        gemini-4-carbon (flagship)  | gemini-4-neon (balanced)   | gemini-4-hydrogen (simple)

Usage:
  xagent <command> [flags]

Commands:
  init         One-step onboarding: create starter config, register MCP hosts, and run doctor
  doctor       Check binaries, subscription vs API-key auth, stripped env vars, MCP hosts (--deep, --probe)
  models       Print the 3x3 model roster with pricing, strengths, and routing guidance
  run          Run a single subagent on a target model or 'alt' (alternative family)
  fanout       Run the same prompt in parallel across multiple models or --alt-all
  resume       Continue an existing run_id with a follow-up prompt
  list         List recent delegated runs and their statuses
  show         Show full metadata, auth verification, attempts, diff stat, and output for a run_id
  stats        Show local cross-agent collaboration stats and shareable scorecard (--since, --share, --svg, --json)
  cleanup      Remove a run's isolated git worktree/branch (or --stale for crashed runs)
  install-mcp  Idempotently register 'xagent mcp' in claude, codex, agy, and opencode
  config       Show active config path and effective settings (--init, --path, --json)
  upgrade      Self-update xagent from GitHub Releases with SHA-256 verification (alias: update)
  verify       Verify the running binary's SHA-256 against the official GitHub Release
  completion   Generate shell completions (bash, zsh, fish)
  mcp          Start stdio MCP server (used by claude/codex/agy/opencode MCP integration)
  version      Print xagent version, build info, and binary SHA-256 (--verbose, --json)

Examples:
  xagent init
  xagent doctor --probe
  xagent models
  xagent run --model alt --tier simple --mode read --prompt "List all exported functions in cli.go"
  xagent fanout --alt-all --tier balanced --mode read --prompt "Review this diff for bugs and races"
  xagent run --model gpt-6.2-sol --mode write --worktree --prompt-file task.md --json
  xagent resume run-20261205-125501-a1b2 --prompt "Fix finding #2 and re-run tests"
  xagent cleanup --stale
  xagent stats --since 7d --share
  xagent update --check
  xagent verify
  xagent version --verbose
  xagent completion zsh
`, Version)
}

func readPromptArg(promptFlag, promptFile string) (string, error) {
	if strings.TrimSpace(promptFlag) != "" {
		return promptFlag, nil
	}
	if strings.TrimSpace(promptFile) != "" {
		b, err := os.ReadFile(promptFile)
		if err != nil {
			return "", fmt.Errorf("read prompt file: %w", err)
		}
		return string(b), nil
	}
	info, err := os.Stdin.Stat()
	if err == nil && (info.Mode()&os.ModeCharDevice) == 0 {
		b, readErr := io.ReadAll(os.Stdin)
		if readErr != nil {
			return "", fmt.Errorf("read stdin prompt: %w", readErr)
		}
		return string(b), nil
	}
	return "", fmt.Errorf("provide --prompt, --prompt-file, or pipe prompt on stdin")
}

func printJSON(v any) int {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "json error: %v\n", err)
		return 1
	}
	fmt.Println(string(b))
	return 0
}

func cmdDoctor(home string, args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	deep := fs.Bool("deep", false, "run live CLI auth/model checks")
	probe := fs.Bool("probe", false, "run minimal live smoke check per provider proving subscription auth strips API keys")
	authFlag := fs.String("auth", "", "auth mode to evaluate (subscription|api-key|auto; default: subscription)")
	probeTimeout := fs.Duration("probe-timeout", 90*time.Second, "per-provider timeout for --probe")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *authFlag != "" {
		if _, err := ParseAuthMode(*authFlag); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
	}

	health := CheckBackendHealthWithAuth(home, *deep || *probe, *authFlag, os.Getenv)
	mcpHosts := CheckMCPHosts(home, health)
	callerCLI, callerFam := DetectCaller(os.Getenv)

	var probes []ProbeResult
	probeFailed := false
	if *probe {
		probes = ProbeBackends(context.Background(), home, *authFlag, *probeTimeout)
		for _, p := range probes {
			if !p.OK {
				probeFailed = true
			}
		}
	}

	if *asJSON {
		payload := map[string]any{
			"version":       Version,
			"caller_cli":    callerCLI,
			"caller_family": callerFam,
			"backends":      health,
			"mcp_hosts":     mcpHosts,
		}
		if *probe {
			payload["probes"] = probes
		}
		code := printJSON(payload)
		if probeFailed {
			return 1
		}
		return code
	}

	if callerCLI != "" || callerFam != "" {
		fmt.Printf("Detected caller: cli=%s family=%s\n\n", callerCLI, callerFam)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "BACKEND\tREADY\tAUTH_MODE\tSOURCE\tSUB_LOGIN\tAPI_KEY_ENV\tWILL_STRIP\tDETAIL")
	for _, b := range ExecutionBackends {
		h := health[b]
		ready := "no"
		if h.Available {
			ready = "yes"
		}
		sub := "no"
		if h.SubscriptionAuthOK {
			sub = "yes"
		}
		apiEnv := "no"
		if h.APIKeyPresent {
			apiEnv = strings.Join(h.APIKeyEnvVars, ",")
		}
		strips := "-"
		if len(h.WillStripInSubMode) > 0 {
			if h.AuthMode == AuthModeSubscription || (h.AuthMode == AuthModeAuto && h.SubscriptionAuthOK) {
				strips = strings.Join(h.WillStripInSubMode, ",")
			} else {
				strips = "(kept)"
			}
		}
		src := string(h.AuthSource)
		if src == "" {
			src = "-"
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			h.Backend, ready, h.AuthMode, src, sub, apiEnv, strips, h.AuthNote)
	}
	_ = w.Flush()

	fmt.Println("\nMCP hosts:")
	wm := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(wm, "HOST\tROLE\tINSTALLED\tMCP_REGISTERED\tCONFIG")
	for _, m := range mcpHosts {
		inst := "no"
		if m.Installed {
			inst = "yes"
		}
		reg := "no"
		if m.Registered {
			reg = "yes"
		}
		_, _ = fmt.Fprintf(wm, "%s\t%s\t%s\t%s\t%s\n", m.Host, m.Role, inst, reg, m.ConfigPath)
	}
	_ = wm.Flush()

	fmt.Println("\nPreferred models:")
	w2 := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(w2, "MODEL\tFAMILY\tTIER\tBACKEND\tSIBLING\tREADY")
	for _, m := range EffectiveModels() {
		b, _, err := PickBackend(m, health)
		ready := "yes"
		if err != nil {
			ready = "no"
			b = m.PrimaryBackend
		}
		_, _ = fmt.Fprintf(w2, "%s\t%s\t%s\t%s\t%s\t%s\n", m.Canonical, m.Family, m.Tier, b, m.SiblingModel, ready)
	}
	_ = w2.Flush()

	if *probe {
		fmt.Println("\nLive auth probes (poisoned API keys injected and stripped under subscription mode):")
		wp := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		_, _ = fmt.Fprintln(wp, "BACKEND\tMODEL\tRESULT\tAUTH_USED\tSTRIPPED_ENV\tDURATION\tOUTPUT_OR_ERROR")
		for _, p := range probes {
			resStr := "PASS"
			msg := p.Output
			if !p.OK {
				resStr = "FAIL"
				msg = p.Error
			}
			stripped := "-"
			if len(p.StrippedEnvVars) > 0 {
				stripped = strings.Join(p.StrippedEnvVars, ",")
			}
			src := string(p.AuthSourceUsed)
			if src == "" {
				src = "-"
			}
			_, _ = fmt.Fprintf(wp, "%s\t%s\t%s\t%s\t%s\t%dms\t%s\n",
				p.Backend, p.Model, resStr, src, stripped, p.DurationMS, msg)
		}
		_ = wp.Flush()
	}

	if LinuxUsernsRestricted() {
		fmt.Println("\nNote: Linux AppArmor restricts unprivileged userns (kernel.apparmor_restrict_unprivileged_userns=1),")
		fmt.Println("      which blocks Codex's bundled bwrap sandbox. xagent self-heals by:")
		fmt.Println("        - mode=read: guarded read-only prompt + pre/post git-status integrity tripwire")
		fmt.Println("        - mode=write --worktree: isolated git worktree branch")
		fmt.Println("      To restore native Codex bwrap sandboxing on Ubuntu 24.04, allow userns via AppArmor/sysctl.")
	}
	if probeFailed {
		return 1
	}
	return 0
}

func cmdModels(args []string) int {
	fs := flag.NewFlagSet("models", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	models := EffectiveModels()
	if *asJSON {
		return printJSON(models)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "MODEL\tFAMILY\tTIER\tCLI\tPRICE/1M\tBEST_FOR")
	for _, m := range models {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
			m.Canonical, m.Family, m.Tier, m.PrimaryBackend, m.PricePer1M, m.BestFor)
	}
	_ = w.Flush()
	return 0
}

func cmdRun(home string, args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	model := fs.String("model", "alt", "target model name/alias or 'alt'")
	callerFamily := fs.String("caller-family", "", "override detected caller family (anthropic|openai|google)")
	tier := fs.String("tier", "balanced", "tier when --model alt (simple|balanced|flagship)")
	effort := fs.String("effort", "", "reasoning effort (low|medium|high; capped and defaulted at high)")
	modeStr := fs.String("mode", "read", "execution mode (read|write)")
	authMode := fs.String("auth", "", "auth mode (subscription|api-key|auto; default: subscription)")
	cwd := fs.String("cwd", "", "working directory (default: current directory)")
	worktree := fs.Bool("worktree", false, "run inside an isolated git worktree")
	unsafeYolo := fs.Bool("unsafe-yolo", false, "bypass backend permission/sandbox prompts in write mode")
	codexProfile := fs.String("codex-profile", "", "optional codex -p profile override")
	timeout := fs.Duration("timeout", 10*time.Minute, "execution timeout")
	retries := fs.Int("retries", 1, "transient failure retries per candidate (-1 disables)")
	noFallback := fs.Bool("no-fallback", false, "disable fallback backend/sibling self-healing")
	promptFlag := fs.String("prompt", "", "prompt text")
	promptFile := fs.String("prompt-file", "", "path to file containing prompt")
	asJSON := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	mode, err := ParseMode(*modeStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	if *authMode != "" {
		if _, err := ParseAuthMode(*authMode); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
	}
	prompt, err := readPromptArg(*promptFlag, *promptFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	rec, err := RunSingle(context.Background(), home, RunRequest{
		Model:        *model,
		CallerFamily: *callerFamily,
		Tier:         *tier,
		Effort:       *effort,
		Mode:         mode,
		AuthMode:     *authMode,
		Cwd:          *cwd,
		Prompt:       prompt,
		Worktree:     *worktree,
		UnsafeYolo:   *unsafeYolo,
		CodexProfile: *codexProfile,
		Timeout:      *timeout,
		Retries:      *retries,
		NoFallback:   *noFallback,
	})
	if err != nil {
		if *asJSON {
			return printJSON(map[string]any{"error": err.Error(), "record": rec})
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if *asJSON {
		code := printJSON(rec)
		if !rec.OK {
			return 1
		}
		return code
	}

	printRunText(rec)
	if !rec.OK {
		return 1
	}
	return 0
}

func cmdFanout(home string, args []string) int {
	fs := flag.NewFlagSet("fanout", flag.ContinueOnError)
	modelsStr := fs.String("models", "", "comma-separated model names/aliases")
	altAll := fs.Bool("alt-all", false, "run across one model per alternative family")
	callerFamily := fs.String("caller-family", "", "override detected caller family (anthropic|openai|google)")
	tier := fs.String("tier", "balanced", "tier for --alt-all (simple|balanced|flagship)")
	effort := fs.String("effort", "", "reasoning effort override (capped at high)")
	modeStr := fs.String("mode", "read", "execution mode (read|write)")
	authMode := fs.String("auth", "", "auth mode (subscription|api-key|auto; default: subscription)")
	cwd := fs.String("cwd", "", "working directory")
	worktree := fs.Bool("worktree", false, "give each model its own isolated git worktree")
	unsafeYolo := fs.Bool("unsafe-yolo", false, "bypass backend prompts in write mode")
	codexProfile := fs.String("codex-profile", "", "optional codex -p profile override")
	timeout := fs.Duration("timeout", 10*time.Minute, "per-model timeout")
	retries := fs.Int("retries", 1, "transient failure retries per candidate (-1 disables)")
	noFallback := fs.Bool("no-fallback", false, "disable fallback backend/sibling self-healing")
	concurrency := fs.Int("concurrency", 4, "max parallel runs")
	promptFlag := fs.String("prompt", "", "prompt text")
	promptFile := fs.String("prompt-file", "", "path to prompt file")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	mode, err := ParseMode(*modeStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	if *authMode != "" {
		if _, err := ParseAuthMode(*authMode); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
	}
	prompt, err := readPromptArg(*promptFlag, *promptFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	var models []string
	if strings.TrimSpace(*modelsStr) != "" {
		models = strings.Split(*modelsStr, ",")
	}
	recs, err := RunFanout(context.Background(), home, FanoutRequest{
		Models:       models,
		AltAll:       *altAll || len(models) == 0,
		CallerFamily: *callerFamily,
		Tier:         *tier,
		Effort:       *effort,
		Mode:         mode,
		AuthMode:     *authMode,
		Cwd:          *cwd,
		Prompt:       prompt,
		Worktree:     *worktree,
		UnsafeYolo:   *unsafeYolo,
		CodexProfile: *codexProfile,
		Timeout:      *timeout,
		Retries:      *retries,
		NoFallback:   *noFallback,
		Concurrency:  *concurrency,
	})
	if err != nil && len(recs) == 0 {
		if *asJSON {
			return printJSON(map[string]any{"error": err.Error()})
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if *asJSON {
		code := printJSON(recs)
		if err != nil {
			return 1
		}
		return code
	}

	anyFailed := false
	for i, rec := range recs {
		if i > 0 {
			fmt.Println("\n" + strings.Repeat("=", 72) + "\n")
		}
		printRunText(rec)
		if !rec.OK {
			anyFailed = true
		}
	}
	if err != nil || anyFailed {
		return 1
	}
	return 0
}

func cmdResume(home string, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: xagent resume <run_id> [--prompt ... | --prompt-file ... | stdin] [--timeout 10m] [--json]")
		return 2
	}
	runID := args[0]
	fs := flag.NewFlagSet("resume", flag.ContinueOnError)
	promptFlag := fs.String("prompt", "", "follow-up prompt text")
	promptFile := fs.String("prompt-file", "", "path to prompt file")
	timeout := fs.Duration("timeout", 10*time.Minute, "execution timeout")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	prompt, err := readPromptArg(*promptFlag, *promptFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	rec, err := ResumeRun(context.Background(), home, runID, prompt, *timeout)
	if err != nil {
		if *asJSON {
			return printJSON(map[string]any{"error": err.Error(), "record": rec})
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if *asJSON {
		code := printJSON(rec)
		if !rec.OK {
			return 1
		}
		return code
	}
	printRunText(rec)
	if !rec.OK {
		return 1
	}
	return 0
}

func cmdList(home string, args []string) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	limit := fs.Int("limit", 20, "max runs to show")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	recs, err := ListRunRecords(home, *limit)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if *asJSON {
		return printJSON(recs)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "RUN_ID\tMODEL\tFAMILY\tCLI\tAUTH\tMODE\tSTATUS\tDURATION\tWORKTREE")
	for _, r := range recs {
		wt := ""
		if r.Worktree != nil {
			wt = r.Worktree.Branch
		}
		st := r.Status
		if st == "" {
			if r.OK {
				st = "completed"
			} else {
				st = "failed"
			}
		}
		authSrc := string(r.AuthSourceUsed)
		if authSrc == "" {
			authSrc = "-"
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%dms\t%s\n",
			r.RunID, r.Canonical, r.Family, r.Backend, authSrc, r.Mode, st, r.DurationMS, wt)
	}
	_ = w.Flush()
	return 0
}

func cmdShow(home string, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: xagent show <run_id> [--json]")
		return 2
	}
	runID := args[0]
	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	rec, err := LoadRunRecord(home, runID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if *asJSON {
		return printJSON(rec)
	}
	printRunText(rec)
	return 0
}

func cmdCleanup(home string, args []string) int {
	fs := flag.NewFlagSet("cleanup", flag.ContinueOnError)
	stale := fs.Bool("stale", false, "clean up crashed/interrupted runs and worktrees older than --older-than")
	olderThan := fs.Duration("older-than", 24*time.Hour, "age threshold for completed worktree cleanup with --stale")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *stale {
		cleaned, err := CleanupStaleRuns(home, *olderThan)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		if len(cleaned) == 0 {
			fmt.Println("no stale worktrees found")
		} else {
			fmt.Printf("cleaned %d stale worktrees: %s\n", len(cleaned), strings.Join(cleaned, ", "))
		}
		return 0
	}

	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprintln(os.Stderr, "usage: xagent cleanup <run_id> | xagent cleanup --stale [--older-than 24h]")
		return 2
	}
	rec, err := LoadRunRecord(home, rest[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if rec.Worktree == nil {
		fmt.Printf("run %s has no worktree to remove\n", rec.RunID)
		return 0
	}
	if err := RemoveWorktree(rec.Worktree); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Printf("removed worktree %s (branch %s)\n", rec.Worktree.Path, rec.Worktree.Branch)
	return 0
}

func cmdInstallMCP(home string, args []string) int {
	fs := flag.NewFlagSet("install-mcp", flag.ContinueOnError)
	targetsFlag := fs.String("targets", "", "comma-separated MCP hosts (claude,codex,agy,opencode; default: auto-detect all)")
	dryRun := fs.Bool("dry-run", false, "print planned actions without modifying CLI configs")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	targets, explicit, err := ParseMCPTargets(*targetsFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	xagentBin := filepath.Join(home, ".local", "bin", "xagent")
	if exe, err := os.Executable(); err == nil {
		if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil {
			if filepath.Base(resolved) == "xagent" {
				xagentBin = resolved
			}
		}
	}

	results := InstallMCPTargets(home, xagentBin, targets, explicit, *dryRun)
	if *asJSON {
		return printJSON(results)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "TARGET\tSTATUS\tDETAIL")
	failed := false
	for _, r := range results {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", r.Backend, r.Status, r.Detail)
		if r.Status == "failed" {
			failed = true
		}
	}
	_ = w.Flush()
	if failed {
		return 1
	}
	return 0
}

func printRunText(rec *RunRecord) {
	status := "OK"
	if !rec.OK {
		status = "FAILED"
	} else if rec.Healed {
		status = "OK (HEALED)"
	}
	authPart := ""
	if rec.AuthSourceUsed != "" {
		authPart = fmt.Sprintf(", auth=%s", rec.AuthSourceUsed)
	}
	fmt.Printf("[%s] %s (%s via %s, effort=%s, mode=%s%s, %dms)\n",
		status, rec.Canonical, rec.Family, rec.Backend, rec.Effort, rec.Mode, authPart, rec.DurationMS)
	if rec.RunID != "" {
		fmt.Printf("run_id: %s", rec.RunID)
		if rec.SessionID != "" {
			fmt.Printf(" | session_id: %s", rec.SessionID)
		}
		if len(rec.StrippedEnvVars) > 0 {
			fmt.Printf(" | stripped_env: %s", strings.Join(rec.StrippedEnvVars, ","))
		}
		if len(rec.Attempts) > 1 {
			fmt.Printf(" | attempts: %d", len(rec.Attempts))
		}
		fmt.Println()
	}
	if rec.Worktree != nil {
		fmt.Printf("worktree: %s (branch %s)\n", rec.Worktree.Path, rec.Worktree.Branch)
	}
	if rec.GitDiffStat != "" {
		fmt.Printf("diff:\n%s\n", rec.GitDiffStat)
	}
	if rec.Error != "" {
		fmt.Printf("error: %s\n", rec.Error)
	}
	fmt.Println()
	fmt.Println(rec.Output)
}
