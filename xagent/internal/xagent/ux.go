package xagent

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// DefaultStarterConfig returns a clean starter ~/.config/xagent/config.json document.
func DefaultStarterConfig() UserConfig {
	return UserConfig{
		AuthMode: string(AuthModeSubscription),
	}
}

// WriteStarterConfig writes a starter config.json if it does not already exist (unless force is true).
func WriteStarterConfig(home string, force bool) (string, bool, error) {
	cfgPath := UserConfigPath(home)
	if !force {
		if _, err := os.Stat(cfgPath); err == nil {
			return cfgPath, false, nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err != nil {
		return cfgPath, false, fmt.Errorf("create config dir: %w", err)
	}
	raw, err := json.MarshalIndent(DefaultStarterConfig(), "", "  ")
	if err != nil {
		return cfgPath, false, err
	}
	raw = append(raw, '\n')
	if err := atomicWriteFile(cfgPath, raw, 0o644); err != nil {
		return cfgPath, false, err
	}
	return cfgPath, true, nil
}

func cmdConfig(home string, args []string) int {
	fs := flag.NewFlagSet("config", flag.ContinueOnError)
	initCfg := fs.Bool("init", false, "write a starter config file if missing")
	force := fs.Bool("force", false, "overwrite existing config file when used with --init")
	pathOnly := fs.Bool("path", false, "print only the config file path")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfgPath := UserConfigPath(home)
	if *pathOnly {
		fmt.Println(cfgPath)
		return 0
	}
	created := false
	if *initCfg {
		var err error
		cfgPath, created, err = WriteStarterConfig(home, *force)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: write starter config: %v\n", err)
			return 1
		}
	}

	_, statErr := os.Stat(cfgPath)
	exists := statErr == nil
	cfg, err := LoadUserConfig(home)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: load config: %v\n", err)
		return 1
	}
	effAuth, _ := ResolveAuthMode("", "", os.Getenv)
	var configuredAuth string
	var customModels []ModelSpec
	if cfg != nil {
		configuredAuth = cfg.AuthMode
		customModels = cfg.Models
	}
	out := map[string]any{
		"path":                 cfgPath,
		"exists":               exists,
		"created":              created,
		"effective_auth_mode":  effAuth,
		"configured_auth_mode": configuredAuth,
		"custom_models_count":  len(customModels),
		"effective_models":     len(EffectiveModels()),
		"state_dir":            StateBaseDir(home),
	}
	if *jsonOut {
		printJSON(out)
		return 0
	}
	status := "missing (using defaults)"
	if exists {
		status = "present"
	}
	if created {
		status = "created"
	}
	fmt.Printf("Config file: %s (%s)\n", cfgPath, status)
	fmt.Printf("State dir:   %s\n", StateBaseDir(home))
	fmt.Printf("Auth mode:   %s\n", effAuth)
	fmt.Printf("Models:      %d effective (%d custom overrides)\n", len(EffectiveModels()), len(customModels))
	return 0
}

func cmdInit(home string, args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	targets := fs.String("targets", "", "comma-separated MCP hosts (claude,codex,agy,opencode); empty = auto-detect")
	dryRun := fs.Bool("dry-run", false, "preview setup actions without modifying files")
	probe := fs.Bool("probe", false, "run live poisoned-env subscription probes after setup")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	fmt.Println("1) Config file")
	cfgPath := UserConfigPath(home)
	if *dryRun {
		if _, err := os.Stat(cfgPath); err == nil {
			fmt.Printf("   ok: %s (already exists)\n", cfgPath)
		} else {
			fmt.Printf("   would create: %s (default subscription auth)\n", cfgPath)
		}
	} else {
		p, created, err := WriteStarterConfig(home, false)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: init config: %v\n", err)
			return 1
		}
		if created {
			fmt.Printf("   created: %s\n", p)
		} else {
			fmt.Printf("   ok: %s (already exists)\n", p)
		}
	}

	fmt.Println("\n2) Register xagent MCP server")
	mcpArgs := []string{}
	if strings.TrimSpace(*targets) != "" {
		mcpArgs = append(mcpArgs, "--targets="+strings.TrimSpace(*targets))
	}
	if *dryRun {
		mcpArgs = append(mcpArgs, "--dry-run")
	}
	if rc := cmdInstallMCP(home, mcpArgs); rc != 0 {
		return rc
	}

	fmt.Println("\n3) Verify installed CLIs and subscription auth")
	docArgs := []string{}
	if *probe {
		docArgs = append(docArgs, "--probe")
	}
	return cmdDoctor(home, docArgs)
}

func cmdCompletion(args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Println("Usage: xagent completion <bash|zsh|fish>")
		return 0
	}
	script, err := CompletionScript(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	fmt.Print(script)
	return 0
}

// CompletionScript returns a static shell completion script for bash, zsh, or fish.
func CompletionScript(shell string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(shell)) {
	case "bash":
		return bashCompletionScript, nil
	case "zsh":
		return zshCompletionScript, nil
	case "fish":
		return fishCompletionScript, nil
	default:
		return "", fmt.Errorf("unsupported shell %q (expected bash, zsh, or fish)", shell)
	}
}

const bashCompletionScript = `# bash completion for xagent
_xagent_completions() {
  local cur prev cmds
  COMPREPLY=()
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev="${COMP_WORDS[COMP_CWORD-1]}"
  cmds="init doctor models run fanout resume list show stats cleanup install-mcp config upgrade update verify completion mcp version help"

  if [[ ${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${cmds}" -- "${cur}") )
    return 0
  fi

  case "${COMP_WORDS[1]}" in
    run)
      COMPREPLY=( $(compgen -W "--model --tier --mode --auth --effort --prompt --prompt-file --cwd --worktree --timeout --caller-family --json" -- "${cur}") )
      ;;
    fanout)
      COMPREPLY=( $(compgen -W "--models --alt-all --tier --mode --auth --effort --prompt --prompt-file --cwd --worktree --timeout --caller-family --json" -- "${cur}") )
      ;;
    doctor)
      COMPREPLY=( $(compgen -W "--deep --probe --auth --json" -- "${cur}") )
      ;;
    install-mcp)
      COMPREPLY=( $(compgen -W "--targets --dry-run --json" -- "${cur}") )
      ;;
    upgrade|update)
      COMPREPLY=( $(compgen -W "--check --version --json" -- "${cur}") )
      ;;
    verify)
      COMPREPLY=( $(compgen -W "--version --json" -- "${cur}") )
      ;;
    completion)
      COMPREPLY=( $(compgen -W "bash zsh fish" -- "${cur}") )
      ;;
    version)
      COMPREPLY=( $(compgen -W "--verbose --json" -- "${cur}") )
      ;;
    config)
      COMPREPLY=( $(compgen -W "--init --force --path --json" -- "${cur}") )
      ;;
    init)
      COMPREPLY=( $(compgen -W "--targets --dry-run --probe" -- "${cur}") )
      ;;
    stats)
      COMPREPLY=( $(compgen -W "--since --share --svg --no-color --color --json" -- "${cur}") )
      ;;
  esac
}
complete -F _xagent_completions xagent
`

const zshCompletionScript = `#compdef xagent

_xagent() {
  local -a commands
  commands=(
    'init:One-step onboarding (config, MCP registration, doctor)'
    'doctor:Check CLIs, subscription auth, stripped env vars, MCP hosts'
    'models:List the 3x3 model roster and pricing tiers'
    'run:Run a single cross-model subagent'
    'fanout:Run a prompt in parallel across multiple models'
    'resume:Continue an existing run_id with a follow-up prompt'
    'list:List recent delegated runs'
    'show:Inspect metadata, auth proof, and output for a run_id'
    'stats:Show local delegation stats and shareable scorecard'
    'cleanup:Remove isolated git worktrees and stale runs'
    'install-mcp:Register xagent MCP server in claude, codex, agy, opencode'
    'config:Show or initialize ~/.config/xagent/config.json'
    'upgrade:Self-update xagent from GitHub Releases (SHA-256 verified)'
    'update:Alias for upgrade'
    'verify:Verify running binary SHA-256 against official GitHub Release'
    'completion:Generate shell completion scripts (bash, zsh, fish)'
    'mcp:Start stdio MCP server'
    'version:Print xagent version and binary SHA-256 (--verbose)'
  )

  if (( CURRENT == 2 )); then
    _describe 'command' commands
    return
  fi

  case "$words[2]" in
    completion)
      _values 'shell' bash zsh fish
      ;;
    upgrade|update)
      _arguments '--check[Check without modifying binary]' '--version[Install specific tag]:tag:' '--json[Output JSON]'
      ;;
    verify)
      _arguments '--version[Verify against specific tag]:tag:' '--json[Output JSON]'
      ;;
    doctor)
      _arguments '--deep[Run deeper auth checks]' '--probe[Run live poisoned-env subscription probes]' '--auth[Auth mode]:mode:(subscription auto api-key)' '--json[Output JSON]'
      ;;
    version)
      _arguments '--verbose[Include build metadata and SHA-256]' '--json[Output JSON]'
      ;;
  esac
}

_xagent "$@"
`

const fishCompletionScript = `# fish completion for xagent
complete -c xagent -f
complete -c xagent -n "__fish_use_subcommand" -a "init" -d "One-step onboarding (config, MCP, doctor)"
complete -c xagent -n "__fish_use_subcommand" -a "doctor" -d "Check CLIs, subscription auth, and MCP hosts"
complete -c xagent -n "__fish_use_subcommand" -a "models" -d "List the 3x3 model roster"
complete -c xagent -n "__fish_use_subcommand" -a "run" -d "Run a single cross-model subagent"
complete -c xagent -n "__fish_use_subcommand" -a "fanout" -d "Run a prompt in parallel across models"
complete -c xagent -n "__fish_use_subcommand" -a "resume" -d "Continue an existing run_id"
complete -c xagent -n "__fish_use_subcommand" -a "list" -d "List recent delegated runs"
complete -c xagent -n "__fish_use_subcommand" -a "show" -d "Inspect a delegated run"
complete -c xagent -n "__fish_use_subcommand" -a "stats" -d "Show local delegation stats and scorecard"
complete -c xagent -n "__fish_use_subcommand" -a "cleanup" -d "Remove isolated git worktrees"
complete -c xagent -n "__fish_use_subcommand" -a "install-mcp" -d "Register xagent MCP in host CLIs"
complete -c xagent -n "__fish_use_subcommand" -a "config" -d "Show or initialize user config"
complete -c xagent -n "__fish_use_subcommand" -a "upgrade update" -d "Self-update from GitHub Releases"
complete -c xagent -n "__fish_use_subcommand" -a "verify" -d "Verify binary SHA-256 against GitHub Release"
complete -c xagent -n "__fish_use_subcommand" -a "completion" -d "Generate shell completion script"
complete -c xagent -n "__fish_use_subcommand" -a "mcp" -d "Start stdio MCP server"
complete -c xagent -n "__fish_use_subcommand" -a "version" -d "Print version and binary hash"
complete -c xagent -n "__fish_seen_subcommand_from completion" -a "bash zsh fish"
`
