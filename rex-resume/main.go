package main

import (
	"flag"
	"fmt"
	"os"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "snapshot":
		fs := flag.NewFlagSet("snapshot", flag.ExitOnError)
		jsonOut := fs.Bool("json", false, "output JSON")
		_ = fs.Parse(args)
		os.Exit(runSnapshot(*jsonOut))

	case "restore":
		fs := flag.NewFlagSet("restore", flag.ExitOnError)
		waitServer := fs.Duration("wait-server", defaultWaitServer, "max time to wait for rex server")
		dryRun := fs.Bool("dry-run", false, "show what would be restored without executing")
		force := fs.Bool("force", false, "restore even if already restored for this boot/instance")
		jsonOut := fs.Bool("json", false, "output JSON")
		_ = fs.Parse(args)
		os.Exit(runRestore(*waitServer, *dryRun, *force, *jsonOut))

	case "tick":
		fs := flag.NewFlagSet("tick", flag.ExitOnError)
		waitServer := fs.Duration("wait-server", defaultWaitServer, "max time to wait for rex server when restoring")
		jsonOut := fs.Bool("json", false, "output JSON")
		_ = fs.Parse(args)
		os.Exit(runTick(*waitServer, *jsonOut))

	case "hook":
		fs := flag.NewFlagSet("hook", flag.ExitOnError)
		agent := fs.String("agent", "", "agent name (claude, codex, agy)")
		_ = fs.Parse(args)
		os.Exit(runHook(*agent))

	case "install":
		fs := flag.NewFlagSet("install", flag.ExitOnError)
		dryRun := fs.Bool("dry-run", false, "preview changes without writing files or enabling services")
		_ = fs.Parse(args)
		os.Exit(runInstall(*dryRun))

	case "fork":
		fs := flag.NewFlagSet("fork", flag.ExitOnError)
		blockID := fs.String("block", "", "source Rex block ID (defaults to $REX_BLOCK)")
		sessionID := fs.String("session", "", "source Rex session ID (optional)")
		splitDir := fs.String("split", "right", "placement: right, left, below, above, or window")
		worktree := fs.Bool("worktree", false, "create a fresh git worktree (via wt or git worktree) for the fork")
		branch := fs.String("branch", "", "branch name when --worktree is set")
		model := fs.String("model", "", "optional model override for the forked session")
		prompt := fs.String("prompt", "", "optional initial prompt to send to the forked session")
		focus := fs.Bool("focus", true, "focus the newly created forked pane")
		dryRun := fs.Bool("dry-run", false, "resolve and print the fork plan without creating panes")
		jsonOut := fs.Bool("json", false, "output JSON")
		timeout := fs.Duration("timeout", defaultACPForkTimeout, "max time to wait for headless fork")
		_ = fs.Parse(args)
		os.Exit(runFork(ForkOptions{
			BlockID:   *blockID,
			SessionID: *sessionID,
			Split:     *splitDir,
			Worktree:  *worktree,
			Branch:    *branch,
			Model:     *model,
			Prompt:    *prompt,
			Focus:     *focus,
			DryRun:    *dryRun,
			JSONOut:   *jsonOut,
			Timeout:   *timeout,
		}))

	case "fork-parent":
		fs := flag.NewFlagSet("fork-parent", flag.ExitOnError)
		blockID := fs.String("block", "", "forked Rex block ID (defaults to $REX_BLOCK)")
		sessionID := fs.String("session", "", "Rex session ID (optional)")
		jsonOut := fs.Bool("json", false, "output JSON")
		_ = fs.Parse(args)
		os.Exit(runForkParent(*blockID, *sessionID, *jsonOut))

	case "status":
		fs := flag.NewFlagSet("status", flag.ExitOnError)
		jsonOut := fs.Bool("json", false, "output JSON")
		_ = fs.Parse(args)
		os.Exit(runStatus(*jsonOut))

	case "version", "-v", "--version":
		fmt.Println("rex-resume " + version)

	case "help", "-h", "--help":
		usage()

	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `rex-resume - automatic Rex session recovery and live AI agent session forking (agy/claude/codex)

Usage:
  rex-resume snapshot    [--json]
  rex-resume restore     [--wait-server=45s] [--dry-run] [--force] [--json]
  rex-resume tick        [--wait-server=45s] [--json]
  rex-resume hook        --agent <claude|codex|agy>
  rex-resume fork        [--block ID] [--session ID] [--split right|left|below|above|window] [--worktree] [--branch NAME] [--model MODEL] [--prompt TEXT] [--dry-run] [--json]
  rex-resume fork-parent [--block ID] [--session ID] [--json]
  rex-resume install     [--dry-run]
  rex-resume status      [--json]
  rex-resume version`)
}
