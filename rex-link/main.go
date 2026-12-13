package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const version = "0.2.0"

func main() {
	// Support direct invocation via symlink: ~/.local/bin/rex-open or ~/.local/bin/xdg-open.
	base := filepath.Base(os.Args[0])
	if base == "rex-open" || base == "xdg-open" {
		os.Exit(runOpen(os.Args[1:]))
	}

	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "open":
		os.Exit(runOpen(args))

	case "daemon":
		fs := flag.NewFlagSet("daemon", flag.ExitOnError)
		listen := fs.String("listen", defaultListenAddr, "local UI/trampoline listen address")
		stateDir := fs.String("state-dir", defaultStateDir(), "state directory for sockets")
		confirm := fs.String("confirm", string(ConfirmOAuth), "trampoline confirmation mode: oauth, all, never")
		hosts := fs.String("hosts", "", "comma-separated Rex host labels override (default: discover from rex hosts list)")
		_ = fs.Parse(args)

		var hostFilter []string
		for _, h := range strings.Split(*hosts, ",") {
			if s := strings.TrimSpace(h); s != "" {
				hostFilter = append(hostFilter, s)
			}
		}
		os.Exit(runDaemon(DaemonConfig{
			ListenAddr:  *listen,
			StateDir:    *stateDir,
			ConfirmMode: ConfirmMode(*confirm),
			HostsFilter: hostFilter,
		}))

	case "install":
		fs := flag.NewFlagSet("install", flag.ExitOnError)
		dryRun := fs.Bool("dry-run", false, "preview install actions without modifying files")
		_ = fs.Parse(args)
		os.Exit(runInstall(*dryRun))

	case "status":
		fs := flag.NewFlagSet("status", flag.ExitOnError)
		jsonOut := fs.Bool("json", false, "output JSON")
		_ = fs.Parse(args)
		os.Exit(runStatus(*jsonOut))

	case "provenance":
		os.Exit(runProvenance(args, "md"))

	case "url":
		os.Exit(runProvenance(args, "url"))

	case "version", "-v", "--version":
		fmt.Println("rex-link " + version)

	case "help", "-h", "--help":
		usage()

	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `rex-link - remote Rex OAuth callback port forwarder, host attribution bridge & session deeplinks

Usage:
  rex-link daemon      [--listen=127.0.0.1:7619] [--confirm=oauth|all|never] [--hosts=...]
  rex-link open        URL|FILE...   (also invoked directly via ~/.local/bin/rex-open)
  rex-link provenance  [--md|--json|--url]   print current Rex/tmux Provenance + deeplink
  rex-link url         [--md|--json|--url]   print raw /jump deeplink URL for current pane
  rex-link install     [--dry-run]
  rex-link status      [--json]
  rex-link version`)
}
