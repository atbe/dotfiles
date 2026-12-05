package main

import (
	"os"
	"runtime/debug"

	"github.com/atbe/dotfiles/xagent/internal/xagent"
)

// Version is set at build time via -ldflags "-X main.Version=vX.Y.Z".
var Version = "dev"

func main() {
	if Version != "" && Version != "dev" {
		xagent.Version = Version
	} else if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		xagent.Version = info.Main.Version
	}
	os.Exit(xagent.RunCLI(os.Args[1:]))
}
