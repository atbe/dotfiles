package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const launchAgentLabel = "dev.atbe.rex-link"

func resolvedSelfBin() string {
	preferred := filepath.Join(homeDir(), ".local", "bin", "rex-link")
	if info, err := os.Stat(preferred); err == nil && !info.IsDir() {
		return preferred
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		return exe
	}
	return preferred
}

func launchAgentPlist(home, binPath, rexBinDir string) string {
	stateDir := filepath.Join(home, ".local", "state", "rex-link")
	pathVal := fmt.Sprintf("%s/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", home)
	extraEnv := ""
	if rexBinDir != "" {
		pathVal = rexBinDir + ":" + pathVal
		extraEnv = fmt.Sprintf("\n    <key>REX_BIN_DIR</key>\n    <string>%s</string>", xmlEscape(rexBinDir))
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>daemon</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>%s</string>%s
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>5</integer>
  <key>StandardOutPath</key>
  <string>%s/launchd.out.log</string>
  <key>StandardErrorPath</key>
  <string>%s/launchd.err.log</string>
</dict>
</plist>
`, launchAgentLabel, xmlEscape(binPath), xmlEscape(pathVal), extraEnv, xmlEscape(stateDir), xmlEscape(stateDir))
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}

func runInstall(dryRun bool) int {
	home := homeDir()
	binPath := resolvedSelfBin()

	switch runtime.GOOS {
	case "linux":
		binDir := filepath.Join(home, ".local", "bin")
		rexOpenLink := filepath.Join(binDir, "rex-open")
		if dryRun {
			fmt.Printf("plan: symlink %s -> %s\n", rexOpenLink, binPath)
			fmt.Printf("plan: symlink %s -> %s\n", filepath.Join(binDir, "xdg-open"), binPath)
			return 0
		}
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "mkdir %s: %v\n", binDir, err)
			return 1
		}
		if err := ensureSymlink(binPath, rexOpenLink); err != nil {
			fmt.Fprintf(os.Stderr, "symlink %s: %v\n", rexOpenLink, err)
			return 1
		}
		fmt.Printf("installed %s -> %s\n", rexOpenLink, binPath)
		// Always provide ~/.local/bin/xdg-open so OAuth tools calling xdg-open
		// directly (bypassing $BROWSER) route through rex-link when the Rex
		// bridge is connected, while falling back cleanly to system xdg-open
		// on local desktop sessions.
		xdgLink := filepath.Join(binDir, "xdg-open")
		if err := ensureSymlink(binPath, xdgLink); err != nil {
			fmt.Fprintf(os.Stderr, "symlink %s: %v\n", xdgLink, err)
			return 1
		}
		fmt.Printf("installed %s -> %s\n", xdgLink, binPath)
		return 0

	case "darwin":
		stateDir := filepath.Join(home, ".local", "state", "rex-link")
		plistDir := filepath.Join(home, "Library", "LaunchAgents")
		plistPath := filepath.Join(plistDir, launchAgentLabel+".plist")
		rexBinDir := strings.TrimSpace(os.Getenv("REX_BIN_DIR"))
		if rexBinDir == "" {
			if found := findRexCLI(); found != "" {
				rexBinDir = filepath.Dir(found)
			}
		}
		plistBody := launchAgentPlist(home, binPath, rexBinDir)
		if dryRun {
			fmt.Printf("plan: write %s and load %s (rex_bin_dir=%q)\n", plistPath, launchAgentLabel, rexBinDir)
			return 0
		}
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			fmt.Fprintf(os.Stderr, "mkdir %s: %v\n", stateDir, err)
			return 1
		}
		if err := os.MkdirAll(plistDir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "mkdir %s: %v\n", plistDir, err)
			return 1
		}
		prev, _ := os.ReadFile(plistPath)
		plistChanged := string(prev) != plistBody
		if plistChanged {
			if err := os.WriteFile(plistPath, []byte(plistBody), 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "write %s: %v\n", plistPath, err)
				return 1
			}
		}
		uid := fmt.Sprintf("gui/%d", os.Getuid())
		svcTarget := uid + "/" + launchAgentLabel
		alreadyLoaded := exec.Command("launchctl", "print", svcTarget).Run() == nil

		if alreadyLoaded && !plistChanged {
			if out, err := exec.Command("launchctl", "kickstart", "-k", svcTarget).CombinedOutput(); err != nil {
				fmt.Fprintf(os.Stderr, "launchctl kickstart failed: %v: %s\n", err, strings.TrimSpace(string(out)))
				return 1
			}
		} else {
			if alreadyLoaded {
				_ = exec.Command("launchctl", "bootout", svcTarget).Run()
				// launchctl bootout is asynchronous on macOS; wait until the job unloads.
				deadline := time.Now().Add(3 * time.Second)
				for time.Now().Before(deadline) {
					if exec.Command("launchctl", "print", svcTarget).Run() != nil {
						break
					}
					time.Sleep(100 * time.Millisecond)
				}
			}
			var bootErr error
			var bootOut []byte
			for attempt := 0; attempt < 5; attempt++ {
				bootOut, bootErr = exec.Command("launchctl", "bootstrap", uid, plistPath).CombinedOutput()
				if bootErr == nil {
					break
				}
				time.Sleep(300 * time.Millisecond)
			}
			if bootErr != nil {
				fmt.Fprintf(os.Stderr, "launchctl bootstrap failed: %v: %s\n", bootErr, strings.TrimSpace(string(bootOut)))
				return 1
			}
		}
		if waitForDaemonReady(3 * time.Second) {
			fmt.Printf("installed and started LaunchAgent %s (%s)\n", launchAgentLabel, plistPath)
			return 0
		}
		fmt.Fprintf(os.Stderr, "installed LaunchAgent %s (%s), but daemon did not answer on http://%s within 3s\n", launchAgentLabel, plistPath, defaultListenAddr)
		printLaunchdErrTail(stateDir)
		return 1

	default:
		fmt.Fprintf(os.Stderr, "rex-link install: unsupported OS %s\n", runtime.GOOS)
		return 1
	}
}

func ensureSymlink(target, linkPath string) error {
	if cur, err := os.Readlink(linkPath); err == nil && cur == target {
		return nil
	}
	_ = os.Remove(linkPath)
	return os.Symlink(target, linkPath)
}

func runStatus(jsonOut bool) int {
	switch runtime.GOOS {
	case "darwin":
		client := &http.Client{Timeout: 2 * time.Second}
		resp, err := client.Get("http://" + defaultListenAddr + "/api/status")
		if err != nil {
			if jsonOut {
				_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"running": false, "error": err.Error()})
			} else {
				fmt.Printf("rex-link daemon: NOT RUNNING (%v)\n", err)
				printLaunchdErrTail(defaultStateDir())
			}
			return 1
		}
		defer resp.Body.Close()
		var snap daemonStatusSnapshot
		if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
			fmt.Fprintf(os.Stderr, "parse status: %v\n", err)
			return 1
		}
		if jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(snap)
			return 0
		}
		fmt.Printf("rex-link daemon v%s on %s (http://%s, confirm=%s)\n", snap.Version, snap.MacHost, snap.ListenAddr, snap.ConfirmMode)
		if snap.DiscoveryError != "" {
			fmt.Printf("host discovery error: %s\n", snap.DiscoveryError)
		}
		fmt.Printf("hosts (%d):\n", len(snap.Hosts))
		for _, h := range snap.Hosts {
			fmt.Printf("  %-28s events=%v bridge=%v\n", h.Label, h.EventsActive, h.BridgeActive)
		}
		fmt.Printf("active callback forwards: %d\n", len(snap.Routes))
		for _, rt := range snap.Routes {
			fmt.Printf("  localhost:%d -> %s:%d state=%q hits=%d\n", rt.LocalPort, rt.HostDisplay, rt.RemotePort, rt.State, rt.HitCount)
		}
		return 0

	default:
		sock := defaultBridgeSockPath()
		rexOpenTarget, _ := os.Readlink(filepath.Join(homeDir(), ".local", "bin", "rex-open"))
		xdgOpenTarget, _ := os.Readlink(filepath.Join(homeDir(), ".local", "bin", "xdg-open"))
		info, pingErr := pingBridge(sock)
		st := map[string]any{
			"platform":        runtime.GOOS,
			"rex_open_link":   rexOpenTarget,
			"xdg_open_link":   xdgOpenTarget,
			"browser_env":     os.Getenv("BROWSER"),
			"bridge_socket":   sock,
			"bridge_attached": pingErr == nil,
		}
		if pingErr == nil {
			st["bridge_info"] = info
		} else {
			st["bridge_error"] = pingErr.Error()
		}
		if jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(st)
			return 0
		}
		fmt.Printf("rex-link (%s)\n", runtime.GOOS)
		fmt.Printf("  ~/.local/bin/rex-open -> %s\n", firstNonEmpty(rexOpenTarget, "(not installed)"))
		fmt.Printf("  ~/.local/bin/xdg-open -> %s\n", firstNonEmpty(xdgOpenTarget, "(not installed)"))
		fmt.Printf("  BROWSER=%s\n", firstNonEmpty(os.Getenv("BROWSER"), "(unset)"))
		if pingErr == nil {
			fmt.Printf("  bridge: CONNECTED (%s -> Mac %v, rex_host=%v)\n", sock, info["mac_host"], info["rex_host"])
		} else {
			fmt.Printf("  bridge: not connected (%s; falls back to native rex open)\n", sock)
		}
		return 0
	}
}

func waitForDaemonReady(timeout time.Duration) bool {
	client := &http.Client{Timeout: 300 * time.Millisecond}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		resp, err := client.Get("http://" + defaultListenAddr + "/api/status")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return true
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func printLaunchdErrTail(stateDir string) {
	errLog := filepath.Join(stateDir, "launchd.err.log")
	data, err := os.ReadFile(errLog)
	if err != nil || len(strings.TrimSpace(string(data))) == 0 {
		return
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) > 10 {
		lines = lines[len(lines)-10:]
	}
	fmt.Fprintf(os.Stderr, "recent %s:\n", errLog)
	for _, line := range lines {
		fmt.Fprintf(os.Stderr, "  %s\n", line)
	}
}
