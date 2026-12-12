package main

import (
	"context"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"text/tabwriter"
	"time"
)

const (
	parityMaxConcurrency = 8
	parityHostTimeout    = 15 * time.Second
)

// ParityBinary describes an installed tool binary inspected on a host.
type ParityBinary struct {
	Name        string `json:"name"`
	Present     bool   `json:"present"`
	GOOS        string `json:"goos,omitempty"`
	GOARCH      string `json:"goarch,omitempty"`
	Version     string `json:"version,omitempty"`
	VCSRevision string `json:"vcs_revision,omitempty"`
	VCSModified bool   `json:"vcs_modified,omitempty"`
}

// ParityHostReport holds the read-only parity snapshot for a single host.
type ParityHostReport struct {
	Host             string                  `json:"host"`
	Hostname         string                  `json:"hostname,omitempty"`
	GOOS             string                  `json:"goos,omitempty"`
	GOARCH           string                  `json:"goarch,omitempty"`
	Error            string                  `json:"error,omitempty"`
	Status           StatusJSON              `json:"status"`
	Binaries         map[string]ParityBinary `json:"binaries,omitempty"`
	LegacyAgyFleet   bool                    `json:"legacy_agy_fleet,omitempty"`
	Issues           []string                `json:"issues,omitempty"`
	OK               bool                    `json:"ok"`
	CollectedAtUTC   string                  `json:"collected_at_utc,omitempty"`
}

// ParityReport aggregates per-host snapshots and cross-host drift findings.
type ParityReport struct {
	OK          bool               `json:"ok"`
	Hosts       []ParityHostReport `json:"hosts"`
	DriftIssues []string           `json:"drift_issues,omitempty"`
}

var parityTrackedBinaries = []string{"dotfiles", "agent-guard", "rex-resume", "rex-link", "subhop", "xagent"}
var parityVCSBinaries = []string{"dotfiles", "agent-guard", "rex-resume", "rex-link"}

func parseHostsText(raw string) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = line[:idx]
		}
		for _, tok := range strings.FieldsFunc(line, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t' || r == '\r'
		}) {
			h := strings.TrimSpace(tok)
			if h == "" || seen[h] {
				continue
			}
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

func resolveParityHosts(home string, explicit []string) []string {
	if len(explicit) > 0 {
		return parseHostsText(strings.Join(explicit, "\n"))
	}
	if env := strings.TrimSpace(os.Getenv("DOTFILES_HOSTS")); env != "" {
		if hosts := parseHostsText(env); len(hosts) > 0 {
			return hosts
		}
	}
	hostsFile := filepath.Join(home, ".config", "dotfiles", "hosts")
	if b, err := os.ReadFile(hostsFile); err == nil {
		if hosts := parseHostsText(string(b)); len(hosts) > 0 {
			return hosts
		}
	}
	return []string{"local"}
}

func inspectParityBinary(home, name string) ParityBinary {
	b := ParityBinary{Name: name}
	path := filepath.Join(home, ".local", "bin", name)
	if !fileExists(path) {
		if p, err := exec.LookPath(name); err == nil {
			path = p
		} else {
			return b
		}
	}
	b.Present = true
	if bi, err := buildinfo.ReadFile(path); err == nil && bi != nil {
		for _, s := range bi.Settings {
			switch s.Key {
			case "GOOS":
				b.GOOS = s.Value
			case "GOARCH":
				b.GOARCH = s.Value
			case "vcs.revision":
				rev := s.Value
				if len(rev) > 12 {
					rev = rev[:12]
				}
				b.VCSRevision = rev
			case "vcs.modified":
				b.VCSModified = s.Value == "true"
			}
		}
		if bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			b.Version = bi.Main.Version
		}
	}
	if name == "subhop" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(ctx, path, "--version").Output(); err == nil {
			fields := strings.Fields(string(out))
			if len(fields) > 0 {
				b.Version = fields[len(fields)-1]
			}
		}
	}
	return b
}

func hasLegacyAgyFleetArtifacts(home string) bool {
	candidates := []string{
		filepath.Join(home, ".local", "bin", "agy-fleet"),
		filepath.Join(home, ".local", "bin", "agy-fleet-linux-amd64"),
		filepath.Join(home, ".local", "bin", "agy-fleet-linux-arm64"),
		filepath.Join(home, ".config", "systemd", "user", "agy-auto-resume.timer"),
		filepath.Join(home, ".config", "systemd", "user", "agy-auto-resume.service"),
		filepath.Join(home, "Library", "LaunchAgents", "dev.atbe.agy-auto-resume.plist"),
	}
	for _, p := range candidates {
		if _, err := os.Lstat(p); err == nil {
			return true
		}
	}
	return false
}

func collectLocalParity(repo, home, label string) ParityHostReport {
	hn, _ := os.Hostname()
	if label == "" {
		label = "local"
	}
	rep := ParityHostReport{
		Host:           label,
		Hostname:       hn,
		GOOS:           runtime.GOOS,
		GOARCH:         runtime.GOARCH,
		Status:         collectStatusJSON(repo, home),
		Binaries:       map[string]ParityBinary{},
		LegacyAgyFleet: hasLegacyAgyFleetArtifacts(home),
		CollectedAtUTC: time.Now().UTC().Format(time.RFC3339),
	}
	for _, name := range parityTrackedBinaries {
		rep.Binaries[name] = inspectParityBinary(home, name)
	}
	return rep
}

func collectRemoteParity(host string) ParityHostReport {
	ctx, cancel := context.WithTimeout(context.Background(), parityHostTimeout)
	defer cancel()
	remoteCmd := `if [ -x "$HOME/.local/bin/dotfiles" ]; then "$HOME/.local/bin/dotfiles" parity --local; else dotfiles parity --local; fi`
	cmd := exec.CommandContext(ctx, "ssh",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=8",
		"-o", "StrictHostKeyChecking=accept-new",
		host, remoteCmd,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return ParityHostReport{Host: host, Error: msg}
	}
	var rep ParityHostReport
	if err := json.Unmarshal(out, &rep); err != nil {
		return ParityHostReport{Host: host, Error: fmt.Sprintf("invalid parity json: %v", err)}
	}
	rep.Host = host
	return rep
}

// evaluateParity is pure logic: grades each host and detects cross-host drift.
func evaluateParity(hosts []ParityHostReport) ParityReport {
	out := ParityReport{
		OK:    true,
		Hosts: make([]ParityHostReport, len(hosts)),
	}
	commits := map[string][]string{}
	manifests := map[string][]string{}
	subhopVers := map[string][]string{}
	binRevs := map[string]map[string][]string{}
	for _, name := range parityVCSBinaries {
		binRevs[name] = map[string][]string{}
	}

	for i, h := range hosts {
		h.Issues = nil
		if h.Error != "" {
			h.Issues = append(h.Issues, "ssh/probe error: "+h.Error)
			h.OK = false
			out.OK = false
			out.Hosts[i] = h
			continue
		}
		if h.Status.RepoBranch != "" && h.Status.RepoBranch != "main" {
			h.Issues = append(h.Issues, fmt.Sprintf("branch=%s (want main)", h.Status.RepoBranch))
		}
		if h.Status.RepoDirtyCount > 0 {
			h.Issues = append(h.Issues, fmt.Sprintf("dirty=%d", h.Status.RepoDirtyCount))
		}
		if !h.Status.VerifyOK {
			h.Issues = append(h.Issues, "dotfiles verify failed")
		}
		if !h.Status.SymlinksOK {
			h.Issues = append(h.Issues, "agent symlinks broken")
		}
		if !h.Status.SyncDaemonActive {
			h.Issues = append(h.Issues, "sync-daemon inactive")
		}
		if !h.Status.CachedKeyPresent {
			h.Issues = append(h.Issues, "cached key missing")
		}
		if h.LegacyAgyFleet {
			h.Issues = append(h.Issues, "legacy agy-fleet artifacts present (run dotfiles sync)")
		}
		for _, name := range []string{"dotfiles", "agent-guard", "subhop"} {
			if bi, ok := h.Binaries[name]; !ok || !bi.Present {
				h.Issues = append(h.Issues, "missing binary: "+name)
			} else if bi.VCSModified {
				h.Issues = append(h.Issues, "dirty build: "+name)
			}
		}

		if h.Status.RepoCommit != "" {
			commits[h.Status.RepoCommit] = append(commits[h.Status.RepoCommit], h.Host)
		}
		if h.Status.ManifestSHA256 != "" {
			short := h.Status.ManifestSHA256
			if len(short) > 12 {
				short = short[:12]
			}
			manifests[short] = append(manifests[short], h.Host)
		}
		if bi, ok := h.Binaries["subhop"]; ok && bi.Present && bi.Version != "" {
			subhopVers[bi.Version] = append(subhopVers[bi.Version], h.Host)
		}
		for _, name := range parityVCSBinaries {
			if bi, ok := h.Binaries[name]; ok && bi.Present && bi.VCSRevision != "" {
				binRevs[name][bi.VCSRevision] = append(binRevs[name][bi.VCSRevision], h.Host)
			}
		}

		h.OK = len(h.Issues) == 0
		if !h.OK {
			out.OK = false
		}
		out.Hosts[i] = h
	}

	addDrift := func(label string, buckets map[string][]string) {
		if len(buckets) <= 1 {
			return
		}
		keys := make([]string, 0, len(buckets))
		for k := range buckets {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s=[%s]", k, strings.Join(buckets[k], ",")))
		}
		out.DriftIssues = append(out.DriftIssues, fmt.Sprintf("%s drift: %s", label, strings.Join(parts, " vs ")))
		out.OK = false
	}

	addDrift("dotfiles commit", commits)
	addDrift("manifest sha256", manifests)
	addDrift("subhop version", subhopVers)
	for _, name := range parityVCSBinaries {
		addDrift(name+" vcs_revision", binRevs[name])
	}

	return out
}

func cmdParity(args []string) int {
	repoFlag, rest, err := parseRepoFlag(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	var jsonOut, localOnly bool
	var hostArgs []string
	for _, a := range rest {
		switch a {
		case "--json":
			jsonOut = true
		case "--local":
			localOnly = true
		default:
			if strings.HasPrefix(a, "-") {
				fmt.Fprintf(os.Stderr, "unknown flag: %s\n", a)
				return 2
			}
			hostArgs = append(hostArgs, a)
		}
	}

	repo, err := findRepoDir(repoFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	home := homeDir()

	if localOnly {
		snap := collectLocalParity(repo, home, "local")
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(snap)
		return 0
	}

	hosts := resolveParityHosts(home, hostArgs)
	localHN, _ := os.Hostname()
	results := make([]ParityHostReport, len(hosts))
	sem := make(chan struct{}, parityMaxConcurrency)
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func(idx int, host string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if host == "local" || (localHN != "" && host == localHN) {
				results[idx] = collectLocalParity(repo, home, host)
			} else {
				results[idx] = collectRemoteParity(host)
			}
		}(i, h)
	}
	wg.Wait()

	report := evaluateParity(results)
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
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "HOST\tSTATE\tBRANCH/COMMIT\tMANIFEST\tSYNC\tSUBHOP\tISSUES")
	for _, h := range report.Hosts {
		state := col.ok + "ok" + col.reset
		if !h.OK {
			state = col.err + "fail" + col.reset
		}
		if h.Error != "" {
			fmt.Fprintf(tw, "%s\t%s\t-\t-\t-\t-\t%s\n", h.Host, state, h.Error)
			continue
		}
		branchCommit := fmt.Sprintf("%s@%s", h.Status.RepoBranch, h.Status.RepoCommit)
		if h.Status.RepoDirtyCount > 0 {
			branchCommit += fmt.Sprintf("*%d", h.Status.RepoDirtyCount)
		}
		manifest := h.Status.ManifestSHA256
		if len(manifest) > 10 {
			manifest = manifest[:10]
		}
		if manifest == "" {
			manifest = "-"
		}
		syncStr := "active"
		if !h.Status.SyncDaemonActive {
			syncStr = "inactive"
		}
		subhopVer := "-"
		if bi, ok := h.Binaries["subhop"]; ok && bi.Present {
			if bi.Version != "" {
				subhopVer = bi.Version
			} else {
				subhopVer = "present"
			}
		}
		issueStr := "-"
		if len(h.Issues) > 0 {
			issueStr = strings.Join(h.Issues, "; ")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", h.Host, state, branchCommit, manifest, syncStr, subhopVer, issueStr)
	}
	_ = tw.Flush()

	if len(report.DriftIssues) > 0 {
		fmt.Println()
		for _, d := range report.DriftIssues {
			fmt.Printf("%sDRIFT%s %s\n", col.warn, col.reset, d)
		}
	}
	if !report.OK {
		return 1
	}
	return 0
}
