package xagent

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
)

// Version is set at build time via -ldflags "-X main.Version=vX.Y.Z" or module build info.
var Version = "dev"

// BuildDetails describes the running xagent binary and its SHA-256 digest.
type BuildDetails struct {
	Version      string `json:"version"`
	GoVersion    string `json:"go_version"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	VCSRevision  string `json:"vcs_revision,omitempty"`
	VCSTime      string `json:"vcs_time,omitempty"`
	VCSModified  bool   `json:"vcs_modified,omitempty"`
	BinaryPath   string `json:"binary_path,omitempty"`
	BinarySHA256 string `json:"binary_sha256,omitempty"`
}

// FileSHA256 computes the lowercase hex SHA-256 digest of a file on disk.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// CollectBuildDetails inspects runtime build info and hashes binaryPath (or os.Executable if empty).
func CollectBuildDetails(binaryPath string) BuildDetails {
	d := BuildDetails{
		Version:   Version,
		GoVersion: runtime.Version(),
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				d.VCSRevision = s.Value
			case "vcs.time":
				d.VCSTime = s.Value
			case "vcs.modified":
				d.VCSModified = s.Value == "true"
			}
		}
	}
	p := strings.TrimSpace(binaryPath)
	if p == "" {
		if exe, err := os.Executable(); err == nil {
			p = exe
		}
	}
	if p != "" {
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			p = resolved
		}
		d.BinaryPath = p
		if digest, err := FileSHA256(p); err == nil {
			d.BinarySHA256 = digest
		}
	}
	return d
}

func cmdVersion(args []string) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	verbose := fs.Bool("verbose", false, "include build metadata and binary SHA-256 hash")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*verbose && !*jsonOut {
		fmt.Printf("xagent %s\n", Version)
		return 0
	}
	d := CollectBuildDetails("")
	if *jsonOut {
		printJSON(d)
		return 0
	}
	fmt.Printf("xagent %s (%s/%s, %s)\n", d.Version, d.OS, d.Arch, d.GoVersion)
	if d.VCSRevision != "" {
		rev := d.VCSRevision
		if len(rev) > 12 {
			rev = rev[:12]
		}
		dirty := ""
		if d.VCSModified {
			dirty = " (modified)"
		}
		fmt.Printf("commit: %s%s\n", rev, dirty)
	}
	if d.BinaryPath != "" {
		fmt.Printf("binary: %s\n", d.BinaryPath)
	}
	if d.BinarySHA256 != "" {
		fmt.Printf("sha256: %s\n", d.BinarySHA256)
	}
	return 0
}
