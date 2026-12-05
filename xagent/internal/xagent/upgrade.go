package xagent

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const defaultReleaseBaseURL = "https://github.com/atbe/xagent"

type UpgradeOptions struct {
	BaseURL        string
	CurrentVersion string
	TargetVersion  string
	OS             string
	Arch           string
	BinaryPath     string
	CheckOnly      bool
	HTTPClient     *http.Client
}

type UpgradeResult struct {
	CurrentVersion string `json:"current_version"`
	TargetVersion  string `json:"target_version"`
	AssetName      string `json:"asset_name"`
	SHA256         string `json:"sha256,omitempty"`
	BinaryPath     string `json:"binary_path"`
	AlreadyCurrent bool   `json:"already_current"`
	Updated        bool   `json:"updated"`
	CheckOnly      bool   `json:"check_only"`
}

func cmdUpgrade(args []string) int {
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	checkOnly := fs.Bool("check", false, "check for a newer release without modifying the binary")
	targetVersion := fs.String("version", "", "install a specific release tag (e.g. v0.2.0)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	exePath, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: locate current xagent binary: %v\n", err)
		return 1
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	res, err := PerformUpgrade(ctx, UpgradeOptions{
		BaseURL:        defaultReleaseBaseURL,
		CurrentVersion: Version,
		TargetVersion:  strings.TrimSpace(*targetVersion),
		OS:             runtime.GOOS,
		Arch:           runtime.GOARCH,
		BinaryPath:     exePath,
		CheckOnly:      *checkOnly,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		printJSON(res)
		return 0
	}
	if res.AlreadyCurrent {
		fmt.Printf("xagent is already up to date (%s)\n", res.CurrentVersion)
		return 0
	}
	if res.CheckOnly {
		fmt.Printf("update available: %s -> %s (%s)\n", res.CurrentVersion, res.TargetVersion, res.AssetName)
		return 0
	}
	fmt.Printf("upgraded xagent: %s -> %s (%s, sha256=%s)\n", res.CurrentVersion, res.TargetVersion, res.BinaryPath, res.SHA256[:12])
	return 0
}

// PerformUpgrade resolves, SHA-256 verifies, and atomically replaces the xagent binary.
func PerformUpgrade(ctx context.Context, opts UpgradeOptions) (*UpgradeResult, error) {
	baseURL := strings.TrimRight(opts.BaseURL, "/")
	if baseURL == "" {
		baseURL = defaultReleaseBaseURL
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 45 * time.Second}
	}
	goos := opts.OS
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := opts.Arch
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	if (goos != "linux" && goos != "darwin") || (goarch != "amd64" && goarch != "arm64") {
		return nil, fmt.Errorf("unsupported platform %s/%s (prebuilt releases cover linux/darwin amd64/arm64)", goos, goarch)
	}

	target := strings.TrimSpace(opts.TargetVersion)
	if target == "" {
		var err error
		target, err = resolveLatestReleaseTag(ctx, client, baseURL)
		if err != nil {
			return nil, err
		}
	}
	if !strings.HasPrefix(target, "v") {
		target = "v" + target
	}

	assetName := fmt.Sprintf("xagent_%s_%s_%s.tar.gz", target, goos, goarch)
	res := &UpgradeResult{
		CurrentVersion: opts.CurrentVersion,
		TargetVersion:  target,
		AssetName:      assetName,
		BinaryPath:     opts.BinaryPath,
		CheckOnly:      opts.CheckOnly,
	}
	if opts.CurrentVersion == target && opts.CurrentVersion != "" && opts.CurrentVersion != "dev" {
		res.AlreadyCurrent = true
		return res, nil
	}
	if opts.CheckOnly {
		return res, nil
	}
	if opts.BinaryPath == "" {
		return nil, errors.New("binary path is required for upgrade")
	}

	checksumsURL := fmt.Sprintf("%s/releases/download/%s/checksums.txt", baseURL, target)
	checksumsBytes, err := httpGetBytes(ctx, client, checksumsURL)
	if err != nil {
		return nil, fmt.Errorf("download checksums.txt: %w", err)
	}
	expectedHash, err := LookupChecksum(string(checksumsBytes), assetName)
	if err != nil {
		return nil, err
	}

	archiveURL := fmt.Sprintf("%s/releases/download/%s/%s", baseURL, target, assetName)
	archiveBytes, err := httpGetBytes(ctx, client, archiveURL)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", assetName, err)
	}
	actualSum := sha256.Sum256(archiveBytes)
	actualHash := hex.EncodeToString(actualSum[:])
	if !strings.EqualFold(actualHash, expectedHash) {
		return nil, fmt.Errorf("checksum mismatch for %s: expected %s, got %s", assetName, expectedHash, actualHash)
	}

	binBytes, err := ExtractBinaryFromTarGz(archiveBytes, "xagent")
	if err != nil {
		return nil, err
	}

	if err := atomicReplaceExecutable(opts.BinaryPath, binBytes); err != nil {
		return nil, err
	}
	res.SHA256 = actualHash
	res.Updated = true
	return res, nil
}

func resolveLatestReleaseTag(ctx context.Context, client *http.Client, baseURL string) (string, error) {
	noFollow := *client
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/releases/latest", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "xagent/"+Version)
	resp, err := noFollow.Do(req)
	if err != nil {
		return "", fmt.Errorf("check latest release: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	loc := resp.Header.Get("Location")
	if loc == "" {
		return "", fmt.Errorf("latest release redirect missing Location header (status %d)", resp.StatusCode)
	}
	idx := strings.LastIndex(loc, "/tag/")
	if idx < 0 {
		return "", fmt.Errorf("unexpected release redirect URL: %s", loc)
	}
	tag := strings.TrimSpace(loc[idx+len("/tag/"):])
	tag = strings.TrimRight(tag, "/")
	if tag == "" {
		return "", fmt.Errorf("empty release tag in redirect URL: %s", loc)
	}
	return tag, nil
}

func httpGetBytes(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "xagent/"+Version)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	const maxDownloadBytes = 64 * 1024 * 1024
	return io.ReadAll(io.LimitReader(resp.Body, maxDownloadBytes))
}

// LookupChecksum finds the SHA-256 hex digest for assetName in a sha256sum file.
func LookupChecksum(checksumsContent, assetName string) (string, error) {
	for _, line := range strings.Split(checksumsContent, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if filepath.Base(name) == assetName {
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("checksum entry not found for %s", assetName)
}

// ExtractBinaryFromTarGz extracts a single named regular file from a .tar.gz archive.
func ExtractBinaryFromTarGz(archive []byte, binaryName string) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("open gzip stream: %w", err)
	}
	defer func() { _ = gz.Close() }()

	tr := tar.NewReader(gz)
	const maxBinaryBytes = 64 * 1024 * 1024
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar entry: %w", err)
		}
		if hdr.Typeflag == tar.TypeReg && filepath.Base(hdr.Name) == binaryName {
			return io.ReadAll(io.LimitReader(tr, maxBinaryBytes))
		}
	}
	return nil, fmt.Errorf("binary %q not found in release archive", binaryName)
}

func atomicReplaceExecutable(targetPath string, data []byte) error {
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".xagent-upgrade-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write upgraded binary: %w", err)
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod upgraded binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close upgraded binary: %w", err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("replace %s: %w", targetPath, err)
	}
	cleanupTmp = false
	return nil
}

// VerifyOptions configures PerformVerify.
type VerifyOptions struct {
	BaseURL        string
	CurrentVersion string
	TargetVersion  string
	OS             string
	Arch           string
	BinaryPath     string
	HTTPClient     *http.Client
}

// VerifyResult captures SHA-256 verification of the installed binary against an official release.
type VerifyResult struct {
	CurrentVersion string `json:"current_version"`
	TargetVersion  string `json:"target_version"`
	AssetName      string `json:"asset_name"`
	BinaryPath     string `json:"binary_path"`
	LocalSHA256    string `json:"local_sha256"`
	OfficialSHA256 string `json:"official_sha256"`
	ArchiveSHA256  string `json:"archive_sha256"`
	Matches        bool   `json:"matches"`
}

func cmdVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	targetVersion := fs.String("version", "", "release tag to verify against (default: current release version or latest)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	exePath, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: locate current xagent binary: %v\n", err)
		return 1
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	res, err := PerformVerify(ctx, VerifyOptions{
		BaseURL:        defaultReleaseBaseURL,
		CurrentVersion: Version,
		TargetVersion:  strings.TrimSpace(*targetVersion),
		OS:             runtime.GOOS,
		Arch:           runtime.GOARCH,
		BinaryPath:     exePath,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		printJSON(res)
		if res.Matches {
			return 0
		}
		return 1
	}
	if res.Matches {
		fmt.Printf("verified: %s matches official release %s\n", res.BinaryPath, res.TargetVersion)
		fmt.Printf("  binary sha256:  %s\n", res.LocalSHA256)
		fmt.Printf("  archive sha256: %s (%s)\n", res.ArchiveSHA256, res.AssetName)
		return 0
	}
	fmt.Printf("mismatch: %s does NOT match official release %s\n", res.BinaryPath, res.TargetVersion)
	fmt.Printf("  local sha256:    %s\n", res.LocalSHA256)
	fmt.Printf("  official sha256: %s\n", res.OfficialSHA256)
	fmt.Println("  hint: local dev/source builds differ from release tarballs; run 'xagent upgrade' to install an official release.")
	return 1
}

// isReleaseTag reports whether s looks like an exact semver release tag (e.g. v0.2.0) rather than a pseudo-version or dev.
func isReleaseTag(s string) bool {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "v") || strings.Contains(s, "-") || strings.Contains(s, "+") {
		return false
	}
	return strings.Count(s, ".") == 2
}

// PerformVerify checks the running binary's SHA-256 against the official GitHub Release tarball verified by checksums.txt.
func PerformVerify(ctx context.Context, opts VerifyOptions) (*VerifyResult, error) {
	baseURL := strings.TrimRight(opts.BaseURL, "/")
	if baseURL == "" {
		baseURL = defaultReleaseBaseURL
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 45 * time.Second}
	}
	goos := opts.OS
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := opts.Arch
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	if (goos != "linux" && goos != "darwin") || (goarch != "amd64" && goarch != "arm64") {
		return nil, fmt.Errorf("unsupported platform %s/%s (prebuilt releases cover linux/darwin amd64/arm64)", goos, goarch)
	}
	if strings.TrimSpace(opts.BinaryPath) == "" {
		return nil, errors.New("binary path is required for verify")
	}
	localHash, err := FileSHA256(opts.BinaryPath)
	if err != nil {
		return nil, fmt.Errorf("hash local binary %s: %w", opts.BinaryPath, err)
	}

	target := strings.TrimSpace(opts.TargetVersion)
	if target == "" {
		if isReleaseTag(opts.CurrentVersion) {
			target = opts.CurrentVersion
		} else {
			target, err = resolveLatestReleaseTag(ctx, client, baseURL)
			if err != nil {
				return nil, err
			}
		}
	}
	if !strings.HasPrefix(target, "v") {
		target = "v" + target
	}

	assetName := fmt.Sprintf("xagent_%s_%s_%s.tar.gz", target, goos, goarch)
	checksumsURL := fmt.Sprintf("%s/releases/download/%s/checksums.txt", baseURL, target)
	checksumsBytes, err := httpGetBytes(ctx, client, checksumsURL)
	if err != nil {
		return nil, fmt.Errorf("download checksums.txt: %w", err)
	}
	expectedArchiveHash, err := LookupChecksum(string(checksumsBytes), assetName)
	if err != nil {
		return nil, err
	}

	archiveURL := fmt.Sprintf("%s/releases/download/%s/%s", baseURL, target, assetName)
	archiveBytes, err := httpGetBytes(ctx, client, archiveURL)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", assetName, err)
	}
	actualArchiveSum := sha256.Sum256(archiveBytes)
	actualArchiveHash := hex.EncodeToString(actualArchiveSum[:])
	if !strings.EqualFold(actualArchiveHash, expectedArchiveHash) {
		return nil, fmt.Errorf("release archive checksum mismatch for %s: expected %s, got %s", assetName, expectedArchiveHash, actualArchiveHash)
	}

	officialBin, err := ExtractBinaryFromTarGz(archiveBytes, "xagent")
	if err != nil {
		return nil, err
	}
	officialSum := sha256.Sum256(officialBin)
	officialHash := hex.EncodeToString(officialSum[:])

	return &VerifyResult{
		CurrentVersion: opts.CurrentVersion,
		TargetVersion:  target,
		AssetName:      assetName,
		BinaryPath:     opts.BinaryPath,
		LocalSHA256:    localHash,
		OfficialSHA256: officialHash,
		ArchiveSHA256:  actualArchiveHash,
		Matches:        strings.EqualFold(localHash, officialHash),
	}, nil
}
