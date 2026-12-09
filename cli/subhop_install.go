package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	pinnedSubhopVersion  = "v0.3.0"
	subhopReleaseBaseURL = "https://github.com/atbe/subhop/releases/download"
)

var pinnedSubhopChecksums = map[string]string{
	"darwin/amd64": "7eb3256e4ae9f2ad8d75b06cb9fd39dfeb065f6c1b38e9a9bd4b7b19b4198822",
	"darwin/arm64": "5e3621d0900ca4c56242419242dfdd901d04b026ac85bd0742db76b33040de48",
	"linux/amd64":  "acdbf439ef8e121f4b1110a2ee6c1fe1694b047ed596f7a989eb575128f452a9",
	"linux/arm64":  "3a3d4ad433cf9ddcc637094f7a184e7f1f3ec410e31909ce1938869a0cadf52d",
}

func installSubhop(home string, dryRun bool, col colors) {
	_, status, err := installSubhopFrom(home, runtime.GOOS, runtime.GOARCH, subhopReleaseBaseURL, pinnedSubhopChecksums, dryRun)
	if err != nil {
		fmt.Printf("%s(subhop %s install failed: %v)%s\n", col.warn, pinnedSubhopVersion, err, col.reset)
		return
	}
	fmt.Printf("%s  %s%s\n", col.ok, status, col.reset)
}

func runSubhopSelfHeal(home string) bool {
	installed, _, err := installSubhopFrom(home, runtime.GOOS, runtime.GOARCH, subhopReleaseBaseURL, pinnedSubhopChecksums, false)
	return err == nil && installed
}

func installedSubhopVersion(binPath string) string {
	if !fileExists(binPath) {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binPath, "version").CombinedOutput()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// parseSemver extracts a vMAJOR.MINOR.PATCH version token from CLI output.
func parseSemver(s string) (major, minor, patch int, prerelease string, ok bool) {
	for _, field := range strings.Fields(s) {
		tok := strings.TrimPrefix(field, "v")
		if tok == field && !strings.Contains(tok, ".") {
			continue
		}
		if idx := strings.IndexByte(tok, '+'); idx >= 0 {
			tok = tok[:idx]
		}
		pre := ""
		if idx := strings.IndexByte(tok, '-'); idx >= 0 {
			pre = tok[idx+1:]
			tok = tok[:idx]
		}
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			continue
		}
		maj, err1 := strconv.Atoi(parts[0])
		min, err2 := strconv.Atoi(parts[1])
		pat, err3 := strconv.Atoi(parts[2])
		if err1 != nil || err2 != nil || err3 != nil || maj < 0 || min < 0 || pat < 0 {
			continue
		}
		return maj, min, pat, pre, true
	}
	return 0, 0, 0, "", false
}

// subhopVersionAtLeast reports whether installedOut contains a semver >= pinned.
// This prevents setup/sync from downgrading a manually upgraded subhop binary.
func subhopVersionAtLeast(installedOut, pinned string) bool {
	iMaj, iMin, iPat, iPre, iOK := parseSemver(installedOut)
	pMaj, pMin, pPat, pPre, pOK := parseSemver(pinned)
	if !iOK || !pOK {
		return false
	}
	if iMaj != pMaj {
		return iMaj > pMaj
	}
	if iMin != pMin {
		return iMin > pMin
	}
	if iPat != pPat {
		return iPat > pPat
	}
	if pPre == "" {
		return iPre == ""
	}
	if iPre == "" {
		return true
	}
	return iPre >= pPre
}

func installSubhopFrom(home, goos, goarch, baseURL string, checksums map[string]string, dryRun bool) (bool, string, error) {
	key := goos + "/" + goarch
	expectedSum, ok := checksums[key]
	if !ok {
		return false, "", fmt.Errorf("unsupported platform %s", key)
	}

	binDir := filepath.Join(home, ".local", "bin")
	outPath := filepath.Join(binDir, "subhop")
	if ver := installedSubhopVersion(outPath); subhopVersionAtLeast(ver, pinnedSubhopVersion) {
		return false, fmt.Sprintf("%s already installed (>= %s) -> %s", ver, pinnedSubhopVersion, outPath), nil
	}

	asset := fmt.Sprintf("subhop_%s_%s_%s.tar.gz", pinnedSubhopVersion, goos, goarch)
	url := strings.TrimRight(baseURL, "/") + "/" + pinnedSubhopVersion + "/" + asset
	if dryRun {
		return true, fmt.Sprintf("plan install subhop %s (%s) -> %s", pinnedSubhopVersion, key, outPath), nil
	}

	client := &http.Client{Timeout: 45 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return false, "", fmt.Errorf("download %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, "", fmt.Errorf("download %s: HTTP %d", url, resp.StatusCode)
	}

	const maxArchiveBytes = 64 * 1024 * 1024
	archiveBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxArchiveBytes+1))
	if err != nil {
		return false, "", fmt.Errorf("read %s: %w", asset, err)
	}
	if len(archiveBytes) > maxArchiveBytes {
		return false, "", fmt.Errorf("%s exceeds %d byte safety limit", asset, maxArchiveBytes)
	}

	sum := sha256.Sum256(archiveBytes)
	gotSum := hex.EncodeToString(sum[:])
	if !strings.EqualFold(gotSum, expectedSum) {
		return false, "", fmt.Errorf("checksum mismatch for %s: got %s, want %s", asset, gotSum, expectedSum)
	}

	binBytes, err := extractBinaryFromTarGz(archiveBytes, "subhop")
	if err != nil {
		return false, "", fmt.Errorf("extract %s: %w", asset, err)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return false, "", err
	}
	if err := writeFileAtomic(outPath, binBytes, 0o755); err != nil {
		return false, "", err
	}
	return true, fmt.Sprintf("installed subhop %s (sha256:%s) -> %s", pinnedSubhopVersion, gotSum[:12], outPath), nil
}
