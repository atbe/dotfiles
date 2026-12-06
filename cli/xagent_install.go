package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	pinnedXagentVersion  = "v0.3.2"
	xagentReleaseBaseURL = "https://github.com/atbe/xagent/releases/download"
)

var pinnedXagentChecksums = map[string]string{
	"darwin/amd64": "bee4f12206212274ea99a815f6a2940752c3df96e35e60044aadf6e1ffcd9329",
	"darwin/arm64": "c3d7ee0008c123ec603b7f60de4dcbac5bd85b045bebe3b457b923facf2720a6",
	"linux/amd64":  "10600866ba2b90d6567f8ecc591a877f3e4f50b735429448b1f4bed5e2b73b40",
	"linux/arm64":  "de1449c44f229d3228d37adcdd4f6a482b281a10562a70c7f16606c0dd54e42f",
}

func installXagent(home string, dryRun bool, col colors) {
	status, err := installXagentFrom(home, runtime.GOOS, runtime.GOARCH, xagentReleaseBaseURL, pinnedXagentChecksums, dryRun)
	if err != nil {
		fmt.Printf("%s(xagent %s install failed: %v)%s\n", col.warn, pinnedXagentVersion, err, col.reset)
		return
	}
	fmt.Printf("%s  %s%s\n", col.ok, status, col.reset)
}

func installedXagentVersion(binPath string) string {
	if !fileExists(binPath) {
		return ""
	}
	out, err := exec.Command(binPath, "version").CombinedOutput()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func installXagentFrom(home, goos, goarch, baseURL string, checksums map[string]string, dryRun bool) (string, error) {
	key := goos + "/" + goarch
	expectedSum, ok := checksums[key]
	if !ok {
		return "", fmt.Errorf("unsupported platform %s", key)
	}

	binDir := filepath.Join(home, ".local", "bin")
	outPath := filepath.Join(binDir, "xagent")
	if ver := installedXagentVersion(outPath); strings.Contains(ver, pinnedXagentVersion) {
		return fmt.Sprintf("xagent %s already installed -> %s", pinnedXagentVersion, outPath), nil
	}

	asset := fmt.Sprintf("xagent_%s_%s_%s.tar.gz", pinnedXagentVersion, goos, goarch)
	url := strings.TrimRight(baseURL, "/") + "/" + pinnedXagentVersion + "/" + asset
	if dryRun {
		return fmt.Sprintf("plan install xagent %s (%s) -> %s", pinnedXagentVersion, key, outPath), nil
	}

	client := &http.Client{Timeout: 45 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: HTTP %d", url, resp.StatusCode)
	}

	const maxArchiveBytes = 64 * 1024 * 1024
	archiveBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxArchiveBytes+1))
	if err != nil {
		return "", fmt.Errorf("read %s: %w", asset, err)
	}
	if len(archiveBytes) > maxArchiveBytes {
		return "", fmt.Errorf("%s exceeds %d byte safety limit", asset, maxArchiveBytes)
	}

	sum := sha256.Sum256(archiveBytes)
	gotSum := hex.EncodeToString(sum[:])
	if !strings.EqualFold(gotSum, expectedSum) {
		return "", fmt.Errorf("checksum mismatch for %s: got %s, want %s", asset, gotSum, expectedSum)
	}

	binBytes, err := extractBinaryFromTarGz(archiveBytes, "xagent")
	if err != nil {
		return "", fmt.Errorf("extract %s: %w", asset, err)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return "", err
	}
	if err := writeFileAtomic(outPath, binBytes, 0o755); err != nil {
		return "", err
	}
	return fmt.Sprintf("installed xagent %s (sha256:%s) -> %s", pinnedXagentVersion, gotSum[:12], outPath), nil
}

func extractBinaryFromTarGz(archive []byte, wantName string) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	const maxBinBytes = 64 * 1024 * 1024
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if filepath.Base(hdr.Name) == wantName {
			data, err := io.ReadAll(io.LimitReader(tr, maxBinBytes+1))
			if err != nil {
				return nil, err
			}
			if len(data) > maxBinBytes {
				return nil, fmt.Errorf("binary %s exceeds %d byte limit", wantName, maxBinBytes)
			}
			return data, nil
		}
	}
	return nil, fmt.Errorf("binary %q not found in archive", wantName)
}
