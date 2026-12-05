package xagent

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildTestTarGz(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o755,
			Size: int64(len(content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header: %v", err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatalf("write tar body: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	return buf.Bytes()
}

func TestLookupChecksumAndExtractTarGz(t *testing.T) {
	raw := "deadbeef01  xagent_v0.2.0_linux_arm64.tar.gz\ncafebabe02 *dist/xagent_v0.2.0_darwin_arm64.tar.gz\n"
	got, err := LookupChecksum(raw, "xagent_v0.2.0_linux_arm64.tar.gz")
	if err != nil || got != "deadbeef01" {
		t.Fatalf("LookupChecksum linux = (%q, %v)", got, err)
	}
	got, err = LookupChecksum(raw, "xagent_v0.2.0_darwin_arm64.tar.gz")
	if err != nil || got != "cafebabe02" {
		t.Fatalf("LookupChecksum darwin = (%q, %v)", got, err)
	}
	if _, err := LookupChecksum(raw, "missing.tar.gz"); err == nil {
		t.Fatalf("expected error for missing checksum")
	}

	tarGz := buildTestTarGz(t, map[string][]byte{
		"README.md": []byte("hello"),
		"xagent":    []byte("#!/bin/sh\necho v0.2.0\n"),
	})
	bin, err := ExtractBinaryFromTarGz(tarGz, "xagent")
	if err != nil || !strings.Contains(string(bin), "v0.2.0") {
		t.Fatalf("ExtractBinaryFromTarGz = (%q, %v)", string(bin), err)
	}
	if _, err := ExtractBinaryFromTarGz(tarGz, "missing"); err == nil {
		t.Fatalf("expected error when binary not in archive")
	}
	if _, err := ExtractBinaryFromTarGz([]byte("not gzip"), "xagent"); err == nil {
		t.Fatalf("expected error on invalid gzip")
	}
}

func TestPerformUpgradeEndToEndAndTamperRejection(t *testing.T) {
	newBin := []byte("#!/bin/sh\necho upgraded-v0.2.0\n")
	tarGz := buildTestTarGz(t, map[string][]byte{
		"LICENSE": []byte("MIT"),
		"xagent":  newBin,
	})
	sum := sha256.Sum256(tarGz)
	goodHash := hex.EncodeToString(sum[:])

	tamperChecksum := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest":
			w.Header().Set("Location", "https://github.com/atbe/xagent/releases/tag/v0.2.0")
			w.WriteHeader(http.StatusFound)
		case "/releases/download/v0.2.0/checksums.txt":
			hash := goodHash
			if tamperChecksum {
				hash = strings.Repeat("0", 64)
			}
			fmt.Fprintf(w, "%s  xagent_v0.2.0_linux_arm64.tar.gz\n", hash)
		case "/releases/download/v0.2.0/xagent_v0.2.0_linux_arm64.tar.gz":
			w.Write(tarGz)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	binPath := filepath.Join(dir, "xagent")
	origBin := []byte("old-v0.1.0")
	if err := os.WriteFile(binPath, origBin, 0o755); err != nil {
		t.Fatalf("seed binary: %v", err)
	}

	// 1. Check-only mode does not overwrite binary.
	res, err := PerformUpgrade(context.Background(), UpgradeOptions{
		BaseURL:        srv.URL,
		CurrentVersion: "v0.1.0",
		OS:             "linux",
		Arch:           "arm64",
		BinaryPath:     binPath,
		CheckOnly:      true,
		HTTPClient:     srv.Client(),
	})
	if err != nil {
		t.Fatalf("check-only upgrade failed: %v", err)
	}
	if res.TargetVersion != "v0.2.0" || res.Updated || !res.CheckOnly || res.AlreadyCurrent {
		t.Fatalf("unexpected check-only result: %+v", res)
	}

	// 2. Already current no-ops cleanly.
	res, err = PerformUpgrade(context.Background(), UpgradeOptions{
		BaseURL:        srv.URL,
		CurrentVersion: "v0.2.0",
		OS:             "linux",
		Arch:           "arm64",
		BinaryPath:     binPath,
		HTTPClient:     srv.Client(),
	})
	if err != nil || !res.AlreadyCurrent || res.Updated {
		t.Fatalf("expected AlreadyCurrent=true, got (%+v, %v)", res, err)
	}

	// 3. Tampered checksum MUST fail and leave original binary untouched.
	tamperChecksum = true
	if _, err := PerformUpgrade(context.Background(), UpgradeOptions{
		BaseURL:        srv.URL,
		CurrentVersion: "v0.1.0",
		OS:             "linux",
		Arch:           "arm64",
		BinaryPath:     binPath,
		HTTPClient:     srv.Client(),
	}); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch error, got %v", err)
	}
	afterTamper, _ := os.ReadFile(binPath)
	if !bytes.Equal(afterTamper, origBin) {
		t.Fatalf("original binary modified after checksum mismatch")
	}

	// 4. Valid upgrade verifies SHA-256 and atomically replaces binary.
	tamperChecksum = false
	res, err = PerformUpgrade(context.Background(), UpgradeOptions{
		BaseURL:        srv.URL,
		CurrentVersion: "v0.1.0",
		OS:             "linux",
		Arch:           "arm64",
		BinaryPath:     binPath,
		HTTPClient:     srv.Client(),
	})
	if err != nil {
		t.Fatalf("valid upgrade failed: %v", err)
	}
	if !res.Updated || res.SHA256 != goodHash {
		t.Fatalf("unexpected upgrade result: %+v", res)
	}
	gotBin, err := os.ReadFile(binPath)
	if err != nil || !bytes.Equal(gotBin, newBin) {
		t.Fatalf("upgraded binary mismatch: %q, err=%v", string(gotBin), err)
	}

	// 5. Unsupported platform fails cleanly.
	if _, err := PerformUpgrade(context.Background(), UpgradeOptions{
		BaseURL:        srv.URL,
		CurrentVersion: "v0.1.0",
		OS:             "windows",
		Arch:           "amd64",
		BinaryPath:     binPath,
		HTTPClient:     srv.Client(),
	}); err == nil {
		t.Fatalf("expected unsupported platform error")
	}
}
