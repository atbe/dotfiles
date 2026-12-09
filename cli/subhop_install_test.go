package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeFakeSubhopTarGz(t *testing.T, script string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	data := []byte(script)
	if err := tw.WriteHeader(&tar.Header{
		Name: "subhop",
		Mode: 0o755,
		Size: int64(len(data)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func TestSubhopVersionAtLeast(t *testing.T) {
	cases := []struct {
		installed string
		pinned    string
		want      bool
	}{
		{"subhop v0.2.0", "v0.2.0", true},
		{"subhop v0.2.1", "v0.2.0", true},
		{"subhop v0.3.0", "v0.2.0", true},
		{"subhop v0.4.0", "v0.3.0", true},
		{"subhop v0.3.0", "v0.4.0", false},
		{"subhop v1.0.0", "v0.2.0", true},
		{"subhop v0.1.0", "v0.2.0", false},
		{"subhop v0.2.0-rc1", "v0.2.0", false},
		{"subhop v0.2.0", "v0.2.0-rc1", true},
		{"subhop dev", "v0.2.0", false},
		{"", "v0.2.0", false},
	}
	for _, tc := range cases {
		if got := subhopVersionAtLeast(tc.installed, tc.pinned); got != tc.want {
			t.Errorf("subhopVersionAtLeast(%q, %q) = %v, want %v", tc.installed, tc.pinned, got, tc.want)
		}
	}
}

func TestInstallSubhopFromChecksumUpgradeAndNoDowngrade(t *testing.T) {
	script := "#!/bin/sh\necho subhop " + pinnedSubhopVersion + "\n"
	archive, sum := makeFakeSubhopTarGz(t, script)

	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		wantPath := "/" + pinnedSubhopVersion + "/subhop_" + pinnedSubhopVersion + "_linux_arm64.tar.gz"
		if r.URL.Path != wantPath {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(archive)
	}))
	defer srv.Close()

	home := t.TempDir()
	binPath := filepath.Join(home, ".local", "bin", "subhop")

	// 1. Corrupted checksum must fail and not write binary.
	badSums := map[string]string{"linux/arm64": strings.Repeat("0", 64)}
	if _, _, err := installSubhopFrom(home, "linux", "arm64", srv.URL, badSums, false); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch error, got %v", err)
	}
	if fileExists(binPath) {
		t.Fatalf("corrupted archive should not install binary")
	}

	// 2. Older installed version (v0.1.0) gets upgraded to pinned version.
	if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho subhop v0.1.0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	goodSums := map[string]string{"linux/arm64": sum}
	installed, msg, err := installSubhopFrom(home, "linux", "arm64", srv.URL, goodSums, false)
	if err != nil {
		t.Fatalf("installSubhopFrom upgrade failed: %v", err)
	}
	if !installed || !strings.Contains(msg, "installed subhop "+pinnedSubhopVersion) {
		t.Fatalf("unexpected upgrade status: installed=%v msg=%s", installed, msg)
	}

	// 3. Re-running at pinned version skips download.
	prevHits := hits
	installed2, msg2, err := installSubhopFrom(home, "linux", "arm64", srv.URL, goodSums, false)
	if err != nil {
		t.Fatalf("re-run installSubhopFrom failed: %v", err)
	}
	if installed2 || !strings.Contains(msg2, "already installed") {
		t.Fatalf("expected already installed skip, got installed=%v msg=%s", installed2, msg2)
	}
	if hits != prevHits {
		t.Fatalf("expected 0 HTTP requests on skip, got %d", hits-prevHits)
	}

	// 4. Newer manually upgraded version (v9.9.9) must NOT be downgraded.
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho subhop v9.9.9\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	installed3, msg3, err := installSubhopFrom(home, "linux", "arm64", srv.URL, goodSums, false)
	if err != nil {
		t.Fatalf("newer version check failed: %v", err)
	}
	if installed3 || !strings.Contains(msg3, "already installed") {
		t.Fatalf("expected skip on newer version, got installed=%v msg=%s", installed3, msg3)
	}
	if hits != prevHits {
		t.Fatalf("expected 0 HTTP requests when newer version is installed, got %d", hits-prevHits)
	}
}

func TestPinnedSubhopChecksumsFormat(t *testing.T) {
	if _, _, _, _, ok := parseSemver(pinnedSubhopVersion); !ok {
		t.Fatalf("invalid pinnedSubhopVersion %q", pinnedSubhopVersion)
	}
	for _, plat := range []string{"darwin/amd64", "darwin/arm64", "linux/amd64", "linux/arm64"} {
		sum, ok := pinnedSubhopChecksums[plat]
		if !ok {
			t.Fatalf("missing checksum for %s", plat)
		}
		if len(sum) != 64 {
			t.Fatalf("checksum for %s has len %d, want 64", plat, len(sum))
		}
		if _, err := hex.DecodeString(sum); err != nil {
			t.Fatalf("checksum for %s is not valid hex: %v", plat, err)
		}
	}
}
