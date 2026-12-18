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

func makeFakeXagentTarGz(t *testing.T, script string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	data := []byte(script)
	if err := tw.WriteHeader(&tar.Header{
		Name: "xagent",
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

func TestInstallXagentFromChecksumAndSkip(t *testing.T) {
	script := "#!/bin/sh\necho xagent " + pinnedXagentVersion + "\n"
	archive, sum := makeFakeXagentTarGz(t, script)

	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		wantPath := "/" + pinnedXagentVersion + "/xagent_" + pinnedXagentVersion + "_linux_arm64.tar.gz"
		if r.URL.Path != wantPath {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(archive)
	}))
	defer srv.Close()

	home := t.TempDir()

	// 1. Corrupted checksum must fail and not write binary.
	badSums := map[string]string{"linux/arm64": strings.Repeat("0", 64)}
	if _, err := installXagentFrom(home, "linux", "arm64", srv.URL, badSums, false); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch error, got %v", err)
	}
	if fileExists(filepath.Join(home, ".local", "bin", "xagent")) {
		t.Fatalf("corrupted archive should not install binary")
	}

	// 2. Valid checksum installs executable binary.
	goodSums := map[string]string{"linux/arm64": sum}
	msg, err := installXagentFrom(home, "linux", "arm64", srv.URL, goodSums, false)
	if err != nil {
		t.Fatalf("installXagentFrom valid failed: %v", err)
	}
	if !strings.Contains(msg, "installed xagent "+pinnedXagentVersion) {
		t.Fatalf("unexpected install status: %s", msg)
	}

	// 3. Re-running skips download when installed binary already reports pinned version.
	prevHits := hits
	msg2, err := installXagentFrom(home, "linux", "arm64", srv.URL, goodSums, false)
	if err != nil {
		t.Fatalf("re-run installXagentFrom failed: %v", err)
	}
	if !strings.Contains(msg2, "already installed") {
		t.Fatalf("expected already installed skip, got: %s", msg2)
	}
	if hits != prevHits {
		t.Fatalf("expected 0 HTTP requests on skip, got %d", hits-prevHits)
	}

	// 4. Newer manually upgraded xagent must never be downgraded by setup.
	binPath := filepath.Join(home, ".local", "bin", "xagent")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho xagent v9.9.9\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	msg3, err := installXagentFrom(home, "linux", "arm64", srv.URL, goodSums, false)
	if err != nil {
		t.Fatalf("newer binary installXagentFrom failed: %v", err)
	}
	if !strings.Contains(msg3, "already installed (>= "+pinnedXagentVersion+")") {
		t.Fatalf("expected newer version skip, got: %s", msg3)
	}
	if hits != prevHits {
		t.Fatalf("expected 0 HTTP requests for newer binary, got %d", hits-prevHits)
	}

	// 5. Older installed xagent gets upgraded to pinned version.
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho xagent v0.1.0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	msg4, err := installXagentFrom(home, "linux", "arm64", srv.URL, goodSums, false)
	if err != nil {
		t.Fatalf("older binary upgrade failed: %v", err)
	}
	if !strings.Contains(msg4, "installed xagent "+pinnedXagentVersion) {
		t.Fatalf("expected upgrade to pinned version, got: %s", msg4)
	}
	if hits != prevHits+1 {
		t.Fatalf("expected 1 HTTP request for upgrade, got %d", hits-prevHits)
	}
}
