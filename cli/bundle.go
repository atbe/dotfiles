package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// PackDirDeterministic creates a reproducible gzipped tar archive of dir.
// Paths are sorted lexicographically, timestamps/ownership are zeroed, and
// permissions are normalized (0700 dirs, 0600 files) so identical trees
// produce identical bytes.
func PackDirDeterministic(dir string) ([]byte, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}

	type entry struct {
		rel   string
		abs   string
		isDir bool
	}
	var entries []entry

	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == dir {
			return nil
		}
		name := d.Name()
		if name == ".DS_Store" || strings.HasPrefix(name, ".tmp-") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlinks are not allowed inside encrypted profile bundle: %s", path)
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		entries = append(entries, entry{
			rel:   rel,
			abs:   path,
			isDir: d.IsDir(),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].rel < entries[j].rel
	})

	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	gz.Header.ModTime = time.Unix(0, 0).UTC()
	gz.Header.OS = 255 // unknown/canonical OS byte

	tw := tar.NewWriter(gz)
	zeroTime := time.Unix(0, 0).UTC()

	for _, e := range entries {
		if e.isDir {
			hdr := &tar.Header{
				Name:     e.rel + "/",
				Typeflag: tar.TypeDir,
				Mode:     0o700,
				ModTime:  zeroTime,
				Format:   tar.FormatUSTAR,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				_ = tw.Close()
				_ = gz.Close()
				return nil, err
			}
			continue
		}

		data, err := os.ReadFile(e.abs)
		if err != nil {
			_ = tw.Close()
			_ = gz.Close()
			return nil, err
		}
		hdr := &tar.Header{
			Name:     e.rel,
			Typeflag: tar.TypeReg,
			Mode:     0o600,
			Size:     int64(len(data)),
			ModTime:  zeroTime,
			Format:   tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			return nil, err
		}
		if _, err := tw.Write(data); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			return nil, err
		}
	}

	if err := tw.Close(); err != nil {
		_ = gz.Close()
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// UnpackDirAtomic safely unpacks a gzipped tar bundle into destDir (0700 dirs,
// 0600 files), replacing any existing contents atomically so deleted files do
// not linger.
func UnpackDirAtomic(archive []byte, destDir string) error {
	return UnpackDirAtomicVerified(archive, destDir, nil)
}

// UnpackDirAtomicVerified unpacks archive into a staging directory, runs verifyFn
// (if non-nil) before touching destDir, and only swaps staging into destDir if
// verification succeeds.
func UnpackDirAtomicVerified(archive []byte, destDir string, verifyFn func(tmpDir string) error) error {
	parent := filepath.Dir(destDir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}

	tmpDir, err := os.MkdirTemp(parent, ".unpack-*")
	if err != nil {
		return err
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.RemoveAll(tmpDir)
		}
	}()
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		return err
	}

	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return fmt.Errorf("open bundle gzip: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	const maxFileBytes = 10 << 20 // 10 MiB safety limit per doc file

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read bundle tar: %w", err)
		}

		cleanRel := filepath.Clean(filepath.FromSlash(hdr.Name))
		if cleanRel == "." || cleanRel == "" {
			continue
		}
		if filepath.IsAbs(cleanRel) || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) || cleanRel == ".." {
			return fmt.Errorf("unsafe path in bundle: %q", hdr.Name)
		}
		target := filepath.Join(tmpDir, cleanRel)

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
			if err := os.Chmod(target, 0o700); err != nil {
				return err
			}
		case tar.TypeReg:
			if hdr.Size > maxFileBytes {
				return fmt.Errorf("file %q exceeds size limit", hdr.Name)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return err
			}
			data, err := io.ReadAll(io.LimitReader(tr, maxFileBytes+1))
			if err != nil {
				return err
			}
			if int64(len(data)) > maxFileBytes {
				return fmt.Errorf("file %q exceeds size limit", hdr.Name)
			}
			if err := os.WriteFile(target, data, 0o600); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported tar entry type %v for %q", hdr.Typeflag, hdr.Name)
		}
	}

	if verifyFn != nil {
		if err := verifyFn(tmpDir); err != nil {
			return err
		}
	}

	// Swap tmpDir into destDir cleanly (preserving destDir if rename fails).
	var oldBackup string
	if _, err := os.Stat(destDir); err == nil {
		oldBackup = destDir + ".old-swap"
		_ = os.RemoveAll(oldBackup)
		if err := os.Rename(destDir, oldBackup); err != nil {
			return fmt.Errorf("swap existing %s: %w", destDir, err)
		}
	}
	if err := os.Rename(tmpDir, destDir); err != nil {
		if oldBackup != "" {
			_ = os.Rename(oldBackup, destDir)
		}
		return fmt.Errorf("install unpacked dir %s: %w", destDir, err)
	}
	cleanupTmp = false
	if oldBackup != "" {
		_ = os.RemoveAll(oldBackup)
	}
	return nil
}
