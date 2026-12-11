package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type InstallResult struct {
	Target     string
	Path       string
	Status     string // "installed", "updated", "unchanged", "would-install", "would-update"
	BackupPath string
}

// InstallHooks idempotently installs agent-guard hook entries into AGY, Codex,
// and Claude configuration files under home. Existing files are backed up to
// <file>.bak-<ts> before modification.
func InstallHooks(home, binPath string, dryRun bool, now func() time.Time) ([]InstallResult, error) {
	if home == "" {
		return nil, fmt.Errorf("home directory is required")
	}
	if binPath == "" {
		binPath = filepath.Join(home, ".local", "bin", "agent-guard")
	}
	if now == nil {
		now = time.Now
	}
	ts := now().Format("20060102-150405")

	targets := []struct {
		name  string
		path  string
		merge func(doc map[string]any) error
	}{
		{
			name: "agy",
			path: filepath.Join(home, ".gemini", "config", "hooks.json"),
			merge: func(doc map[string]any) error {
				return mergeAgyHooks(doc, binPath)
			},
		},
		{
			name: "codex",
			path: filepath.Join(home, ".codex", "hooks.json"),
			merge: func(doc map[string]any) error {
				return mergeClaudeOrCodexHooks(doc, CLICodex, binPath, "Bash|shell|exec_command|shell_command", ".*slack.*|call_mcp_tool")
			},
		},
		{
			name: "claude",
			path: filepath.Join(home, ".claude", "settings.json"),
			merge: func(doc map[string]any) error {
				return mergeClaudeOrCodexHooks(doc, CLIClaude, binPath, "Bash|Edit|Write|MultiEdit", "mcp__.*slack.*|.*slack.*|Read")
			},
		},
	}

	results := make([]InstallResult, 0, len(targets))
	for _, t := range targets {
		res, err := installOneHookFile(t.name, t.path, ts, dryRun, t.merge)
		if err != nil {
			return results, fmt.Errorf("install %s hooks (%s): %w", t.name, t.path, err)
		}
		results = append(results, res)
	}
	return results, nil
}

func installOneHookFile(name, path, ts string, dryRun bool, merge func(map[string]any) error) (InstallResult, error) {
	res := InstallResult{
		Target: name,
		Path:   path,
	}

	var (
		existed     bool
		origPerm    os.FileMode = 0o644
		origBytes   []byte
		beforeCanon []byte
	)

	doc := map[string]any{}
	if info, err := os.Stat(path); err == nil {
		existed = true
		origPerm = info.Mode().Perm()
		if origPerm == 0 {
			origPerm = 0o644
		}
		origBytes, err = os.ReadFile(path)
		if err != nil {
			return res, err
		}
		if len(bytes.TrimSpace(origBytes)) > 0 {
			if err := json.Unmarshal(origBytes, &doc); err != nil {
				return res, fmt.Errorf("refusing to modify invalid JSON: %w", err)
			}
			if doc == nil {
				doc = map[string]any{}
			}
		}
		beforeCanon, err = canonicalJSON(doc)
		if err != nil {
			return res, err
		}
	} else if !os.IsNotExist(err) {
		return res, err
	}

	if err := merge(doc); err != nil {
		return res, err
	}

	afterCanon, err := canonicalJSON(doc)
	if err != nil {
		return res, err
	}

	if existed && bytes.Equal(beforeCanon, afterCanon) {
		res.Status = "unchanged"
		return res, nil
	}

	formatted, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return res, err
	}
	formatted = append(formatted, '\n')

	if existed {
		backupPath := uniqueBackupPath(path, ts)
		res.BackupPath = backupPath
		if dryRun {
			res.Status = "would-update"
			return res, nil
		}
		if err := writeFileAtomic(backupPath, origBytes, origPerm); err != nil {
			return res, fmt.Errorf("backup %s -> %s: %w", path, backupPath, err)
		}
		if err := writeFileAtomic(path, formatted, origPerm); err != nil {
			return res, err
		}
		res.Status = "updated"
		return res, nil
	}

	if dryRun {
		res.Status = "would-install"
		return res, nil
	}
	if err := writeFileAtomic(path, formatted, origPerm); err != nil {
		return res, err
	}
	res.Status = "installed"
	return res, nil
}

func uniqueBackupPath(path, ts string) string {
	base := fmt.Sprintf("%s.bak-%s", path, ts)
	if _, err := os.Stat(base); os.IsNotExist(err) {
		return base
	}
	for i := 1; i < 1000; i++ {
		cand := fmt.Sprintf("%s.%d", base, i)
		if _, err := os.Stat(cand); os.IsNotExist(err) {
			return cand
		}
	}
	return fmt.Sprintf("%s.%d", base, time.Now().UnixNano())
}

func canonicalJSON(v any) ([]byte, error) {
	// Round-trip through JSON so numeric types (int vs float64) match.
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var norm any
	if err := json.Unmarshal(raw, &norm); err != nil {
		return nil, err
	}
	return json.Marshal(norm)
}

func hookEntry(matcher, command string) map[string]any {
	return map[string]any{
		"matcher": matcher,
		"hooks": []any{
			map[string]any{
				"type":    "command",
				"command": command,
				"timeout": float64(10),
			},
		},
	}
}

func mergeAgyHooks(doc map[string]any, binPath string) error {
	preCmd := fmt.Sprintf("%s hook --cli %s --event %s", binPath, CLIAgy, EventPreTool)
	postCmd := fmt.Sprintf("%s hook --cli %s --event %s", binPath, CLIAgy, EventPostTool)
	stopCmd := fmt.Sprintf("%s hook --cli %s --event %s", binPath, CLIAgy, EventStop)

	doc["agent-guard"] = map[string]any{
		"PreToolUse": []any{
			hookEntry("run_command|edit_file|write_file", preCmd),
		},
		"PostToolUse": []any{
			hookEntry("call_mcp_tool|.*slack.*|read_file", postCmd),
		},
		"Stop": []any{
			map[string]any{
				"type":    "command",
				"command": stopCmd,
				"timeout": float64(20),
			},
		},
	}
	return nil
}

func mergeClaudeOrCodexHooks(doc map[string]any, cli, binPath, preMatcher, postMatcher string) error {
	var hooksObj map[string]any
	if existing, ok := doc["hooks"]; ok && existing != nil {
		m, ok := existing.(map[string]any)
		if !ok {
			return fmt.Errorf("existing 'hooks' key is not a JSON object")
		}
		hooksObj = m
	} else {
		hooksObj = map[string]any{}
		doc["hooks"] = hooksObj
	}

	preCmd := fmt.Sprintf("%s hook --cli %s --event %s", binPath, cli, EventPreTool)
	postCmd := fmt.Sprintf("%s hook --cli %s --event %s", binPath, cli, EventPostTool)

	preList, err := upsertHookGroup(hooksObj["PreToolUse"], hookEntry(preMatcher, preCmd), EventPreTool)
	if err != nil {
		return fmt.Errorf("PreToolUse: %w", err)
	}
	hooksObj["PreToolUse"] = preList

	postList, err := upsertHookGroup(hooksObj["PostToolUse"], hookEntry(postMatcher, postCmd), EventPostTool)
	if err != nil {
		return fmt.Errorf("PostToolUse: %w", err)
	}
	hooksObj["PostToolUse"] = postList

	return nil
}

func upsertHookGroup(existing any, desired map[string]any, event string) ([]any, error) {
	var list []any
	if existing != nil {
		arr, ok := existing.([]any)
		if !ok {
			return nil, fmt.Errorf("expected array of hook groups")
		}
		list = make([]any, 0, len(arr)+1)
		replaced := false
		for _, item := range arr {
			if isAgentGuardGroup(item, event) {
				if !replaced {
					list = append(list, desired)
					replaced = true
				}
				continue
			}
			list = append(list, item)
		}
		if !replaced {
			list = append(list, desired)
		}
		return list, nil
	}
	return []any{desired}, nil
}

func isAgentGuardGroup(item any, event string) bool {
	group, ok := item.(map[string]any)
	if !ok {
		return false
	}
	hooksRaw, ok := group["hooks"].([]any)
	if !ok {
		return false
	}
	for _, h := range hooksRaw {
		hm, ok := h.(map[string]any)
		if !ok {
			continue
		}
		cmd, _ := hm["command"].(string)
		if strings.Contains(cmd, "agent-guard") && strings.Contains(cmd, "hook") && strings.Contains(cmd, "--event "+event) {
			return true
		}
	}
	return false
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-agent-guard-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func printInstallResults(w io.Writer, results []InstallResult) {
	for _, r := range results {
		if r.BackupPath != "" {
			fmt.Fprintf(w, "%-6s %-13s %s (backup: %s)\n", r.Target, r.Status, r.Path, r.BackupPath)
		} else {
			fmt.Fprintf(w, "%-6s %-13s %s\n", r.Target, r.Status, r.Path)
		}
	}
}
