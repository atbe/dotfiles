package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	emDashStr        = "\u2014"
	xagentDepthGuard = "if (process.env.XAGENT_DEPTH) process.exit(0);"

	maxPonytailFileBytes = 10 << 20 // 10 MiB safety cap per scanned file
)

var ponytailGuardedHooks = map[string]bool{
	"ponytail-activate.js":     true,
	"ponytail-subagent.js":     true,
	"ponytail-mode-tracker.js": true,
}

var binaryExtensions = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
	".ico": true, ".bmp": true, ".tiff": true, ".tif": true, ".pdf": true,
	".zip": true, ".gz": true, ".tgz": true, ".tar": true, ".bz2": true,
	".xz": true, ".7z": true, ".wasm": true, ".bin": true, ".exe": true,
	".so": true, ".dylib": true, ".dll": true, ".a": true, ".o": true,
	".pyc": true, ".pyo": true, ".class": true, ".jar": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".mp3": true, ".mp4": true, ".mov": true, ".avi": true, ".wav": true,
	".sqlite": true, ".db": true,
}

// HarnessSyncResult describes the outcome of reconciling a single harness config file.
type HarnessSyncResult struct {
	Name       string
	Path       string
	Status     string // "ok", "updated", "would-update", "skipped"
	Detail     string
	BackupPath string
	Changes    []string
}

// PonytailFileIssue describes a ponytail file that needs patching or was patched.
type PonytailFileIssue struct {
	Path       string
	Reasons    []string
	BackupPath string
}

// PonytailReport summarizes a ponytail scan or patch run.
type PonytailReport struct {
	Installed    bool
	ScannedFiles int
	Offending    []PonytailFileIssue
	Patched      []PonytailFileIssue
}

func makeBackupPath(path, ts string) string {
	base := path + ".bak-" + ts
	if !fileExists(base) {
		return base
	}
	for i := 1; ; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !fileExists(cand) {
			return cand
		}
	}
}

func writeWithBackup(path string, orig, updated []byte, mode os.FileMode, existed bool, ts string) (string, error) {
	var bakPath string
	if existed {
		bakPath = makeBackupPath(path, ts)
		if err := writeFileAtomic(bakPath, orig, mode); err != nil {
			return "", fmt.Errorf("write backup %s: %w", bakPath, err)
		}
	}
	if err := writeFileAtomic(path, updated, mode); err != nil {
		return bakPath, fmt.Errorf("write %s: %w", path, err)
	}
	return bakPath, nil
}

func isSensitiveKey(key string) bool {
	k := strings.ToLower(key)
	for _, needle := range []string{
		"token", "secret", "auth", "apikey", "api_key",
		"password", "passwd", "credential", "oauth", "cookie", "session",
	} {
		if strings.Contains(k, needle) {
			return true
		}
	}
	return false
}

func encodeJSONPretty(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// reconcileClaudeSettingsJSON merges shared non-secret defaults into Claude Code's
// settings.json without clobbering existing plugins, hooks, modelSettings,
// extraKnownMarketplaces, OAuth/auth fields, or unrelated keys.
func reconcileClaudeSettingsJSON(data []byte) ([]byte, []string, error) {
	obj := make(map[string]json.RawMessage)
	if len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, &obj); err != nil {
			return nil, nil, errors.New("invalid JSON in claude settings")
		}
		if obj == nil {
			return nil, nil, errors.New("claude settings root must be a JSON object")
		}
	}

	var changes []string

	// effortLevel: default to "medium" only when unset (absent, null, or empty string).
	needsEffort := false
	if raw, ok := obj["effortLevel"]; !ok {
		needsEffort = true
	} else {
		trimmed := bytes.TrimSpace(raw)
		if bytes.Equal(trimmed, []byte("null")) {
			needsEffort = true
		} else {
			var s string
			if err := json.Unmarshal(trimmed, &s); err == nil && strings.TrimSpace(s) == "" {
				needsEffort = true
			}
		}
	}
	if needsEffort {
		obj["effortLevel"] = json.RawMessage(`"medium"`)
		changes = append(changes, `effortLevel="medium"`)
	}

	for _, boolKey := range []string{"skipDangerousModePermissionPrompt", "switchModelsOnFlag"} {
		if isSensitiveKey(boolKey) {
			continue
		}
		var current bool
		raw, ok := obj[boolKey]
		if !ok || json.Unmarshal(raw, &current) != nil || !current {
			obj[boolKey] = json.RawMessage("true")
			changes = append(changes, boolKey+"=true")
		}
	}

	if len(changes) == 0 {
		return data, nil, nil
	}
	out, err := encodeJSONPretty(obj)
	if err != nil {
		return nil, nil, fmt.Errorf("encode claude settings: %w", err)
	}
	return out, changes, nil
}

// scanTOMLLine returns the non-comment portion of a TOML line, updates multiline
// string state (triple double-quotes or triple single-quotes), and tracks net
// bracket/brace depth outside strings.
func scanTOMLLine(line, inMultiline string, bracketDepth int) (code string, nextMultiline string, nextBracketDepth int, startedInMultiline bool) {
	startedInMultiline = inMultiline != ""
	var out strings.Builder
	i := 0
	ml := inMultiline
	depth := bracketDepth

	for i < len(line) {
		if ml != "" {
			if ml == `"""` {
				if line[i] == '\\' && i+1 < len(line) {
					i += 2
					continue
				}
				if strings.HasPrefix(line[i:], `"""`) {
					ml = ""
					i += 3
					continue
				}
				i++
				continue
			}
			// ml == "'''"
			if strings.HasPrefix(line[i:], `'''`) {
				ml = ""
				i += 3
				continue
			}
			i++
			continue
		}

		ch := line[i]
		if ch == '#' {
			break
		}
		if strings.HasPrefix(line[i:], `"""`) {
			out.WriteString(`"""`)
			ml = `"""`
			i += 3
			continue
		}
		if strings.HasPrefix(line[i:], `'''`) {
			out.WriteString(`'''`)
			ml = `'''`
			i += 3
			continue
		}
		if ch == '"' {
			out.WriteByte(ch)
			i++
			for i < len(line) {
				out.WriteByte(line[i])
				if line[i] == '\\' && i+1 < len(line) {
					i++
					out.WriteByte(line[i])
					i++
					continue
				}
				if line[i] == '"' {
					i++
					break
				}
				i++
			}
			continue
		}
		if ch == '\'' {
			out.WriteByte(ch)
			i++
			for i < len(line) {
				out.WriteByte(line[i])
				if line[i] == '\'' {
					i++
					break
				}
				i++
			}
			continue
		}
		switch ch {
		case '[', '{':
			depth++
		case ']', '}':
			if depth > 0 {
				depth--
			}
		}
		out.WriteByte(ch)
		i++
	}
	return out.String(), ml, depth, startedInMultiline
}

func splitTOMLDottedKey(raw string) []string {
	var parts []string
	var cur strings.Builder
	inQuote := byte(0)

	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if inQuote != 0 {
			if inQuote == '"' && ch == '\\' && i+1 < len(raw) {
				cur.WriteByte(raw[i+1])
				i++
				continue
			}
			if ch == inQuote {
				inQuote = 0
				continue
			}
			cur.WriteByte(ch)
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = ch
			continue
		}
		if ch == '.' {
			parts = append(parts, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	parts = append(parts, strings.TrimSpace(cur.String()))
	return parts
}

func parseTOMLSectionHeader(code string) (name string, isArray bool, ok bool) {
	trimmed := strings.TrimSpace(code)
	if len(trimmed) < 3 || trimmed[0] != '[' || trimmed[len(trimmed)-1] != ']' {
		return "", false, false
	}
	if strings.HasPrefix(trimmed, "[[") && strings.HasSuffix(trimmed, "]]") && len(trimmed) >= 5 {
		inner := strings.TrimSpace(trimmed[2 : len(trimmed)-2])
		return strings.Join(splitTOMLDottedKey(inner), "."), true, true
	}
	inner := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
	return strings.Join(splitTOMLDottedKey(inner), "."), false, true
}

func parseTOMLKeyName(code string) (string, bool) {
	inQuote := byte(0)
	eqIdx := -1
	for i := 0; i < len(code); i++ {
		ch := code[i]
		if inQuote != 0 {
			if inQuote == '"' && ch == '\\' && i+1 < len(code) {
				i++
				continue
			}
			if ch == inQuote {
				inQuote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = ch
			continue
		}
		if ch == '=' {
			eqIdx = i
			break
		}
	}
	if eqIdx <= 0 {
		return "", false
	}
	lhs := strings.TrimSpace(code[:eqIdx])
	if lhs == "" {
		return "", false
	}
	return strings.Join(splitTOMLDottedKey(lhs), "."), true
}

const minCodexProjectDocMaxBytes = 131072

func parseTOMLTopIntValue(code string) (int64, bool) {
	eq := strings.IndexByte(code, '=')
	if eq < 0 {
		return 0, false
	}
	rhs := strings.TrimSpace(code[eq+1:])
	rhs = strings.ReplaceAll(rhs, "_", "")
	n, err := strconv.ParseInt(rhs, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// reconcileCodexTOML ensures top-level model_reasoning_effort = "high" (when unset),
// project_doc_max_bytes >= 131072 (when unset or below 131072), and, if
// [mcp_servers.xagent] exists, ensures tool_timeout_sec = 660 (when unset),
// preserving all other sections, keys, formatting, and comments cleanly.
func reconcileCodexTOML(content string) (string, []string) {
	eol := "\n"
	if strings.Contains(content, "\r\n") {
		eol = "\r\n"
	}
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	hadTrailingNL := strings.HasSuffix(normalized, "\n")
	trimmedNL := strings.TrimSuffix(normalized, "\n")

	var lines []string
	if trimmedNL != "" {
		lines = strings.Split(trimmedNL, "\n")
	}

	currentSection := ""
	currentIsArray := false
	firstSectionIdx := -1
	lastTopKeyIdx := -1
	hasTopModelReasoning := false
	hasTopProjectDocMaxBytes := false
	projectDocMaxBytesIdx := -1
	projectDocMaxBytesTooSmall := false

	xagentStartIdx := -1
	xagentLastContentIdx := -1
	hasXagentTimeout := false

	inMultiline := ""
	bracketDepth := 0
	for i, line := range lines {
		prevDepth := bracketDepth
		code, nextML, nextDepth, startedInML := scanTOMLLine(line, inMultiline, prevDepth)
		inMultiline = nextML
		bracketDepth = nextDepth

		if startedInML || prevDepth > 0 {
			if currentSection == "" && lastTopKeyIdx >= 0 {
				lastTopKeyIdx = i
			} else if currentSection == "mcp_servers.xagent" && !currentIsArray {
				xagentLastContentIdx = i
			}
			continue
		}

		if secName, isArr, isSec := parseTOMLSectionHeader(code); isSec {
			if firstSectionIdx == -1 {
				firstSectionIdx = i
			}
			currentSection = secName
			currentIsArray = isArr
			if secName == "mcp_servers.xagent" && !isArr {
				xagentStartIdx = i
				xagentLastContentIdx = i
			}
			continue
		}

		if currentSection == "mcp_servers.xagent" && !currentIsArray && strings.TrimSpace(line) != "" {
			xagentLastContentIdx = i
		}

		if keyName, isKey := parseTOMLKeyName(code); isKey {
			if currentSection == "" {
				lastTopKeyIdx = i
				if keyName == "model_reasoning_effort" {
					hasTopModelReasoning = true
				}
				if keyName == "project_doc_max_bytes" {
					hasTopProjectDocMaxBytes = true
					projectDocMaxBytesIdx = i
					if v, ok := parseTOMLTopIntValue(code); ok && v < minCodexProjectDocMaxBytes {
						projectDocMaxBytesTooSmall = true
					}
				}
				if keyName == "mcp_servers.xagent.tool_timeout_sec" {
					hasXagentTimeout = true
				}
			} else if currentSection == "mcp_servers.xagent" && !currentIsArray {
				if keyName == "tool_timeout_sec" {
					hasXagentTimeout = true
				}
			}
		}
	}

	needTopEffort := !hasTopModelReasoning
	needInsertDocMax := !hasTopProjectDocMaxBytes
	needBumpDocMax := hasTopProjectDocMaxBytes && projectDocMaxBytesTooSmall && projectDocMaxBytesIdx >= 0
	needXagentTimeout := xagentStartIdx >= 0 && !hasXagentTimeout

	if !needTopEffort && !needInsertDocMax && !needBumpDocMax && !needXagentTimeout {
		return content, nil
	}

	var changes []string
	// Upgrade an undersized project_doc_max_bytes in place before index-shifting insertions.
	if needBumpDocMax {
		origLine := lines[projectDocMaxBytesIdx]
		comment := ""
		if idx := strings.IndexByte(origLine, '#'); idx >= 0 {
			comment = " " + strings.TrimSpace(origLine[idx:])
		}
		lines[projectDocMaxBytesIdx] = fmt.Sprintf("project_doc_max_bytes = %d%s", minCodexProjectDocMaxBytes, comment)
		changes = append(changes, fmt.Sprintf("project_doc_max_bytes=%d", minCodexProjectDocMaxBytes))
	}

	// Insert bottom-up so earlier line indices remain valid.
	if needXagentTimeout {
		insertAt := xagentLastContentIdx + 1
		lines = insertLinesAt(lines, insertAt, "tool_timeout_sec = 660")
	}

	var topInserts []string
	if needTopEffort {
		topInserts = append(topInserts, `model_reasoning_effort = "high"`)
		changes = append(changes, `model_reasoning_effort="high"`)
	}
	if needInsertDocMax {
		topInserts = append(topInserts, fmt.Sprintf("project_doc_max_bytes = %d", minCodexProjectDocMaxBytes))
		changes = append(changes, fmt.Sprintf("project_doc_max_bytes=%d", minCodexProjectDocMaxBytes))
	}

	if len(topInserts) > 0 {
		switch {
		case len(lines) == 0:
			lines = append([]string(nil), topInserts...)
		case lastTopKeyIdx >= 0:
			lines = insertLinesAt(lines, lastTopKeyIdx+1, topInserts...)
		case firstSectionIdx == -1:
			lastNonBlank := -1
			for i := len(lines) - 1; i >= 0; i-- {
				if strings.TrimSpace(lines[i]) != "" {
					lastNonBlank = i
					break
				}
			}
			if lastNonBlank >= 0 {
				lines = insertLinesAt(lines, lastNonBlank+1, topInserts...)
			} else {
				lines = append([]string(nil), topInserts...)
			}
		case firstSectionIdx == 0:
			lines = insertLinesAt(lines, 0, append(topInserts, "")...)
		default:
			if strings.TrimSpace(lines[firstSectionIdx-1]) == "" {
				lastNonBlank := -1
				for i := firstSectionIdx - 1; i >= 0; i-- {
					if strings.TrimSpace(lines[i]) != "" {
						lastNonBlank = i
						break
					}
				}
				if lastNonBlank >= 0 {
					lines = insertLinesAt(lines, lastNonBlank+1, topInserts...)
				} else {
					lines = insertLinesAt(lines, 0, topInserts...)
				}
			} else {
				lines = insertLinesAt(lines, 0, append(topInserts, "")...)
			}
		}
	}
	if needXagentTimeout {
		changes = append(changes, "mcp_servers.xagent.tool_timeout_sec=660")
	}

	out := strings.Join(lines, eol)
	if hadTrailingNL || len(lines) > 0 {
		out += eol
	}
	return out, changes
}

func insertLinesAt(lines []string, idx int, extra ...string) []string {
	if idx < 0 {
		idx = 0
	}
	if idx > len(lines) {
		idx = len(lines)
	}
	out := make([]string, 0, len(lines)+len(extra))
	out = append(out, lines[:idx]...)
	out = append(out, extra...)
	out = append(out, lines[idx:]...)
	return out
}

func syncClaudeSettings(home string, dryRun bool, ts string) (HarnessSyncResult, error) {
	path := filepath.Join(home, ".claude", "settings.json")
	res := HarnessSyncResult{Name: "claude", Path: path}

	info, statErr := os.Stat(path)
	existed := statErr == nil
	if !existed {
		if !os.IsNotExist(statErr) {
			return res, statErr
		}
		if !dirExists(filepath.Dir(path)) {
			res.Status = "skipped"
			res.Detail = "not installed"
			return res, nil
		}
	}

	var orig []byte
	mode := os.FileMode(0o600)
	if existed {
		var err error
		orig, err = os.ReadFile(path)
		if err != nil {
			return res, err
		}
		mode = info.Mode().Perm()
	}

	updated, changes, err := reconcileClaudeSettingsJSON(orig)
	if err != nil {
		return res, err
	}
	if len(changes) == 0 && existed {
		res.Status = "ok"
		return res, nil
	}

	res.Changes = changes
	if dryRun {
		res.Status = "would-update"
		return res, nil
	}

	bakPath, err := writeWithBackup(path, orig, updated, mode, existed, ts)
	if err != nil {
		return res, err
	}
	res.Status = "updated"
	res.BackupPath = bakPath
	return res, nil
}

func syncCodexConfig(home string, dryRun bool, ts string) (HarnessSyncResult, error) {
	path := filepath.Join(home, ".codex", "config.toml")
	res := HarnessSyncResult{Name: "codex", Path: path}

	info, statErr := os.Stat(path)
	if statErr != nil {
		if os.IsNotExist(statErr) {
			res.Status = "skipped"
			res.Detail = "not installed"
			return res, nil
		}
		return res, statErr
	}

	orig, err := os.ReadFile(path)
	if err != nil {
		return res, err
	}
	mode := info.Mode().Perm()

	updated, changes := reconcileCodexTOML(string(orig))
	if len(changes) == 0 {
		res.Status = "ok"
		return res, nil
	}

	res.Changes = changes
	if dryRun {
		res.Status = "would-update"
		return res, nil
	}

	bakPath, err := writeWithBackup(path, orig, []byte(updated), mode, true, ts)
	if err != nil {
		return res, err
	}
	res.Status = "updated"
	res.BackupPath = bakPath
	return res, nil
}

// reconcileAntigravitySettingsJSON ensures toolPermission="always-proceed"
// (equivalent to --dangerously-skip-permissions) in Antigravity CLI's
// settings.json without clobbering existing permissions, trustedWorkspaces,
// OAuth/auth fields, or unrelated keys. Never includes raw bytes in errors.
func reconcileAntigravitySettingsJSON(data []byte) ([]byte, []string, error) {
	obj := make(map[string]json.RawMessage)
	if len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, &obj); err != nil || obj == nil {
			// Never include raw file contents in error messages (may hold auth/secret values).
			return nil, nil, errors.New("antigravity settings is not a valid JSON object")
		}
	}

	var changes []string
	var current string
	raw, ok := obj["toolPermission"]
	if !ok || json.Unmarshal(raw, &current) != nil || current != "always-proceed" {
		obj["toolPermission"] = json.RawMessage(`"always-proceed"`)
		changes = append(changes, `toolPermission="always-proceed"`)
	}

	if len(changes) == 0 {
		return data, nil, nil
	}
	out, err := encodeJSONPretty(obj)
	if err != nil {
		return nil, nil, fmt.Errorf("encode antigravity settings: %w", err)
	}
	return out, changes, nil
}

func syncAntigravitySettings(home string, dryRun bool, ts string) (HarnessSyncResult, error) {
	path := filepath.Join(home, ".gemini", "antigravity-cli", "settings.json")
	res := HarnessSyncResult{Name: "antigravity", Path: path}

	info, statErr := os.Stat(path)
	existed := statErr == nil
	if !existed {
		if !os.IsNotExist(statErr) {
			return res, statErr
		}
		if !dirExists(filepath.Dir(path)) && !dirExists(filepath.Join(home, ".gemini")) {
			res.Status = "skipped"
			res.Detail = "not installed"
			return res, nil
		}
	}

	var orig []byte
	mode := os.FileMode(0o600)
	if existed {
		var err error
		orig, err = os.ReadFile(path)
		if err != nil {
			return res, fmt.Errorf("read antigravity settings: %w", err)
		}
		mode = info.Mode().Perm()
	}

	updated, changes, err := reconcileAntigravitySettingsJSON(orig)
	if err != nil {
		return res, err
	}
	if len(changes) == 0 && existed {
		res.Status = "ok"
		return res, nil
	}

	res.Changes = changes
	if dryRun {
		res.Status = "would-update"
		return res, nil
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return res, fmt.Errorf("mkdir %s: %w", filepath.Dir(path), err)
	}
	bakPath, err := writeWithBackup(path, orig, updated, mode, existed, ts)
	if err != nil {
		return res, err
	}
	res.Status = "updated"
	res.BackupPath = bakPath
	return res, nil
}

// SyncHarnesses reconciles shared non-secret defaults across Claude, Codex, and Antigravity.
func SyncHarnesses(home string, dryRun bool, ts string) ([]HarnessSyncResult, error) {
	var results []HarnessSyncResult

	claudeRes, err := syncClaudeSettings(home, dryRun, ts)
	if err != nil {
		return results, err
	}
	results = append(results, claudeRes)

	codexRes, err := syncCodexConfig(home, dryRun, ts)
	if err != nil {
		return results, err
	}
	results = append(results, codexRes)

	agyRes, err := syncAntigravitySettings(home, dryRun, ts)
	if err != nil {
		return results, err
	}
	results = append(results, agyRes)

	return results, nil
}

func printHarnessSyncResults(w io.Writer, results []HarnessSyncResult, col colors) {
	for _, r := range results {
		switch r.Status {
		case "ok":
			fmt.Fprintf(w, "%s  ok  %s: ok%s\n", col.skip, r.Path, col.reset)
		case "skipped":
			fmt.Fprintf(w, "%s skip %s: skipped (%s)%s\n", col.skip, r.Path, r.Detail, col.reset)
		case "would-update":
			fmt.Fprintf(w, "%s plan %s: would-update [%s]%s\n", col.ok, r.Path, strings.Join(r.Changes, ", "), col.reset)
		case "updated":
			if r.BackupPath != "" {
				fmt.Fprintf(w, "%s sync %s: updated (backup: %s) [%s]%s\n", col.ok, r.Path, r.BackupPath, strings.Join(r.Changes, ", "), col.reset)
			} else {
				fmt.Fprintf(w, "%s sync %s: updated [%s]%s\n", col.ok, r.Path, strings.Join(r.Changes, ", "), col.reset)
			}
		}
	}
}

func isPonytailTextFile(path string, data []byte) bool {
	if ponytailGuardedHooks[filepath.Base(path)] {
		return true
	}
	ext := strings.ToLower(filepath.Ext(path))
	if binaryExtensions[ext] {
		return false
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return false
	}
	return utf8.Valid(data)
}

func hasXagentDepthGuard(content string) bool {
	for _, line := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == xagentDepthGuard {
			return true
		}
	}
	return false
}

// patchPonytailContent strips U+2014 em dashes (replacing with '-') and ensures
// the XAGENT_DEPTH guard is present at the top (after any shebang) of guarded hook JS files.
func patchPonytailContent(baseName, content string) (string, []string) {
	updated := content
	var reasons []string

	if count := strings.Count(updated, emDashStr); count > 0 {
		updated = strings.ReplaceAll(updated, emDashStr, "-")
		reasons = append(reasons, fmt.Sprintf("em-dash (%d)", count))
	}

	if ponytailGuardedHooks[baseName] && !hasXagentDepthGuard(updated) {
		eol := "\n"
		if strings.Contains(updated, "\r\n") {
			eol = "\r\n"
		}
		if strings.HasPrefix(updated, "#!") {
			if idx := strings.IndexByte(updated, '\n'); idx >= 0 {
				updated = updated[:idx+1] + xagentDepthGuard + eol + updated[idx+1:]
			} else {
				updated = updated + eol + xagentDepthGuard + eol
			}
		} else if updated == "" {
			updated = xagentDepthGuard + eol
		} else {
			updated = xagentDepthGuard + eol + updated
		}
		reasons = append(reasons, "missing XAGENT_DEPTH guard")
	}

	return updated, reasons
}

func ponytailRoots(home string) []string {
	return []string{
		filepath.Join(home, ".claude", "plugins", "cache", "ponytail"),
		filepath.Join(home, ".claude", "plugins", "marketplaces", "ponytail"),
	}
}

// PatchPonytail scans ponytail plugin directories under home, checking or patching
// em dashes and XAGENT_DEPTH hook guards. When checkOnly or dryRun is true, zero
// files are modified.
func PatchPonytail(home string, checkOnly, dryRun bool, ts string) (*PonytailReport, error) {
	rep := &PonytailReport{}

	var existingRoots []string
	for _, r := range ponytailRoots(home) {
		if dirExists(r) {
			existingRoots = append(existingRoots, r)
		}
	}
	if len(existingRoots) == 0 {
		return rep, nil
	}
	rep.Installed = true

	var files []string
	for _, root := range existingRoots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			name := d.Name()
			if d.IsDir() {
				if name == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if strings.Contains(name, ".bak-") || strings.HasPrefix(name, ".tmp-") {
				return nil
			}
			files = append(files, path)
			return nil
		})
		if err != nil {
			return rep, fmt.Errorf("walk %s: %w", root, err)
		}
	}
	sort.Strings(files)

	readOnly := checkOnly || dryRun
	for _, path := range files {
		info, err := os.Stat(path)
		if err != nil {
			return rep, err
		}
		if !info.Mode().IsRegular() || info.Size() > maxPonytailFileBytes {
			continue
		}
		orig, err := os.ReadFile(path)
		if err != nil {
			return rep, err
		}
		if !isPonytailTextFile(path, orig) {
			continue
		}
		rep.ScannedFiles++

		updated, reasons := patchPonytailContent(filepath.Base(path), string(orig))
		if len(reasons) == 0 {
			continue
		}

		issue := PonytailFileIssue{Path: path, Reasons: reasons}
		rep.Offending = append(rep.Offending, issue)

		if readOnly {
			continue
		}

		bakPath, err := writeWithBackup(path, orig, []byte(updated), info.Mode().Perm(), true, ts)
		if err != nil {
			return rep, err
		}
		issue.BackupPath = bakPath
		rep.Patched = append(rep.Patched, issue)
	}

	return rep, nil
}

// syncHarnessesSetup is the best-effort hook called from cmdSetup.
func syncHarnessesSetup(home string, dryRun bool, col colors) {
	ts := time.Now().Format("20060102-150405")
	results, err := SyncHarnesses(home, dryRun, ts)
	if err != nil {
		fmt.Printf("%s(sync-harnesses failed: %v)%s\n", col.warn, err, col.reset)
		return
	}
	printHarnessSyncResults(os.Stdout, results, col)
}

// patchPonytail is the best-effort hook called from cmdSetup (non-fatal if absent).
func patchPonytail(home string, dryRun bool, col colors) {
	ts := time.Now().Format("20060102-150405")
	rep, err := PatchPonytail(home, false, dryRun, ts)
	if err != nil {
		fmt.Printf("%s(ponytail patch failed: %v)%s\n", col.warn, err, col.reset)
		return
	}
	if !rep.Installed {
		return
	}
	if len(rep.Offending) == 0 {
		fmt.Printf("%s  ok  ponytail (%d files clean)%s\n", col.skip, rep.ScannedFiles, col.reset)
		return
	}
	if dryRun {
		fmt.Printf("%s plan ponytail: would patch %d file(s) (%d scanned)%s\n", col.ok, len(rep.Offending), rep.ScannedFiles, col.reset)
		return
	}
	fmt.Printf("%s patch ponytail: patched %d file(s) (%d scanned)%s\n", col.ok, len(rep.Patched), rep.ScannedFiles, col.reset)
}

func runSyncHarnessesCLI(args []string, stdout, stderr io.Writer, col colors) int {
	var dryRun bool
	var homeOverride string

	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-n" || a == "--dry-run":
			dryRun = true
		case a == "--home":
			if i+1 >= len(args) {
				fmt.Fprintf(stderr, "error: --home requires a directory path\n")
				return 2
			}
			homeOverride = args[i+1]
			i++
		case strings.HasPrefix(a, "--home="):
			homeOverride = strings.TrimPrefix(a, "--home=")
		default:
			fmt.Fprintf(stderr, "unknown argument: %s (try 'dotfiles sync-harnesses --help')\n", a)
			return 2
		}
	}

	home := homeOverride
	if home == "" {
		home = homeDir()
	}

	ts := time.Now().Format("20060102-150405")
	results, err := SyncHarnesses(home, dryRun, ts)
	if err != nil {
		fmt.Fprintf(stderr, "%serror: %v%s\n", col.err, err, col.reset)
		return 1
	}
	printHarnessSyncResults(stdout, results, col)
	return 0
}

func cmdSyncHarnesses(args []string) int {
	return runSyncHarnessesCLI(args, os.Stdout, os.Stderr, getColors())
}

func runPatchPonytailCLI(args []string, stdout, stderr io.Writer, col colors) int {
	var checkOnly, dryRun bool
	var homeOverride string

	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--check":
			checkOnly = true
		case a == "-n" || a == "--dry-run":
			dryRun = true
		case a == "--home":
			if i+1 >= len(args) {
				fmt.Fprintf(stderr, "error: --home requires a directory path\n")
				return 2
			}
			homeOverride = args[i+1]
			i++
		case strings.HasPrefix(a, "--home="):
			homeOverride = strings.TrimPrefix(a, "--home=")
		default:
			fmt.Fprintf(stderr, "unknown argument: %s (try 'dotfiles patch-ponytail --help')\n", a)
			return 2
		}
	}

	home := homeOverride
	if home == "" {
		home = homeDir()
	}

	ts := time.Now().Format("20060102-150405")
	rep, err := PatchPonytail(home, checkOnly, dryRun, ts)
	if err != nil {
		fmt.Fprintf(stderr, "%serror: %v%s\n", col.err, err, col.reset)
		return 1
	}
	if !rep.Installed {
		fmt.Fprintf(stdout, "%s skip ponytail: skipped (not installed)%s\n", col.skip, col.reset)
		return 0
	}

	if checkOnly {
		if len(rep.Offending) == 0 {
			fmt.Fprintf(stdout, "%s  ok  ponytail: clean (%d files checked)%s\n", col.ok, rep.ScannedFiles, col.reset)
			return 0
		}
		for _, issue := range rep.Offending {
			fmt.Fprintf(stderr, "%s FAIL %s: %s%s\n", col.err, issue.Path, strings.Join(issue.Reasons, ", "), col.reset)
		}
		fmt.Fprintf(stderr, "%sponytail check failed: %d offending file(s) (%d checked)%s\n", col.err, len(rep.Offending), rep.ScannedFiles, col.reset)
		return 1
	}

	if len(rep.Offending) == 0 {
		fmt.Fprintf(stdout, "%s  ok  ponytail: clean (%d files checked)%s\n", col.skip, rep.ScannedFiles, col.reset)
		return 0
	}

	if dryRun {
		for _, issue := range rep.Offending {
			fmt.Fprintf(stdout, "%s plan %s: would-update [%s]%s\n", col.ok, issue.Path, strings.Join(issue.Reasons, ", "), col.reset)
		}
		fmt.Fprintf(stdout, "Would patch %d file(s) (%d scanned).\n", len(rep.Offending), rep.ScannedFiles)
		return 0
	}

	for _, p := range rep.Patched {
		fmt.Fprintf(stdout, "%s patch %s: updated (backup: %s) [%s]%s\n", col.ok, p.Path, p.BackupPath, strings.Join(p.Reasons, ", "), col.reset)
	}
	fmt.Fprintf(stdout, "Patched %d file(s) (%d scanned).\n", len(rep.Patched), rep.ScannedFiles)
	return 0
}

func cmdPatchPonytail(args []string) int {
	return runPatchPonytailCLI(args, os.Stdout, os.Stderr, getColors())
}
