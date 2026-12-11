package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	maxRuleDocBytes          = 1 << 20 // 1 MiB
	maxRuleManifestBytes     = 2 << 20 // 2 MiB
	ruleReadRetentionSeconds = 7 * 24 * 3600
	ruleScopesRelPath        = ".agents/rule-scopes.json"
	defaultFeedbackRelPath   = ".agents/feedback-rules.json"
	maxSnippetLength         = 140
)

// RuleGatePolicy configures optional overrides for the target-path rule gate
// and declarative feedback-rules evaluator. Enabled defaults to true when nil.
type RuleGatePolicy struct {
	Enabled *bool `json:"enabled,omitempty"`
}

func (p *RuleGatePolicy) isEnabled() bool {
	if p == nil || p.Enabled == nil {
		return true
	}
	return *p.Enabled
}

// RuleScopesConfig matches v1 of <repo-root>/.agents/rule-scopes.json.
type RuleScopesConfig struct {
	Version                 int               `json:"version"`
	RequireAncestorAgentsMd *bool             `json:"requireAncestorAgentsMd,omitempty"`
	MaxCompiledDocLines     int               `json:"maxCompiledDocLines,omitempty"`
	FeedbackRulesPath       string            `json:"feedbackRulesPath,omitempty"`
	Scopes                  []RuleScopeConfig `json:"scopes,omitempty"`
}

func (c *RuleScopesConfig) requireAncestorAgents() bool {
	if c == nil || c.RequireAncestorAgentsMd == nil {
		return true
	}
	return *c.RequireAncestorAgentsMd
}

// RuleScopeConfig maps repo-relative file globs to required docs that must be
// read in full at their current SHA-256 before editing matching files.
type RuleScopeConfig struct {
	ID           string   `json:"id"`
	Include      []string `json:"include"`
	Exclude      []string `json:"exclude,omitempty"`
	RequiredDocs []string `json:"requiredDocs"`
}

// FeedbackRulesConfig matches v1 of .agents/feedback-rules.json.
type FeedbackRulesConfig struct {
	Version int            `json:"version"`
	Rules   []FeedbackRule `json:"rules"`
}

// FeedbackRule is one learned rule entry. Only status=="active" and
// tier=="mechanical" rules are evaluated on PreToolUse file edits.
type FeedbackRule struct {
	ID           string             `json:"id"`
	Title        string             `json:"title"`
	Scope        []string           `json:"scope"`
	Exclude      []string           `json:"exclude,omitempty"`
	Tier         string             `json:"tier"`
	Status       string             `json:"status"`
	SupersededBy string             `json:"supersededBy,omitempty"`
	Source       string             `json:"source"`
	AddedAt      string             `json:"addedAt"`
	Rule         string             `json:"rule"`
	Check        *FeedbackRuleCheck `json:"check,omitempty"`
}

// FeedbackRuleCheck defines a pure-data mechanical check (RE2 regex or path block).
type FeedbackRuleCheck struct {
	Kind            string `json:"kind"` // "added_line_regex" | "content_regex" | "block_path"
	Pattern         string `json:"pattern,omitempty"`
	CaseInsensitive bool   `json:"caseInsensitive,omitempty"`
	SkipComments    bool   `json:"skipComments,omitempty"`
	OverrideEnv     string `json:"overrideEnv,omitempty"`
}

type ruleReadRecord struct {
	SHA256     string `json:"sha256"`
	ReadAtUnix int64  `json:"readAtUnix"`
}

type ruleReadState struct {
	Files map[string]ruleReadRecord `json:"files"`
}

func ruleGateEnabled(ctx *EvalContext) bool {
	if ctx == nil || ctx.Policy == nil {
		return true
	}
	return ctx.Policy.RuleGate.isEnabled()
}

func ruleReadsDir(ctx *EvalContext) string {
	cacheDir := filepath.Dir(ctx.CachePath)
	if cacheDir == "" || cacheDir == "." {
		cacheDir = filepath.Dir(defaultCachePath(ctx.Home))
	}
	return filepath.Join(cacheDir, "rule-reads")
}

func sessionReadStatePath(ctx *EvalContext, in *HookInput) string {
	rawKey := strings.TrimSpace(in.ConversationID)
	if rawKey == "" {
		rawKey = fmt.Sprintf("%s:%s", in.CLI, canonicalPath(in.CWD, ""))
	}
	sum := sha256.Sum256([]byte(rawKey))
	return filepath.Join(ruleReadsDir(ctx), hex.EncodeToString(sum[:16])+".json")
}

func loadRuleReadState(path string) *ruleReadState {
	data, err := os.ReadFile(path)
	if err != nil {
		return &ruleReadState{Files: map[string]ruleReadRecord{}}
	}
	var st ruleReadState
	if err := json.Unmarshal(data, &st); err != nil || st.Files == nil {
		return &ruleReadState{Files: map[string]ruleReadRecord{}}
	}
	return &st
}

func saveRuleReadState(path string, st *ruleReadState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(path, data, 0o600)
}

func pruneOldRuleReadStatesBestEffort(dir string, now time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) < 64 {
		return
	}
	cutoff := now.Add(-time.Duration(ruleReadRetentionSeconds) * time.Second)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// HandleRuleReadPostToolUse records a full-file read of a rule/markdown file
// into the per-session read-proof cache keyed by canonical path and SHA-256.
// Partial reads (StartLine/EndLine/offset/limit slices) are intentionally not
// stamped so agents cannot bypass rules by reading a tiny header slice.
func HandleRuleReadPostToolUse(ctx *EvalContext, in *HookInput) (string, bool) {
	if ctx == nil || in == nil || !ruleGateEnabled(ctx) {
		return "", false
	}
	if in.ToolError != "" || in.FileToolKind != "read" || strings.TrimSpace(in.FilePath) == "" {
		return "", false
	}

	absPath := canonicalPath(in.FilePath, in.CWD)
	if absPath == "" {
		return "", false
	}
	if !isCandidateRuleDocPath(absPath) {
		return "", false
	}

	info, err := os.Stat(absPath)
	if err != nil || info.IsDir() || info.Size() > maxRuleDocBytes {
		return "", false
	}

	data, err := os.ReadFile(absPath)
	if err != nil {
		return "", false
	}
	if !isFullFileRead(in, data) {
		return "", false
	}

	hashHex := sha256Hex(data)
	statePath := sessionReadStatePath(ctx, in)
	st := loadRuleReadState(statePath)
	st.Files[absPath] = ruleReadRecord{
		SHA256:     hashHex,
		ReadAtUnix: ctx.now().Unix(),
	}
	if err := saveRuleReadState(statePath, st); err != nil {
		ctx.warnf("write rule-read state: %v", err)
		return "", false
	}
	pruneOldRuleReadStatesBestEffort(filepath.Dir(statePath), ctx.now())

	repo := ""
	if repoRoot := findGitRoot(filepath.Dir(absPath)); repoRoot != "" {
		repo = resolveRepoFast(repoRoot)
	}
	return repo, true
}

func isCandidateRuleDocPath(absPath string) bool {
	base := strings.ToUpper(filepath.Base(absPath))
	if base == "AGENTS.MD" || base == "CLAUDE.MD" || base == "GEMINI.MD" {
		return true
	}
	ext := strings.ToLower(filepath.Ext(absPath))
	return ext == ".md" || ext == ".mdx" || ext == ".txt"
}

func isFullFileRead(in *HookInput, content []byte) bool {
	if in.ReadHasOffset && in.ReadByteOffset > 0 {
		return false
	}
	if in.ReadHasStart && in.ReadStartLine > 1 {
		return false
	}
	if in.ReadHasEnd {
		totalLines := countLines(content)
		if in.ReadEndLine < totalLines {
			return false
		}
	}
	return true
}

func countLines(content []byte) int {
	if len(content) == 0 {
		return 0
	}
	n := 1
	for i, b := range content {
		if b == '\n' && i < len(content)-1 {
			n++
		}
	}
	return n
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// EvaluateFileEdit enforces:
//  1. Target-path rule read gate (ancestor AGENTS.md + .agents/rule-scopes.json
//     requiredDocs verified at current SHA-256, independent of session CWD).
//  2. Declarative mechanical feedback rules from .agents/feedback-rules.json.
func EvaluateFileEdit(ctx *EvalContext, in *HookInput) Decision {
	if ctx == nil || in == nil || !ruleGateEnabled(ctx) {
		return allowDecision()
	}
	if in.FileToolKind != "edit" && in.FileToolKind != "write" {
		return allowDecision()
	}
	if strings.TrimSpace(in.FilePath) == "" {
		return allowDecision()
	}

	absTarget := canonicalPath(in.FilePath, in.CWD)
	if absTarget == "" {
		return allowDecision()
	}

	repoRoot := findGitRoot(filepath.Dir(absTarget))
	if repoRoot == "" {
		return allowDecision()
	}
	repoRoot = canonicalPath(repoRoot, "")
	relTarget, ok := repoRelativePosix(repoRoot, absTarget)
	if !ok {
		return allowDecision()
	}
	repoLabel := resolveRepoFast(repoRoot)

	scopesCfg := loadRuleScopesConfig(ctx, repoRoot)

	// 1. Collect required rule docs for this target path.
	requiredDocs := collectRequiredDocs(in, repoRoot, absTarget, relTarget, scopesCfg)
	if len(requiredDocs) > 0 {
		statePath := sessionReadStatePath(ctx, in)
		st := loadRuleReadState(statePath)
		var missing []string
		for _, docPath := range requiredDocs {
			data, err := os.ReadFile(docPath)
			if err != nil || len(data) > maxRuleDocBytes {
				continue
			}
			curHash := sha256Hex(data)
			rec, found := st.Files[docPath]
			if !found || rec.SHA256 != curHash {
				missing = append(missing, docPath)
			}
		}
		if len(missing) > 0 {
			reason := formatRuleGateDenyReason(relTarget, missing)
			return denyDecisionWithRepo(ruleReadGate, reason, repoLabel)
		}
	}

	// 2. Evaluate declarative mechanical feedback rules (skip edits to rule manifests themselves).
	feedbackRelPath := defaultFeedbackRelPath
	if scopesCfg != nil && strings.TrimSpace(scopesCfg.FeedbackRulesPath) != "" {
		feedbackRelPath = normalizePosixRel(scopesCfg.FeedbackRulesPath)
	}
	if relTarget == ruleScopesRelPath || relTarget == feedbackRelPath {
		return allowDecision()
	}

	fbCfg := loadFeedbackRulesConfig(ctx, repoRoot, feedbackRelPath)
	if fbCfg == nil || len(fbCfg.Rules) == 0 {
		return allowDecision()
	}

	return evaluateFeedbackRules(in, relTarget, repoLabel, fbCfg)
}

func collectRequiredDocs(in *HookInput, repoRoot, absTarget, relTarget string, cfg *RuleScopesConfig) []string {
	seen := map[string]bool{}
	var docs []string
	addDoc := func(p string) {
		c := canonicalPath(p, "")
		if c == "" || c == absTarget || seen[c] {
			return
		}
		info, err := os.Stat(c)
		if err != nil || info.IsDir() {
			return
		}
		seen[c] = true
		docs = append(docs, c)
	}

	// Ancestor AGENTS.md walk-up from target file's directory to repo root.
	if cfg.requireAncestorAgents() {
		cwdCanon := ""
		cwdInSameRepo := false
		if strings.TrimSpace(in.CWD) != "" {
			cwdCanon = canonicalPath(in.CWD, "")
			if _, ok := repoRelativePosix(repoRoot, cwdCanon); ok || cwdCanon == repoRoot {
				cwdInSameRepo = true
			}
		}
		claudeHasAnyAncestorClaudeMd := false
		if in.CLI == CLIClaude && cwdInSameRepo {
			claudeHasAnyAncestorClaudeMd = hasClaudeMdBetween(cwdCanon, repoRoot)
		}

		// Walk from target dir up to repoRoot, then reverse so root comes first.
		var chain []string
		for cur := filepath.Dir(absTarget); ; {
			cand := filepath.Join(cur, "AGENTS.md")
			if fileExistsRegular(cand) {
				alreadyAutoLoaded := false
				if cwdInSameRepo && isAncestorDir(cur, cwdCanon) {
					switch in.CLI {
					case CLIAgy, CLICodex:
						alreadyAutoLoaded = true
					case CLIClaude:
						// Claude drops root AGENTS.md when a closer ancestor has CLAUDE.md
						// and this directory lacks a sibling CLAUDE.md shim.
						if fileExistsRegular(filepath.Join(cur, "CLAUDE.md")) || !claudeHasAnyAncestorClaudeMd {
							alreadyAutoLoaded = true
						}
					}
				}
				if !alreadyAutoLoaded {
					chain = append(chain, cand)
				}
			}
			if cur == repoRoot {
				break
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
		for i := len(chain) - 1; i >= 0; i-- {
			addDoc(chain[i])
		}
	}

	// Scoped requiredDocs from .agents/rule-scopes.json (never assumed auto-loaded).
	if cfg != nil {
		for _, scope := range cfg.Scopes {
			if !matchAnyGlob(relTarget, scope.Include) || matchAnyGlob(relTarget, scope.Exclude) {
				continue
			}
			for _, relDoc := range scope.RequiredDocs {
				resolved, ok := resolveRepoRelativeFile(repoRoot, relDoc)
				if !ok {
					continue
				}
				// If a scope lists an AGENTS.md that was already auto-loaded from CWD, skip duplicating it.
				if strings.EqualFold(filepath.Base(resolved), "AGENTS.md") {
					dir := filepath.Dir(resolved)
					if strings.TrimSpace(in.CWD) != "" {
						cwdCanon := canonicalPath(in.CWD, "")
						if (in.CLI == CLIAgy || in.CLI == CLICodex) && isAncestorDir(dir, cwdCanon) {
							if _, same := repoRelativePosix(repoRoot, cwdCanon); same || cwdCanon == repoRoot {
								continue
							}
						}
					}
				}
				addDoc(resolved)
			}
		}
	}

	return docs
}

func hasClaudeMdBetween(startDir, stopDir string) bool {
	for cur := startDir; ; {
		if fileExistsRegular(filepath.Join(cur, "CLAUDE.md")) {
			return true
		}
		if cur == stopDir {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return false
}

func formatRuleGateDenyReason(relTarget string, missing []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Rule gate: before editing %s, read these scoped rule file(s) in full (no line-range slice), then retry your edit:\n", relTarget)
	for _, p := range missing {
		fmt.Fprintf(&b, "- %s\n", p)
	}
	return strings.TrimRight(b.String(), "\n")
}

func loadRuleScopesConfig(ctx *EvalContext, repoRoot string) *RuleScopesConfig {
	p, ok := resolveRepoRelativeFile(repoRoot, ruleScopesRelPath)
	if !ok {
		return nil
	}
	info, err := os.Stat(p)
	if err != nil || info.IsDir() || info.Size() > maxRuleManifestBytes {
		return nil
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var cfg RuleScopesConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		ctx.warnf("parse %s: %v", p, err)
		return nil
	}
	if cfg.Version != 1 {
		return nil
	}
	return &cfg
}

func loadFeedbackRulesConfig(ctx *EvalContext, repoRoot, relPath string) *FeedbackRulesConfig {
	p, ok := resolveRepoRelativeFile(repoRoot, relPath)
	if !ok {
		return nil
	}
	info, err := os.Stat(p)
	if err != nil || info.IsDir() || info.Size() > maxRuleManifestBytes {
		return nil
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var cfg FeedbackRulesConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		ctx.warnf("parse %s: %v", p, err)
		return nil
	}
	if cfg.Version != 1 {
		return nil
	}
	return &cfg
}

func evaluateFeedbackRules(in *HookInput, relTarget, repoLabel string, cfg *FeedbackRulesConfig) Decision {
	var addedLines []string
	addedLoaded := false
	var fullPayload string
	payloadLoaded := false

	for _, r := range cfg.Rules {
		if strings.ToLower(strings.TrimSpace(r.Status)) != "active" {
			continue
		}
		if strings.ToLower(strings.TrimSpace(r.Tier)) != "mechanical" {
			continue
		}
		if r.Check == nil {
			continue
		}
		if !matchAnyGlob(relTarget, r.Scope) || matchAnyGlob(relTarget, r.Exclude) {
			continue
		}

		ruleMetric := ruleFeedbackPrefix + sanitizeRuleID(r.ID)
		switch strings.ToLower(strings.TrimSpace(r.Check.Kind)) {
		case "block_path":
			if envName := strings.TrimSpace(r.Check.OverrideEnv); envName != "" {
				val := strings.ToLower(strings.TrimSpace(os.Getenv(envName)))
				if val == "1" || val == "true" {
					continue
				}
			}
			reason := fmt.Sprintf("[%s] %s (%s). Source: %s", r.ID, r.Rule, relTarget, r.Source)
			return denyDecisionWithRepo(ruleMetric, reason, repoLabel)

		case "added_line_regex":
			re, err := compileFeedbackRegex(r.Check.Pattern, r.Check.CaseInsensitive)
			if err != nil {
				continue
			}
			if !addedLoaded {
				addedLines = extractAddedLines(in)
				addedLoaded = true
			}
			for _, line := range addedLines {
				if r.Check.SkipComments && isCommentLine(line) {
					continue
				}
				if re.MatchString(line) {
					snippet := strings.TrimSpace(line)
					if len(snippet) > maxSnippetLength {
						snippet = snippet[:maxSnippetLength] + "..."
					}
					reason := fmt.Sprintf("[%s] %s Matched added line in %s: %q (Source: %s)", r.ID, r.Rule, relTarget, snippet, r.Source)
					return denyDecisionWithRepo(ruleMetric, reason, repoLabel)
				}
			}

		case "content_regex":
			re, err := compileFeedbackRegex(r.Check.Pattern, r.Check.CaseInsensitive)
			if err != nil {
				continue
			}
			if !payloadLoaded {
				fullPayload = extractFullNewPayload(in)
				payloadLoaded = true
			}
			if re.MatchString(fullPayload) {
				reason := fmt.Sprintf("[%s] %s Matched payload in %s (Source: %s)", r.ID, r.Rule, relTarget, r.Source)
				return denyDecisionWithRepo(ruleMetric, reason, repoLabel)
			}
		}
	}

	return allowDecision()
}

func compileFeedbackRegex(pattern string, caseInsensitive bool) (*regexp.Regexp, error) {
	if pattern == "" {
		return nil, fmt.Errorf("empty pattern")
	}
	if caseInsensitive && !strings.HasPrefix(pattern, "(?i)") {
		pattern = "(?i)" + pattern
	}
	return regexp.Compile(pattern)
}

func extractAddedLines(in *HookInput) []string {
	if in.FileToolKind == "write" {
		if in.WriteContent == "" {
			return nil
		}
		return strings.Split(strings.ReplaceAll(in.WriteContent, "\r\n", "\n"), "\n")
	}
	var added []string
	for _, pair := range in.EditPairs {
		oldCounts := map[string]int{}
		if pair[0] != "" {
			for _, l := range strings.Split(strings.ReplaceAll(pair[0], "\r\n", "\n"), "\n") {
				oldCounts[l]++
			}
		}
		for _, l := range strings.Split(strings.ReplaceAll(pair[1], "\r\n", "\n"), "\n") {
			if oldCounts[l] > 0 {
				oldCounts[l]--
				continue
			}
			added = append(added, l)
		}
	}
	return added
}

func extractFullNewPayload(in *HookInput) string {
	if in.FileToolKind == "write" {
		return in.WriteContent
	}
	var parts []string
	for _, pair := range in.EditPairs {
		if pair[1] != "" {
			parts = append(parts, pair[1])
		}
	}
	return strings.Join(parts, "\n")
}

func isCommentLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	return strings.HasPrefix(trimmed, "//") ||
		strings.HasPrefix(trimmed, "/*") ||
		strings.HasPrefix(trimmed, "*") ||
		strings.HasPrefix(trimmed, "#")
}

func sanitizeRuleID(id string) string {
	clean := strings.TrimSpace(id)
	if clean == "" {
		return "unknown"
	}
	var b strings.Builder
	for _, r := range clean {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// findGitRoot walks upward from startDir looking for a .git directory or
// worktree .git file.
func findGitRoot(startDir string) string {
	cur := canonicalPath(startDir, "")
	if cur == "" {
		return ""
	}
	for {
		if _, err := os.Stat(filepath.Join(cur, ".git")); err == nil {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		cur = parent
	}
}

// canonicalPath resolves relative paths against cwd and evaluates symlinks on
// the deepest existing ancestor so new files and symlinked paths normalize
// consistently.
func canonicalPath(p, cwd string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if !filepath.IsAbs(p) {
		if strings.TrimSpace(cwd) == "" {
			abs, err := filepath.Abs(p)
			if err != nil {
				return filepath.Clean(p)
			}
			p = abs
		} else {
			p = filepath.Join(cwd, p)
		}
	}
	p = filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return filepath.Clean(resolved)
	}
	// Resolve symlinks on the deepest existing parent directory.
	var tail []string
	cur := p
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		tail = append(tail, filepath.Base(cur))
		if resolved, err := filepath.EvalSymlinks(parent); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
		cur = parent
	}
}

func resolveRepoRelativeFile(repoRoot, relPath string) (string, bool) {
	relPath = normalizePosixRel(relPath)
	if relPath == "" || strings.HasPrefix(relPath, "/") || strings.Contains(relPath, "..") {
		return "", false
	}
	cand := filepath.Join(repoRoot, filepath.FromSlash(relPath))
	canon := canonicalPath(cand, "")
	if _, ok := repoRelativePosix(repoRoot, canon); !ok {
		return "", false
	}
	return canon, true
}

func normalizePosixRel(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	p = strings.TrimPrefix(p, "./")
	return p
}

func repoRelativePosix(repoRoot, absPath string) (string, bool) {
	rel, err := filepath.Rel(repoRoot, absPath)
	if err != nil {
		return "", false
	}
	rel = filepath.ToSlash(rel)
	if rel == "." || rel == "" || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", false
	}
	return rel, true
}

func isAncestorDir(ancestor, child string) bool {
	ancestor = filepath.Clean(ancestor)
	child = filepath.Clean(child)
	if ancestor == child {
		return true
	}
	rel, err := filepath.Rel(ancestor, child)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func fileExistsRegular(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func matchAnyGlob(relPath string, globs []string) bool {
	for _, g := range globs {
		if matchGlob(g, relPath) {
			return true
		}
	}
	return false
}

// matchGlob matches a POSIX repo-relative path against a glob supporting
// **, *, and ?.
func matchGlob(pattern, relPath string) bool {
	pattern = normalizePosixRel(pattern)
	relPath = normalizePosixRel(relPath)
	if pattern == "" || relPath == "" {
		return false
	}
	if pattern == "**" {
		return true
	}

	var b strings.Builder
	b.WriteByte('^')
	for i := 0; i < len(pattern); {
		if strings.HasPrefix(pattern[i:], "**/") {
			b.WriteString("(?:.*/)?")
			i += 3
			continue
		}
		if pattern[i:] == "/**" {
			b.WriteString("(?:/.*)?")
			i += 3
			continue
		}
		if strings.HasPrefix(pattern[i:], "**") {
			b.WriteString(".*")
			i += 2
			continue
		}
		ch := pattern[i]
		switch ch {
		case '*':
			b.WriteString("[^/]*")
		case '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(ch)))
		}
		i++
	}
	b.WriteByte('$')
	re, err := regexp.Compile(b.String())
	if err != nil {
		return false
	}
	return re.MatchString(relPath)
}

// sortedKeys helper kept deterministic for debugging/tests.
func sortedRulePaths(m map[string]ruleReadRecord) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
