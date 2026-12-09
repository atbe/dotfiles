package main

// Host-level auto-resume watcher for live agy sessions in tmux and rex.
// Model: spec/AgyQuotaAutoResume.tla.
//
// Two paths cooperate over shared atomic state under ~/.local/state/agent-guardrails:
//   1. `agent-guard hook --cli agy --event stop` writes quota-wait/<conv>.json on
//      long quota/rate-limit errors (>12s or unknown reset).
//   2. `agy-fleet auto-resume tick` (driven every 30s by systemd user timer or
//      macOS LaunchAgent) discovers ALL live agy panes (including sessions started
//      before the Stop hook existed), schedules any idle quota-errored pane,
//      handles pre-Stop-hook transient 404/5xx errors under the shared stop-retry
//      cap, and injects a resume prompt once the reset time has passed, the pane
//      is idle with an empty input box, and no forward progress has occurred.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	autoResumeDefaultMaxAttempts  = 4
	autoResumeCooldownSec         = 60
	autoResumeResetBufferSec      = 15
	autoResumeMaxJitterSec        = 30
	autoResumeMaxAcceptedResetSec = 14 * 24 * 3600
	autoResumeStateRetention      = 8 * 24 * time.Hour
	autoResumeGCTrigger           = 64
	autoResumeTransientGraceSec   = 10
	autoResumeTransientMaxConsec  = 3
	autoResumeTransientMaxWindow  = 10
	autoResumeTransientWindowSec  = 1800
	autoResumeTranscriptTailBytes = 512 * 1024
	autoResumeLogTailBytes        = 256 * 1024
	autoResumeEnterSettle         = 150 * time.Millisecond
	autoResumeSubhopTimeout       = 5 * time.Second
	autoResumeSubhopFreshWindow   = 10 * time.Minute
	autoResumeQuotaPrompt         = "Your rate/quota limit has reset (auto-resume). Continue immediately from where you left off without repeating completed side effects."
	autoResumeTransientPrompt     = "Transient upstream API error interrupted the turn (auto-resume). Continue immediately from where you left off without repeating completed side effects."
	autoResumeRuleQuotaInjected   = "agy.quota-auto-resume"
	autoResumeRuleTransientInject = "agy.pane-transient-resume"
	autoResumeSystemdServiceName  = "agy-auto-resume.service"
	autoResumeSystemdTimerName    = "agy-auto-resume.timer"
	autoResumeLaunchdLabel        = "dev.atbe.agy-auto-resume"
)

var (
	arQuotaFallbackBackoffSec = []int64{120, 300, 900, 1800}
	arResetsInRe              = regexp.MustCompile(`(?i)\bresets?\s+in\s+((?:\d+\s*[dhms]\s*)+)`)
	arDurPartRe               = regexp.MustCompile(`(?i)(\d+)\s*([dhms])`)
	arGlogLineRe              = regexp.MustCompile(`^[EWIF](\d{2})(\d{2})\s+(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?\s+\d+\s+[^:]+:\d+\]\s+(.*)$`)
	arCliLogRe                = regexp.MustCompile(`log/cli-\d{8}_\d{6}\.log$`)
)

// quotaWaitState mirrors guardrails/quota_resume.go QuotaWaitState.
type quotaWaitState struct {
	ConversationID   string `json:"conversation_id"`
	QuotaKind        string `json:"quota_kind"`
	QuotaGroup       string `json:"quota_group,omitempty"`
	ModelName        string `json:"model_name,omitempty"`
	Error            string `json:"error,omitempty"`
	DetectedAtUnix   int64  `json:"detected_at_unix"`
	ResetDurationSec int64  `json:"reset_duration_sec,omitempty"`
	ResumeAtUnix     int64  `json:"resume_at_unix"`
	ProgressStep     int    `json:"progress_step"`
	HasProgressStep  bool   `json:"has_progress_step"`
	Attempts         int    `json:"attempts"`
	LastAttemptUnix  int64  `json:"last_attempt_unix,omitempty"`
	MaxAttempts      int    `json:"max_attempts"`
	Source           string `json:"source"`
	UpdatedAtUnix    int64  `json:"updated_at_unix"`
}

// stopRetryState mirrors guardrails/stop_resume.go stopRetryState.
type stopRetryState struct {
	ConversationID     string  `json:"conversationId"`
	ConsecutiveRetries int     `json:"consecutiveRetries"`
	LastProgressStep   int     `json:"lastProgressStep"`
	HasProgressStep    bool    `json:"hasProgressStep"`
	RetryTimestamps    []int64 `json:"retryTimestamps"`
	LastErrorClass     string  `json:"lastErrorClass,omitempty"`
	UpdatedAtUnix      int64   `json:"updatedAtUnix"`
}

type autoResumeStatsRecord struct {
	TS       int64  `json:"ts"`
	CLI      string `json:"cli"`
	Event    string `json:"event"`
	Decision string `json:"decision"`
	Rule     string `json:"rule"`
	Repo     string `json:"repo,omitempty"`
}

type paneScreenState struct {
	IsRunning       bool
	IsIdlePrompt    bool
	HasEmptyInput   bool
	HasSurveyPrompt bool
	ModelHint       string
	LastErrorBanner string
	QuotaKind       string
	QuotaGroup      string
	ResetDuration   time.Duration
	HasReset        bool
	TransientClass  string
}

type autoResumeAction string

const (
	arActionNone            autoResumeAction = "none"
	arActionClearProgress   autoResumeAction = "clear-progress"
	arActionScheduleQuota   autoResumeAction = "schedule-quota"
	arActionUpdateQuota     autoResumeAction = "update-quota"
	arActionWaiting         autoResumeAction = "waiting"
	arActionCooldown        autoResumeAction = "cooldown"
	arActionExhausted       autoResumeAction = "exhausted"
	arActionDeferSubhop     autoResumeAction = "defer-subhop"
	arActionSkipDraft       autoResumeAction = "skip-draft"
	arActionSkipRunning     autoResumeAction = "skip-running"
	arActionInjectQuota     autoResumeAction = "inject-quota"
	arActionInjectTransient autoResumeAction = "inject-transient"
)

type tickPaneResult struct {
	Pane           string           `json:"pane"`
	Source         string           `json:"source"`
	ConversationID string           `json:"conversation_id,omitempty"`
	Action         autoResumeAction `json:"action"`
	Kind           string           `json:"kind,omitempty"`
	ResumeAtUnix   int64            `json:"resume_at_unix,omitempty"`
	Attempts       int              `json:"attempts,omitempty"`
	MaxAttempts    int              `json:"max_attempts,omitempty"`
	Detail         string           `json:"detail,omitempty"`
}

type tickReport struct {
	Host      string           `json:"host"`
	Timestamp int64            `json:"timestamp"`
	Disabled  bool             `json:"disabled,omitempty"`
	DryRun    bool             `json:"dry_run,omitempty"`
	PaneCount int              `json:"pane_count"`
	Scheduled int              `json:"scheduled"`
	Injected  int              `json:"injected"`
	Waiting   int              `json:"waiting"`
	Cleared   int              `json:"cleared"`
	Results   []tickPaneResult `json:"results,omitempty"`
}

type pendingWaitSummary struct {
	ConversationID string `json:"conversation_id"`
	Pane           string `json:"pane,omitempty"`
	QuotaKind      string `json:"quota_kind"`
	QuotaGroup     string `json:"quota_group,omitempty"`
	ResumeAtUnix   int64  `json:"resume_at_unix"`
	RemainingSec   int64  `json:"remaining_sec"`
	Attempts       int    `json:"attempts"`
	MaxAttempts    int    `json:"max_attempts"`
	Source         string `json:"source"`
}

type autoResumeHostStatus struct {
	Host             string               `json:"host"`
	Disabled         bool                 `json:"disabled"`
	DaemonKind       string               `json:"daemon_kind"`
	DaemonEnabled    bool                 `json:"daemon_enabled"`
	DaemonActive     bool                 `json:"daemon_active"`
	LivePanes        int                  `json:"live_panes"`
	PendingWaits     []pendingWaitSummary `json:"pending_waits,omitempty"`
	ResumesLast24h   int                  `json:"resumes_last_24h"`
	ScheduledLast24h int                  `json:"scheduled_last_24h"`
}

// ---- Pure screen & error parsers -------------------------------------------

func isTruthyEnv(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func autoResumeDisabled() bool {
	return isTruthyEnv(os.Getenv("AGY_AUTO_RESUME_DISABLE")) ||
		isTruthyEnv(os.Getenv("AGENT_GUARD_DISABLE_AUTO_RESUME"))
}

func isHorizontalDivider(line string) bool {
	s := strings.TrimSpace(line)
	if len(s) == 0 {
		return false
	}
	count := 0
	for _, r := range s {
		if r != '─' && r != '━' {
			return false
		}
		count++
	}
	return count >= 10
}

func isPromptPrefixLine(line string) (isPrompt bool, isEmpty bool) {
	s := strings.TrimSpace(line)
	if s == ">" || s == "❯" {
		return true, true
	}
	if strings.HasPrefix(s, "> ") || strings.HasPrefix(s, ">\t") {
		rest := strings.TrimSpace(s[1:])
		return true, rest == ""
	}
	if strings.HasPrefix(s, "❯ ") || strings.HasPrefix(s, "❯\t") {
		rest := strings.TrimSpace(strings.TrimPrefix(s, "❯"))
		return true, rest == ""
	}
	return false, false
}

func hasSpinnerStatusLine(line string) bool {
	s := strings.TrimSpace(line)
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)
	if strings.Contains(lower, "esc to cancel") {
		return true
	}
	firstRune := rune(0)
	for _, r := range s {
		firstRune = r
		break
	}
	switch firstRune {
	case '⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏', '✶', '✻', '✽', '✢', '✳':
		for _, kw := range []string{"generating", "thinking", "running", "executing", "working", "searching", "reading", "calling", "waiting"} {
			if strings.Contains(lower, kw) {
				return true
			}
		}
	}
	return false
}

// inspectAgyPaneScreen parses the bottom region of an agy terminal capture to
// determine running/idle state, whether the input box is empty, and whether a
// fatal turn error banner sits immediately above the prompt divider.
func inspectAgyPaneScreen(screen string) paneScreenState {
	var st paneScreenState
	if strings.TrimSpace(screen) == "" {
		return st
	}
	rawLines := strings.Split(strings.ReplaceAll(screen, "\r\n", "\n"), "\n")
	// Trim trailing completely blank lines.
	for len(rawLines) > 0 && strings.TrimSpace(rawLines[len(rawLines)-1]) == "" {
		rawLines = rawLines[:len(rawLines)-1]
	}
	if len(rawLines) == 0 {
		return st
	}

	// Find all horizontal divider lines in the bottom 40 lines.
	searchStart := len(rawLines) - 40
	if searchStart < 0 {
		searchStart = 0
	}
	var divs []int
	for i := searchStart; i < len(rawLines); i++ {
		if isHorizontalDivider(rawLines[i]) {
			divs = append(divs, i)
		}
	}

	// Locate the prompt input box bounded by (topDiv, botDiv). Note that when a
	// swarm or subagent status panel is open below the input box, there are 3
	// dividers near the bottom, so scan divider pairs upward for the `>` prompt.
	topDiv, botDiv := -1, -1
	for i := len(divs) - 1; i >= 1; i-- {
		a, b := divs[i-1], divs[i]
		if b-a < 2 || b-a > 12 {
			continue
		}
		var nonEmpty []string
		for j := a + 1; j < b; j++ {
			if strings.TrimSpace(rawLines[j]) != "" {
				nonEmpty = append(nonEmpty, rawLines[j])
			}
		}
		if len(nonEmpty) == 0 {
			continue
		}
		isPrompt, isEmpty := isPromptPrefixLine(nonEmpty[0])
		if isPrompt {
			topDiv, botDiv = a, b
			st.HasEmptyInput = isEmpty && len(nonEmpty) == 1
			break
		}
	}

	// If no prompt divider box was found, check whether agy is displaying its
	// inline CLI experience survey ("[1] Good [2] Fine [3] Bad [0] Skip") in
	// place of the prompt input box.
	anchorTop := topDiv
	footerStart := len(rawLines) - 6
	if footerStart < 0 {
		footerStart = 0
	}
	if botDiv >= 0 {
		footerStart = botDiv + 1
	} else {
		surveyStart := len(rawLines) - 25
		if surveyStart < 0 {
			surveyStart = 0
		}
		for i := len(rawLines) - 1; i >= surveyStart; i-- {
			if strings.Contains(strings.ToLower(rawLines[i]), "[0] skip") {
				// Confirm the survey question header sits 1-2 lines above.
				qIdx := -1
				for j := i - 1; j >= surveyStart && j >= i-2; j-- {
					lj := strings.ToLower(rawLines[j])
					if strings.Contains(lj, "how's the cli experience") || strings.Contains(lj, "help us improve") {
						qIdx = j
						break
					}
				}
				if qIdx >= 0 {
					st.HasSurveyPrompt = true
					st.HasEmptyInput = true
					anchorTop = qIdx
					footerStart = i + 1
					break
				}
			}
		}
	}

	hasShortcuts := false
	for i := footerStart; i < len(rawLines); i++ {
		ln := rawLines[i]
		lower := strings.ToLower(ln)
		if strings.Contains(lower, "esc to cancel") {
			st.IsRunning = true
		}
		if strings.Contains(lower, "? for shortcuts") {
			hasShortcuts = true
			st.ModelHint = extractModelHintFromFooter(ln)
		}
	}

	// Also check up to 3 lines immediately above anchorTop for an active spinner.
	if anchorTop > 0 {
		checked := 0
		for i := anchorTop - 1; i >= 0 && checked < 3; i-- {
			if strings.TrimSpace(rawLines[i]) == "" {
				continue
			}
			checked++
			if hasSpinnerStatusLine(rawLines[i]) {
				st.IsRunning = true
				break
			}
		}
	}

	st.IsIdlePrompt = (topDiv >= 0 || st.HasSurveyPrompt) && hasShortcuts && !st.IsRunning
	if !st.IsIdlePrompt {
		return st
	}

	// Extract the final non-blank block immediately above anchorTop (skipping up to
	// 4 blank lines). Only treat it as an active error banner if a line in that
	// final block begins with the warning glyph `⚠`.
	st.LastErrorBanner = extractLastErrorBanner(rawLines, anchorTop)
	if st.LastErrorBanner != "" {
		if ok, kind, group, dur, hasReset := classifyPaneQuotaError(st.LastErrorBanner, st.ModelHint); ok {
			st.QuotaKind = kind
			st.QuotaGroup = group
			st.ResetDuration = dur
			st.HasReset = hasReset
		} else if ok, cls := classifyPaneTransientError(st.LastErrorBanner); ok {
			st.TransientClass = cls
		}
	}
	return st
}

func extractModelHintFromFooter(footerLine string) string {
	idx := strings.Index(strings.ToLower(footerLine), "? for shortcuts")
	if idx < 0 {
		return ""
	}
	rest := strings.TrimSpace(footerLine[idx+len("? for shortcuts"):])
	if cut, _, ok := strings.Cut(rest, "·"); ok {
		return strings.TrimSpace(cut)
	}
	return rest
}

func extractLastErrorBanner(lines []string, topDiv int) string {
	if topDiv <= 0 {
		return ""
	}
	idx := topDiv - 1
	blanks := 0
	for idx >= 0 && strings.TrimSpace(lines[idx]) == "" {
		blanks++
		if blanks > 4 {
			return ""
		}
		idx--
	}
	if idx < 0 {
		return ""
	}

	// Collect contiguous non-blank lines (up to 12) going upward from idx.
	var block []string
	for i := idx; i >= 0 && len(block) < 12; i-- {
		t := strings.TrimSpace(lines[i])
		if t == "" {
			break
		}
		// Stop before normal tool bullets or summary lines so prior output never merges in.
		if strings.HasPrefix(t, "● ") || strings.HasPrefix(t, "… ") {
			break
		}
		block = append(block, t)
		if strings.HasPrefix(t, "⚠") {
			break
		}
	}
	if len(block) == 0 {
		return ""
	}
	// Reverse to chronological order.
	for l, r := 0, len(block)-1; l < r; l, r = l+1, r-1 {
		block[l], block[r] = block[r], block[l]
	}
	// Find the `⚠` line; require the block to actually start with `⚠`.
	if !strings.HasPrefix(block[0], "⚠") {
		return ""
	}
	return strings.TrimSpace(strings.Join(block, " "))
}

func parseResetDuration(errStr string) (time.Duration, bool) {
	m := arResetsInRe.FindStringSubmatch(errStr)
	if len(m) < 2 {
		return 0, false
	}
	parts := arDurPartRe.FindAllStringSubmatch(m[1], -1)
	if len(parts) == 0 {
		return 0, false
	}
	var totalSec int64
	for _, p := range parts {
		n, err := strconv.ParseInt(p[1], 10, 64)
		if err != nil || n < 0 {
			return 0, false
		}
		switch strings.ToLower(p[2]) {
		case "d":
			totalSec += n * 86400
		case "h":
			totalSec += n * 3600
		case "m":
			totalSec += n * 60
		case "s":
			totalSec += n
		}
		if totalSec > autoResumeMaxAcceptedResetSec {
			return 0, false
		}
	}
	if totalSec <= 0 {
		return 0, false
	}
	return time.Duration(totalSec) * time.Second, true
}

func inferQuotaGroup(errLower, modelHint string) string {
	if strings.Contains(errLower, "third-party quota") || strings.Contains(errLower, "third party quota") {
		return "3p"
	}
	m := strings.ToLower(strings.TrimSpace(modelHint))
	if strings.Contains(m, "claude") || strings.Contains(m, "gpt") || strings.Contains(m, "openai") || strings.Contains(m, "anthropic") {
		return "3p"
	}
	if strings.Contains(m, "gemini") || strings.Contains(errLower, "individual quota") {
		return "gemini"
	}
	return ""
}

func classifyPaneQuotaError(banner, modelHint string) (isQuota bool, kind, group string, resetDur time.Duration, hasReset bool) {
	lower := strings.ToLower(strings.TrimSpace(banner))
	if lower == "" {
		return false, "", "", 0, false
	}
	for _, fatal := range []string{
		"prepaid balance is insufficient",
		"prepaid wallet is empty",
		"unauthenticated",
		"http 401",
		"code 401",
		"not logged in",
		"invalid_grant",
		"permission_denied",
		"permissiondenied",
		"http 403",
		"code 403",
		"invalid_argument",
		"invalidargument",
		"http 400",
		"code 400",
		"context length",
		"maximum context",
		"context canceled",
		"user canceled",
		"user_canceled",
		"cancelled",
	} {
		if strings.Contains(lower, fatal) {
			return false, "", "", 0, false
		}
	}

	switch {
	case strings.Contains(lower, "third-party quota") || strings.Contains(lower, "third party quota"):
		kind = "quota_429_third_party"
	case strings.Contains(lower, "individual quota reached"):
		kind = "quota_429_individual"
	case strings.Contains(lower, "model_capacity_exhausted"):
		kind = "capacity_exhausted"
	case strings.Contains(lower, "resource_exhausted") ||
		strings.Contains(lower, "resourceexhausted") ||
		strings.Contains(lower, "http 429") ||
		strings.Contains(lower, "code 429") ||
		strings.Contains(lower, "exhausted your quota") ||
		strings.Contains(lower, "quota reached") ||
		strings.Contains(lower, "rate limit") ||
		strings.Contains(lower, "too many requests") ||
		strings.Contains(lower, "hard_throttle"):
		kind = "quota_429"
	default:
		return false, "", "", 0, false
	}

	group = inferQuotaGroup(lower, modelHint)
	resetDur, hasReset = parseResetDuration(banner)
	return true, kind, group, resetDur, hasReset
}

func classifyPaneTransientError(banner string) (bool, string) {
	lower := strings.ToLower(strings.TrimSpace(banner))
	if lower == "" {
		return false, ""
	}
	for _, fatal := range []string{
		"resource_exhausted",
		"resourceexhausted",
		"http 429",
		"code 429",
		"quota reached",
		"rate limit",
		"too many requests",
		"unauthenticated",
		"http 401",
		"code 401",
		"permission_denied",
		"http 403",
		"code 403",
		"invalid_argument",
		"http 400",
		"code 400",
		"context length",
		"maximum context",
		"context canceled",
		"user canceled",
		"cancelled",
	} {
		if strings.Contains(lower, fatal) {
			return false, ""
		}
	}

	if strings.Contains(lower, "transport error (notfound, http 404)") ||
		(strings.Contains(lower, "not_found") &&
			(strings.Contains(lower, "code 404") || strings.Contains(lower, "http 404")) &&
			strings.Contains(lower, "requested entity was not found")) {
		return true, "not_found_404"
	}

	switch {
	case strings.Contains(lower, "internal (code 500)") || strings.Contains(lower, "http 500") || strings.Contains(lower, "code 500"):
		return true, "internal_500"
	case strings.Contains(lower, "bad gateway") || strings.Contains(lower, "http 502") || strings.Contains(lower, "code 502"):
		return true, "bad_gateway_502"
	case strings.Contains(lower, "unavailable (code 503)") || strings.Contains(lower, "http 503") || strings.Contains(lower, "code 503"):
		return true, "unavailable_503"
	case strings.Contains(lower, "deadline_exceeded") || strings.Contains(lower, "gateway timeout") || strings.Contains(lower, "http 504") || strings.Contains(lower, "code 504"):
		return true, "gateway_timeout_504"
	case strings.Contains(lower, "unexpected eof") ||
		strings.Contains(lower, "connection reset by peer") ||
		strings.Contains(lower, "broken pipe") ||
		strings.Contains(lower, "http2: client connection lost"):
		return true, "stream_reset"
	default:
		return false, ""
	}
}

// ---- Log & transcript inspection -------------------------------------------

func agyLogPathForPID(pid int) string {
	for _, fd := range []string{"1", "2"} {
		target, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, fd))
		if err == nil && arCliLogRe.MatchString(target) {
			return target
		}
	}
	return ""
}

func readFileTail(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return nil, err
	}
	size := info.Size()
	offset := int64(0)
	if size > maxBytes {
		offset = size - maxBytes
	}
	buf := make([]byte, size-offset)
	n, err := f.ReadAt(buf, offset)
	if err != nil && err != io.EOF {
		return nil, err
	}
	buf = buf[:n]
	if offset > 0 {
		if nl := bytes.IndexByte(buf, '\n'); nl >= 0 {
			buf = buf[nl+1:]
		}
	}
	return buf, nil
}

// parseLogErrorTimestamp finds the latest matching `agent executor error:` line
// in a glog-formatted cli-*.log tail and returns its parsed local timestamp.
func parseLogErrorTimestamp(logTail []byte, now time.Time, category string) (time.Time, string, bool) {
	lines := bytes.Split(logTail, []byte{'\n'})
	loc := now.Location()
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(string(lines[i]))
		if !strings.Contains(line, "agent executor error:") {
			continue
		}
		m := arGlogLineRe.FindStringSubmatch(line)
		if len(m) < 7 {
			continue
		}
		msg := m[6]
		switch category {
		case "quota":
			if ok, _, _, _, _ := classifyPaneQuotaError(msg, ""); !ok {
				continue
			}
		case "transient":
			if ok, _ := classifyPaneTransientError(msg); !ok {
				continue
			}
		}
		mon, _ := strconv.Atoi(m[1])
		day, _ := strconv.Atoi(m[2])
		hr, _ := strconv.Atoi(m[3])
		minVal, _ := strconv.Atoi(m[4])
		sec, _ := strconv.Atoi(m[5])
		if mon < 1 || mon > 12 || day < 1 || day > 31 {
			continue
		}
		ts := time.Date(now.Year(), time.Month(mon), day, hr, minVal, sec, 0, loc)
		// Handle Dec -> Jan rollover cleanly.
		if ts.After(now.Add(24 * time.Hour)) {
			ts = time.Date(now.Year()-1, time.Month(mon), day, hr, minVal, sec, 0, loc)
		}
		return ts, msg, true
	}
	return time.Time{}, "", false
}

func findLogErrorTime(pid int, now time.Time, category string) (time.Time, string, bool) {
	if pid <= 0 {
		return time.Time{}, "", false
	}
	logPath := agyLogPathForPID(pid)
	if logPath == "" {
		return time.Time{}, "", false
	}
	tail, err := readFileTail(logPath, autoResumeLogTailBytes)
	if err != nil || len(tail) == 0 {
		return time.Time{}, "", false
	}
	return parseLogErrorTimestamp(tail, now, category)
}

type arTranscriptStepLine struct {
	StepIndex int    `json:"step_index"`
	Type      string `json:"type"`
	Status    string `json:"status"`
}

func readTranscriptProgressStep(homeDir, convID string) (int, bool) {
	if strings.TrimSpace(convID) == "" {
		return 0, false
	}
	path := filepath.Join(homeDir, ".gemini", "antigravity-cli", "brain", convID, ".system_generated", "logs", "transcript.jsonl")
	buf, err := readFileTail(path, autoResumeTranscriptTailBytes)
	if err != nil || len(buf) == 0 {
		return 0, false
	}
	lines := bytes.Split(buf, []byte{'\n'})
	for i := len(lines) - 1; i >= 0; i-- {
		line := bytes.TrimSpace(lines[i])
		if len(line) == 0 {
			continue
		}
		var entry arTranscriptStepLine
		if err := json.Unmarshal(line, &entry); err != nil {
			continue
		}
		if entry.Status != "DONE" {
			continue
		}
		switch entry.Type {
		case "PLANNER_RESPONSE", "USER_INPUT", "GENERIC":
			return entry.StepIndex, true
		}
	}
	return 0, false
}

// ---- Shared state persistence & locking ------------------------------------

func autoResumeStateDir(homeDir string) string {
	if override := strings.TrimSpace(os.Getenv("AGENT_GUARD_STATE_DIR")); override != "" {
		return override
	}
	return filepath.Join(homeDir, ".local", "state", "agent-guardrails")
}

func arStateKey(convID string) string {
	trimmed := strings.TrimSpace(convID)
	if trimmed == "" {
		return "unknown"
	}
	safe := len(trimmed) <= 80
	if safe {
		for _, r := range trimmed {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
				safe = false
				break
			}
		}
	}
	if safe {
		return trimmed
	}
	sum := sha256.Sum256([]byte(trimmed))
	return "h-" + hex.EncodeToString(sum[:16])
}

func arDeterministicJitterSec(convID string, maxSec int64) int64 {
	if maxSec <= 0 {
		return 0
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(convID)))
	v := binary.BigEndian.Uint64(sum[:8])
	return int64(v % uint64(maxSec+1))
}

func arWriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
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
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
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

func withFileFlock(lockPath string, nonBlocking bool, fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	flags := syscall.LOCK_EX
	if nonBlocking {
		flags |= syscall.LOCK_NB
	}
	if err := syscall.Flock(int(f.Fd()), flags); err != nil {
		return err
	}
	defer func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	}()
	return fn()
}

func readQuotaWaitFile(path string) (quotaWaitState, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return quotaWaitState{}, false
	}
	var st quotaWaitState
	if err := json.Unmarshal(b, &st); err != nil {
		return quotaWaitState{}, false
	}
	return st, true
}

func writeQuotaWaitFile(path string, st quotaWaitState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return arWriteFileAtomic(path, b, 0o600)
}

func readStopRetryFile(path, convID string) stopRetryState {
	st := stopRetryState{ConversationID: convID}
	b, err := os.ReadFile(path)
	if err != nil {
		return st
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return stopRetryState{ConversationID: convID}
	}
	if st.ConversationID == "" {
		st.ConversationID = convID
	}
	return st
}

func writeStopRetryFile(path string, st stopRetryState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return arWriteFileAtomic(path, b, 0o600)
}

func appendAutoResumeStats(stateDir string, rec autoResumeStatsRecord) {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return
	}
	b = append(b, '\n')
	f, err := os.OpenFile(filepath.Join(stateDir, "stats.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(b)
}

func gcStaleFiles(dir string, now time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) <= autoResumeGCTrigger {
		return
	}
	cutoff := now.Add(-autoResumeStateRetention)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".json") && !strings.HasSuffix(name, ".lock") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}

// ---- Optional subhop read-only quota safety gate ---------------------------

type subhopQuotaSnapshot struct {
	FetchedAt time.Time
	Buckets   []subhopBucket
}

type subhopBucket struct {
	ID           string  `json:"id"`
	Group        string  `json:"group"`
	Window       string  `json:"window"`
	RemainingPct float64 `json:"remaining_pct"`
	ResetsAt     string  `json:"resets_at"`
}

var subhopStatusRunner = func() ([]byte, error) {
	if _, err := exec.LookPath("subhop"); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), autoResumeSubhopTimeout)
	defer cancel()
	return exec.CommandContext(ctx, "subhop", "status", "--json").Output()
}

func parseSubhopAgyQuota(raw []byte) (subhopQuotaSnapshot, bool) {
	var doc struct {
		OK        bool `json:"ok"`
		Providers []struct {
			Provider string `json:"provider"`
			Quota    *struct {
				FetchedAt string         `json:"fetched_at"`
				Buckets   []subhopBucket `json:"buckets"`
			} `json:"quota"`
		} `json:"providers"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &doc); err != nil {
		return subhopQuotaSnapshot{}, false
	}
	for _, p := range doc.Providers {
		if p.Provider != "agy" || p.Quota == nil || len(p.Quota.Buckets) == 0 {
			continue
		}
		fetched, err := time.Parse(time.RFC3339Nano, p.Quota.FetchedAt)
		if err != nil {
			fetched, _ = time.Parse(time.RFC3339, p.Quota.FetchedAt)
		}
		return subhopQuotaSnapshot{
			FetchedAt: fetched,
			Buckets:   p.Quota.Buckets,
		}, true
	}
	return subhopQuotaSnapshot{}, false
}

// subhopExhaustedReset returns the latest future reset timestamp among
// exhausted (<=0.01%) buckets belonging to quotaGroup ("gemini" or "3p") if
// the subhop snapshot is fresh. Fail-open (returns 0, false) on any ambiguity.
func subhopExhaustedReset(snap *subhopQuotaSnapshot, quotaGroup string, now time.Time) (int64, bool) {
	if snap == nil || quotaGroup == "" {
		return 0, false
	}
	if !snap.FetchedAt.IsZero() && now.Sub(snap.FetchedAt) > autoResumeSubhopFreshWindow {
		return 0, false
	}
	var latest int64
	for _, b := range snap.Buckets {
		matchesGroup := false
		idLower := strings.ToLower(b.ID)
		switch quotaGroup {
		case "gemini":
			matchesGroup = strings.HasPrefix(idLower, "gemini-")
		case "3p":
			matchesGroup = strings.HasPrefix(idLower, "3p-")
		}
		if !matchesGroup || b.RemainingPct > 0.01 {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, b.ResetsAt)
		if err != nil {
			t, err = time.Parse(time.RFC3339, b.ResetsAt)
		}
		if err != nil {
			continue
		}
		if t.Unix() > latest {
			latest = t.Unix()
		}
	}
	if latest > now.Unix()+10 {
		return latest, true
	}
	return 0, false
}

// ---- Pure TLA+-verified decision transition --------------------------------

type quotaDecision struct {
	Action      autoResumeAction
	NextState   *quotaWaitState // non-nil when state must be written
	DeleteState bool            // true when wait should be cleared on progress
	Detail      string
}

func computeResumeAt(convID string, detectedAtUnix int64, resetDur time.Duration, hasReset bool, attempts int, subhopResetUnix int64, hasSubhopReset bool) int64 {
	jitter := arDeterministicJitterSec(convID, autoResumeMaxJitterSec)
	if hasReset {
		return detectedAtUnix + int64(resetDur.Seconds()) + autoResumeResetBufferSec + jitter
	}
	if hasSubhopReset && subhopResetUnix > detectedAtUnix {
		return subhopResetUnix + autoResumeResetBufferSec + jitter
	}
	idx := attempts
	if idx < 0 {
		idx = 0
	}
	if idx >= len(arQuotaFallbackBackoffSec) {
		idx = len(arQuotaFallbackBackoffSec) - 1
	}
	return detectedAtUnix + arQuotaFallbackBackoffSec[idx] + jitter
}

// decideQuotaTransition implements the state transitions verified in
// spec/AgyQuotaAutoResume.tla.
func decideQuotaTransition(
	convID string,
	prev *quotaWaitState,
	screen paneScreenState,
	curStep int,
	stepKnown bool,
	nowUnix int64,
	logDetectedUnix int64,
	logHasDetected bool,
	logResetDur time.Duration,
	logHasReset bool,
	subhopResetUnix int64,
	hasSubhopReset bool,
) quotaDecision {
	// 1. Real forward progress ALWAYS clears an existing quota wait.
	//    Never clear merely because the pane is running (it could re-429 at the
	//    exact same step and reset the attempts cap).
	if prev != nil && stepKnown && prev.HasProgressStep && curStep > prev.ProgressStep {
		return quotaDecision{
			Action:      arActionClearProgress,
			DeleteState: true,
			Detail:      fmt.Sprintf("transcript advanced %d->%d", prev.ProgressStep, curStep),
		}
	}

	// Merge reset duration from screen banner or cli-*.log (log often preserves
	// unwrapped full "Resets in ..." text).
	resetDur := screen.ResetDuration
	hasReset := screen.HasReset
	if !hasReset && logHasReset {
		resetDur = logResetDur
		hasReset = true
	}

	detectedAt := nowUnix
	if logHasDetected && logDetectedUnix > 0 && logDetectedUnix <= nowUnix+5 {
		detectedAt = logDetectedUnix
	}

	// 2. If the pane is actively running, never inject or modify active wait.
	if screen.IsRunning {
		if prev != nil {
			return quotaDecision{Action: arActionSkipRunning, Detail: "pane running"}
		}
		return quotaDecision{Action: arActionNone}
	}

	// 3. Detect new quota error on an idle pane with no existing wait record.
	if prev == nil {
		if !screen.IsIdlePrompt || screen.QuotaKind == "" {
			return quotaDecision{Action: arActionNone}
		}
		resumeAt := computeResumeAt(convID, detectedAt, resetDur, hasReset, 0, subhopResetUnix, hasSubhopReset)
		maxAtt := autoResumeDefaultMaxAttempts
		next := &quotaWaitState{
			ConversationID:   convID,
			QuotaKind:        screen.QuotaKind,
			QuotaGroup:       screen.QuotaGroup,
			ModelName:        screen.ModelHint,
			Error:            arTrimSummary(screen.LastErrorBanner, 400),
			DetectedAtUnix:   detectedAt,
			ResetDurationSec: int64(resetDur.Seconds()),
			ResumeAtUnix:     resumeAt,
			ProgressStep:     curStep,
			HasProgressStep:  stepKnown,
			Attempts:         0,
			MaxAttempts:      maxAtt,
			Source:           "pane-watcher",
			UpdatedAtUnix:    nowUnix,
		}
		return quotaDecision{
			Action:    arActionScheduleQuota,
			NextState: next,
			Detail:    fmt.Sprintf("scheduled %s (resume in %ds)", screen.QuotaKind, max(int64(0), resumeAt-nowUnix)),
		}
	}

	// Ensure sane defaults for existing record.
	maxAttempts := prev.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = autoResumeDefaultMaxAttempts
	}

	// 4. If a previous injection immediately re-429'd at the same progress step
	//    (log shows a newer error after LastAttemptUnix), refresh ResumeAtUnix
	//    while preserving Attempts so we wait for the new reset window instead of
	//    hammering every cooldown interval.
	if screen.IsIdlePrompt && screen.QuotaKind != "" && logHasDetected &&
		prev.LastAttemptUnix > 0 && logDetectedUnix > prev.LastAttemptUnix && logDetectedUnix > prev.DetectedAtUnix {
		resumeAt := computeResumeAt(convID, logDetectedUnix, resetDur, hasReset, prev.Attempts, subhopResetUnix, hasSubhopReset)
		if resumeAt > prev.ResumeAtUnix {
			cp := *prev
			cp.DetectedAtUnix = logDetectedUnix
			cp.ResetDurationSec = int64(resetDur.Seconds())
			cp.ResumeAtUnix = resumeAt
			cp.QuotaKind = screen.QuotaKind
			if screen.QuotaGroup != "" {
				cp.QuotaGroup = screen.QuotaGroup
			}
			cp.UpdatedAtUnix = nowUnix
			return quotaDecision{
				Action:    arActionUpdateQuota,
				NextState: &cp,
				Detail:    fmt.Sprintf("re-429 detected, rescheduled (+%ds)", max(int64(0), resumeAt-nowUnix)),
			}
		}
	}

	// 5. Evaluate whether the existing quota-wait can be injected now.
	if !screen.IsIdlePrompt {
		return quotaDecision{Action: arActionWaiting, Detail: "pane not at idle prompt"}
	}
	// If there is a non-quota error banner on screen (e.g. 401 auth), do not inject.
	if screen.LastErrorBanner != "" && screen.QuotaKind == "" {
		return quotaDecision{Action: arActionNone, Detail: "non-quota error banner on screen"}
	}
	// For pane-watcher waits, require the quota error banner to still be present.
	// For stop-hook waits, allow injection if transcript step is strictly unchanged
	// even if the banner scrolled out of view.
	if screen.QuotaKind == "" && !(prev.Source == "stop-hook" && stepKnown && prev.HasProgressStep && curStep == prev.ProgressStep) {
		return quotaDecision{Action: arActionNone, Detail: "no active quota banner"}
	}

	if prev.Attempts >= maxAttempts {
		return quotaDecision{Action: arActionExhausted, Detail: fmt.Sprintf("exhausted %d/%d", prev.Attempts, maxAttempts)}
	}
	if nowUnix < prev.ResumeAtUnix {
		return quotaDecision{Action: arActionWaiting, Detail: fmt.Sprintf("resets in %ds", prev.ResumeAtUnix-nowUnix)}
	}
	if !screen.HasEmptyInput {
		return quotaDecision{Action: arActionSkipDraft, Detail: "user draft in input box"}
	}
	if prev.LastAttemptUnix > 0 && (nowUnix-prev.LastAttemptUnix) < autoResumeCooldownSec {
		return quotaDecision{Action: arActionCooldown, Detail: fmt.Sprintf("cooldown %ds left", autoResumeCooldownSec-(nowUnix-prev.LastAttemptUnix))}
	}
	if hasSubhopReset && subhopResetUnix > nowUnix+10 {
		jitter := arDeterministicJitterSec(convID, autoResumeMaxJitterSec)
		newResume := subhopResetUnix + autoResumeResetBufferSec + jitter
		if newResume > prev.ResumeAtUnix {
			cp := *prev
			cp.ResumeAtUnix = newResume
			cp.UpdatedAtUnix = nowUnix
			return quotaDecision{
				Action:    arActionDeferSubhop,
				NextState: &cp,
				Detail:    fmt.Sprintf("subhop bucket 0%%, deferred +%ds", newResume-nowUnix),
			}
		}
	}

	cp := *prev
	cp.Attempts++
	cp.LastAttemptUnix = nowUnix
	cp.MaxAttempts = maxAttempts
	cp.UpdatedAtUnix = nowUnix
	return quotaDecision{
		Action:    arActionInjectQuota,
		NextState: &cp,
		Detail:    fmt.Sprintf("attempt %d/%d", cp.Attempts, maxAttempts),
	}
}

func arTrimSummary(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

// ---- Pane injection & tick loop --------------------------------------------

var sendAutoResumePromptFn = func(p pane, hasSurvey bool, prompt string) error {
	if hasSurvey {
		// Press 0 ([0] Skip) to dismiss agy's inline CLI experience survey, then
		// re-verify the input box is idle and empty before typing.
		if err := sendText(p, "0"); err != nil {
			return fmt.Errorf("dismiss survey: %w", err)
		}
		time.Sleep(300 * time.Millisecond)
		recheck := inspectAgyPaneScreen(capturePane(p))
		if !recheck.IsIdlePrompt || !recheck.HasEmptyInput || recheck.HasSurveyPrompt {
			return fmt.Errorf("pane not ready after dismissing survey (idle=%v empty=%v survey=%v)",
				recheck.IsIdlePrompt, recheck.HasEmptyInput, recheck.HasSurveyPrompt)
		}
	}
	if err := sendText(p, prompt); err != nil {
		return err
	}
	time.Sleep(autoResumeEnterSettle)
	return sendKey(p, "Enter")
}

func tryTransientPaneResume(
	homeDir, stateDir string,
	p pane,
	convID string,
	errClass string,
	curStep int,
	stepKnown bool,
	now time.Time,
	logDetectedUnix int64,
	logHasDetected bool,
	hasSurvey bool,
	dryRun bool,
) (tickPaneResult, bool) {
	nowUnix := now.Unix()
	if logHasDetected && (nowUnix-logDetectedUnix) < autoResumeTransientGraceSec {
		return tickPaneResult{
			Pane:           p.name,
			Source:         p.source,
			ConversationID: convID,
			Action:         arActionWaiting,
			Kind:           errClass,
			Detail:         "waiting for Stop hook grace window",
		}, true
	}

	retryDir := filepath.Join(stateDir, "stop-retry")
	key := arStateKey(convID)
	lockPath := filepath.Join(retryDir, key+".lock")
	statePath := filepath.Join(retryDir, key+".json")

	var shouldInject bool
	var attempt int
	var detail string

	err := withFileFlock(lockPath, false, func() error {
		st := readStopRetryFile(statePath, convID)
		cutoff := nowUnix - autoResumeTransientWindowSec
		pruned := make([]int64, 0, len(st.RetryTimestamps)+1)
		for _, ts := range st.RetryTimestamps {
			if ts >= cutoff && ts <= nowUnix+60 {
				pruned = append(pruned, ts)
			}
		}
		effConsec := st.ConsecutiveRetries
		if len(pruned) == 0 || (stepKnown && st.HasProgressStep && curStep > st.LastProgressStep) {
			effConsec = 0
		}
		if effConsec >= autoResumeTransientMaxConsec || len(pruned) >= autoResumeTransientMaxWindow {
			detail = fmt.Sprintf("transient retries exhausted (%d/%d)", effConsec, autoResumeTransientMaxConsec)
			return nil
		}
		if st.UpdatedAtUnix > 0 && effConsec > 0 && (nowUnix-st.UpdatedAtUnix) < autoResumeCooldownSec {
			detail = fmt.Sprintf("transient cooldown %ds left", autoResumeCooldownSec-(nowUnix-st.UpdatedAtUnix))
			return nil
		}
		attempt = effConsec + 1
		shouldInject = true
		if dryRun {
			detail = fmt.Sprintf("dry-run transient retry %d/%d", attempt, autoResumeTransientMaxConsec)
			return nil
		}
		st.ConsecutiveRetries = attempt
		st.RetryTimestamps = append(pruned, nowUnix)
		st.LastErrorClass = errClass
		st.UpdatedAtUnix = nowUnix
		if stepKnown {
			st.LastProgressStep = curStep
			st.HasProgressStep = true
		}
		return writeStopRetryFile(statePath, st)
	})
	if err != nil {
		return tickPaneResult{
			Pane:           p.name,
			Source:         p.source,
			ConversationID: convID,
			Action:         arActionNone,
			Kind:           errClass,
			Detail:         fmt.Sprintf("lock/state error: %v", err),
		}, true
	}

	if !shouldInject {
		act := arActionCooldown
		if strings.Contains(detail, "exhausted") {
			act = arActionExhausted
		}
		return tickPaneResult{
			Pane:           p.name,
			Source:         p.source,
			ConversationID: convID,
			Action:         act,
			Kind:           errClass,
			Detail:         detail,
		}, true
	}

	if !dryRun {
		if err := sendAutoResumePromptFn(p, hasSurvey, autoResumeTransientPrompt); err != nil {
			return tickPaneResult{
				Pane:           p.name,
				Source:         p.source,
				ConversationID: convID,
				Action:         arActionNone,
				Kind:           errClass,
				Detail:         fmt.Sprintf("inject failed: %v", err),
			}, true
		}
		appendAutoResumeStats(stateDir, autoResumeStatsRecord{
			TS:       nowUnix,
			CLI:      "agy",
			Event:    "auto-resume",
			Decision: "continue",
			Rule:     autoResumeRuleTransientInject,
		})
	}
	return tickPaneResult{
		Pane:           p.name,
		Source:         p.source,
		ConversationID: convID,
		Action:         arActionInjectTransient,
		Kind:           errClass,
		Attempts:       attempt,
		MaxAttempts:    autoResumeTransientMaxConsec,
		Detail:         fmt.Sprintf("transient retry %d/%d", attempt, autoResumeTransientMaxConsec),
	}, true
}

func runAutoResumeTick(homeDir string, now time.Time, dryRun bool) tickReport {
	hostname, _ := os.Hostname()
	rep := tickReport{
		Host:      hostname,
		Timestamp: now.Unix(),
		DryRun:    dryRun,
	}
	if autoResumeDisabled() {
		rep.Disabled = true
		return rep
	}

	stateDir := autoResumeStateDir(homeDir)
	tickLock := filepath.Join(stateDir, "auto-resume-tick.lock")
	err := withFileFlock(tickLock, true, func() error {
		panes := agyPanes()
		rep.PaneCount = len(panes)
		quotaDir := filepath.Join(stateDir, "quota-wait")

		var subhopOnce sync.Once
		var subhopSnap *subhopQuotaSnapshot
		getSubhop := func() *subhopQuotaSnapshot {
			subhopOnce.Do(func() {
				if raw, err := subhopStatusRunner(); err == nil {
					if snap, ok := parseSubhopAgyQuota(raw); ok {
						subhopSnap = &snap
					}
				}
			})
			return subhopSnap
		}

		for _, p := range panes {
			pid := p.agyPID
			if pid == 0 {
				pid = paneAgyPID(p)
			}
			if pid == 0 {
				continue
			}
			convID := paneConv(pid)
			if convID == "" {
				continue
			}
			screen := inspectAgyPaneScreen(capturePane(p))
			curStep, stepKnown := readTranscriptProgressStep(homeDir, convID)

			key := arStateKey(convID)
			lockPath := filepath.Join(quotaDir, key+".lock")
			statePath := filepath.Join(quotaDir, key+".json")

			// Fast-path skip if no quota-wait file exists and pane shows neither quota nor transient error.
			_, statErr := os.Stat(statePath)
			hasWaitFile := statErr == nil
			if !hasWaitFile && screen.QuotaKind == "" && screen.TransientClass == "" {
				continue
			}

			// Handle pre-Stop-hook transient 404/5xx when no quota wait is active.
			if !hasWaitFile && screen.QuotaKind == "" && screen.TransientClass != "" {
				if screen.IsIdlePrompt && screen.HasEmptyInput {
					ts, _, hasLog := findLogErrorTime(pid, now, "transient")
					var logUnix int64
					if hasLog {
						logUnix = ts.Unix()
					}
					res, ok := tryTransientPaneResume(homeDir, stateDir, p, convID, screen.TransientClass, curStep, stepKnown, now, logUnix, hasLog, screen.HasSurveyPrompt, dryRun)
					if ok {
						rep.Results = append(rep.Results, res)
						if res.Action == arActionInjectTransient {
							rep.Injected++
						}
					}
				}
				continue
			}

			// Quota path: consult cli-*.log timestamp when quota banner is visible.
			var logDetectedUnix int64
			var logHasDetected bool
			var logResetDur time.Duration
			var logHasReset bool
			if screen.QuotaKind != "" {
				if ts, msg, ok := findLogErrorTime(pid, now, "quota"); ok {
					logDetectedUnix = ts.Unix()
					logHasDetected = true
					logResetDur, logHasReset = parseResetDuration(msg)
				}
			}

			var paneRes tickPaneResult
			paneRes.Pane = p.name
			paneRes.Source = p.source
			paneRes.ConversationID = convID

			var injectAfterLock bool

			_ = withFileFlock(lockPath, false, func() error {
				var prevPtr *quotaWaitState
				if prev, ok := readQuotaWaitFile(statePath); ok {
					prevPtr = &prev
				}

				// Query subhop only when we might schedule without a parsed reset
				// duration or when a wait is due for injection.
				var subhopReset int64
				var hasSubhopReset bool
				group := screen.QuotaGroup
				if group == "" && prevPtr != nil {
					group = prevPtr.QuotaGroup
				}
				needSubhop := group != "" && ((prevPtr == nil && screen.QuotaKind != "" && !screen.HasReset && !logHasReset) ||
					(prevPtr != nil && now.Unix() >= prevPtr.ResumeAtUnix))
				if needSubhop {
					subhopReset, hasSubhopReset = subhopExhaustedReset(getSubhop(), group, now)
				}

				dec := decideQuotaTransition(
					convID, prevPtr, screen, curStep, stepKnown,
					now.Unix(), logDetectedUnix, logHasDetected,
					logResetDur, logHasReset, subhopReset, hasSubhopReset,
				)
				paneRes.Action = dec.Action
				paneRes.Detail = dec.Detail
				if dec.NextState != nil {
					paneRes.Kind = dec.NextState.QuotaKind
					paneRes.ResumeAtUnix = dec.NextState.ResumeAtUnix
					paneRes.Attempts = dec.NextState.Attempts
					paneRes.MaxAttempts = dec.NextState.MaxAttempts
				} else if prevPtr != nil {
					paneRes.Kind = prevPtr.QuotaKind
					paneRes.ResumeAtUnix = prevPtr.ResumeAtUnix
					paneRes.Attempts = prevPtr.Attempts
					paneRes.MaxAttempts = prevPtr.MaxAttempts
				}

				if dryRun {
					return nil
				}
				if dec.DeleteState {
					_ = os.Remove(statePath)
					return nil
				}
				if dec.NextState != nil {
					if err := writeQuotaWaitFile(statePath, *dec.NextState); err != nil {
						paneRes.Action = arActionNone
						paneRes.Detail = fmt.Sprintf("persist failed: %v", err)
						return err
					}
					if dec.Action == arActionInjectQuota {
						injectAfterLock = true
					}
				}
				return nil
			})

			if injectAfterLock {
				if err := sendAutoResumePromptFn(p, screen.HasSurveyPrompt, autoResumeQuotaPrompt); err != nil {
					paneRes.Detail = fmt.Sprintf("inject failed: %v", err)
				} else {
					appendAutoResumeStats(stateDir, autoResumeStatsRecord{
						TS:       now.Unix(),
						CLI:      "agy",
						Event:    "auto-resume",
						Decision: "continue",
						Rule:     autoResumeRuleQuotaInjected,
					})
				}
			}

			switch paneRes.Action {
			case arActionScheduleQuota, arActionUpdateQuota:
				rep.Scheduled++
			case arActionInjectQuota:
				rep.Injected++
			case arActionWaiting, arActionCooldown, arActionDeferSubhop, arActionSkipDraft, arActionSkipRunning:
				rep.Waiting++
			case arActionClearProgress:
				rep.Cleared++
			}
			if paneRes.Action != arActionNone {
				rep.Results = append(rep.Results, paneRes)
			}
		}

		if !dryRun {
			gcStaleFiles(quotaDir, now)
		}
		return nil
	})
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return rep
	}
	return rep
}

// ---- Daemon install / uninstall / status -----------------------------------

func systemdUnitDir(homeDir string) string {
	return filepath.Join(homeDir, ".config", "systemd", "user")
}

func launchdPlistPath(homeDir string) string {
	return filepath.Join(homeDir, "Library", "LaunchAgents", autoResumeLaunchdLabel+".plist")
}

func renderSystemdServiceUnit(binPath, homeDir string) string {
	pathVal := fmt.Sprintf("%s/.local/bin:/home/linuxbrew/.linuxbrew/bin:/usr/local/bin:/usr/bin:/bin", homeDir)
	return fmt.Sprintf(`[Unit]
Description=Auto-resume rate/quota-limited agy sessions after reset

[Service]
Type=oneshot
Environment=HOME=%s
Environment=PATH=%s
ExecStart=%s auto-resume tick
`, homeDir, pathVal, binPath)
}

func renderSystemdTimerUnit(interval time.Duration) string {
	sec := int(interval.Seconds())
	if sec < 15 {
		sec = 15
	}
	return fmt.Sprintf(`[Unit]
Description=Run agy-fleet auto-resume tick periodically

[Timer]
OnBootSec=20s
OnUnitActiveSec=%ds
AccuracySec=5s
RandomizedDelaySec=5s
Persistent=true

[Install]
WantedBy=timers.target
`, sec)
}

func renderLaunchdPlist(binPath, homeDir string, interval time.Duration) string {
	sec := int(interval.Seconds())
	if sec < 15 {
		sec = 15
	}
	logDir := filepath.Join(homeDir, ".local", "state", "agent-guardrails")
	pathVal := fmt.Sprintf("%s/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin", homeDir)
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>auto-resume</string>
    <string>tick</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>%s</string>
  </dict>
  <key>StartInterval</key>
  <integer>%d</integer>
  <key>RunAtLoad</key>
  <true/>
  <key>StandardOutPath</key>
  <string>%s/auto-resume.log</string>
  <key>StandardErrorPath</key>
  <string>%s/auto-resume.log</string>
</dict>
</plist>
`, autoResumeLaunchdLabel, binPath, pathVal, sec, logDir, logDir)
}

func resolveInstalledAgyFleetBin(homeDir string) string {
	preferred := filepath.Join(homeDir, ".local", "bin", "agy-fleet")
	if info, err := os.Stat(preferred); err == nil && !info.IsDir() {
		return preferred
	}
	if self, err := os.Executable(); err == nil && self != "" {
		return self
	}
	return preferred
}

func hostAutoResumeInstall(args []string) int {
	fs := flag.NewFlagSet("auto-resume install", flag.ContinueOnError)
	interval := fs.Duration("interval", 30*time.Second, "tick interval")
	dryRun := fs.Bool("dry-run", false, "print planned changes without writing")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	h := home()
	binPath := resolveInstalledAgyFleetBin(h)

	switch runtime.GOOS {
	case "linux":
		unitDir := systemdUnitDir(h)
		svcPath := filepath.Join(unitDir, autoResumeSystemdServiceName)
		tmrPath := filepath.Join(unitDir, autoResumeSystemdTimerName)
		svcBody := renderSystemdServiceUnit(binPath, h)
		tmrBody := renderSystemdTimerUnit(*interval)
		if *dryRun {
			fmt.Printf("ok    dry-run would install %s and %s (interval=%s, bin=%s)\n", svcPath, tmrPath, *interval, binPath)
			return 0
		}
		if err := arWriteFileAtomic(svcPath, []byte(svcBody), 0o644); err != nil {
			fmt.Printf("ERROR write %s: %v\n", svcPath, err)
			return 1
		}
		if err := arWriteFileAtomic(tmrPath, []byte(tmrBody), 0o644); err != nil {
			fmt.Printf("ERROR write %s: %v\n", tmrPath, err)
			return 1
		}
		if out, err := exec.Command("systemctl", "--user", "daemon-reload").CombinedOutput(); err != nil {
			fmt.Printf("ERROR systemctl daemon-reload: %v (%s)\n", err, strings.TrimSpace(string(out)))
			return 1
		}
		if out, err := exec.Command("systemctl", "--user", "enable", "--now", autoResumeSystemdTimerName).CombinedOutput(); err != nil {
			fmt.Printf("ERROR systemctl enable --now %s: %v (%s)\n", autoResumeSystemdTimerName, err, strings.TrimSpace(string(out)))
			return 1
		}
		fmt.Printf("ok    installed & enabled %s (interval=%s, bin=%s)\n", autoResumeSystemdTimerName, *interval, binPath)
		return 0

	case "darwin":
		plistPath := launchdPlistPath(h)
		body := renderLaunchdPlist(binPath, h, *interval)
		if *dryRun {
			fmt.Printf("ok    dry-run would install %s (interval=%s, bin=%s)\n", plistPath, *interval, binPath)
			return 0
		}
		_ = os.MkdirAll(autoResumeStateDir(h), 0o700)
		if err := arWriteFileAtomic(plistPath, []byte(body), 0o644); err != nil {
			fmt.Printf("ERROR write %s: %v\n", plistPath, err)
			return 1
		}
		domain := fmt.Sprintf("gui/%d", os.Getuid())
		_ = exec.Command("launchctl", "bootout", domain, plistPath).Run()
		if out, err := exec.Command("launchctl", "bootstrap", domain, plistPath).CombinedOutput(); err != nil {
			fmt.Printf("ERROR launchctl bootstrap: %v (%s)\n", err, strings.TrimSpace(string(out)))
			return 1
		}
		fmt.Printf("ok    installed & loaded %s (interval=%s, bin=%s)\n", plistPath, *interval, binPath)
		return 0

	default:
		fmt.Printf("ERROR unsupported OS %s\n", runtime.GOOS)
		return 1
	}
}

func hostAutoResumeUninstall(args []string) int {
	h := home()
	switch runtime.GOOS {
	case "linux":
		_ = exec.Command("systemctl", "--user", "disable", "--now", autoResumeSystemdTimerName).Run()
		unitDir := systemdUnitDir(h)
		_ = os.Remove(filepath.Join(unitDir, autoResumeSystemdTimerName))
		_ = os.Remove(filepath.Join(unitDir, autoResumeSystemdServiceName))
		_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
		fmt.Printf("ok    removed %s\n", autoResumeSystemdTimerName)
		return 0
	case "darwin":
		plistPath := launchdPlistPath(h)
		domain := fmt.Sprintf("gui/%d", os.Getuid())
		_ = exec.Command("launchctl", "bootout", domain, plistPath).Run()
		_ = os.Remove(plistPath)
		fmt.Printf("ok    removed %s\n", plistPath)
		return 0
	default:
		fmt.Printf("ERROR unsupported OS %s\n", runtime.GOOS)
		return 1
	}
}

func queryLocalAutoResumeStatus(homeDir string, now time.Time) autoResumeHostStatus {
	hostname, _ := os.Hostname()
	st := autoResumeHostStatus{
		Host:     hostname,
		Disabled: autoResumeDisabled(),
	}
	switch runtime.GOOS {
	case "linux":
		st.DaemonKind = "systemd"
		st.DaemonEnabled = output("systemctl", "--user", "is-enabled", autoResumeSystemdTimerName) == "enabled"
		st.DaemonActive = output("systemctl", "--user", "is-active", autoResumeSystemdTimerName) == "active"
	case "darwin":
		st.DaemonKind = "launchd"
		_, err := os.Stat(launchdPlistPath(homeDir))
		st.DaemonEnabled = err == nil
		st.DaemonActive = strings.Contains(output("launchctl", "list"), autoResumeLaunchdLabel)
	default:
		st.DaemonKind = runtime.GOOS
	}

	panes := agyPanes()
	st.LivePanes = len(panes)
	convToPane := make(map[string]string, len(panes))
	for _, p := range panes {
		pid := p.agyPID
		if pid == 0 {
			pid = paneAgyPID(p)
		}
		if pid != 0 {
			if c := paneConv(pid); c != "" {
				convToPane[c] = p.name
			}
		}
	}

	stateDir := autoResumeStateDir(homeDir)
	quotaDir := filepath.Join(stateDir, "quota-wait")
	if entries, err := os.ReadDir(quotaDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			w, ok := readQuotaWaitFile(filepath.Join(quotaDir, e.Name()))
			if !ok {
				continue
			}
			// Show waits for live panes or waits still active/recent.
			paneName := convToPane[w.ConversationID]
			if paneName == "" && now.Unix()-w.UpdatedAtUnix > 24*3600 {
				continue
			}
			rem := w.ResumeAtUnix - now.Unix()
			if rem < 0 {
				rem = 0
			}
			st.PendingWaits = append(st.PendingWaits, pendingWaitSummary{
				ConversationID: w.ConversationID,
				Pane:           paneName,
				QuotaKind:      w.QuotaKind,
				QuotaGroup:     w.QuotaGroup,
				ResumeAtUnix:   w.ResumeAtUnix,
				RemainingSec:   rem,
				Attempts:       w.Attempts,
				MaxAttempts:    w.MaxAttempts,
				Source:         w.Source,
			})
		}
	}
	sort.Slice(st.PendingWaits, func(i, j int) bool {
		return st.PendingWaits[i].ResumeAtUnix < st.PendingWaits[j].ResumeAtUnix
	})

	// Count 24h auto-resume events from stats.jsonl.
	cutoff := now.Add(-24 * time.Hour).Unix()
	if raw, err := os.ReadFile(filepath.Join(stateDir, "stats.jsonl")); err == nil {
		for _, line := range bytes.Split(raw, []byte{'\n'}) {
			line = bytes.TrimSpace(line)
			if len(line) == 0 {
				continue
			}
			var rec autoResumeStatsRecord
			if json.Unmarshal(line, &rec) != nil || rec.TS < cutoff {
				continue
			}
			switch rec.Rule {
			case autoResumeRuleQuotaInjected, autoResumeRuleTransientInject, "agy.stop-auto-resume":
				st.ResumesLast24h++
			case "agy.stop-quota-scheduled":
				st.ScheduledLast24h++
			}
		}
	}
	return st
}

func hostAutoResumeTick(args []string) int {
	fs := flag.NewFlagSet("auto-resume tick", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "evaluate without persisting or injecting")
	jsonOut := fs.Bool("json", false, "emit JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rep := runAutoResumeTick(home(), time.Now(), *dryRun)
	if *jsonOut {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
		return 0
	}
	if rep.Disabled {
		fmt.Println("ok    auto-resume disabled by env kill switch")
		return 0
	}
	fmt.Printf("ok    panes=%d scheduled=%d injected=%d waiting=%d cleared=%d\n",
		rep.PaneCount, rep.Scheduled, rep.Injected, rep.Waiting, rep.Cleared)
	for _, r := range rep.Results {
		fmt.Printf("      %s (%s) action=%s kind=%s %s\n", r.Pane, r.Source, r.Action, r.Kind, r.Detail)
	}
	return 0
}

func hostAutoResumeStatus(args []string) int {
	fs := flag.NewFlagSet("auto-resume status", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "emit JSON status")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	st := queryLocalAutoResumeStatus(home(), time.Now())
	if *jsonOut {
		b, _ := json.Marshal(st)
		fmt.Println(string(b))
		return 0
	}
	state := "ok   "
	if !st.DaemonActive || !st.DaemonEnabled {
		state = "FAILED"
	}
	if st.Disabled {
		state = "skip "
	}
	fmt.Printf("%s daemon=%s(enabled=%v,active=%v) panes=%d pending=%d resumes24h=%d\n",
		state, st.DaemonKind, st.DaemonEnabled, st.DaemonActive, st.LivePanes, len(st.PendingWaits), st.ResumesLast24h)
	for _, w := range st.PendingWaits {
		target := w.Pane
		if target == "" {
			target = shortConvID(w.ConversationID)
		}
		fmt.Printf("      wait %s kind=%s group=%s in=%s attempts=%d/%d src=%s\n",
			target, w.QuotaKind, w.QuotaGroup, formatShortDur(time.Duration(w.RemainingSec)*time.Second), w.Attempts, w.MaxAttempts, w.Source)
	}
	if state == "FAILED" {
		return 1
	}
	return 0
}

func shortConvID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

func formatShortDur(d time.Duration) string {
	if d <= 0 {
		return "due"
	}
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60
	if h > 0 {
		return fmt.Sprintf("%dh%dm", h, m)
	}
	if m > 0 {
		return fmt.Sprintf("%dm%ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}

// ---- Top-level CLI dispatcher ----------------------------------------------

func cmdAutoResume(args []string) int {
	sub := "status"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}

	switch sub {
	case "tick":
		return hostAutoResumeTick(rest)

	case "status":
		fs := flag.NewFlagSet("auto-resume status", flag.ContinueOnError)
		jsonOut := fs.Bool("json", false, "emit combined JSON report")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		hs, _ := hosts()
		if fs.NArg() > 0 {
			hs = dedupe(fs.Args())
		}
		if *jsonOut {
			results := make([]autoResumeHostStatus, len(hs))
			var wg sync.WaitGroup
			for i, h := range hs {
				wg.Add(1)
				go func(idx int, host string) {
					defer wg.Done()
					var buf bytes.Buffer
					_ = on(host, &buf, "auto-resume-status", "--json")
					var st autoResumeHostStatus
					if json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &st) == nil && st.Host != "" {
						results[idx] = st
					} else {
						results[idx] = autoResumeHostStatus{Host: host}
					}
				}(i, h)
			}
			wg.Wait()
			b, _ := json.MarshalIndent(results, "", "  ")
			fmt.Println(string(b))
			return 0
		}
		return fanOut(hs, "ok", func(string) []string { return []string{"auto-resume-status"} })

	case "install":
		fs := flag.NewFlagSet("auto-resume install", flag.ContinueOnError)
		interval := fs.Duration("interval", 30*time.Second, "tick interval")
		dryRun := fs.Bool("dry-run", false, "show planned changes without installing")
		allHosts := fs.Bool("all", false, "install across all configured fleet hosts")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		stepArgs := []string{"auto-resume-install", "--interval=" + interval.String()}
		if *dryRun {
			stepArgs = append(stepArgs, "--dry-run")
		}
		if !*allHosts && fs.NArg() == 0 {
			return hostAutoResumeInstall(stepArgs[1:])
		}
		hs, _ := hosts()
		if fs.NArg() > 0 {
			hs = dedupe(fs.Args())
		}
		return fanOut(hs, "installed", func(string) []string { return stepArgs })

	case "uninstall":
		fs := flag.NewFlagSet("auto-resume uninstall", flag.ContinueOnError)
		allHosts := fs.Bool("all", false, "uninstall across all configured fleet hosts")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if !*allHosts && fs.NArg() == 0 {
			return hostAutoResumeUninstall(nil)
		}
		hs, _ := hosts()
		if fs.NArg() > 0 {
			hs = dedupe(fs.Args())
		}
		return fanOut(hs, "uninstalled", func(string) []string { return []string{"auto-resume-uninstall"} })

	default:
		fmt.Fprintf(os.Stderr, "agy-fleet auto-resume: unknown subcommand %q (expected tick, status, install, or uninstall)\n", sub)
		return 2
	}
}
