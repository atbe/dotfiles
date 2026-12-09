package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	defaultQuotaMaxAttempts   = 4
	shortQuotaInlineMaxSec    = 12
	quotaResetSafetyBufferSec = 15
	quotaResetMaxJitterSec    = 30
	quotaMaxAcceptedResetSec  = 14 * 24 * 3600 // 14 days sanity cap
	quotaStateRetentionDur    = 8 * 24 * time.Hour
	quotaStateGCTriggerCount  = 64
)

var (
	quotaFallbackBackoffSec = []int64{120, 300, 900, 1800}
	resetsInRe              = regexp.MustCompile(`(?i)\bresets?\s+in\s+((?:\d+\s*[dhms]\s*)+)`)
	durPartRe               = regexp.MustCompile(`(?i)(\d+)\s*([dhms])`)
)

// QuotaWaitState is the shared atomic contract written by agent-guard's Stop
// hook and consumed/maintained by `agy-fleet auto-resume` across all hosts.
type QuotaWaitState struct {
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

// ParseResetDuration parses phrases like "Resets in 2h51m6s", "Resets in 42m7s",
// "Resets in 122h22m52s", or "Resets in 1d 2h 3m" from an upstream error string.
func ParseResetDuration(errStr string) (time.Duration, bool) {
	m := resetsInRe.FindStringSubmatch(errStr)
	if len(m) < 2 {
		return 0, false
	}
	parts := durPartRe.FindAllStringSubmatch(m[1], -1)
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
		if totalSec > quotaMaxAcceptedResetSec {
			return 0, false
		}
	}
	if totalSec <= 0 {
		return 0, false
	}
	return time.Duration(totalSec) * time.Second, true
}

func inferQuotaGroup(errLower, modelName string) string {
	if strings.Contains(errLower, "third-party quota") || strings.Contains(errLower, "third party quota") {
		return "3p"
	}
	m := strings.ToLower(strings.TrimSpace(modelName))
	if strings.Contains(m, "claude") || strings.Contains(m, "gpt") || strings.Contains(m, "openai") || strings.Contains(m, "anthropic") {
		return "3p"
	}
	if strings.Contains(m, "gemini") || strings.Contains(errLower, "individual quota") {
		return "gemini"
	}
	return ""
}

// ClassifyAgyQuotaError detects quota / rate-limit errors that should auto-resume
// after the limit resets. Prepaid wallet exhaustion, auth, and invalid-request
// errors are explicitly excluded.
func ClassifyAgyQuotaError(terminationReason, errStr, modelName string) (isQuota bool, kind string, group string, resetDur time.Duration, hasReset bool) {
	if !strings.EqualFold(strings.TrimSpace(terminationReason), "ERROR") {
		return false, "", "", 0, false
	}
	lower := strings.ToLower(strings.TrimSpace(errStr))
	if lower == "" {
		return false, "", "", 0, false
	}

	// Non-recoverable errors that never self-resolve on a quota reset timer.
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

	group = inferQuotaGroup(lower, modelName)
	resetDur, hasReset = ParseResetDuration(errStr)
	return true, kind, group, resetDur, hasReset
}

func quotaWaitStateDir(home string) string {
	return filepath.Join(defaultStateDir(home), "quota-wait")
}

func deterministicJitterSec(convID string, maxSec int64) int64 {
	if maxSec <= 0 {
		return 0
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(convID)))
	v := binary.BigEndian.Uint64(sum[:8])
	return int64(v % uint64(maxSec+1))
}

func withQuotaWaitLock(dir, key string, fn func(statePath string) error) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	lockPath := filepath.Join(dir, key+".lock")
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lockFile.Close()

	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer func() {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
	}()

	return fn(filepath.Join(dir, key+".json"))
}

func readQuotaWaitState(path string) (QuotaWaitState, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return QuotaWaitState{}, false
	}
	var st QuotaWaitState
	if err := json.Unmarshal(data, &st); err != nil {
		return QuotaWaitState{}, false
	}
	return st, true
}

func writeQuotaWaitState(path string, st QuotaWaitState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(path, data, 0o600)
}

func gcStaleQuotaWaitStates(dir string, now time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) <= quotaStateGCTriggerCount {
		return
	}
	cutoff := now.Add(-quotaStateRetentionDur)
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

func trimErrSummary(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

// scheduleQuotaWait persists a durable pending-resume record for the host-level
// `agy-fleet auto-resume` watcher so interactive sessions resume automatically
// after long quota windows reset (without blocking the Stop hook).
func scheduleQuotaWait(
	ctx *EvalContext,
	in *HookInput,
	kind, group string,
	resetDur time.Duration,
	hasReset bool,
	progressStep int,
	progressKnown bool,
) bool {
	if strings.TrimSpace(in.ConversationID) == "" {
		return false
	}
	// Never let a background subagent or swarm worker schedule a root pane injection.
	if in.RootConversationID != "" && in.RootConversationID != in.ConversationID {
		return false
	}

	now := ctx.now()
	nowUnix := now.Unix()
	stateDir := quotaWaitStateDir(ctx.Home)
	key := stopRetryKey(in.ConversationID)
	jitter := deterministicJitterSec(in.ConversationID, quotaResetMaxJitterSec)

	err := withQuotaWaitLock(stateDir, key, func(statePath string) error {
		prev, hasPrev := readQuotaWaitState(statePath)

		attempts := 0
		var lastAttempt int64
		if hasPrev && progressKnown && prev.HasProgressStep && prev.ProgressStep == progressStep {
			attempts = prev.Attempts
			lastAttempt = prev.LastAttemptUnix
		}

		var waitSec int64
		if hasReset {
			waitSec = int64(resetDur.Seconds()) + quotaResetSafetyBufferSec + jitter
		} else {
			idx := attempts
			if idx >= len(quotaFallbackBackoffSec) {
				idx = len(quotaFallbackBackoffSec) - 1
			}
			waitSec = quotaFallbackBackoffSec[idx] + jitter
		}

		next := QuotaWaitState{
			ConversationID:   in.ConversationID,
			QuotaKind:        kind,
			QuotaGroup:       group,
			ModelName:        strings.TrimSpace(in.ModelName),
			Error:            trimErrSummary(in.ToolError, 400),
			DetectedAtUnix:   nowUnix,
			ResetDurationSec: int64(resetDur.Seconds()),
			ResumeAtUnix:     nowUnix + waitSec,
			ProgressStep:     progressStep,
			HasProgressStep:  progressKnown,
			Attempts:         attempts,
			LastAttemptUnix:  lastAttempt,
			MaxAttempts:      defaultQuotaMaxAttempts,
			Source:           "stop-hook",
			UpdatedAtUnix:    nowUnix,
		}
		return writeQuotaWaitState(statePath, next)
	})
	if err != nil {
		ctx.warnf("persist quota-wait state: %v", err)
		return false
	}

	gcStaleQuotaWaitStates(stateDir, now)
	return true
}
