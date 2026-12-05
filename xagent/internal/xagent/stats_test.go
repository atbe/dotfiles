package xagent

import (
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseSinceWindow(t *testing.T) {
	now := time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC)

	since, label, err := ParseSinceWindow("all", now)
	if err != nil || !since.IsZero() || label != "all time" {
		t.Fatalf("all failed: %v %q %v", since, label, err)
	}
	since, label, err = ParseSinceWindow("7d", now)
	if err != nil || label != "last 7d" || since != now.Add(-7*24*time.Hour) {
		t.Fatalf("7d failed: %v %q %v", since, label, err)
	}
	since, label, err = ParseSinceWindow("24h", now)
	if err != nil || label != "last 24h" || since != now.Add(-24*time.Hour) {
		t.Fatalf("24h failed: %v %q %v", since, label, err)
	}
	since, label, err = ParseSinceWindow("2026-12-01", now)
	if err != nil || label != "since 2026-12-01" || since.Day() != 1 {
		t.Fatalf("date failed: %v %q %v", since, label, err)
	}
	if _, _, err := ParseSinceWindow("not-a-window", now); err == nil {
		t.Fatalf("expected error on invalid --since")
	}
}

func TestComputeStatsAndFormatters(t *testing.T) {
	now := time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC)
	day1 := now.AddDate(0, 0, -2)
	day2 := now.AddDate(0, 0, -1)
	day3 := now

	recs := []*RunRecord{
		{
			RunID:             "run-1",
			Status:            "completed",
			CreatedAt:         day1,
			Canonical:         "gpt-6.2-sol",
			Family:            FamilyOpenAI,
			Tier:              TierBalanced,
			Backend:           BackendCodex,
			Mode:              ModeRead,
			AuthModeRequested: AuthModeSubscription,
			AuthSourceUsed:    AuthSourceSubscription,
			StrippedEnvVars:   []string{"OPENAI_API_KEY", "CODEX_API_KEY"},
			DurationMS:        2400,
			OK:                true,
			IsFanout:          true,
			CallerFamily:      FamilyAnthropic,
			PromptBytes:       400,
			OutputBytes:       1200,
		},
		{
			RunID:             "run-2",
			Status:            "completed",
			CreatedAt:         day2,
			Canonical:         "gemini-4-neon",
			Family:            FamilyGoogle,
			Tier:              TierBalanced,
			Backend:           BackendAgy,
			Mode:              ModeWrite,
			Worktree:          &WorktreeInfo{Path: "/tmp/wt", Branch: "xagent/run-2"},
			AuthModeRequested: AuthModeSubscription,
			AuthSourceUsed:    AuthSourceSubscription,
			StrippedEnvVars:   []string{"GEMINI_API_KEY"},
			DurationMS:        5100,
			OK:                true,
			Healed:            true,
			Attempts: []AttemptRecord{
				{Attempt: 1, Canonical: "gemini-4-neon", OK: false, Transient: true},
				{Attempt: 2, Canonical: "gemini-4-carbon", OK: true},
			},
			CallerFamily: FamilyAnthropic,
			Usage:        UsageSummary{InputTokens: 1200, OutputTokens: 800, CachedTokens: 300},
		},
		{
			RunID:             "run-3",
			Status:            "failed",
			CreatedAt:         day3,
			Canonical:         "claude-opus-5.5",
			Family:            FamilyAnthropic,
			Backend:           BackendClaude,
			Mode:              ModeRead,
			AuthModeRequested: AuthModeAPIKey,
			AuthSourceUsed:    AuthSourceAPIKey,
			DurationMS:        11200,
			OK:                false,
			IsResume:          true,
			ParentRunID:       "run-2",
			CallerFamily:      FamilyGoogle,
			Output:            "error text",
		},
	}

	report := ComputeStats(recs, StatsOptions{Now: now, SinceLabel: "all time"})
	if report.TotalRuns != 3 || report.Succeeded != 2 || report.Failed != 1 {
		t.Fatalf("unexpected totals: %+v", report)
	}
	if report.SubscriptionRuns != 2 || report.APIKeyRuns != 1 {
		t.Fatalf("unexpected auth counts: sub=%d key=%d", report.SubscriptionRuns, report.APIKeyRuns)
	}
	if report.TotalEnvVarsStripped != 3 || report.RunsWithStrippedKeys != 2 {
		t.Fatalf("unexpected stripped counts: %+v", report)
	}
	if report.WorktreeRuns != 1 || report.FanoutRuns != 1 || report.ResumeRuns != 1 || report.HealedRuns != 1 || report.SiblingFallbacks != 1 {
		t.Fatalf("unexpected mode/healing counts: wt=%d fan=%d res=%d heal=%d sib=%d",
			report.WorktreeRuns, report.FanoutRuns, report.ResumeRuns, report.HealedRuns, report.SiblingFallbacks)
	}
	if report.CurrentStreakDays != 3 || report.LongestStreakDays != 3 || report.ActiveDays != 3 {
		t.Fatalf("expected 3-day streak, got cur=%d long=%d days=%d",
			report.CurrentStreakDays, report.LongestStreakDays, report.ActiveDays)
	}
	if report.CrossFamilyRuns != 3 || report.CrossFamilySharePct != 100.0 {
		t.Fatalf("expected 100%% cross-family, got %d (%.1f%%)", report.CrossFamilyRuns, report.CrossFamilySharePct)
	}
	if report.P50DurationMS != 5100 || report.MaxDurationMS != 11200 {
		t.Fatalf("unexpected latencies: p50=%d p90=%d max=%d", report.P50DurationMS, report.P90DurationMS, report.MaxDurationMS)
	}

	// Verify plain and colored terminal cards + share mode.
	cardPlain := FormatStatsCard(report, false, false)
	if !strings.Contains(cardPlain, "TARGET FAMILIES") || !strings.Contains(cardPlain, "CROSS-AGENT COLLAB") || !strings.Contains(cardPlain, "1 run ") {
		t.Fatalf("plain card missing expected sections:\n%s", cardPlain)
	}
	cardShareColor := FormatStatsCard(report, true, true)
	if !strings.Contains(cardShareColor, "AI Team Scorecard") || !strings.Contains(cardShareColor, "\x1b[") {
		t.Fatalf("share colored card missing expected styling:\n%s", cardShareColor)
	}

	// Verify empty report card renders cleanly.
	empty := ComputeStats(nil, StatsOptions{Now: now})
	emptyCard := FormatStatsCard(empty, false, false)
	if !strings.Contains(emptyCard, "No delegated runs") {
		t.Fatalf("expected empty hint in empty card:\n%s", emptyCard)
	}

	// Verify generated SVG is well-formed XML and contains zero secret/path PII.
	svg := RenderStatsSVG(report)
	var parsed any
	if err := xml.Unmarshal([]byte(svg), &parsed); err != nil {
		t.Fatalf("RenderStatsSVG produced invalid XML: %v\n%s", err, svg)
	}
	if strings.Contains(svg, "/tmp/wt") || !strings.Contains(svg, "gpt-6.2-sol") {
		t.Fatalf("unexpected SVG content")
	}
}

func TestCLIStatsAndMCPDelegateStats(t *testing.T) {
	home, _ := setupIsolatedCLIHome(t)
	workdir := t.TempDir()

	// Create 2 runs via CLI first so local state has real records.
	code, _, errOut := captureStdoutStderr(t, func() int {
		return RunCLI([]string{"run", "--model", "gpt-6.2-sol", "--mode", "read", "--cwd", workdir, "--prompt", "stats test 1", "--json"})
	})
	if code != 0 {
		t.Fatalf("seed run failed: %d %s", code, errOut)
	}

	svgPath := filepath.Join(t.TempDir(), "scorecard.svg")
	code, out, errOut := captureStdoutStderr(t, func() int {
		return RunCLI([]string{"stats", "--since", "7d", "--share", "--no-color", "--svg", svgPath})
	})
	if code != 0 || !strings.Contains(out, "AI Team Scorecard") {
		t.Fatalf("xagent stats failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if b, err := os.ReadFile(svgPath); err != nil || !strings.Contains(string(b), "<svg") {
		t.Fatalf("expected valid svg file at %s: err=%v", svgPath, err)
	}

	code, out, _ = captureStdoutStderr(t, func() int {
		return RunCLI([]string{"stats", "--json"})
	})
	if code != 0 {
		t.Fatalf("xagent stats --json failed: %d", code)
	}
	var rpt StatsReport
	if err := json.Unmarshal([]byte(out), &rpt); err != nil || rpt.TotalRuns < 1 {
		t.Fatalf("invalid stats json: err=%v rpt=%+v", err, rpt)
	}

	// MCP delegate_stats
	res, isErr := dispatchMCPTool(home, "delegate_stats", json.RawMessage(`{"since":"30d"}`))
	if isErr {
		t.Fatalf("MCP delegate_stats failed: %+v", res)
	}
	if _, isErr := dispatchMCPTool(home, "delegate_stats", json.RawMessage(`{"since":"invalid"}`)); !isErr {
		t.Fatalf("expected error on invalid since in delegate_stats")
	}
}
