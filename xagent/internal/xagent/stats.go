package xagent

import (
	"bytes"
	"flag"
	"fmt"
	"html"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// StatsOptions configures filtering and rendering for local delegation stats.
type StatsOptions struct {
	Since      time.Time
	SinceLabel string
	Now        time.Time
	Share      bool
	Color      bool
}

// GroupStats holds disaggregated count, reliability, and latency metrics for a slice.
type GroupStats struct {
	Name             string  `json:"name"`
	Family           Family  `json:"family,omitempty"`
	Tier             Tier    `json:"tier,omitempty"`
	Runs             int     `json:"runs"`
	Succeeded        int     `json:"succeeded"`
	Failed           int     `json:"failed"`
	SuccessRatePct   float64 `json:"success_rate_pct"`
	SubscriptionRuns int     `json:"subscription_runs,omitempty"`
	P50DurationMS    int64   `json:"p50_duration_ms"`
	P90DurationMS    int64   `json:"p90_duration_ms"`
	MaxDurationMS    int64   `json:"max_duration_ms"`
}

// CollabPair captures caller_family -> target_family collaboration counts.
type CollabPair struct {
	Caller Family `json:"caller_family"`
	Target Family `json:"target_family"`
	Runs   int    `json:"runs"`
}

// DailyBucket captures run counts for one local calendar day (YYYY-MM-DD).
type DailyBucket struct {
	Date      string `json:"date"`
	Runs      int    `json:"runs"`
	Succeeded int    `json:"succeeded"`
}

// StatsReport is the full local analytics payload returned by `xagent stats --json`
// and MCP tool `delegate_stats`. It never includes prompts, outputs, paths, or secrets.
type StatsReport struct {
	Window               string         `json:"window"`
	GeneratedAt          time.Time      `json:"generated_at"`
	FirstRunAt           *time.Time     `json:"first_run_at,omitempty"`
	LastRunAt            *time.Time     `json:"last_run_at,omitempty"`
	TotalRuns            int            `json:"total_runs"`
	Succeeded            int            `json:"succeeded"`
	Failed               int            `json:"failed"`
	TimedOut             int            `json:"timed_out"`
	Interrupted          int            `json:"interrupted"`
	Running              int            `json:"running"`
	SuccessRatePct       float64        `json:"success_rate_pct"`
	TotalDurationMS      int64          `json:"total_duration_ms"`
	AvgDurationMS        int64          `json:"avg_duration_ms"`
	P50DurationMS        int64          `json:"p50_duration_ms"`
	P90DurationMS        int64          `json:"p90_duration_ms"`
	MaxDurationMS        int64          `json:"max_duration_ms"`
	SubscriptionRuns     int            `json:"subscription_runs"`
	APIKeyRuns           int            `json:"api_key_runs"`
	SubscriptionSharePct float64        `json:"subscription_share_pct"`
	RunsWithStrippedKeys int            `json:"runs_with_stripped_keys"`
	TotalEnvVarsStripped int            `json:"total_env_vars_stripped"`
	StrippedEnvVarCounts map[string]int `json:"stripped_env_var_counts,omitempty"`
	ReadRuns             int            `json:"read_runs"`
	WriteRuns            int            `json:"write_runs"`
	WorktreeRuns         int            `json:"worktree_runs"`
	FanoutRuns           int            `json:"fanout_runs"`
	ResumeRuns           int            `json:"resume_runs"`
	HealedRuns           int            `json:"healed_runs"`
	TotalRetries         int            `json:"total_retries"`
	SiblingFallbacks     int            `json:"sibling_fallbacks"`
	CrossFamilyRuns      int            `json:"cross_family_runs"`
	SameFamilyRuns       int            `json:"same_family_runs"`
	CrossFamilySharePct  float64        `json:"cross_family_share_pct"`
	ActiveDays           int            `json:"active_days"`
	CurrentStreakDays    int            `json:"current_streak_days"`
	LongestStreakDays    int            `json:"longest_streak_days"`
	BusiestDay           string         `json:"busiest_day,omitempty"`
	BusiestDayRuns       int            `json:"busiest_day_runs,omitempty"`
	TotalInputTokens     int            `json:"total_input_tokens"`
	TotalOutputTokens    int            `json:"total_output_tokens"`
	TotalCachedTokens    int            `json:"total_cached_tokens"`
	ReportedCostUSD      float64        `json:"reported_cost_usd"`
	TotalPromptBytes     int            `json:"total_prompt_bytes"`
	TotalOutputBytes     int            `json:"total_output_bytes"`
	EstimatedTotalTokens int            `json:"estimated_total_tokens"`
	ByFamily             []GroupStats   `json:"by_family"`
	ByBackend            []GroupStats   `json:"by_backend"`
	ByModel              []GroupStats   `json:"by_model"`
	ByTier               []GroupStats   `json:"by_tier"`
	CollabPairs          []CollabPair   `json:"collab_pairs"`
	DailyActivity        []DailyBucket  `json:"daily_activity"`
}

// ParseSinceWindow parses --since values: "all", "", "24h", "7d", "30d", "90d", Go durations, or YYYY-MM-DD.
func ParseSinceWindow(raw string, now time.Time) (time.Time, string, error) {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" || s == "all" {
		return time.Time{}, "all time", nil
	}
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || n <= 0 {
			return time.Time{}, "", fmt.Errorf("invalid --since duration %q (expected e.g. 7d, 30d, 24h, all, or YYYY-MM-DD)", raw)
		}
		return now.Add(-time.Duration(n) * 24 * time.Hour), fmt.Sprintf("last %dd", n), nil
	}
	if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return now.Add(-d), "last " + s, nil
	}
	if t, err := time.ParseInLocation("2006-01-02", s, now.Location()); err == nil {
		return t, "since " + s, nil
	}
	return time.Time{}, "", fmt.Errorf("invalid --since value %q (expected e.g. 7d, 30d, 24h, all, or YYYY-MM-DD)", raw)
}

type groupAccum struct {
	name      string
	family    Family
	tier      Tier
	runs      int
	succeeded int
	failed    int
	subRuns   int
	durations []int64
}

func (g *groupAccum) finalize() GroupStats {
	p50, p90, mx := latencyPercentiles(g.durations)
	rate := 0.0
	if g.runs > 0 {
		rate = round1(100.0 * float64(g.succeeded) / float64(g.runs))
	}
	return GroupStats{
		Name:             g.name,
		Family:           g.family,
		Tier:             g.tier,
		Runs:             g.runs,
		Succeeded:        g.succeeded,
		Failed:           g.failed,
		SuccessRatePct:   rate,
		SubscriptionRuns: g.subRuns,
		P50DurationMS:    p50,
		P90DurationMS:    p90,
		MaxDurationMS:    mx,
	}
}

func latencyPercentiles(vals []int64) (p50, p90, maxVal int64) {
	var pos []int64
	for _, v := range vals {
		if v > 0 {
			pos = append(pos, v)
		}
	}
	if len(pos) == 0 {
		return 0, 0, 0
	}
	sort.Slice(pos, func(i, j int) bool { return pos[i] < pos[j] })
	p50 = percentileSorted(pos, 0.50)
	p90 = percentileSorted(pos, 0.90)
	maxVal = pos[len(pos)-1]
	return p50, p90, maxVal
}

func percentileSorted(sorted []int64, q float64) int64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(q*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

// ComputeStats aggregates local RunRecords into a disaggregated, privacy-safe StatsReport.
func ComputeStats(recs []*RunRecord, opts StatsOptions) StatsReport {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	window := opts.SinceLabel
	if window == "" {
		window = "all time"
	}

	report := StatsReport{
		Window:               window,
		GeneratedAt:          now,
		StrippedEnvVarCounts: map[string]int{},
	}

	byFamily := map[string]*groupAccum{}
	byBackend := map[string]*groupAccum{}
	byModel := map[string]*groupAccum{}
	byTier := map[string]*groupAccum{}
	collabCounts := map[string]CollabPair{}
	dayCounts := map[string]*DailyBucket{}
	var allDurations []int64

	getGroup := func(m map[string]*groupAccum, key string, fam Family, tier Tier) *groupAccum {
		if g, ok := m[key]; ok {
			return g
		}
		g := &groupAccum{name: key, family: fam, tier: tier}
		m[key] = g
		return g
	}

	var firstRun, lastRun time.Time
	for _, r := range recs {
		if r == nil {
			continue
		}
		if !opts.Since.IsZero() && r.CreatedAt.Before(opts.Since) {
			continue
		}
		report.TotalRuns++
		if !r.CreatedAt.IsZero() {
			if firstRun.IsZero() || r.CreatedAt.Before(firstRun) {
				firstRun = r.CreatedAt
			}
			if lastRun.IsZero() || r.CreatedAt.After(lastRun) {
				lastRun = r.CreatedAt
			}
			dayKey := r.CreatedAt.In(now.Location()).Format("2006-01-02")
			b, ok := dayCounts[dayKey]
			if !ok {
				b = &DailyBucket{Date: dayKey}
				dayCounts[dayKey] = b
			}
			b.Runs++
			if r.OK {
				b.Succeeded++
			}
		}

		switch r.Status {
		case "completed":
			if r.OK {
				report.Succeeded++
			} else {
				report.Failed++
			}
		case "timed_out":
			report.TimedOut++
		case "interrupted":
			report.Interrupted++
		case "running":
			report.Running++
		default:
			if r.OK {
				report.Succeeded++
			} else {
				report.Failed++
			}
		}

		if r.DurationMS > 0 {
			report.TotalDurationMS += r.DurationMS
			allDurations = append(allDurations, r.DurationMS)
		}

		isSub := r.AuthSourceUsed == AuthSourceSubscription || (r.AuthSourceUsed == "" && r.AuthModeRequested == AuthModeSubscription)
		if isSub {
			report.SubscriptionRuns++
		} else if r.AuthSourceUsed == AuthSourceAPIKey || r.AuthModeRequested == AuthModeAPIKey {
			report.APIKeyRuns++
		}

		if len(r.StrippedEnvVars) > 0 {
			report.RunsWithStrippedKeys++
			report.TotalEnvVarsStripped += len(r.StrippedEnvVars)
			for _, k := range r.StrippedEnvVars {
				report.StrippedEnvVarCounts[k]++
			}
		}

		switch r.Mode {
		case ModeWrite:
			report.WriteRuns++
		default:
			report.ReadRuns++
		}
		if r.Worktree != nil && r.Worktree.Path != "" {
			report.WorktreeRuns++
		}
		if r.IsFanout {
			report.FanoutRuns++
		}
		if r.IsResume || r.ParentRunID != "" {
			report.ResumeRuns++
		}
		if r.Healed {
			report.HealedRuns++
		}
		if len(r.Attempts) > 1 {
			report.TotalRetries += len(r.Attempts) - 1
			firstModel := r.Attempts[0].Canonical
			for _, a := range r.Attempts[1:] {
				if a.Canonical != "" && firstModel != "" && a.Canonical != firstModel {
					report.SiblingFallbacks++
					break
				}
			}
		}

		// Tokens & bytes
		report.TotalInputTokens += r.Usage.InputTokens
		report.TotalOutputTokens += r.Usage.OutputTokens
		report.TotalCachedTokens += r.Usage.CachedTokens
		report.ReportedCostUSD += r.Usage.TotalCostUSD
		pBytes := r.PromptBytes
		oBytes := r.OutputBytes
		if oBytes == 0 && len(r.Output) > 0 {
			oBytes = len(r.Output)
		}
		report.TotalPromptBytes += pBytes
		report.TotalOutputBytes += oBytes
		runReportedToks := r.Usage.InputTokens + r.Usage.OutputTokens
		if runReportedToks > 0 {
			report.EstimatedTotalTokens += runReportedToks
		} else if pBytes+oBytes > 0 {
			report.EstimatedTotalTokens += (pBytes + oBytes + 3) / 4
		}

		// Resolve tier if missing from older meta.json records.
		tier := r.Tier
		if tier == "" && r.Canonical != "" {
			if spec, _, err := ResolveModel(r.Canonical); err == nil {
				tier = spec.Tier
			}
		}
		if tier == "" {
			tier = TierBalanced
		}

		fam := r.Family
		if fam == "" {
			fam = "unknown"
		}
		backend := r.Backend
		if backend == "" {
			backend = "unknown"
		}
		model := r.Canonical
		if model == "" {
			model = "unknown"
		}

		for _, g := range []*groupAccum{
			getGroup(byFamily, string(fam), fam, ""),
			getGroup(byBackend, string(backend), fam, ""),
			getGroup(byModel, model, fam, tier),
			getGroup(byTier, string(tier), "", tier),
		} {
			g.runs++
			if r.OK {
				g.succeeded++
			} else {
				g.failed++
			}
			if isSub {
				g.subRuns++
			}
			if r.DurationMS > 0 {
				g.durations = append(g.durations, r.DurationMS)
			}
		}

		if r.CallerFamily != "" && fam != "unknown" {
			if r.CallerFamily != fam {
				report.CrossFamilyRuns++
			} else {
				report.SameFamilyRuns++
			}
			key := string(r.CallerFamily) + "->" + string(fam)
			p := collabCounts[key]
			p.Caller = r.CallerFamily
			p.Target = fam
			p.Runs++
			collabCounts[key] = p
		}
	}

	if !firstRun.IsZero() {
		report.FirstRunAt = &firstRun
	}
	if !lastRun.IsZero() {
		report.LastRunAt = &lastRun
	}
	if report.TotalRuns > 0 {
		report.SuccessRatePct = round1(100.0 * float64(report.Succeeded) / float64(report.TotalRuns))
	}
	if len(allDurations) > 0 {
		report.AvgDurationMS = report.TotalDurationMS / int64(len(allDurations))
		report.P50DurationMS, report.P90DurationMS, report.MaxDurationMS = latencyPercentiles(allDurations)
	}
	authTotal := report.SubscriptionRuns + report.APIKeyRuns
	if authTotal > 0 {
		report.SubscriptionSharePct = round1(100.0 * float64(report.SubscriptionRuns) / float64(authTotal))
	}
	cfTotal := report.CrossFamilyRuns + report.SameFamilyRuns
	if cfTotal > 0 {
		report.CrossFamilySharePct = round1(100.0 * float64(report.CrossFamilyRuns) / float64(cfTotal))
	}
	if len(report.StrippedEnvVarCounts) == 0 {
		report.StrippedEnvVarCounts = nil
	}

	report.ByFamily = finalizeGroups(byFamily)
	report.ByBackend = finalizeGroups(byBackend)
	report.ByModel = finalizeGroups(byModel)
	report.ByTier = finalizeGroups(byTier)

	for _, p := range collabCounts {
		report.CollabPairs = append(report.CollabPairs, p)
	}
	sort.Slice(report.CollabPairs, func(i, j int) bool {
		if report.CollabPairs[i].Runs != report.CollabPairs[j].Runs {
			return report.CollabPairs[i].Runs > report.CollabPairs[j].Runs
		}
		return string(report.CollabPairs[i].Caller)+string(report.CollabPairs[i].Target) <
			string(report.CollabPairs[j].Caller)+string(report.CollabPairs[j].Target)
	})

	// Streaks & 14-day daily activity sparkline
	report.ActiveDays = len(dayCounts)
	var sortedDays []string
	for d, b := range dayCounts {
		sortedDays = append(sortedDays, d)
		if b.Runs > report.BusiestDayRuns || (b.Runs == report.BusiestDayRuns && d > report.BusiestDay) {
			report.BusiestDayRuns = b.Runs
			report.BusiestDay = d
		}
	}
	sort.Strings(sortedDays)
	report.CurrentStreakDays, report.LongestStreakDays = computeStreaks(sortedDays, now)

	// Build contiguous 14-day sparkline buckets ending today.
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	report.DailyActivity = make([]DailyBucket, 14)
	for i := 0; i < 14; i++ {
		d := today.AddDate(0, 0, -(13 - i)).Format("2006-01-02")
		if b, ok := dayCounts[d]; ok {
			report.DailyActivity[i] = *b
		} else {
			report.DailyActivity[i] = DailyBucket{Date: d}
		}
	}

	return report
}

func finalizeGroups(m map[string]*groupAccum) []GroupStats {
	out := make([]GroupStats, 0, len(m))
	for _, g := range m {
		out = append(out, g.finalize())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Runs != out[j].Runs {
			return out[i].Runs > out[j].Runs
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func computeStreaks(sortedDays []string, now time.Time) (current, longest int) {
	if len(sortedDays) == 0 {
		return 0, 0
	}
	parsed := make([]time.Time, 0, len(sortedDays))
	for _, d := range sortedDays {
		if t, err := time.ParseInLocation("2006-01-02", d, now.Location()); err == nil {
			parsed = append(parsed, t)
		}
	}
	if len(parsed) == 0 {
		return 0, 0
	}
	cur := 1
	longest = 1
	for i := 1; i < len(parsed); i++ {
		diff := int(math.Round(parsed[i].Sub(parsed[i-1]).Hours() / 24))
		if diff == 1 {
			cur++
			if cur > longest {
				longest = cur
			}
		} else if diff > 1 {
			cur = 1
		}
	}
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	last := parsed[len(parsed)-1]
	gap := int(math.Round(today.Sub(last).Hours() / 24))
	if gap <= 1 {
		current = cur
	}
	return current, longest
}

// FormatStatsCard renders a crisp, screenshot-friendly Unicode terminal dashboard card.
func FormatStatsCard(r StatsReport, share bool, color bool) string {
	const innerWidth = 66
	var b bytes.Buffer

	cReset, cBold, cDim, cCyan, cGreen, cAmber, cRed := "", "", "", "", "", "", ""
	if color {
		cReset = "\x1b[0m"
		cBold = "\x1b[1m"
		cDim = "\x1b[2m"
		cCyan = "\x1b[36m"
		cGreen = "\x1b[32m"
		cAmber = "\x1b[33m"
		cRed = "\x1b[31m"
	}

	writeTop := func() {
		b.WriteString(cCyan + "╭" + strings.Repeat("─", innerWidth) + "╮" + cReset + "\n")
	}
	writeSep := func() {
		b.WriteString(cDim + "├" + strings.Repeat("─", innerWidth) + "┤" + cReset + "\n")
	}
	writeBot := func() {
		b.WriteString(cCyan + "╰" + strings.Repeat("─", innerWidth) + "╯" + cReset + "\n")
	}
	writeLine := func(plain, styled string) {
		pad := innerWidth - 2 - utf8.RuneCountInString(plain)
		if pad < 0 {
			pad = 0
		}
		b.WriteString(cCyan + "│" + cReset + " " + styled + strings.Repeat(" ", pad) + " " + cCyan + "│" + cReset + "\n")
	}

	writeTop()
	titleRight := fmt.Sprintf("[%s]", r.Window)
	titleLeft := "xagent · Cross-Model Delegation Stats"
	if share {
		titleLeft = "xagent · AI Team Scorecard"
	}
	gap := innerWidth - 2 - utf8.RuneCountInString(titleLeft) - utf8.RuneCountInString(titleRight)
	if gap < 1 {
		gap = 1
	}
	headerPlain := titleLeft + strings.Repeat(" ", gap) + titleRight
	headerStyled := cBold + titleLeft + cReset + strings.Repeat(" ", gap) + cDim + titleRight + cReset
	writeLine(headerPlain, headerStyled)
	writeSep()

	if r.TotalRuns == 0 {
		msg := "No delegated runs recorded yet in this window."
		writeLine(msg, cDim+msg+cReset)
		hint := "Try: xagent run --model alt --prompt \"Review my diff\""
		writeLine(hint, cAmber+hint+cReset)
		writeBot()
		return b.String()
	}

	// Row 1: Headline KPIs
	kpi1Plain := fmt.Sprintf("Runs: %-4d  Pass: %5.1f%%  Streak: %dd (best %dd)  Days: %d",
		r.TotalRuns, r.SuccessRatePct, r.CurrentStreakDays, r.LongestStreakDays, r.ActiveDays)
	rateColor := cGreen
	if r.SuccessRatePct < 80 {
		rateColor = cAmber
	}
	if r.SuccessRatePct < 50 {
		rateColor = cRed
	}
	kpi1Styled := fmt.Sprintf("%sRuns:%s %-4d  %sPass:%s %s%5.1f%%%s  %sStreak:%s %dd (best %dd)  %sDays:%s %d",
		cBold, cReset, r.TotalRuns,
		cBold, cReset, rateColor, r.SuccessRatePct, cReset,
		cBold, cReset, r.CurrentStreakDays, r.LongestStreakDays,
		cBold, cReset, r.ActiveDays)
	writeLine(kpi1Plain, kpi1Styled)

	// Row 2: Billing shield & tokens
	subLabel := fmt.Sprintf("%.0f%% sub", r.SubscriptionSharePct)
	kpi2Plain := fmt.Sprintf("Auth: %-8s  API keys stripped: %-3d  Volume: %s tok",
		subLabel, r.TotalEnvVarsStripped, formatCompactInt(r.EstimatedTotalTokens))
	kpi2Styled := fmt.Sprintf("%sAuth:%s %s%-8s%s  %sAPI keys stripped:%s %s%-3d%s  %sVolume:%s %s tok",
		cBold, cReset, cGreen, subLabel, cReset,
		cBold, cReset, cCyan, r.TotalEnvVarsStripped, cReset,
		cBold, cReset, formatCompactInt(r.EstimatedTotalTokens))
	writeLine(kpi2Plain, kpi2Styled)

	// Row 3: Latency & modes
	kpi3Plain := fmt.Sprintf("Latency p50/p90/max: %s / %s / %s  Read:%d Write:%d WT:%d",
		formatDurationMS(r.P50DurationMS), formatDurationMS(r.P90DurationMS), formatDurationMS(r.MaxDurationMS),
		r.ReadRuns, r.WriteRuns, r.WorktreeRuns)
	kpi3Styled := fmt.Sprintf("%sLatency%s p50/p90/max: %s / %s / %s  %sRead:%s%d %sWrite:%s%d %sWT:%s%d",
		cBold, cReset,
		formatDurationMS(r.P50DurationMS), formatDurationMS(r.P90DurationMS), formatDurationMS(r.MaxDurationMS),
		cDim, cReset, r.ReadRuns, cDim, cReset, r.WriteRuns, cDim, cReset, r.WorktreeRuns)
	writeLine(kpi3Plain, kpi3Styled)

	// Family breakdown with bar chart
	if len(r.ByFamily) > 0 {
		writeSep()
		secTitle := "TARGET FAMILIES"
		writeLine(secTitle, cBold+cDim+secTitle+cReset)
		maxFam := r.ByFamily[0].Runs
		for _, g := range r.ByFamily {
			bar := renderBar(g.Runs, maxFam, 18)
			sharePct := 100.0 * float64(g.Runs) / float64(r.TotalRuns)
			plain := fmt.Sprintf("  %-10s %s %3d (%4.0f%%)  p50:%-5s p90:%-5s",
				g.Name, bar, g.Runs, sharePct, formatDurationMS(g.P50DurationMS), formatDurationMS(g.P90DurationMS))
			famColor := familyANSI(g.Family, cAmber, cGreen, cCyan)
			styled := fmt.Sprintf("  %s%-10s%s %s%s%s %3d (%4.0f%%)  %sp50:%-5s p90:%-5s%s",
				cBold, g.Name, cReset, famColor, bar, cReset, g.Runs, sharePct,
				cDim, formatDurationMS(g.P50DurationMS), formatDurationMS(g.P90DurationMS), cReset)
			writeLine(plain, styled)
		}
	}

	// Top models (up to 5)
	if len(r.ByModel) > 0 {
		writeSep()
		secTitle := "TOP MODELS"
		writeLine(secTitle, cBold+cDim+secTitle+cReset)
		limit := len(r.ByModel)
		if limit > 5 {
			limit = 5
		}
		maxMod := r.ByModel[0].Runs
		for i := 0; i < limit; i++ {
			g := r.ByModel[i]
			bar := renderBar(g.Runs, maxMod, 14)
			name := truncateRunes(g.Name, 18)
			plain := fmt.Sprintf("  %-18s %s %3d  %5.0f%% ok  [%s]",
				name, bar, g.Runs, g.SuccessRatePct, g.Tier)
			styled := fmt.Sprintf("  %-18s %s%s%s %3d  %5.0f%% ok  %s[%s]%s",
				name, cCyan, bar, cReset, g.Runs, g.SuccessRatePct, cDim, g.Tier, cReset)
			writeLine(plain, styled)
		}
	}

	// Cross-family collaboration matrix
	if len(r.CollabPairs) > 0 {
		writeSep()
		secTitle := fmt.Sprintf("CROSS-AGENT COLLAB (%.0f%% cross-family)", r.CrossFamilySharePct)
		writeLine(secTitle, cBold+cDim+secTitle+cReset)
		limit := len(r.CollabPairs)
		if limit > 4 {
			limit = 4
		}
		maxPair := r.CollabPairs[0].Runs
		for i := 0; i < limit; i++ {
			p := r.CollabPairs[i]
			arrow := fmt.Sprintf("%s -> %s", p.Caller, p.Target)
			bar := renderBar(p.Runs, maxPair, 16)
			unit := "runs"
			if p.Runs == 1 {
				unit = "run"
			}
			plain := fmt.Sprintf("  %-22s %s %3d %s", arrow, bar, p.Runs, unit)
			styled := fmt.Sprintf("  %-22s %s%s%s %3d %s", arrow, cGreen, bar, cReset, p.Runs, unit)
			writeLine(plain, styled)
		}
	}

	// 14-day sparkline & reliability footer
	writeSep()
	spark := renderSparkline(r.DailyActivity)
	sparkPlain := fmt.Sprintf("14d Activity: %s   Fanout:%d  Resume:%d  Healed:%d",
		spark, r.FanoutRuns, r.ResumeRuns, r.HealedRuns)
	sparkStyled := fmt.Sprintf("%s14d Activity:%s %s%s%s   %sFanout:%s%d  %sResume:%s%d  %sHealed:%s%d",
		cBold, cReset, cCyan, spark, cReset,
		cDim, cReset, r.FanoutRuns, cDim, cReset, r.ResumeRuns, cDim, cReset, r.HealedRuns)
	writeLine(sparkPlain, sparkStyled)

	if share {
		foot := "github.com/atbe/xagent · 100% local stats · zero telemetry"
		writeLine(foot, cDim+foot+cReset)
	} else if !share && r.BusiestDay != "" {
		foot := fmt.Sprintf("Busiest day: %s (%d runs) · Total compute: %s",
			r.BusiestDay, r.BusiestDayRuns, formatDurationMS(r.TotalDurationMS))
		writeLine(foot, cDim+foot+cReset)
	}
	writeBot()
	return b.String()
}

// RenderStatsSVG generates a crisp, shareable dark-mode SVG scorecard with zero PII.
func RenderStatsSVG(r StatsReport) string {
	const (
		sansFont = "-apple-system, BlinkMacSystemFont, 'Inter', 'Helvetica Neue', 'Liberation Sans', Arial, sans-serif"
		monoFont = "'SFMono-Regular', ui-monospace, Menlo, 'Liberation Mono', 'DejaVu Sans Mono', monospace"
	)
	var b bytes.Buffer
	b.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 360" width="760" height="360" role="img" aria-label="xagent local delegation stats scorecard">`)
	b.WriteString("\n")
	b.WriteString(`  <rect x="0.5" y="0.5" width="759" height="359" rx="12" fill="#09090b" stroke="#27272a" stroke-width="1"/>
  <line x1="28" y1="56" x2="732" y2="56" stroke="#1f1f23" stroke-width="1"/>
`)
	fmt.Fprintf(&b, `  <!-- Minimal routed-X mark -->
  <line x1="28" y1="26" x2="40" y2="38" stroke="#fafafa" stroke-width="2" stroke-linecap="square"/>
  <line x1="28" y1="38" x2="32.2" y2="33.8" stroke="#a1a1aa" stroke-width="2" stroke-linecap="square"/>
  <line x1="35.8" y1="30.2" x2="40" y2="26" stroke="#a1a1aa" stroke-width="2" stroke-linecap="square"/>
  <text x="52" y="38" fill="#fafafa" font-family="%s" font-size="18" font-weight="700" letter-spacing="-0.5">xagent</text>
  <text x="128" y="38" fill="#3f3f46" font-family="%s" font-size="14">/</text>
  <text x="142" y="38" fill="#a1a1aa" font-family="%s" font-size="13.5" font-weight="500">Delegation Scorecard</text>
  <rect x="618" y="21" width="114" height="24" rx="5" fill="#111114" stroke="#27272a" stroke-width="1"/>
  <text x="675" y="37" text-anchor="middle" fill="#a1a1aa" font-family="%s" font-size="10.5" font-weight="500">%s</text>
`, monoFont, monoFont, sansFont, monoFont, html.EscapeString(r.Window))

	// 4 KPI tiles (monochrome hierarchy + single restrained emerald dot on subscription auth)
	type tile struct {
		label, val, sub string
		verifiedDot     bool
	}
	tiles := []tile{
		{"DELEGATIONS", strconv.Itoa(r.TotalRuns), fmt.Sprintf("%.1f%% passed", r.SuccessRatePct), false},
		{"SUBSCRIPTION", fmt.Sprintf("%.0f%%", r.SubscriptionSharePct), fmt.Sprintf("%d API keys stripped", r.TotalEnvVarsStripped), true},
		{"CROSS-FAMILY", fmt.Sprintf("%.0f%%", r.CrossFamilySharePct), fmt.Sprintf("%d fanout · %d WT", r.FanoutRuns, r.WorktreeRuns), false},
		{"P50 / P90", formatDurationMS(r.P50DurationMS), fmt.Sprintf("p90 %s · %s tok", formatDurationMS(r.P90DurationMS), formatCompactInt(r.EstimatedTotalTokens)), false},
	}
	for i, t := range tiles {
		x := 28 + i*180
		fmt.Fprintf(&b, `  <rect x="%d" y="72" width="166" height="78" rx="8" fill="#111114" stroke="#27272a" stroke-width="1"/>
`, x)
		if t.verifiedDot {
			fmt.Fprintf(&b, `  <circle cx="%d" cy="89.5" r="3" fill="#10b981"/>
  <text x="%d" y="93" fill="#71717a" font-family="%s" font-size="9.5" font-weight="600" letter-spacing="0.8">%s</text>
`, x+17, x+25, monoFont, t.label)
		} else {
			fmt.Fprintf(&b, `  <text x="%d" y="93" fill="#71717a" font-family="%s" font-size="9.5" font-weight="600" letter-spacing="0.8">%s</text>
`, x+14, monoFont, t.label)
		}
		fmt.Fprintf(&b, `  <text x="%d" y="121" fill="#fafafa" font-family="%s" font-size="22" font-weight="700" letter-spacing="-0.5">%s</text>
  <text x="%d" y="139" fill="#a1a1aa" font-family="%s" font-size="9.8">%s</text>
`, x+14, monoFont, html.EscapeString(t.val), x+14, monoFont, html.EscapeString(t.sub))
	}

	// Left panel: Top Models bars
	fmt.Fprintf(&b, `  <rect x="28" y="166" width="344" height="150" rx="8" fill="#111114" stroke="#27272a" stroke-width="1"/>
  <text x="44" y="188" fill="#71717a" font-family="%s" font-size="9.5" font-weight="600" letter-spacing="0.8">TOP MODELS</text>
`, monoFont)
	maxMod := 1
	if len(r.ByModel) > 0 && r.ByModel[0].Runs > 0 {
		maxMod = r.ByModel[0].Runs
	}
	modelShades := []string{"#f4f4f5", "#a1a1aa", "#71717a", "#52525b"}
	for i := 0; i < len(r.ByModel) && i < 4; i++ {
		g := r.ByModel[i]
		y := 213 + i*26
		barW := int(math.Round(120.0 * float64(g.Runs) / float64(maxMod)))
		if barW < 6 {
			barW = 6
		}
		fill := modelShades[i]
		fmt.Fprintf(&b, `  <text x="44" y="%d" fill="#e4e4e7" font-family="%s" font-size="11">%s</text>
  <rect x="196" y="%d" width="120" height="8" rx="2" fill="#1c1c21"/>
  <rect x="196" y="%d" width="%d" height="8" rx="2" fill="%s"/>
  <text x="356" y="%d" text-anchor="end" fill="#a1a1aa" font-family="%s" font-size="11">%d</text>
`, y, monoFont, html.EscapeString(truncateRunes(g.Name, 18)), y-8, y-8, barW, fill, y, monoFont, g.Runs)
	}

	// Right panel: 14-day activity bar chart
	fmt.Fprintf(&b, `  <rect x="388" y="166" width="344" height="150" rx="8" fill="#111114" stroke="#27272a" stroke-width="1"/>
  <text x="404" y="188" fill="#71717a" font-family="%s" font-size="9.5" font-weight="600" letter-spacing="0.8">14-DAY ACTIVITY</text>
`, monoFont)
	maxDay := 1
	for _, d := range r.DailyActivity {
		if d.Runs > maxDay {
			maxDay = d.Runs
		}
	}
	for i, d := range r.DailyActivity {
		x := 410 + i*22
		h := 3
		fill := "#1c1c21"
		if d.Runs > 0 {
			h = int(math.Round(76.0 * float64(d.Runs) / float64(maxDay)))
			if h < 10 {
				h = 10
			}
			fill = "#e4e4e7"
		}
		y := 286 - h
		fmt.Fprintf(&b, `  <rect x="%d" y="%d" width="14" height="%d" rx="2" fill="%s"/>
`, x, y, h, fill)
	}
	fmt.Fprintf(&b, `  <text x="410" y="304" fill="#71717a" font-family="%s" font-size="10">streak: %dd (best %dd) · active days: %d</text>
`, monoFont, r.CurrentStreakDays, r.LongestStreakDays, r.ActiveDays)

	// Footer
	fmt.Fprintf(&b, `  <text x="28" y="340" fill="#71717a" font-family="%s" font-size="10">github.com/atbe/xagent&#160;&#160;·&#160;&#160;100%% local analytics&#160;&#160;·&#160;&#160;zero telemetry</text>
</svg>
`, monoFont)
	return b.String()
}

func renderBar(val, maxVal, width int) string {
	if width <= 0 {
		return ""
	}
	if maxVal <= 0 || val <= 0 {
		return strings.Repeat("░", width)
	}
	filled := int(math.Round(float64(val) / float64(maxVal) * float64(width)))
	if filled < 1 {
		filled = 1
	}
	if filled > width {
		filled = width
	}
	return strings.Repeat("█", filled) + strings.Repeat("░", width-filled)
}

func renderSparkline(days []DailyBucket) string {
	if len(days) == 0 {
		return ""
	}
	blocks := []rune("▁▂▃▄▅▆▇█")
	maxVal := 0
	for _, d := range days {
		if d.Runs > maxVal {
			maxVal = d.Runs
		}
	}
	var out strings.Builder
	for _, d := range days {
		if d.Runs <= 0 || maxVal == 0 {
			out.WriteRune('·')
			continue
		}
		idx := int(math.Round(float64(d.Runs) / float64(maxVal) * float64(len(blocks)-1)))
		if idx < 0 {
			idx = 0
		}
		if idx >= len(blocks) {
			idx = len(blocks) - 1
		}
		out.WriteRune(blocks[idx])
	}
	return out.String()
}

func formatDurationMS(ms int64) string {
	if ms <= 0 {
		return "-"
	}
	if ms < 1000 {
		return fmt.Sprintf("%dms", ms)
	}
	sec := float64(ms) / 1000.0
	if sec < 60 {
		return fmt.Sprintf("%.1fs", sec)
	}
	min := int(sec) / 60
	rem := int(sec) % 60
	return fmt.Sprintf("%dm%ds", min, rem)
}

func formatCompactInt(n int) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1_000_000.0)
	case n >= 1_000:
		return fmt.Sprintf("%.1fk", float64(n)/1_000.0)
	default:
		return strconv.Itoa(n)
	}
}

func truncateRunes(s string, maxLen int) string {
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	if maxLen <= 1 {
		return string(r[:maxLen])
	}
	return string(r[:maxLen-1]) + "…"
}

func familyANSI(f Family, amber, green, cyan string) string {
	switch f {
	case FamilyAnthropic:
		return amber
	case FamilyOpenAI:
		return green
	case FamilyGoogle:
		return cyan
	default:
		return cyan
	}
}

func stdoutIsTerminal() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func cmdStats(home string, args []string) int {
	fs := flag.NewFlagSet("stats", flag.ContinueOnError)
	sinceRaw := fs.String("since", "all", "time window: all, 24h, 7d, 30d, 90d, or YYYY-MM-DD")
	share := fs.Bool("share", false, "compact, zero-PII screenshot-ready scorecard")
	svgOut := fs.String("svg", "", "write a shareable dark-mode SVG scorecard to this file path")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")
	forceColor := fs.Bool("color", false, "force ANSI colors even when stdout is not a TTY")
	jsonOut := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	now := time.Now()
	since, label, err := ParseSinceWindow(*sinceRaw, now)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	recs, err := ListRunRecords(home, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: read run records: %v\n", err)
		return 1
	}

	report := ComputeStats(recs, StatsOptions{
		Since:      since,
		SinceLabel: label,
		Now:        now,
		Share:      *share,
	})

	if strings.TrimSpace(*svgOut) != "" {
		outPath := strings.TrimSpace(*svgOut)
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "error: create svg dir: %v\n", err)
			return 1
		}
		if err := atomicWriteFile(outPath, []byte(RenderStatsSVG(report)), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "error: write svg scorecard: %v\n", err)
			return 1
		}
		if !*jsonOut {
			fmt.Printf("wrote SVG scorecard: %s\n", outPath)
		}
	}

	if *jsonOut {
		printJSON(report)
		return 0
	}

	useColor := (*forceColor || stdoutIsTerminal()) && !*noColor && os.Getenv("NO_COLOR") == ""
	fmt.Print(FormatStatsCard(report, *share, useColor))
	return 0
}
