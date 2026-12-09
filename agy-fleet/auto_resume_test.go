package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInspectAgyPaneScreen(t *testing.T) {
	div := strings.Repeat("─", 80)

	t.Run("idle with individual 429 banner", func(t *testing.T) {
		screen := strings.Join([]string{
			"● Called 1 MCP tool (slack/slack_read_channel)",
			"",
			"⚠ RESOURCE_EXHAUSTED (code 429): Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 2h51m6s.",
			"Error ID: abc-1234",
			"",
			div,
			">",
			div,
			"? for shortcuts                                      Gemini 4 Neon · high",
		}, "\n")
		st := inspectAgyPaneScreen(screen)
		if !st.IsIdlePrompt || st.IsRunning || !st.HasEmptyInput {
			t.Fatalf("unexpected state: %+v", st)
		}
		if st.QuotaKind != "quota_429_individual" || st.QuotaGroup != "gemini" {
			t.Fatalf("unexpected quota classification: %+v", st)
		}
		if !st.HasReset || st.ResetDuration != (2*time.Hour+51*time.Minute+6*time.Second) {
			t.Fatalf("unexpected reset dur: %v (%v)", st.ResetDuration, st.HasReset)
		}
	})

	t.Run("idle with 3 dividers (swarm panel open below input box)", func(t *testing.T) {
		screen := strings.Join([]string{
			"⚠ RESOURCE_EXHAUSTED (code 429): Third-party quota reached. Resets in 42m7s.",
			"",
			div,
			"> ",
			div,
			"  ● Swarm(INF-8272) coordinator: @monitor · 140 posts",
			"  ● Agent(worker: p0) Generating · 1h24m35s",
			div,
			"? for shortcuts                          Claude Opus 4.7 · 1 subagent(s)",
		}, "\n")
		st := inspectAgyPaneScreen(screen)
		if !st.IsIdlePrompt || !st.HasEmptyInput {
			t.Fatalf("swarm 3-divider idle box must be detected as idle+empty: %+v", st)
		}
		if st.QuotaKind != "quota_429_third_party" || st.QuotaGroup != "3p" {
			t.Fatalf("unexpected quota classification: %+v", st)
		}
		if !st.HasReset || st.ResetDuration != (42*time.Minute+7*time.Second) {
			t.Fatalf("unexpected reset dur: %v", st.ResetDuration)
		}
	})

	t.Run("user draft in input box sets HasEmptyInput=false", func(t *testing.T) {
		screen := strings.Join([]string{
			"⚠ RESOURCE_EXHAUSTED (code 429): Individual quota reached. Resets in 5m.",
			"",
			div,
			"> hold on let me edit this first",
			div,
			"? for shortcuts                                      Gemini 4 Neon · high",
		}, "\n")
		st := inspectAgyPaneScreen(screen)
		if !st.IsIdlePrompt || st.HasEmptyInput {
			t.Fatalf("draft must keep HasEmptyInput=false: %+v", st)
		}
	})

	t.Run("running turn with esc to cancel", func(t *testing.T) {
		screen := strings.Join([]string{
			"⚠ RESOURCE_EXHAUSTED (code 429): old error above",
			"⠋ Generating response... (12s)",
			div,
			">",
			div,
			"esc to cancel                                        Gemini 4 Neon · high",
		}, "\n")
		st := inspectAgyPaneScreen(screen)
		if !st.IsRunning || st.IsIdlePrompt {
			t.Fatalf("running pane must be IsRunning=true, IsIdlePrompt=false: %+v", st)
		}
	})

	t.Run("prose mentioning 429 above normal reply is NOT an error banner", func(t *testing.T) {
		screen := strings.Join([]string{
			"⚠ RESOURCE_EXHAUSTED (code 429): Individual quota reached. Resets in 2h.",
			"",
			"  I handled the 429 error and finished deploying the fix to all hosts.",
			"",
			div,
			">",
			div,
			"? for shortcuts                                      Gemini 4 Neon · high",
		}, "\n")
		st := inspectAgyPaneScreen(screen)
		if !st.IsIdlePrompt || st.LastErrorBanner != "" || st.QuotaKind != "" {
			t.Fatalf("normal reply after old error must not trigger: %+v", st)
		}
	})

	t.Run("pre-Stop-hook transient 404 banner", func(t *testing.T) {
		screen := strings.Join([]string{
			"● Ran (gh api graphql ...)",
			"",
			"⚠ NOT_FOUND (code 404): Requested entity was not found.",
			"Error ID: c8407233-42e9-4611-9f45-c2cabbe470cd-5627",
			"",
			div,
			">",
			div,
			"? for shortcuts                                      Gemini 4 Neon · high",
		}, "\n")
		st := inspectAgyPaneScreen(screen)
		if !st.IsIdlePrompt || !st.HasEmptyInput || st.TransientClass != "not_found_404" || st.QuotaKind != "" {
			t.Fatalf("expected transient not_found_404, got %+v", st)
		}
	})

	t.Run("idle with CLI experience survey overlay replacing input box", func(t *testing.T) {
		screen := strings.Join([]string{
			"  Waiting for completion.",
			"",
			"⚠ Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 2h32m51s.",
			"Error ID: 37231ace-6fc5-4ef6-a628-3162135605e5-5385",
			"",
			" How's the CLI experience so far? Help us improve:",
			" [1] Good  [2] Fine  [3] Bad  [0] Skip",
			"",
			"? for shortcuts                                      Gemini 4 Neon · high",
		}, "\n")
		st := inspectAgyPaneScreen(screen)
		if !st.IsIdlePrompt || !st.HasEmptyInput || !st.HasSurveyPrompt {
			t.Fatalf("survey overlay must be treated as idle+empty+survey: %+v", st)
		}
		if st.QuotaKind != "quota_429_individual" || st.QuotaGroup != "gemini" {
			t.Fatalf("expected quota_429_individual/gemini above survey, got %+v", st)
		}
		if !st.HasReset || st.ResetDuration != (2*time.Hour+32*time.Minute+51*time.Second) {
			t.Fatalf("unexpected reset dur above survey: %v (%v)", st.ResetDuration, st.HasReset)
		}
	})

	t.Run("prepaid wallet insufficient is excluded", func(t *testing.T) {
		screen := strings.Join([]string{
			"⚠ RESOURCE_EXHAUSTED (code 429): Your organization's prepaid balance is insufficient.",
			"",
			div,
			">",
			div,
			"? for shortcuts                                      Gemini 4 Neon · high",
		}, "\n")
		st := inspectAgyPaneScreen(screen)
		if st.QuotaKind != "" || st.TransientClass != "" {
			t.Fatalf("prepaid balance error must never match: %+v", st)
		}
	})
}

func TestParseLogErrorTimestamp(t *testing.T) {
	now := time.Date(2026, 12, 8, 22, 30, 0, 0, time.UTC)
	logContent := strings.Join([]string{
		`I1208 18:50:00.000001 12345 main.go:10] starting`,
		`E1208 18:53:58.123456 12345 executor.go:42] agent executor error: generating and executing: transport error (ResourceExhausted, HTTP 429): Individual quota reached. Resets in 2h51m6s.: RESOURCE_EXHAUSTED (code 429)`,
		`E1208 19:01:02.654321 12345 executor.go:42] agent executor error: generating and executing: transport error (NotFound, HTTP 404): Requested entity was not found.: NOT_FOUND (code 404)`,
	}, "\n")

	ts, msg, ok := parseLogErrorTimestamp([]byte(logContent), now, "quota")
	if !ok {
		t.Fatalf("expected quota log match")
	}
	want := time.Date(2026, 12, 8, 18, 53, 58, 0, time.UTC)
	if !ts.Equal(want) {
		t.Fatalf("got ts=%v, want %v", ts, want)
	}
	dur, has := parseResetDuration(msg)
	if !has || dur != (2*time.Hour+51*time.Minute+6*time.Second) {
		t.Fatalf("unexpected dur=%v (%v)", dur, has)
	}

	// Year rollover: now is Jan 1, log line is Dec 31.
	janNow := time.Date(2027, 1, 1, 1, 0, 0, 0, time.UTC)
	decLog := `E1231 23:30:00.000001 12345 executor.go:42] agent executor error: RESOURCE_EXHAUSTED (code 429): Individual quota reached. Resets in 2h.`
	ts2, _, ok := parseLogErrorTimestamp([]byte(decLog), janNow, "quota")
	if !ok || ts2.Year() != 2026 || ts2.Month() != 12 || ts2.Day() != 31 {
		t.Fatalf("year rollover failed: got %v (ok=%v)", ts2, ok)
	}
}

func TestDecideQuotaTransitionInvariants(t *testing.T) {
	conv := "conv-invariants-1"
	now := int64(1700000000)

	idleQuota := paneScreenState{
		IsIdlePrompt:    true,
		HasEmptyInput:   true,
		LastErrorBanner: "⚠ RESOURCE_EXHAUSTED (code 429): Individual quota reached. Resets in 30m.",
		QuotaKind:       "quota_429_individual",
		QuotaGroup:      "gemini",
		ResetDuration:   30 * time.Minute,
		HasReset:        true,
	}

	// 1. Schedule on idle quota pane using log timestamp from 10m ago.
	dec := decideQuotaTransition(conv, nil, idleQuota, 10, true, now, now-600, true, 30*time.Minute, true, 0, false)
	if dec.Action != arActionScheduleQuota || dec.NextState == nil {
		t.Fatalf("expected schedule, got %+v", dec)
	}
	st := dec.NextState
	jitter := arDeterministicJitterSec(conv, autoResumeMaxJitterSec)
	wantResume := (now - 600) + 1800 + autoResumeResetBufferSec + jitter
	if st.ResumeAtUnix != wantResume {
		t.Fatalf("resumeAt=%d, want %d", st.ResumeAtUnix, wantResume)
	}

	// 2. NeverInjectEarly: before ResumeAtUnix -> waiting.
	decEarly := decideQuotaTransition(conv, st, idleQuota, 10, true, st.ResumeAtUnix-1, 0, false, 0, false, 0, false)
	if decEarly.Action != arActionWaiting {
		t.Fatalf("must not inject early, got %+v", decEarly)
	}

	// 3. NeverInjectDraft: at ResumeAtUnix with user draft -> skip-draft.
	draftScreen := idleQuota
	draftScreen.HasEmptyInput = false
	decDraft := decideQuotaTransition(conv, st, draftScreen, 10, true, st.ResumeAtUnix+5, 0, false, 0, false, 0, false)
	if decDraft.Action != arActionSkipDraft {
		t.Fatalf("must not inject over draft, got %+v", decDraft)
	}

	// 4. NeverInjectRunning: running at same step must NOT clear wait or inject!
	runScreen := paneScreenState{IsRunning: true}
	decRun := decideQuotaTransition(conv, st, runScreen, 10, true, st.ResumeAtUnix+5, 0, false, 0, false, 0, false)
	if decRun.Action != arActionSkipRunning || decRun.DeleteState {
		t.Fatalf("running without transcript progress must keep wait intact, got %+v", decRun)
	}

	// 5. Subhop gate: if bucket is 0% and resets in 5m, defer without burning attempt.
	decDefer := decideQuotaTransition(conv, st, idleQuota, 10, true, st.ResumeAtUnix+5, 0, false, 0, false, st.ResumeAtUnix+300, true)
	if decDefer.Action != arActionDeferSubhop || decDefer.NextState == nil || decDefer.NextState.Attempts != 0 {
		t.Fatalf("expected subhop defer with attempts=0, got %+v", decDefer)
	}

	// 6. Due + idle + empty + unprogressed -> inject (attempt 1/4).
	decInj := decideQuotaTransition(conv, st, idleQuota, 10, true, st.ResumeAtUnix+5, 0, false, 0, false, 0, false)
	if decInj.Action != arActionInjectQuota || decInj.NextState == nil || decInj.NextState.Attempts != 1 {
		t.Fatalf("expected inject attempt 1, got %+v", decInj)
	}
	st = decInj.NextState

	// 7. NeverInjectCooldown: 10s later -> cooldown.
	decCool := decideQuotaTransition(conv, st, idleQuota, 10, true, st.LastAttemptUnix+10, 0, false, 0, false, 0, false)
	if decCool.Action != arActionCooldown {
		t.Fatalf("must enforce cooldown, got %+v", decCool)
	}

	// 8. Re-429 after attempt 1 at same step -> update ResumeAtUnix while preserving Attempts=1!
	decRe := decideQuotaTransition(conv, st, idleQuota, 10, true, st.LastAttemptUnix+120, st.LastAttemptUnix+15, true, 10*time.Minute, true, 0, false)
	if decRe.Action != arActionUpdateQuota || decRe.NextState == nil || decRe.NextState.Attempts != 1 {
		t.Fatalf("re-429 must preserve attempts=1 and reschedule, got %+v", decRe)
	}

	// 9. Exhausted cap: Attempts == MaxAttempts -> never inject.
	stEx := *st
	stEx.Attempts = stEx.MaxAttempts
	decEx := decideQuotaTransition(conv, &stEx, idleQuota, 10, true, stEx.ResumeAtUnix+1000, 0, false, 0, false, 0, false)
	if decEx.Action != arActionExhausted {
		t.Fatalf("exhausted stall must stop injecting, got %+v", decEx)
	}

	// 10. Real forward progress (step 11 > 10) -> clear wait!
	decClr := decideQuotaTransition(conv, &stEx, runScreen, 11, true, stEx.ResumeAtUnix+1000, 0, false, 0, false, 0, false)
	if decClr.Action != arActionClearProgress || !decClr.DeleteState {
		t.Fatalf("transcript progress must clear wait, got %+v", decClr)
	}
}

func TestSubhopExhaustedReset(t *testing.T) {
	now := time.Date(2026, 12, 9, 7, 0, 0, 0, time.UTC)
	raw := []byte(`{
		"ok": true,
		"providers": [{
			"provider": "agy",
			"quota": {
				"fetched_at": "2026-12-09T06:58:00Z",
				"buckets": [
					{"id": "gemini-5h", "remaining_pct": 0, "resets_at": "2026-12-09T09:48:23Z"},
					{"id": "3p-5h", "remaining_pct": 80, "resets_at": "2026-12-09T09:47:54Z"}
				]
			}
		}]
	}`)
	snap, ok := parseSubhopAgyQuota(raw)
	if !ok {
		t.Fatalf("failed to parse subhop JSON")
	}
	resAt, exhausted := subhopExhaustedReset(&snap, "gemini", now)
	want := time.Date(2026, 12, 9, 9, 48, 23, 0, time.UTC).Unix()
	if !exhausted || resAt != want {
		t.Fatalf("gemini expected exhausted reset=%d, got (%d, %v)", want, resAt, exhausted)
	}
	if _, ex3p := subhopExhaustedReset(&snap, "3p", now); ex3p {
		t.Fatalf("3p bucket at 80%% must not be treated as exhausted")
	}
	// Stale snapshot (>10m old) fails open.
	if _, exStale := subhopExhaustedReset(&snap, "gemini", now.Add(20*time.Minute)); exStale {
		t.Fatalf("stale snapshot must fail open")
	}
}

func TestTransientPaneResumeSharesStopRetryBudget(t *testing.T) {
	homeDir := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")
	t.Setenv("AGENT_GUARD_STATE_DIR", stateDir)

	var sent []string
	origSend := sendAutoResumePromptFn
	sendAutoResumePromptFn = func(p pane, hasSurvey bool, prompt string) error {
		sent = append(sent, p.name+":"+prompt)
		return nil
	}
	t.Cleanup(func() { sendAutoResumePromptFn = origSend })

	p := pane{source: muxTmux, id: "%1", name: "work:0.0"}
	conv := "conv-transient-shared"
	now := time.Date(2026, 12, 8, 23, 0, 0, 0, time.UTC)

	// Within 10s grace window -> wait for Stop hook.
	res, _ := tryTransientPaneResume(homeDir, stateDir, p, conv, "not_found_404", 5, true, now, now.Unix()-4, true, false, false)
	if res.Action != arActionWaiting || len(sent) != 0 {
		t.Fatalf("expected grace wait, got %+v (sent=%d)", res, len(sent))
	}

	// Pre-seed 2 retries already consumed by Stop hook at step 5.
	retryPath := filepath.Join(stateDir, "stop-retry", conv+".json")
	if err := writeStopRetryFile(retryPath, stopRetryState{
		ConversationID:     conv,
		ConsecutiveRetries: 2,
		LastProgressStep:   5,
		HasProgressStep:    true,
		RetryTimestamps:    []int64{now.Unix() - 200, now.Unix() - 100},
		UpdatedAtUnix:      now.Unix() - 100,
	}); err != nil {
		t.Fatal(err)
	}

	// 3rd retry succeeds via pane watcher.
	res, _ = tryTransientPaneResume(homeDir, stateDir, p, conv, "not_found_404", 5, true, now, now.Unix()-20, true, false, false)
	if res.Action != arActionInjectTransient || res.Attempts != 3 || len(sent) != 1 {
		t.Fatalf("expected 3rd shared retry, got %+v (sent=%d)", res, len(sent))
	}

	// 4th retry at same step after cooldown is blocked (shared cap = 3).
	res, _ = tryTransientPaneResume(homeDir, stateDir, p, conv, "not_found_404", 5, true, now.Add(2*time.Minute), now.Unix()-20, true, false, false)
	if res.Action != arActionExhausted || len(sent) != 1 {
		t.Fatalf("expected exhausted after shared 3 retries, got %+v (sent=%d)", res, len(sent))
	}
}

func TestRenderDaemonTemplates(t *testing.T) {
	svc := renderSystemdServiceUnit("/home/abe/.local/bin/agy-fleet", "/home/abe")
	if !strings.Contains(svc, "ExecStart=/home/abe/.local/bin/agy-fleet auto-resume tick") {
		t.Fatalf("unexpected service unit:\n%s", svc)
	}
	tmr := renderSystemdTimerUnit(30 * time.Second)
	if !strings.Contains(tmr, "OnUnitActiveSec=30s") || !strings.Contains(tmr, "Persistent=true") {
		t.Fatalf("unexpected timer unit:\n%s", tmr)
	}
	plist := renderLaunchdPlist("/Users/abe/.local/bin/agy-fleet", "/Users/abe", 30*time.Second)
	if !strings.Contains(plist, "<string>dev.atbe.agy-auto-resume</string>") || !strings.Contains(plist, "<integer>30</integer>") {
		t.Fatalf("unexpected launchd plist:\n%s", plist)
	}
}

func TestReadTranscriptProgressStep(t *testing.T) {
	homeDir := t.TempDir()
	conv := "conv-progress-1"
	logDir := filepath.Join(homeDir, ".gemini", "antigravity-cli", "brain", conv, ".system_generated", "logs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	content := strings.Join([]string{
		`{"step_index":4,"type":"PLANNER_RESPONSE","status":"DONE"}`,
		`{"step_index":5,"type":"ERROR_MESSAGE","status":"DONE"}`,
		`{"step_index":6,"type":"SYSTEM_MESSAGE","status":"DONE"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(logDir, "transcript.jsonl"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	step, ok := readTranscriptProgressStep(homeDir, conv)
	if !ok || step != 4 {
		t.Fatalf("got (%d, %v), want (4, true)", step, ok)
	}
	_ = fmt.Sprintf("verified %d", step)
}
