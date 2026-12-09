package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeSubhopRunner struct {
	mu    sync.Mutex
	calls []fakeRunnerCall
	fn    func(ctx context.Context, host, script string) hostCommandResult
}

type fakeRunnerCall struct {
	host   string
	script string
}

func (f *fakeSubhopRunner) Run(ctx context.Context, host, script string) hostCommandResult {
	f.mu.Lock()
	f.calls = append(f.calls, fakeRunnerCall{host: host, script: script})
	f.mu.Unlock()
	return f.fn(ctx, host, script)
}

func (f *fakeSubhopRunner) allCalls() []fakeRunnerCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := make([]fakeRunnerCall, len(f.calls))
	copy(cp, f.calls)
	return cp
}

func buildProbeOutput(hostname, osName, arch, ver, whoami, listAgy, doctor, reload string) string {
	return buildProbeOutputWithCodex(hostname, osName, arch, ver, whoami, listAgy, `{"ok":true,"accounts":[]}`, 0, doctor, reload)
}

func buildProbeOutputWithCodex(hostname, osName, arch, ver, whoami, listAgy, listCodex string, codexRC int, doctor, reload string) string {
	return strings.Join([]string{
		secMeta,
		"hostname=" + hostname,
		"os=" + osName,
		"arch=" + arch,
		secPrefix + "version",
		ver,
		secRCPref + "0",
		secPrefix + "whoami",
		whoami,
		secRCPref + "0",
		secPrefix + "list_agy",
		listAgy,
		secRCPref + "0",
		secPrefix + "list_codex",
		listCodex,
		fmt.Sprintf("%s%d", secRCPref, codexRC),
		secPrefix + "doctor",
		doctor,
		secRCPref + "0",
		secPrefix + "reload",
		reload,
		secRCPref + "0",
		secEnd,
	}, "\n")
}

func TestParseProbeOutputHealthy(t *testing.T) {
	now := time.Date(2026, 12, 9, 4, 41, 0, 0, time.UTC)
	raw := buildProbeOutput(
		"gpu-box-1", "Linux", "x86_64",
		`{"version":"v0.2.3","os":"linux","arch":"amd64"}`,
		`{"ok":true,"providers":[{"provider":"agy","logged_in":true,"email":"agy1@example.com","account_id":"acct_1"},{"provider":"claude","logged_in":true,"email":"claude1@example.com","account_id":"acct_c1","plan":"max"}]}`,
		`{"ok":true,"accounts":[
			{"number":1,"record":{"id":"acct_2","provider":"agy","email":"agy2@example.com"},"active":false,"quota":{"binding_remaining_pct":90.5,"limiting_group":"Gemini Models","buckets":[{"id":"gemini-weekly","group":"Gemini Models","window":"weekly","remaining_pct":90.5,"resets_at":"2026-12-14T04:41:00Z"}]}},
			{"number":2,"record":{"id":"acct_1","provider":"agy","email":"agy1@example.com"},"active":true,"quota":{"binding_remaining_pct":27.94,"limiting_group":"Gemini Models","buckets":[{"id":"gemini-weekly","group":"Gemini Models","window":"weekly","remaining_pct":81.84,"resets_at":"2026-12-15T23:48:23Z"},{"id":"gemini-5h","group":"Gemini Models","window":"5h","remaining_pct":27.94,"resets_at":"2026-12-09T04:48:00Z"}]}}
		]}`,
		`{"ok":true,"summary":{"ok":25,"warn":0,"fail":0},"checks":[{"name":"agy.active_drift","status":"ok"},{"name":"claude.token_expiry","status":"ok"}]}`,
		`{"dry_run":true,"mux":"rex","ok":true,"provider":"agy","results":[{"pane_id":"p1","state":"idle","status":"would_reload"},{"pane_id":"p2","state":"busy","status":"skipped"},{"pane_id":"p3","state":"stalled","status":"would_reload"},{"pane_id":"p4","state":"self","status":"skipped"},{"pane_id":"p5","state":"other","status":"skipped"}],"summary":{"total_panes":5,"agy_panes":4,"would_reload":2,"skipped":3}}`,
	)

	got := parseProbeOutput("gpu-box-1", hostCommandResult{Stdout: raw}, now)
	if !got.Reachable || !got.SubhopPresent {
		t.Fatalf("expected reachable + present, got %+v", got)
	}
	if got.SubhopVersion != "v0.2.3" || got.OS != "linux" || got.Arch != "amd64" {
		t.Fatalf("meta/version mismatch: %+v", got)
	}
	if !got.Agy.LoggedIn || got.Agy.Email != "agy1@example.com" || got.Agy.BindingRemainingPct == nil || *got.Agy.BindingRemainingPct != 27.94 {
		t.Fatalf("agy mismatch: %+v", got.Agy)
	}
	if got.Agy.ResetIn != "7m" {
		t.Fatalf("expected ResetIn=7m, got %q", got.Agy.ResetIn)
	}
	if !got.Claude.LoggedIn || got.Claude.Email != "claude1@example.com" || got.Claude.Status != "ok" {
		t.Fatalf("claude mismatch: %+v", got.Claude)
	}
	if !got.Panes.Available || got.Panes.Idle != 2 || got.Panes.Busy != 1 || got.Panes.Stalled != 1 || got.Panes.Self != 1 || got.Panes.Total != 4 {
		t.Fatalf("panes mismatch: %+v", got.Panes)
	}
	if !got.Doctor.Available || got.Doctor.OK != 25 || got.Doctor.Warn != 0 || got.Doctor.Fail != 0 {
		t.Fatalf("doctor mismatch: %+v", got.Doctor)
	}
}

func TestParseProbeOutputEdgeCases(t *testing.T) {
	now := time.Date(2026, 12, 9, 4, 0, 0, 0, time.UTC)

	t.Run("unreachable ssh", func(t *testing.T) {
		got := parseProbeOutput("dead-box", hostCommandResult{
			Stderr:   "ssh: connect to host dead-box port 22: Connection timed out\n",
			ExitCode: 255,
			Err:      errors.New("exit status 255"),
		}, now)
		if got.Reachable {
			t.Fatalf("expected unreachable, got %+v", got)
		}
		if !strings.Contains(got.Error, "Connection timed out") {
			t.Fatalf("unexpected error %q", got.Error)
		}
	})

	t.Run("missing subhop binary", func(t *testing.T) {
		raw := strings.Join([]string{secMeta, "hostname=bare", "os=Linux", "arch=aarch64", secMissing}, "\n")
		got := parseProbeOutput("bare", hostCommandResult{Stdout: raw}, now)
		if !got.Reachable || got.SubhopPresent || got.Arch != "arm64" {
			t.Fatalf("unexpected missing result: %+v", got)
		}
	})

	t.Run("plain-text version and claude warn + stderr prefix", func(t *testing.T) {
		raw := buildProbeOutput(
			"warn-box", "Linux", "aarch64",
			"subhop v0.2.1",
			"warning: minor stderr line\n"+`{"ok":true,"providers":[{"provider":"agy","logged_in":false},{"provider":"claude","logged_in":true,"email":"c@example.com"}]}`,
			`{"ok":true,"accounts":[]}`,
			`{"ok":false,"summary":{"ok":23,"warn":1,"fail":1},"checks":[{"name":"agy.bypass_markers","status":"warn"},{"name":"claude.token_expiry","status":"fail"}]}`,
			`{"dry_run":true,"mux":"tmux","ok":true,"results":[],"summary":{"total_panes":0,"agy_panes":0}}`,
		)
		got := parseProbeOutput("warn-box", hostCommandResult{Stdout: raw}, now)
		if got.SubhopVersion != "v0.2.1" {
			t.Fatalf("version = %q, want v0.2.1", got.SubhopVersion)
		}
		if got.Claude.Status != "fail" || len(got.Claude.Issues) != 1 || got.Claude.Issues[0] != "claude.token_expiry" {
			t.Fatalf("claude warn/fail mismatch: %+v", got.Claude)
		}
		if got.Doctor.Warn != 1 || got.Doctor.Fail != 1 {
			t.Fatalf("doctor counts mismatch: %+v", got.Doctor)
		}
	})
}

func TestFormatResetCountdown(t *testing.T) {
	now := time.Date(2026, 12, 9, 4, 0, 0, 0, time.UTC)
	cases := []struct {
		resetAt string
		want    string
	}{
		{"", ""},
		{"not-a-time", ""},
		{"2026-12-09T03:59:00Z", "now"},
		{"2026-12-09T04:07:00Z", "7m"},
		{"2026-12-09T06:00:00Z", "2h"},
		{"2026-12-09T07:12:00Z", "3h12m"},
		{"2026-12-12T04:00:00Z", "3d"},
		{"2026-12-12T21:00:00Z", "3d17h"},
	}
	for _, tc := range cases {
		if got := formatResetCountdown(tc.resetAt, now); got != tc.want {
			t.Errorf("formatResetCountdown(%q) = %q, want %q", tc.resetAt, got, tc.want)
		}
	}
}

func TestParsePercentFlag(t *testing.T) {
	good := map[string]float64{
		"0":     0,
		"0%":    0,
		"15":    15,
		"15%":   15,
		"12.5%": 12.5,
		" 100%": 100,
	}
	for in, want := range good {
		got, err := parsePercentFlag(in)
		if err != nil || got != want {
			t.Errorf("parsePercentFlag(%q) = (%v, %v), want (%v, nil)", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "%", "-1", "-5%", "100.1", "150%", "abc", "NaN", "Inf"} {
		if _, err := parsePercentFlag(bad); err == nil {
			t.Errorf("parsePercentFlag(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestClaudeRefusalGuard(t *testing.T) {
	refused := [][]string{
		{"claude", "--host", "box1"},
		{"CLAUDE", "--host", "box1"},
		{"claude", "best", "--host", "box1"},
		{"best", "claude", "--host", "box1"},
		{"claude:work@example.com", "--host", "box1"},
		{"claude/work@example.com", "--host", "box1"},
		{"--provider", "claude", "best", "--host", "box1"},
		{"--provider=claude", "user@example.com", "--host", "box1"},
		{"-p", "claude", "best", "--host", "box1"},
		{"-p=CLAUDE", "best", "--host", "box1"},
		{"--claude", "best", "--host", "box1"},
		{"--codex", "best", "--host", "box1"},
		{"--provider", "codex", "best", "--host", "box1"},
		{"codex", "best", "--host", "box1"},
	}
	for _, args := range refused {
		_, err := parseSubhopSwitchArgs(args)
		if err == nil {
			t.Errorf("parseSubhopSwitchArgs(%q) should have been refused", args)
			continue
		}
		if !strings.Contains(err.Error(), "AGY-ONLY") {
			t.Errorf("parseSubhopSwitchArgs(%q) error %q missing AGY-ONLY notice", args, err.Error())
		}
	}

	allowed := []struct {
		args   []string
		target string
	}{
		{[]string{"best", "--host", "box1"}, "best"},
		{[]string{"BEST", "--low-below", "15%"}, "best"},
		{[]string{"user@gmail.com", "--host", "box1", "--reload", "--dry-run"}, "user@gmail.com"},
		{[]string{"agy", "best", "--all"}, "best"},
		{[]string{"--provider", "agy", "user@gmail.com", "--host", "box1"}, "user@gmail.com"},
	}
	for _, tc := range allowed {
		opts, err := parseSubhopSwitchArgs(tc.args)
		if err != nil {
			t.Errorf("parseSubhopSwitchArgs(%q) unexpected err: %v", tc.args, err)
			continue
		}
		if opts.target != tc.target {
			t.Errorf("parseSubhopSwitchArgs(%q).target = %q, want %q", tc.args, opts.target, tc.target)
		}
	}

	if _, err := parseSubhopSwitchArgs([]string{"best"}); err == nil {
		t.Errorf("expected error when neither --host, --low-below, nor --all is set")
	}
}

func ptrFloat(v float64) *float64 { return &v }

func TestFilterLowBelowHosts(t *testing.T) {
	hosts := []HostSubhopStatus{
		{Host: "zero-pct", Reachable: true, SubhopPresent: true, Agy: SubhopAgyStatus{LoggedIn: true, Email: "a@e.com", BindingRemainingPct: ptrFloat(0)}},
		{Host: "low-14", Reachable: true, SubhopPresent: true, Agy: SubhopAgyStatus{LoggedIn: true, Email: "b@e.com", BindingRemainingPct: ptrFloat(14.9)}},
		{Host: "exact-15", Reachable: true, SubhopPresent: true, Agy: SubhopAgyStatus{LoggedIn: true, Email: "c@e.com", BindingRemainingPct: ptrFloat(15.0)}},
		{Host: "high-80", Reachable: true, SubhopPresent: true, Agy: SubhopAgyStatus{LoggedIn: true, Email: "d@e.com", BindingRemainingPct: ptrFloat(80.0)}},
		{Host: "unknown-quota", Reachable: true, SubhopPresent: true, Agy: SubhopAgyStatus{LoggedIn: true, Email: "e@e.com", BindingRemainingPct: nil}},
		{Host: "signed-out", Reachable: true, SubhopPresent: true, Agy: SubhopAgyStatus{LoggedIn: false}},
		{Host: "no-subhop", Reachable: true, SubhopPresent: false},
		{Host: "offline", Reachable: false, Error: "timeout"},
	}

	matched, skipped := filterLowBelowHosts(hosts, 15.0)
	if len(matched) != 2 || matched[0].Host != "zero-pct" || matched[1].Host != "low-14" {
		t.Fatalf("matched = %+v, want [zero-pct low-14]", matched)
	}
	if len(skipped) != 6 {
		t.Fatalf("skipped len = %d, want 6 (%+v)", len(skipped), skipped)
	}
}

func TestSelectBestAgyAccount(t *testing.T) {
	accounts := []SubhopAccountSummary{
		{Email: "quarantined@e.com", Quarantined: true, BindingRemainingPct: ptrFloat(99)},
		{Email: "errored@e.com", QuotaError: "timeout", BindingRemainingPct: ptrFloat(98)},
		{Email: "nil-quota@e.com", BindingRemainingPct: nil},
		{Email: "tie-later@e.com", BindingRemainingPct: ptrFloat(80), ResetAt: "2026-12-15T00:00:00Z"},
		{Email: "tie-sooner-inactive@e.com", BindingRemainingPct: ptrFloat(80), ResetAt: "2026-12-12T00:00:00Z"},
		{Email: "tie-sooner-active@e.com", Active: true, BindingRemainingPct: ptrFloat(80), ResetAt: "2026-12-12T00:00:00Z"},
		{Email: "lower@e.com", BindingRemainingPct: ptrFloat(20), ResetAt: "2026-12-10T00:00:00Z"},
	}
	best, ok := selectBestAgyAccount(accounts)
	if !ok {
		t.Fatal("expected a best account")
	}
	if best.Email != "tie-sooner-active@e.com" {
		t.Fatalf("best = %q, want tie-sooner-active@e.com", best.Email)
	}
}

func TestRunSubhopSwitchDryRunAndFallback(t *testing.T) {
	now := time.Date(2026, 12, 9, 4, 41, 0, 0, time.UTC)

	t.Run("v0.3.0 native subhop best dry-run", func(t *testing.T) {
		runner := &fakeSubhopRunner{
			fn: func(ctx context.Context, host, script string) hostCommandResult {
				if strings.Contains(script, "subhop best --provider agy --json --reload --dry-run") {
					return hostCommandResult{
						Stdout: `{"ok":true,"dry_run":true,"found":true,"already_best":false,"switched":false,"best":{"account":{"id":"acct_1","email":"new@e.com"},"active":false,"remaining_pct":80.0},"reload":{"report":{"mux":"rex","summary":{"agy_panes":3,"would_reload":2,"skipped":1}}}}`,
					}
				}
				return hostCommandResult{Err: fmt.Errorf("unexpected cmd: %s", script)}
			},
		}
		opts := subhopSwitchOptions{
			target:      "best",
			hosts:       []string{"box-v3"},
			reload:      true,
			dryRun:      true,
			concurrency: 2,
		}
		rep := runSubhopSwitch(context.Background(), runner, []string{"box-v3"}, opts, now)
		if !rep.OK || len(rep.Results) != 1 {
			t.Fatalf("unexpected report: %+v", rep)
		}
		r := rep.Results[0]
		if r.Method != "subhop-best" || r.Fallback || r.To != "new@e.com" || r.Reload == nil || r.Reload.WouldReload != 2 {
			t.Fatalf("unexpected v0.3.0 result: %+v", r)
		}
	})

	t.Run("v0.2.x fallback with low-below filter and dry-run", func(t *testing.T) {
		probeLow := buildProbeOutput(
			"box-low", "Linux", "x86_64",
			`{"version":"v0.2.3"}`,
			`{"ok":true,"providers":[{"provider":"agy","logged_in":true,"email":"low@e.com","account_id":"acct_low"}]}`,
			`{"ok":true,"accounts":[
				{"number":1,"record":{"id":"acct_low","provider":"agy","email":"low@e.com"},"active":true,"quota":{"binding_remaining_pct":5.0,"buckets":[{"id":"g5h","group":"Gemini","remaining_pct":5.0,"resets_at":"2026-12-09T06:00:00Z"}]}},
				{"number":2,"record":{"id":"acct_hi","provider":"agy","email":"high@e.com"},"active":false,"quota":{"binding_remaining_pct":95.0,"buckets":[{"id":"g5h","group":"Gemini","remaining_pct":95.0,"resets_at":"2026-12-09T08:00:00Z"}]}}
			]}`,
			`{"ok":true,"summary":{"ok":25,"warn":0,"fail":0},"checks":[]}`,
			`{"dry_run":true,"mux":"rex","ok":true,"results":[],"summary":{"agy_panes":0}}`,
		)
		probeHigh := buildProbeOutput(
			"box-high", "Linux", "x86_64",
			`{"version":"v0.2.3"}`,
			`{"ok":true,"providers":[{"provider":"agy","logged_in":true,"email":"high@e.com","account_id":"acct_hi"}]}`,
			`{"ok":true,"accounts":[
				{"number":1,"record":{"id":"acct_hi","provider":"agy","email":"high@e.com"},"active":true,"quota":{"binding_remaining_pct":75.0,"buckets":[{"id":"g5h","group":"Gemini","remaining_pct":75.0,"resets_at":"2026-12-09T08:00:00Z"}]}}
			]}`,
			`{"ok":true,"summary":{"ok":25,"warn":0,"fail":0},"checks":[]}`,
			`{"dry_run":true,"mux":"rex","ok":true,"results":[],"summary":{"agy_panes":0}}`,
		)

		runner := &fakeSubhopRunner{
			fn: func(ctx context.Context, host, script string) hostCommandResult {
				if strings.Contains(script, secMeta) {
					if host == "box-low" {
						return hostCommandResult{Stdout: probeLow}
					}
					return hostCommandResult{Stdout: probeHigh}
				}
				if strings.Contains(script, "subhop best ") {
					return hostCommandResult{
						Stderr:   "unknown command: best\n",
						ExitCode: 2,
						Err:      errors.New("exit status 2"),
					}
				}
				if strings.Contains(script, "subhop use --provider agy --json --reload --dry-run 'high@e.com'") {
					return hostCommandResult{
						Stdout: `{"ok":true,"dry_run":true,"result":{"provider":"agy","switched":false,"from":"low@e.com","to":"high@e.com"},"reload":{"report":{"mux":"rex","summary":{"agy_panes":2,"would_reload":1,"skipped":1}}}}`,
					}
				}
				return hostCommandResult{Err: fmt.Errorf("unexpected cmd on %s: %s", host, script)}
			},
		}

		opts := subhopSwitchOptions{
			target:      "best",
			lowBelowPct: ptrFloat(15.0),
			reload:      true,
			dryRun:      true,
			concurrency: 4,
		}
		rep := runSubhopSwitch(context.Background(), runner, []string{"box-low", "box-high"}, opts, now)
		if !rep.OK {
			t.Fatalf("expected OK report, got %+v", rep)
		}
		if len(rep.Results) != 1 || rep.Results[0].Host != "box-low" {
			t.Fatalf("expected only box-low switched, got %+v", rep.Results)
		}
		if len(rep.Skipped) != 1 || rep.Skipped[0].Host != "box-high" {
			t.Fatalf("expected box-high skipped, got %+v", rep.Skipped)
		}
		r := rep.Results[0]
		if !r.Fallback || r.Method != "fallback-list-use" || r.To != "high@e.com" || r.From != "low@e.com" {
			t.Fatalf("unexpected fallback result: %+v", r)
		}
		for _, c := range runner.allCalls() {
			if strings.Contains(c.script, "claude") {
				t.Fatalf("switch runner must NEVER reference claude: %s", c.script)
			}
			if strings.Contains(c.script, "subhop use ") && !strings.Contains(c.script, "--dry-run") {
				t.Fatalf("dry-run switch executed mutating command: %s", c.script)
			}
		}
	})
}

func TestRenderSubhopTablesAndJSON(t *testing.T) {
	status := SubhopFleetStatus{
		GeneratedAt: "2026-12-09T04:41:00Z",
		OK:          false,
		Hosts: []HostSubhopStatus{
			{
				Host:          "box-1",
				Reachable:     true,
				SubhopPresent: true,
				SubhopVersion: "v0.2.3",
				Agy: SubhopAgyStatus{
					LoggedIn:            true,
					Email:               "agy1@example.com",
					BindingRemainingPct: ptrFloat(28),
					ResetIn:             "7m",
				},
				Claude: SubhopClaudeStatus{
					LoggedIn: true,
					Email:    "claude1@example.com",
					Status:   "ok",
				},
				Codex: SubhopCodexStatus{
					LoggedIn:            true,
					Email:               "codex1@example.com",
					BindingRemainingPct: ptrFloat(48),
					ResetIn:             "3d15h",
					Status:              "ok",
				},
				Panes:  SubhopPanesStatus{Available: true, Idle: 3, Busy: 1, Total: 4},
				Doctor: SubhopDoctorStatus{Available: true, OK: 24, Warn: 1, Fail: 0, Warnings: []string{"agy.bypass_markers"}},
			},
			{
				Host:          "box-nocodex",
				Reachable:     true,
				SubhopPresent: true,
				SubhopVersion: "v0.3.0",
				Agy: SubhopAgyStatus{
					LoggedIn:            true,
					Email:               "agy2@example.com",
					BindingRemainingPct: ptrFloat(63),
				},
				Claude: SubhopClaudeStatus{LoggedIn: false, Status: "not logged in"},
				Codex:  SubhopCodexStatus{LoggedIn: false, Status: "not logged in"},
				Panes:  SubhopPanesStatus{Available: true, Idle: 0, Busy: 0, Total: 0},
				Doctor: SubhopDoctorStatus{Available: true, OK: 31, Warn: 1, Fail: 0, Warnings: []string{"codex.live"}},
			},
			{
				Host:      "box-dead",
				Reachable: false,
				Error:     "Connection timed out",
			},
		},
	}

	var buf bytes.Buffer
	renderSubhopStatusTable(&buf, status)
	out := buf.String()
	for _, want := range []string{
		"HOST", "SUBHOP", "ACTIVE AGY", "ACTIVE CLAUDE (RO)", "ACTIVE CODEX (RO)", "AGY PANES (I/B/T)", "DOCTOR (OK/W/F)",
		"box-1", "v0.2.3", "agy1@example.com (28%, 7m)", "claude1@example.com (ok)", "codex1@example.com (48%, 3d15h)", "3/1/4", "24/1/0",
		"box-nocodex", "(not logged in)",
		"box-dead", "(unreachable)", "agy.bypass_markers",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("status table missing %q:\n%s", want, out)
		}
	}

	encoded, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	var decoded SubhopFleetStatus
	if err := json.Unmarshal(encoded, &decoded); err != nil || len(decoded.Hosts) != 3 {
		t.Fatalf("roundtrip status failed: %v %+v", err, decoded)
	}

	var swBuf bytes.Buffer
	renderSubhopSwitchTable(&swBuf, SubhopSwitchReport{
		Provider:    "agy",
		Target:      "best",
		LowBelowPct: ptrFloat(15),
		Reload:      true,
		DryRun:      true,
		OK:          true,
		Results: []HostSwitchResult{
			{
				Host:            "box-1",
				Method:          "fallback-list-use",
				Fallback:        true,
				DryRun:          true,
				From:            "low@e.com",
				To:              "high@e.com",
				BeforeRemaining: ptrFloat(5),
				Reload:          &SubhopReloadSummary{WouldReload: 2, Skipped: 1},
			},
		},
		Skipped: []HostSwitchResult{
			{Host: "box-2", SkippedReason: "above threshold (80% >= 15%)"},
		},
	})
	swOut := swBuf.String()
	for _, want := range []string{"HOST", "METHOD", "FROM", "TO", "box-1", "fallback-list-use", "low@e.com", "high@e.com", "5%", "would:2 skip:1", "dry-run (would switch)", "SKIPPED (1):", "box-2"} {
		if !strings.Contains(swOut, want) {
			t.Errorf("switch table missing %q:\n%s", want, swOut)
		}
	}
}

func TestQuerySubhopFleetBoundedConcurrencyAndOrder(t *testing.T) {
	var inFlight atomic.Int32
	var maxSeen atomic.Int32

	runner := &fakeSubhopRunner{
		fn: func(ctx context.Context, host, script string) hostCommandResult {
			cur := inFlight.Add(1)
			for {
				prev := maxSeen.Load()
				if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
			inFlight.Add(-1)
			return hostCommandResult{
				Stdout: buildProbeOutput(
					host, "Linux", "x86_64",
					`{"version":"v0.2.3"}`,
					`{"ok":true,"providers":[{"provider":"agy","logged_in":true,"email":"a@e.com"}]}`,
					`{"ok":true,"accounts":[]}`,
					`{"ok":true,"summary":{"ok":25,"warn":0,"fail":0},"checks":[]}`,
					`{"dry_run":true,"mux":"rex","ok":true,"results":[],"summary":{"agy_panes":0}}`,
				),
			}
		},
	}

	hs := []string{"h1", "h2", "h3", "h4", "h5", "h6"}
	rep := querySubhopFleet(context.Background(), runner, hs, 2, time.Now().UTC())
	if !rep.OK {
		t.Fatalf("expected OK report, got %+v", rep)
	}
	if maxSeen.Load() > 2 {
		t.Fatalf("concurrency cap exceeded: max in-flight = %d, want <= 2", maxSeen.Load())
	}
	for i, h := range hs {
		if rep.Hosts[i].Host != h {
			t.Fatalf("order mismatch at %d: got %q want %q", i, rep.Hosts[i].Host, h)
		}
	}
}

func TestProbeScriptSingleBatchAndNoRefresh(t *testing.T) {
	if strings.Contains(subhopStatusProbeScript, "--refresh") {
		t.Fatalf("probe script must NEVER pass --refresh:\n%s", subhopStatusProbeScript)
	}
	for _, want := range []string{
		"subhop version --json",
		"subhop whoami --json",
		"subhop list --provider agy --json",
		"subhop list --provider codex --json",
		"subhop doctor --json",
		"subhop reload --dry-run --json",
	} {
		if !strings.Contains(subhopStatusProbeScript, want) {
			t.Errorf("probe script missing %q", want)
		}
	}
}

func TestParseProbeOutputCodex(t *testing.T) {
	now := time.Date(2026, 12, 9, 5, 45, 0, 0, time.UTC)

	t.Run("codex logged in with cached quota", func(t *testing.T) {
		raw := buildProbeOutputWithCodex(
			"gpu-box-codex", "Linux", "x86_64",
			`{"version":"v0.3.0"}`,
			`{"ok":true,"providers":[{"provider":"agy","logged_in":true,"email":"a@e.com","account_id":"a1"},{"provider":"claude","logged_in":true,"email":"c@e.com","account_id":"c1"},{"provider":"codex","logged_in":true,"email":"codex@example.com","account_id":"cx_1","plan":"pro"}]}`,
			`{"ok":true,"accounts":[{"number":1,"record":{"id":"a1","provider":"agy","email":"a@e.com"},"active":true,"quota":{"binding_remaining_pct":63,"buckets":[{"id":"5h","group":"Gemini","remaining_pct":63,"resets_at":"2026-12-09T09:45:00Z"}]}}]}`,
			`{"ok":true,"accounts":[{"number":1,"record":{"id":"cx_1","provider":"codex","email":"codex@example.com"},"active":true,"quota":{"source":"cache","binding_remaining_pct":48,"limiting_group":"Codex","buckets":[{"id":"7d","group":"Codex","window":"weekly","remaining_pct":48,"resets_at":"2026-12-12T20:45:00Z"}]}}]}`,
			0,
			`{"ok":true,"summary":{"ok":33,"warn":0,"fail":0},"checks":[{"name":"codex.live","status":"ok"}]}`,
			`{"dry_run":true,"mux":"rex","ok":true,"results":[],"summary":{"agy_panes":5}}`,
		)
		got := parseProbeOutput("gpu-box-codex", hostCommandResult{Stdout: raw}, now)
		if !got.Codex.LoggedIn || got.Codex.Email != "codex@example.com" || got.Codex.Plan != "pro" {
			t.Fatalf("codex identity mismatch: %+v", got.Codex)
		}
		if got.Codex.BindingRemainingPct == nil || *got.Codex.BindingRemainingPct != 48 {
			t.Fatalf("codex quota mismatch: %+v", got.Codex)
		}
		if got.Codex.ResetIn != "3d15h" || got.Codex.Status != "ok" || got.Codex.TotalAccounts != 1 {
			t.Fatalf("codex metadata mismatch: %+v", got.Codex)
		}
		if cell := formatCodexCell(got.Codex); cell != "codex@example.com (48%, 3d15h)" {
			t.Fatalf("formatCodexCell = %q, want %q", cell, "codex@example.com (48%, 3d15h)")
		}
	})

	t.Run("codex absent on older subhop without poisoning host error", func(t *testing.T) {
		raw := buildProbeOutputWithCodex(
			"old-box", "Linux", "x86_64",
			`{"version":"v0.2.3"}`,
			`{"ok":true,"providers":[{"provider":"agy","logged_in":true,"email":"a@e.com","account_id":"a1"}]}`,
			`{"ok":true,"accounts":[]}`,
			`unknown provider "codex"`,
			2,
			`{"ok":true,"summary":{"ok":25,"warn":0,"fail":0},"checks":[]}`,
			`{"dry_run":true,"mux":"rex","ok":true,"results":[],"summary":{"agy_panes":0}}`,
		)
		got := parseProbeOutput("old-box", hostCommandResult{Stdout: raw}, now)
		if got.Error != "" {
			t.Fatalf("unexpected host error on older subhop: %q", got.Error)
		}
		if got.Codex.LoggedIn || got.Codex.Status != "not logged in" {
			t.Fatalf("expected codex not logged in, got %+v", got.Codex)
		}
		if cell := formatCodexCell(got.Codex); cell != "(not logged in)" {
			t.Fatalf("formatCodexCell = %q, want (not logged in)", cell)
		}
	})
}

func TestSubhopStatuslineArgsAndSummary(t *testing.T) {
	opts, err := parseSubhopStatuslineArgs(nil)
	if err != nil || opts.lowBelowPct != 20 || opts.asJSON {
		t.Fatalf("default statusline opts = (%+v, %v)", opts, err)
	}
	opts, err = parseSubhopStatuslineArgs([]string{"--low-below", "15%", "--json", "--host", "h1,h2"})
	if err != nil || opts.lowBelowPct != 15 || !opts.asJSON || len(opts.hosts) != 2 {
		t.Fatalf("parsed statusline opts = (%+v, %v)", opts, err)
	}
	if _, err := parseSubhopStatuslineArgs([]string{"--low-below", "150"}); err == nil {
		t.Fatal("expected invalid --low-below error")
	}

	fleet := SubhopFleetStatus{
		GeneratedAt: "2026-12-09T05:45:00Z",
		OK:          true,
		Hosts: []HostSubhopStatus{
			{
				Host: "h1", Reachable: true, SubhopPresent: true,
				Agy:    SubhopAgyStatus{LoggedIn: true, Email: "a@e.com", BindingRemainingPct: ptrFloat(63)},
				Claude: SubhopClaudeStatus{LoggedIn: true, Email: "c@e.com", Status: "ok"},
				Codex:  SubhopCodexStatus{LoggedIn: true, Email: "x@e.com", BindingRemainingPct: ptrFloat(48), Status: "ok"},
				Panes:  SubhopPanesStatus{Available: true, Idle: 10, Busy: 5, Total: 20},
				Doctor: SubhopDoctorStatus{Available: true, OK: 33, Warn: 0, Fail: 0},
			},
			{
				Host: "h2", Reachable: true, SubhopPresent: true,
				Agy:    SubhopAgyStatus{LoggedIn: true, Email: "b@e.com", BindingRemainingPct: ptrFloat(15)},
				Codex:  SubhopCodexStatus{LoggedIn: true, Email: "y@e.com", BindingRemainingPct: ptrFloat(98), Status: "ok"},
				Panes:  SubhopPanesStatus{Available: true, Idle: 15, Busy: 0, Total: 15},
				Doctor: SubhopDoctorStatus{Available: true, OK: 32, Warn: 1, Fail: 0},
			},
			{
				Host: "h3", Reachable: true, SubhopPresent: true,
				Agy:    SubhopAgyStatus{LoggedIn: true, Email: "b@e.com", BindingRemainingPct: ptrFloat(18)},
				Codex:  SubhopCodexStatus{LoggedIn: false, Status: "not logged in"},
				Panes:  SubhopPanesStatus{Available: true, Idle: 10, Busy: 0, Total: 10},
				Doctor: SubhopDoctorStatus{Available: true, OK: 31, Warn: 1, Fail: 0},
			},
		},
	}

	sum := summarizeSubhopStatusline(fleet, 20)
	want := "fleet: 3/3 ok \u00b7 min agy 15% (2 low) \u00b7 codex 48% \u00b7 45 panes"
	if sum.Summary != want {
		t.Fatalf("statusline summary = %q, want %q", sum.Summary, want)
	}
	if !sum.OK || sum.HostsOK != 3 || sum.HostsTotal != 3 || sum.LowAgyHosts != 2 || sum.MinAgyHost != "h2" || sum.MinCodexHost != "h1" || sum.TotalPanes != 45 {
		t.Fatalf("unexpected statusline fields: %+v", sum)
	}

	// Degraded fleet without codex and with 1 pane (singular).
	degraded := SubhopFleetStatus{
		OK: false,
		Hosts: []HostSubhopStatus{
			{
				Host: "ok-1", Reachable: true, SubhopPresent: true,
				Agy:    SubhopAgyStatus{LoggedIn: true, Email: "a@e.com", BindingRemainingPct: ptrFloat(75)},
				Panes:  SubhopPanesStatus{Available: true, Idle: 1, Total: 1},
				Doctor: SubhopDoctorStatus{Available: true, OK: 25},
			},
			{Host: "down-1", Reachable: false, Error: "timeout"},
			{
				Host: "fail-1", Reachable: true, SubhopPresent: true,
				Doctor: SubhopDoctorStatus{Available: true, OK: 20, Fail: 1},
			},
		},
	}
	degSum := summarizeSubhopStatusline(degraded, 20)
	wantDeg := "fleet: 1/3 ok (1 down, 1 fail) \u00b7 min agy 75% \u00b7 1 pane"
	if degSum.Summary != wantDeg {
		t.Fatalf("degraded statusline = %q, want %q", degSum.Summary, wantDeg)
	}
	if strings.Contains(degSum.Summary, "\n") {
		t.Fatalf("statusline must be single-line: %q", degSum.Summary)
	}
}

func TestSubhopWatchArgsValidation(t *testing.T) {
	opts, err := parseSubhopWatchArgs(nil)
	if err != nil || opts.interval != 30*time.Second || opts.lowBelowPct != 20 {
		t.Fatalf("default watch opts = (%+v, %v)", opts, err)
	}
	opts, err = parseSubhopWatchArgs([]string{"--interval", "15s", "--low-below=15%", "--no-alt-screen", "h1"})
	if err != nil || opts.interval != 15*time.Second || opts.lowBelowPct != 15 || !opts.noAltScreen || len(opts.hosts) != 1 {
		t.Fatalf("custom watch opts = (%+v, %v)", opts, err)
	}
	for _, bad := range [][]string{
		{"--interval", "14s"},
		{"--interval=5s"},
		{"--interval", "0s"},
		{"--interval", "-10s"},
		{"--interval", "bogus"},
		{"--interval"},
	} {
		if _, err := parseSubhopWatchArgs(bad); err == nil {
			t.Errorf("parseSubhopWatchArgs(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestDiffSubhopFleetAndWatchLoop(t *testing.T) {
	tick := 0
	t0 := time.Date(2026, 12, 9, 5, 45, 0, 0, time.UTC)

	makeFrameProbe := func(host, agyEmail string, agyPct float64, codexEmail string, codexPct float64) string {
		return buildProbeOutputWithCodex(
			host, "Linux", "x86_64",
			`{"version":"v0.3.0"}`,
			fmt.Sprintf(`{"ok":true,"providers":[{"provider":"agy","logged_in":true,"email":%q,"account_id":"a1"},{"provider":"claude","logged_in":true,"email":"c@e.com","account_id":"c1"},{"provider":"codex","logged_in":true,"email":%q,"account_id":"x1"}]}`, agyEmail, codexEmail),
			fmt.Sprintf(`{"ok":true,"accounts":[{"number":1,"record":{"id":"a1","provider":"agy","email":%q},"active":true,"quota":{"binding_remaining_pct":%.1f,"buckets":[{"id":"5h","group":"Gemini","remaining_pct":%.1f,"resets_at":"2026-12-09T09:45:00Z"}]}}]}`, agyEmail, agyPct, agyPct),
			fmt.Sprintf(`{"ok":true,"accounts":[{"number":1,"record":{"id":"x1","provider":"codex","email":%q},"active":true,"quota":{"source":"cache","binding_remaining_pct":%.1f,"buckets":[{"id":"7d","group":"Codex","remaining_pct":%.1f,"resets_at":"2026-12-12T20:45:00Z"}]}}]}`, codexEmail, codexPct, codexPct),
			0,
			`{"ok":true,"summary":{"ok":33,"warn":0,"fail":0},"checks":[]}`,
			`{"dry_run":true,"mux":"rex","ok":true,"results":[],"summary":{"agy_panes":4}}`,
		)
	}

	runner := &fakeSubhopRunner{
		fn: func(ctx context.Context, host, script string) hostCommandResult {
			switch tick {
			case 0:
				return hostCommandResult{Stdout: makeFrameProbe(host, "old@e.com", 60, "cx@e.com", 50)}
			case 1:
				return hostCommandResult{Stdout: makeFrameProbe(host, "new@e.com", 85, "cx@e.com", 45)}
			default:
				return hostCommandResult{Stdout: makeFrameProbe(host, "new@e.com", 85, "cx@e.com", 45)}
			}
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var out bytes.Buffer
	err := runSubhopWatch(ctx, subhopWatchConfig{
		runner:       runner,
		hosts:        []string{"box-1"},
		opts:         subhopWatchOptions{interval: 30 * time.Second, lowBelowPct: 20, concurrency: 2},
		out:          &out,
		useAltScreen: true,
		useColor:     false,
		now: func() time.Time {
			return t0.Add(time.Duration(tick) * 30 * time.Second)
		},
		waitTick: func(ctx context.Context, d time.Duration) bool {
			if d != 30*time.Second {
				t.Errorf("waitTick interval = %s, want 30s", d)
			}
			tick++
			if tick >= 3 {
				cancel()
				return false
			}
			return true
		},
	})
	if err != nil {
		t.Fatalf("runSubhopWatch error: %v", err)
	}

	rendered := out.String()
	for _, want := range []string{
		"\x1b[?1049h\x1b[?25l", // alt-screen enter + hide cursor
		"\x1b[?25h\x1b[?1049l", // restore cursor + leave alt-screen
		"\x1b[H\x1b[2J",        // clear + home redraw
		"agy-fleet subhop watch",
		"read-only (cache)",
		"ACTIVE CODEX (RO)",
		"* box-1",
		"[acct! +25%]",
		"[-5%]",
		"CHANGES SINCE 05:45:00 (1):",
		"agy account old@e.com -> new@e.com",
		"agy 60% -> 85% (+25%)",
		"codex 50% -> 45% (-5%)",
		"CHANGES SINCE 05:45:30: none (last change at 05:45:30):",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("watch output missing %q:\n%s", want, rendered)
		}
	}

	calls := runner.allCalls()
	if len(calls) != 3 {
		t.Fatalf("expected exactly 3 batched probes (1 per host per tick), got %d", len(calls))
	}
	for _, c := range calls {
		if strings.Contains(c.script, "--refresh") {
			t.Fatalf("watch probe must NEVER pass --refresh: %s", c.script)
		}
	}

	// Direct guard against interval below minimum.
	if err := runSubhopWatch(context.Background(), subhopWatchConfig{
		runner: runner,
		hosts:  []string{"box-1"},
		opts:   subhopWatchOptions{interval: 5 * time.Second},
		out:    &bytes.Buffer{},
	}); err == nil {
		t.Fatal("expected runSubhopWatch to reject interval < 15s")
	}
}
