package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testHostUUID    = "30b8ad8c-9839-4c7c-a224-8df1c2927d59"
	testHostUUID2   = "99b8ad8c-9839-4c7c-a224-8df1c2927d59"
	testLocalUUID   = "11111111-2222-3333-4444-555555555555"
	testSessionUUID = "01a263b4-cc20-7348-b11f-f89dd9552c56"
	testSession2    = "01a263b4-aaaa-7348-b11f-f89dd9552c56"
	testWindowUUID  = "01a263b4-cc6d-75ef-9f25-adab5a7115ff"
	testWindow2     = "01a263b4-bbbb-75ef-9f25-adab5a7115ff"
	testBlockUUID   = "01a263b4-cc62-76f0-bb07-6e70f098525a"
)

func TestParseJumpTarget(t *testing.T) {
	cases := []struct {
		name    string
		query   string
		want    JumpTarget
		wantErr string
	}{
		{
			name:  "prefixed full ids",
			query: "host=kuzco-gpu-2&host_id=" + testHostUUID + "&session=session:" + testSessionUUID + "&window=window:" + testWindowUUID + "&block=block:" + testBlockUUID,
			want: JumpTarget{
				Host:      "kuzco-gpu-2",
				HostID:    testHostUUID,
				SessionID: "session:" + testSessionUUID,
				WindowID:  "window:" + testWindowUUID,
				BlockID:   "block:" + testBlockUUID,
			},
		},
		{
			name:  "bare uuids normalized with prefixes",
			query: "host_id=" + strings.ToUpper(testHostUUID) + "&session=" + testSessionUUID + "&window=" + testWindowUUID + "&block=" + testBlockUUID,
			want: JumpTarget{
				HostID:    testHostUUID,
				SessionID: "session:" + testSessionUUID,
				WindowID:  "window:" + testWindowUUID,
				BlockID:   "block:" + testBlockUUID,
			},
		},
		{
			name:  "local host with block only",
			query: "host=@local&block=block:" + testBlockUUID,
			want: JumpTarget{
				Host:    "@local",
				BlockID: "block:" + testBlockUUID,
			},
		},
		{
			name:    "reject unknown key",
			query:   "host=kuzco-gpu-2&session=" + testSessionUUID + "&cmd=whoami",
			wantErr: "unknown query parameter",
		},
		{
			name:    "reject duplicate key",
			query:   "host=a&host=b&session=" + testSessionUUID,
			wantErr: "duplicate query parameter",
		},
		{
			name:    "reject url-shaped host injection",
			query:   "host=ssh://evil.example&session=" + testSessionUUID,
			wantErr: "invalid host label",
		},
		{
			name:    "reject host with colon port",
			query:   "host=evil.example:2222&session=" + testSessionUUID,
			wantErr: "invalid host label",
		},
		{
			name:    "reject wrong prefix",
			query:   "host=kuzco-gpu-2&session=block:" + testSessionUUID,
			wantErr: "invalid session",
		},
		{
			name:    "reject malformed uuid",
			query:   "host=kuzco-gpu-2&session=session:not-a-uuid",
			wantErr: "invalid session",
		},
		{
			name:    "reject missing host and host_id",
			query:   "session=session:" + testSessionUUID,
			wantErr: "host or host_id is required",
		},
		{
			name:    "reject missing session and block",
			query:   "host=kuzco-gpu-2",
			wantErr: "session or block is required",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q, err := url.ParseQuery(tc.query)
			if err != nil {
				t.Fatalf("ParseQuery: %v", err)
			}
			got, err := ParseJumpTarget(q)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected error containing %q, got %v (target=%+v)", tc.wantErr, err, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestResolveJumpHost(t *testing.T) {
	hosts := map[string]HostTarget{
		"worker-2": {Label: "worker-2", Server: "https://worker2.ts.net:443", HostID: testHostUUID},
		"gpu-box":  {Label: "gpu-box", Server: "ssh://gpu-box", HostID: testHostUUID2},
		"no-id":    {Label: "no-id", Server: "no-id"},
	}

	t.Run("uuid wins across label rename", func(t *testing.T) {
		got, err := ResolveJumpHost(JumpTarget{Host: "old-name", HostID: testHostUUID}, testLocalUUID, "Abes-Work-MacBook-Pro.local", hosts)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if got.Server != "https://worker2.ts.net:443" || got.Label != "worker-2" || got.Local {
			t.Fatalf("unexpected resolved host: %+v", got)
		}
	})

	t.Run("rejects identity contradiction between host_id and host label", func(t *testing.T) {
		_, err := ResolveJumpHost(JumpTarget{Host: "gpu-box", HostID: testHostUUID}, testLocalUUID, "Abes-Work-MacBook-Pro.local", hosts)
		if err == nil || !strings.Contains(err.Error(), "mismatch") {
			t.Fatalf("expected mismatch error, got %v", err)
		}
	})

	t.Run("local mac match by host_id", func(t *testing.T) {
		got, err := ResolveJumpHost(JumpTarget{HostID: testLocalUUID}, testLocalUUID, "Abes-Work-MacBook-Pro.local", hosts)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if !got.Local || got.Server != "" {
			t.Fatalf("expected local server, got %+v", got)
		}
	})

	t.Run("local mac match by hostname without .local", func(t *testing.T) {
		got, err := ResolveJumpHost(JumpTarget{Host: "abes-work-macbook-pro"}, testLocalUUID, "Abes-Work-MacBook-Pro.local", hosts)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if !got.Local || got.Server != "" {
			t.Fatalf("expected local server, got %+v", got)
		}
	})

	t.Run("label match when host has no cached host_id yet", func(t *testing.T) {
		got, err := ResolveJumpHost(JumpTarget{Host: "no-id", HostID: testHostUUID2}, testLocalUUID, "mac", map[string]HostTarget{
			"no-id": {Label: "no-id", Server: "configured-no-id"},
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if got.Server != "configured-no-id" {
			t.Fatalf("expected configured server, got %+v", got)
		}
	})

	t.Run("unknown host rejected without dialing", func(t *testing.T) {
		_, err := ResolveJumpHost(JumpTarget{Host: "untrusted-host"}, testLocalUUID, "Abes-Work-MacBook-Pro.local", hosts)
		if err == nil {
			t.Fatal("expected error for unknown host")
		}
	})
}

func TestPickLocalAppClient(t *testing.T) {
	mk := func(id, kind, platform, label, node, transport, connAt string) RexClient {
		var c RexClient
		c.ClientID = id
		c.ConnectionState = "connected"
		c.ConnectedAt = connAt
		c.Info.Kind = kind
		c.Info.Platform = platform
		c.Info.Label = label
		c.Principal.Node = node
		c.Principal.Transport = transport
		return c
	}

	clients := []RexClient{
		mk("client:cli-1", "cli", "macos", "Abes-Work-MacBook-Pro", "abes-work-macbook-pro", "tailscale", "2026-12-13T12:00:00Z"),
		mk("client:app-old", "app", "macos", "Abe's Work MacBook Pro", "abes-work-macbook-pro", "tailscale", "2026-12-13T10:00:00Z"),
		mk("client:app-new", "app", "macos", "Abe's Work MacBook Pro", "abes-work-macbook-pro", "tailscale", "2026-12-13T11:30:00Z"),
		mk("client:app-other", "app", "macos", "Other Mac", "other-mac", "tailscale", "2026-12-13T12:30:00Z"),
		mk("client:ios", "app", "ios", "Abe's iPhone", "abes-iphone", "tailscale", "2026-12-13T12:45:00Z"),
	}

	got, amb := PickLocalAppClient(clients, "Abes-Work-MacBook-Pro.local", false)
	if amb || got == nil || got.ClientID != "client:app-new" {
		t.Fatalf("expected newest matching Mac app client:app-new, got %+v amb=%v", got, amb)
	}

	// Ambiguous when multiple unmatched macOS apps exist.
	got2, amb2 := PickLocalAppClient([]RexClient{
		mk("client:a", "app", "macos", "Mac A", "mac-a", "tailscale", "2026-12-13T11:00:00Z"),
		mk("client:b", "app", "macos", "Mac B", "mac-b", "tailscale", "2026-12-13T12:00:00Z"),
	}, "Third-Mac.local", false)
	if !amb2 || got2 != nil {
		t.Fatalf("expected ambiguous=true, got %+v amb=%v", got2, amb2)
	}

	// Single unmatched macOS app must NOT be picked when local Mac identity is known.
	got3, amb3 := PickLocalAppClient([]RexClient{
		mk("client:only", "app", "macos", "Studio", "studio", "tailscale", "2026-12-13T11:00:00Z"),
	}, "Third-Mac.local", false)
	if amb3 || got3 != nil {
		t.Fatalf("expected nil for mismatched Mac client, got %+v amb=%v", got3, amb3)
	}

	// Single fallback allowed only when local Mac identity is unknown (empty macHost).
	got4, amb4 := PickLocalAppClient([]RexClient{
		mk("client:only", "app", "macos", "Studio", "studio", "tailscale", "2026-12-13T11:00:00Z"),
	}, "", false)
	if amb4 || got4 == nil || got4.ClientID != "client:only" {
		t.Fatalf("expected single fallback when macHost empty, got %+v amb=%v", got4, amb4)
	}
}

type fakeJumpBackend struct {
	mu           sync.Mutex
	blockLoc     *RexBlockLocation
	blockErr     error
	sessionInfo  *RexSessionInfo
	sessionErr   error
	clients      []RexClient
	clientsErr   error
	selectErr    error
	focusErr     error
	selectCalls  []string
	focusCalls   []string
	activeCalls  int32
	maxActive    int32
	callDelay    time.Duration
}

func (f *fakeJumpBackend) trackConcurrency() func() {
	cur := atomic.AddInt32(&f.activeCalls, 1)
	for {
		prev := atomic.LoadInt32(&f.maxActive)
		if cur <= prev || atomic.CompareAndSwapInt32(&f.maxActive, prev, cur) {
			break
		}
	}
	if f.callDelay > 0 {
		time.Sleep(f.callDelay)
	}
	return func() { atomic.AddInt32(&f.activeCalls, -1) }
}

func (f *fakeJumpBackend) Whoami(ctx context.Context, server string) (*RexWhoami, error) {
	return &RexWhoami{HostID: testHostUUID}, nil
}

func (f *fakeJumpBackend) InspectBlock(ctx context.Context, server, blockID string) (*RexBlockLocation, error) {
	defer f.trackConcurrency()()
	return f.blockLoc, f.blockErr
}

func (f *fakeJumpBackend) InspectSession(ctx context.Context, server, target string) (*RexSessionInfo, error) {
	defer f.trackConcurrency()()
	return f.sessionInfo, f.sessionErr
}

func (f *fakeJumpBackend) ListClients(ctx context.Context, server string) ([]RexClient, error) {
	defer f.trackConcurrency()()
	return f.clients, f.clientsErr
}

func (f *fakeJumpBackend) SelectSession(ctx context.Context, server, clientID, sessionID, windowID string) error {
	defer f.trackConcurrency()()
	f.mu.Lock()
	f.selectCalls = append(f.selectCalls, server+"|"+clientID+"|"+sessionID+"|"+windowID)
	f.mu.Unlock()
	return f.selectErr
}

func (f *fakeJumpBackend) Focus(ctx context.Context, server, sessionID, targetID string) error {
	defer f.trackConcurrency()()
	f.mu.Lock()
	f.focusCalls = append(f.focusCalls, server+"|"+sessionID+"|"+targetID)
	f.mu.Unlock()
	return f.focusErr
}

func newTestJumpDaemon(t *testing.T, backend jumpRexBackend) (*Daemon, *int32) {
	t.Helper()
	d := NewDaemon(DaemonConfig{
		ListenAddr: "127.0.0.1:7619",
		StateDir:   t.TempDir(),
		NoBrowser:  true,
		NoNotify:   true,
	}, nil)
	d.macHost = "Abes-Work-MacBook-Pro.local"
	d.localHostID = testLocalUUID
	d.jumpBackend = backend
	var activated int32
	d.activateAppFn = func() error {
		atomic.AddInt32(&activated, 1)
		return nil
	}
	d.hosts["worker-2"] = &hostSupervisor{label: "worker-2", server: "https://worker2.ts.net:443", hostID: testHostUUID}
	d.hostState["worker-2"] = &HostState{Label: "worker-2", Server: "https://worker2.ts.net:443", HostID: testHostUUID}
	return d, &activated
}

func testMacClient() RexClient {
	var c RexClient
	c.ClientID = "client:mac-1"
	c.ConnectionState = "connected"
	c.ConnectedAt = "2026-12-13T12:00:00Z"
	c.Info.Kind = "app"
	c.Info.Platform = "macos"
	c.Info.Label = "Abe's Work MacBook Pro"
	c.Principal.Node = "abes-work-macbook-pro"
	return c
}

func TestExecuteJump_FollowsMovedBlockAndFallbacks(t *testing.T) {
	t.Run("follows moved block to new session and window", func(t *testing.T) {
		fb := &fakeJumpBackend{
			blockLoc: &RexBlockLocation{
				SessionID: "session:" + testSession2,
				WindowID:  "window:" + testWindow2,
				BlockID:   "block:" + testBlockUUID,
			},
			sessionInfo: &RexSessionInfo{
				SessionID: "session:" + testSession2,
				Label:     "moved-session",
				Windows:   []RexWindowInfo{{WindowID: "window:" + testWindow2, Label: "moved-tab"}},
			},
			clients: []RexClient{testMacClient()},
		}
		d, activated := newTestJumpDaemon(t, fb)
		res := d.executeJump(context.Background(), JumpTarget{
			Host:      "worker-2",
			HostID:    testHostUUID,
			SessionID: "session:" + testSessionUUID,
			WindowID:  "window:" + testWindowUUID,
			BlockID:   "block:" + testBlockUUID,
		})
		if !res.OK || res.StatusCode != http.StatusOK {
			t.Fatalf("expected OK, got %+v", res)
		}
		if len(fb.selectCalls) != 1 || !strings.Contains(fb.selectCalls[0], "session:"+testSession2+"|window:"+testWindow2) {
			t.Fatalf("expected select on moved session/window, got %v", fb.selectCalls)
		}
		if len(fb.focusCalls) != 1 || !strings.Contains(fb.focusCalls[0], "block:"+testBlockUUID) {
			t.Fatalf("expected focus on block, got %v", fb.focusCalls)
		}
		if atomic.LoadInt32(activated) != 1 {
			t.Fatalf("expected activateAppFn called once, got %d", *activated)
		}
	})

	t.Run("falls back to window when block is closed", func(t *testing.T) {
		fb := &fakeJumpBackend{
			blockErr: errors.New("block not found"),
			sessionInfo: &RexSessionInfo{
				SessionID: "session:" + testSessionUUID,
				Label:     "rex links",
				Windows:   []RexWindowInfo{{WindowID: "window:" + testWindowUUID, Label: "tab-1"}},
			},
			clients: []RexClient{testMacClient()},
		}
		d, _ := newTestJumpDaemon(t, fb)
		res := d.executeJump(context.Background(), JumpTarget{
			Host:      "worker-2",
			SessionID: "session:" + testSessionUUID,
			WindowID:  "window:" + testWindowUUID,
			BlockID:   "block:" + testBlockUUID,
		})
		if !res.OK || !strings.Contains(res.FallbackNote, "Pane closed") {
			t.Fatalf("expected window fallback, got %+v", res)
		}
		if len(fb.selectCalls) != 1 || !strings.HasSuffix(fb.selectCalls[0], "|window:"+testWindowUUID) {
			t.Fatalf("unexpected selectCalls: %v", fb.selectCalls)
		}
	})

	t.Run("returns 410 Gone when session closed", func(t *testing.T) {
		fb := &fakeJumpBackend{
			blockErr:   errors.New("block not found"),
			sessionErr: errors.New("session not found"),
		}
		d, activated := newTestJumpDaemon(t, fb)
		res := d.executeJump(context.Background(), JumpTarget{
			Host:      "worker-2",
			SessionID: "session:" + testSessionUUID,
			BlockID:   "block:" + testBlockUUID,
		})
		if res.OK || res.StatusCode != http.StatusGone {
			t.Fatalf("expected 410 Gone, got %+v", res)
		}
		if atomic.LoadInt32(activated) != 0 {
			t.Fatalf("expected no app activation on 410, got %d", *activated)
		}
	})

	t.Run("handles Remote Control disabled cleanly", func(t *testing.T) {
		fb := &fakeJumpBackend{
			blockLoc: &RexBlockLocation{
				SessionID: "session:" + testSessionUUID,
				WindowID:  "window:" + testWindowUUID,
				BlockID:   "block:" + testBlockUUID,
			},
			sessionInfo: &RexSessionInfo{SessionID: "session:" + testSessionUUID, Label: "rex links"},
			clients:     []RexClient{testMacClient()},
			selectErr:   errors.New("Remote Control is disabled on this client"),
		}
		d, _ := newTestJumpDaemon(t, fb)
		res := d.executeJump(context.Background(), JumpTarget{
			Host:      "worker-2",
			SessionID: "session:" + testSessionUUID,
			BlockID:   "block:" + testBlockUUID,
		})
		if res.OK || !res.RemoteControlBlocked {
			t.Fatalf("expected RemoteControlBlocked=true, got %+v", res)
		}
		if len(fb.focusCalls) != 1 {
			t.Fatalf("expected server-side focus still attempted, got %v", fb.focusCalls)
		}
	})

	t.Run("does not focus when no matching client connected", func(t *testing.T) {
		fb := &fakeJumpBackend{
			blockLoc: &RexBlockLocation{
				SessionID: "session:" + testSessionUUID,
				WindowID:  "window:" + testWindowUUID,
				BlockID:   "block:" + testBlockUUID,
			},
			sessionInfo: &RexSessionInfo{SessionID: "session:" + testSessionUUID, Label: "rex links"},
			clients:     nil,
		}
		d, activated := newTestJumpDaemon(t, fb)
		res := d.executeJump(context.Background(), JumpTarget{
			Host:      "worker-2",
			SessionID: "session:" + testSessionUUID,
			BlockID:   "block:" + testBlockUUID,
		})
		if res.OK || res.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 with OK=false, got %+v", res)
		}
		if len(fb.focusCalls) != 0 {
			t.Fatalf("expected zero focus calls when client==nil, got %v", fb.focusCalls)
		}
		if atomic.LoadInt32(activated) != 0 {
			t.Fatalf("expected zero activations when client==nil, got %d", *activated)
		}
	})

	t.Run("reports focus failure instead of falsely claiming success", func(t *testing.T) {
		fb := &fakeJumpBackend{
			blockLoc: &RexBlockLocation{
				SessionID: "session:" + testSessionUUID,
				WindowID:  "window:" + testWindowUUID,
				BlockID:   "block:" + testBlockUUID,
			},
			sessionInfo: &RexSessionInfo{SessionID: "session:" + testSessionUUID, Label: "rex links"},
			clients:     []RexClient{testMacClient()},
			focusErr:    errors.New("pane busy"),
		}
		d, _ := newTestJumpDaemon(t, fb)
		res := d.executeJump(context.Background(), JumpTarget{
			Host:      "worker-2",
			SessionID: "session:" + testSessionUUID,
			BlockID:   "block:" + testBlockUUID,
		})
		if res.OK || !strings.Contains(res.Message, "pane busy") {
			t.Fatalf("expected focus error surfaced with OK=false, got %+v", res)
		}
	})

	t.Run("omits CLIHint when host is unresolved", func(t *testing.T) {
		fb := &fakeJumpBackend{}
		d, _ := newTestJumpDaemon(t, fb)
		res := d.executeJump(context.Background(), JumpTarget{
			Host:      "unknown-host",
			SessionID: "session:" + testSessionUUID,
		})
		if res.StatusCode != http.StatusNotFound || res.CLIHint != "" {
			t.Fatalf("expected 404 with empty CLIHint for unresolved host, got %+v", res)
		}
	})

	t.Run("serializes concurrent jumps", func(t *testing.T) {
		fb := &fakeJumpBackend{
			blockLoc: &RexBlockLocation{
				SessionID: "session:" + testSessionUUID,
				WindowID:  "window:" + testWindowUUID,
				BlockID:   "block:" + testBlockUUID,
			},
			sessionInfo: &RexSessionInfo{SessionID: "session:" + testSessionUUID},
			clients:     []RexClient{testMacClient()},
			callDelay:   15 * time.Millisecond,
		}
		d, _ := newTestJumpDaemon(t, fb)
		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = d.executeJump(context.Background(), JumpTarget{
					Host:      "worker-2",
					SessionID: "session:" + testSessionUUID,
					BlockID:   "block:" + testBlockUUID,
				})
			}()
		}
		wg.Wait()
		if got := atomic.LoadInt32(&fb.maxActive); got != 1 {
			t.Fatalf("expected serialized jumps (maxActive=1), got %d", got)
		}
	})
}

func TestJumpHTTPGuardsAndNonceFlow(t *testing.T) {
	fb := &fakeJumpBackend{
		blockLoc: &RexBlockLocation{
			SessionID: "session:" + testSessionUUID,
			WindowID:  "window:" + testWindowUUID,
			BlockID:   "block:" + testBlockUUID,
		},
		sessionInfo: &RexSessionInfo{SessionID: "session:" + testSessionUUID, Label: "rex links"},
		clients:     []RexClient{testMacClient()},
	}
	d, _ := newTestJumpDaemon(t, fb)

	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", d.handleStatusAPI)
	mux.HandleFunc("/jump", d.handleJump)
	mux.HandleFunc("/jump/exec", d.handleJumpExec)
	handler := d.withLoopbackHostGuard(mux)

	validPath := "/jump?host=worker-2&host_id=" + testHostUUID + "&session=session:" + testSessionUUID + "&block=block:" + testBlockUUID

	// 1. DNS rebinding blocked on ALL routes including /api/status.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://evil.example:7619/api/status", nil)
	req.Host = "evil.example:7619"
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on DNS rebinding Host header, got %d", rec.Code)
	}

	// 2. Subresource (<img>) and prefetch blocked on /jump with zero side effects.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7619"+validPath, nil)
	req.Header.Set("Sec-Fetch-Dest", "image")
	req.Header.Set("Sec-Fetch-Mode", "no-cors")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Sec-Fetch-Dest: image, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7619"+validPath, nil)
	req.Header.Set("Sec-Purpose", "prefetch")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for prefetch, got %d", rec.Code)
	}

	// 3. Untrusted cross-site Referer requires manual confirmation (no auto-submit).
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7619"+validPath, nil)
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Referer", "https://untrusted.example/phish")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 confirm page, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), `.submit()`) {
		t.Fatalf("expected manual confirmation without auto-submit for untrusted referer")
	}

	// 3b. Cross-site navigation WITHOUT Sec-Fetch-User: ?1 must NOT auto-submit (blocks drive-by redirects).
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7619"+validPath, nil)
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 confirm page, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), `.submit()`) {
		t.Fatalf("expected manual confirmation without auto-submit when Sec-Fetch-User missing")
	}

	// 4. User-clicked GitHub navigation auto-submits with single-use token, and GET performs zero side effects.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7619"+validPath, nil)
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Sec-Fetch-User", "?1")
	req.Header.Set("Referer", "https://github.com/context-labs/monorepo/pull/13157")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 gate page, got %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `.submit()`) {
		t.Fatalf("expected auto-submit script for GitHub navigation")
	}
	if len(fb.selectCalls) != 0 {
		t.Fatalf("GET /jump must have zero side effects, got %v", fb.selectCalls)
	}

	m := regexp.MustCompile(`name="token" value="([0-9a-f]+)"`).FindStringSubmatch(body)
	if len(m) != 2 {
		t.Fatalf("failed to extract jump token from body: %s", body)
	}
	tok := m[1]

	// 5. POST /jump/exec rejects wrong Origin.
	form := url.Values{"token": {tok}}.Encode()
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7619/jump/exec", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for bad Origin, got %d", rec.Code)
	}

	// 6. POST /jump/exec with valid Origin succeeds once, then replay returns 410 Gone.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7619/jump/exec", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://127.0.0.1:7619")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid jump exec, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(fb.selectCalls) != 1 {
		t.Fatalf("expected 1 select call, got %v", fb.selectCalls)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7619/jump/exec", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://127.0.0.1:7619")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusGone {
		t.Fatalf("expected 410 on replayed single-use token, got %d", rec.Code)
	}
}

func TestExtractCallbacks_ExcludesRexLinkDaemonURLs(t *testing.T) {
	jumpURL := BuildJumpURL("http://127.0.0.1:7619", JumpTarget{
		Host:      "worker-2",
		HostID:    testHostUUID,
		SessionID: "session:" + testSessionUUID,
		BlockID:   "block:" + testBlockUUID,
	})
	cb := ExtractCallbacks(jumpURL)
	if cb.DirectLocalhost || len(cb.Ports) != 0 {
		t.Fatalf("expected rex-link jump URL excluded from callback port forwarding, got %+v", cb)
	}
	if cb.ServiceName != "rex-link" {
		t.Fatalf("expected ServiceName=rex-link, got %q", cb.ServiceName)
	}

	// Nested jump URL inside a redirect query param must also be excluded, and custom daemon port respected.
	wrapped := "https://example.com/go?next=" + url.QueryEscape(jumpURL)
	cbNested := ExtractCallbacks(wrapped)
	if cbNested.IsOAuthCallback || len(cbNested.Ports) != 0 {
		t.Fatalf("expected nested rex-link jump URL excluded, got %+v", cbNested)
	}

	customJump := BuildJumpURL("http://127.0.0.1:8765", JumpTarget{
		Host:      "worker-2",
		HostID:    testHostUUID,
		SessionID: "session:" + testSessionUUID,
	})
	cbCustom := ExtractCallbacksWithDaemonPort(customJump, 8765)
	if cbCustom.DirectLocalhost || len(cbCustom.Ports) != 0 {
		t.Fatalf("expected custom daemon port jump URL excluded, got %+v", cbCustom)
	}
}

func TestHardeningHelpers(t *testing.T) {
	// Loopback bind guard rejects 0.0.0.0 and LAN IPs.
	for _, bad := range []string{"0.0.0.0:7619", "[::]:7619", "192.168.1.5:7619", ":7619", "not-an-addr"} {
		if isLoopbackBindAddr(bad) {
			t.Fatalf("expected non-loopback bind addr rejected: %q", bad)
		}
	}
	for _, okAddr := range []string{"127.0.0.1:7619", "localhost:7619", "[::1]:7619"} {
		if !isLoopbackBindAddr(okAddr) {
			t.Fatalf("expected loopback bind addr accepted: %q", okAddr)
		}
	}

	// Shell quoting escapes unsafe host labels cleanly.
	hint := buildJumpCLIHint("host;rm -rf /", "session:"+testSessionUUID, "", "")
	if !strings.Contains(hint, `'host;rm -rf /'`) {
		t.Fatalf("expected shell-quoted host in CLIHint, got %q", hint)
	}

	// BuildJumpURL omits invalid host labels (with spaces / URLs) when host_id is valid so ParseJumpTarget succeeds.
	u := BuildJumpURL("http://127.0.0.1:7619", JumpTarget{
		Host:      "Abe's Mac Studio",
		HostID:    testHostUUID,
		SessionID: "session:" + testSessionUUID,
	})
	parsedURL, err := url.Parse(u)
	if err != nil {
		t.Fatalf("parse built jump url: %v", err)
	}
	if parsedURL.Query().Get("host") != "" {
		t.Fatalf("expected invalid host label omitted when host_id present, got %s", u)
	}
	if _, err := ParseJumpTarget(parsedURL.Query()); err != nil {
		t.Fatalf("built jump url must pass ParseJumpTarget: %v (%s)", err, u)
	}

	// BuildRecordJumpURL omits invalid RexHost with spaces when HostID is valid.
	ru := BuildRecordJumpURL(LinkRecord{
		RexHost:   "https://worker.ts.net:443",
		HostID:    testHostUUID,
		SessionID: "session:" + testSessionUUID,
	})
	if ru == "" || strings.Contains(ru, "https") {
		t.Fatalf("unexpected record jump url: %q", ru)
	}
}

func TestCollectProvenance_PreservesRexBlockWhenWhoamiFails(t *testing.T) {
	tmp := t.TempDir()
	fakeRex := filepath.Join(tmp, "rex")
	if err := os.WriteFile(fakeRex, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatalf("write failing fake rex: %v", err)
	}
	t.Setenv("REX_BIN_DIR", tmp)
	t.Setenv("REX_BLOCK", "block:"+testBlockUUID)
	t.Setenv("REX_LINK_BRIDGE_SOCK", filepath.Join(tmp, "missing-bridge.sock"))

	info := collectProvenance(context.Background())
	if info.Mux != "rex" || info.BlockID != "block:"+testBlockUUID || info.JumpURL == "" {
		t.Fatalf("expected block-only Rex provenance preserved when whoami fails, got %+v", info)
	}
}

func TestCollectProvenance_FakeRex(t *testing.T) {
	tmp := t.TempDir()
	fakeRex := filepath.Join(tmp, "rex")
	script := `#!/bin/sh
case "$*" in
  *"whoami --json"*)
    printf '{"host_id":"` + testHostUUID + `","session_id":"session:` + testSessionUUID + `","window_id":"window:` + testWindowUUID + `","block_id":"block:` + testBlockUUID + `"}\n'
    ;;
  *"session inspect"*)
    printf '{"session_id":"session:` + testSessionUUID + `","label":"wave [12]","windows":[{"window_id":"window:` + testWindowUUID + `","label":"playground","layers":[{"blocks":[{"block_id":"block:` + testBlockUUID + `"}]}]}]}\n'
    ;;
  *)
    echo "unexpected args: $*" >&2
    exit 1
    ;;
esac
`
	if err := os.WriteFile(fakeRex, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake rex: %v", err)
	}

	t.Setenv("REX_BIN_DIR", tmp)
	t.Setenv("REX_BLOCK", "block:"+testBlockUUID)
	t.Setenv("REX_LINK_BRIDGE_SOCK", filepath.Join(tmp, "missing-bridge.sock"))

	info := collectProvenance(context.Background())
	if info.Mux != "rex" || info.HostID != testHostUUID || info.SessionLabel != "wave [12]" || info.WindowLabel != "playground" {
		t.Fatalf("unexpected provenance: %+v", info)
	}
	if !strings.Contains(info.JumpURL, "http://127.0.0.1:7619/jump?") || !strings.Contains(info.JumpURL, "host_id="+testHostUUID) {
		t.Fatalf("unexpected jump url: %s", info.JumpURL)
	}
	// Markdown label must escape brackets.
	if !strings.Contains(info.Markdown, `[wave \[12\] / playground](http://127.0.0.1:7619/jump?`) {
		t.Fatalf("unexpected markdown escaping: %s", info.Markdown)
	}

	// Verify round-trip JSON output parses cleanly.
	raw, err := json.Marshal(info)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(raw), `"jump_url"`) {
		t.Fatalf("missing jump_url in JSON: %s", string(raw))
	}

	// Also confirm /jump URL parses back identically via ParseJumpTarget.
	parsedURL, err := url.Parse(info.JumpURL)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	jt, err := ParseJumpTarget(parsedURL.Query())
	if err != nil {
		t.Fatalf("ParseJumpTarget round-trip: %v", err)
	}
	if jt.HostID != testHostUUID || jt.SessionID != "session:"+testSessionUUID || jt.WindowID != "window:"+testWindowUUID || jt.BlockID != "block:"+testBlockUUID {
		t.Fatalf("round-trip mismatch: %+v", jt)
	}
	_ = io.Discard
}

func TestLiveRex_WhoamiInspectAndClientPick(t *testing.T) {
	if os.Getenv("REX_BLOCK") == "" {
		t.Skip("REX_BLOCK not set")
	}
	rex, err := NewRexCLI(t.TempDir())
	if err != nil {
		t.Skipf("rex CLI unavailable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	w, err := rex.Whoami(ctx, "")
	if err != nil {
		t.Skipf("live rex whoami failed: %v", err)
	}
	if w.HostID == "" || w.SessionID == "" || w.BlockID == "" {
		t.Fatalf("expected non-empty host/session/block IDs from live whoami, got %+v", w)
	}
	loc, err := rex.InspectBlock(ctx, "", w.BlockID)
	if err != nil {
		t.Fatalf("InspectBlock(%s): %v", w.BlockID, err)
	}
	if loc.SessionID != w.SessionID || loc.WindowID != w.WindowID {
		t.Fatalf("InspectBlock mismatch: loc=%+v whoami=%+v", loc, w)
	}
	sInfo, err := rex.InspectSession(ctx, "", w.SessionID)
	if err != nil {
		t.Fatalf("InspectSession(%s): %v", w.SessionID, err)
	}
	if sInfo.SessionID != w.SessionID || len(sInfo.Windows) == 0 {
		t.Fatalf("unexpected InspectSession result: %+v", sInfo)
	}
	clients, err := rex.ListClients(ctx, "")
	if err != nil {
		t.Fatalf("ListClients: %v", err)
	}
	if len(clients) == 0 {
		t.Fatalf("expected at least 1 connected client (this CLI)")
	}
}

