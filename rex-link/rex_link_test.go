package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const sampleSlackOAuthURL = "https://acme.slack.com/oauth?client_id=1111111111.2222222222&scope=canvases%3Aread+channels%3Aread&user_scope=&redirect_uri=http%3A%2F%2Flocalhost%3A3118%2Fcallback&state=00000000-1111-2222-3333-444444444444&granular_bot_scope=1&response_type=code"

func TestExtractCallbacks_SlackExactURL(t *testing.T) {
	cb := ExtractCallbacks(sampleSlackOAuthURL)
	if !cb.IsOAuthCallback {
		t.Fatalf("expected IsOAuthCallback=true, got %+v", cb)
	}
	if cb.DirectLocalhost {
		t.Fatalf("expected DirectLocalhost=false, got %+v", cb)
	}
	if len(cb.Ports) != 1 || cb.Ports[0] != 3118 {
		t.Fatalf("expected ports [3118], got %v", cb.Ports)
	}
	if cb.State != "00000000-1111-2222-3333-444444444444" {
		t.Fatalf("unexpected state %q", cb.State)
	}
	if cb.ServiceName != "Slack OAuth" {
		t.Fatalf("unexpected service name %q", cb.ServiceName)
	}
}

func TestExtractCallbacks_Cases(t *testing.T) {
	cases := []struct {
		name        string
		rawURL      string
		wantPorts   []int
		wantState   string
		wantDirect  bool
		wantOAuth   bool
		wantAuth    bool
		wantService string
	}{
		{
			name:        "direct localhost",
			rawURL:      "http://localhost:8080/dashboard",
			wantPorts:   []int{8080},
			wantDirect:  true,
			wantService: "localhost:8080",
		},
		{
			name:        "direct ipv4 loopback",
			rawURL:      "http://127.0.0.1:3000/app",
			wantPorts:   []int{3000},
			wantDirect:  true,
			wantService: "localhost:3000",
		},
		{
			name:        "direct ipv6 loopback",
			rawURL:      "http://[::1]:5173/",
			wantPorts:   []int{5173},
			wantDirect:  true,
			wantService: "localhost:5173",
		},
		{
			name:        "nested double-encoded redirect_uri",
			rawURL:      "https://auth.example.com/login?returnTo=" + url.QueryEscape("https://auth.example.com/oauth?redirect_uri="+url.QueryEscape("http://127.0.0.1:4411/cb")+"&state=nested-st"),
			wantPorts:   []int{4411},
			wantState:   "nested-st",
			wantOAuth:   true,
			wantAuth:    true,
			wantService: "auth.example.com",
		},
		{
			name:        "plain github PR url",
			rawURL:      "https://github.com/example-org/example-repo/pull/123",
			wantPorts:   nil,
			wantService: "GitHub",
		},
		{
			name:        "auth url without redirect_uri",
			rawURL:      "https://accounts.google.com/o/oauth2/v2/auth?client_id=abc&state=gstate",
			wantPorts:   nil,
			wantState:   "gstate",
			wantAuth:    true,
			wantService: "Google OAuth",
		},
		{
			name:        "localhost without explicit port ignored",
			rawURL:      "http://localhost/callback",
			wantPorts:   nil,
			wantService: "localhost",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ExtractCallbacks(tc.rawURL)
			if len(got.Ports) != len(tc.wantPorts) {
				t.Fatalf("ports got %v want %v", got.Ports, tc.wantPorts)
			}
			for i := range got.Ports {
				if got.Ports[i] != tc.wantPorts[i] {
					t.Fatalf("ports[%d] got %d want %d", i, got.Ports[i], tc.wantPorts[i])
				}
			}
			if got.State != tc.wantState {
				t.Fatalf("state got %q want %q", got.State, tc.wantState)
			}
			if got.DirectLocalhost != tc.wantDirect {
				t.Fatalf("DirectLocalhost got %v want %v", got.DirectLocalhost, tc.wantDirect)
			}
			if got.IsOAuthCallback != tc.wantOAuth {
				t.Fatalf("IsOAuthCallback got %v want %v", got.IsOAuthCallback, tc.wantOAuth)
			}
			if tc.wantAuth && !got.IsAuthLike {
				t.Fatalf("expected IsAuthLike=true")
			}
			if tc.wantService != "" && got.ServiceName != tc.wantService {
				t.Fatalf("service got %q want %q", got.ServiceName, tc.wantService)
			}
		})
	}
}

type mockTunnel struct {
	sock   string
	done   chan struct{}
	once   sync.Once
	closed bool
	mu     sync.Mutex
}

func newMockTunnel(sock string) *mockTunnel {
	return &mockTunnel{sock: sock, done: make(chan struct{})}
}

func (m *mockTunnel) SocketPath() string { return m.sock }
func (m *mockTunnel) Done() <-chan struct{} { return m.done }
func (m *mockTunnel) Close() error {
	m.once.Do(func() {
		m.mu.Lock()
		m.closed = true
		m.mu.Unlock()
		close(m.done)
	})
	return nil
}
func (m *mockTunnel) isClosed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closed
}

func startUnixHTTPBackend(t *testing.T, label string) string {
	t.Helper()
	// Use /tmp short path to stay well under Unix socket length limits.
	dir, err := os.MkdirTemp("/tmp", "rlt-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "b.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"backend": label,
				"path":    r.URL.Path,
				"state":   r.URL.Query().Get("state"),
				"code":    r.URL.Query().Get("code"),
			})
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return sock
}

func pickFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestCallbackMux_MultiHostSamePortStateRouting(t *testing.T) {
	sockA := startUnixHTTPBackend(t, "worker-a")
	sockB := startUnixHTTPBackend(t, "worker-b")

	var tunMu sync.Mutex
	tunnels := map[string]*mockTunnel{}
	factory := func(ctx context.Context, host string, remotePort int) (TunnelHandle, error) {
		tunMu.Lock()
		defer tunMu.Unlock()
		sock := sockA
		if host == "worker-b" {
			sock = sockB
		}
		mt := newMockTunnel(sock)
		tunnels[host] = mt
		return mt, nil
	}

	var delivMu sync.Mutex
	var deliveries []DeliveryEvent
	mux := NewCallbackMux(factory, func(ev DeliveryEvent) {
		delivMu.Lock()
		deliveries = append(deliveries, ev)
		delivMu.Unlock()
	})
	defer mux.Close()

	port := pickFreePort(t)
	rA, err := mux.Register(context.Background(), RouteRequest{
		Host:       "worker-a",
		RemotePort: 3118,
		LocalPort:  port,
		State:      "state-AAA",
	})
	if err != nil {
		t.Fatalf("register A: %v", err)
	}
	rB, err := mux.Register(context.Background(), RouteRequest{
		Host:       "worker-b",
		RemotePort: 3118,
		LocalPort:  port,
		State:      "state-BBB",
	})
	if err != nil {
		t.Fatalf("register B: %v", err)
	}

	// Single keep-alive HTTP client hitting the exact same localhost:<port> for both hosts.
	client := &http.Client{Timeout: 5 * time.Second}
	call := func(q string) (map[string]string, string) {
		resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/callback%s", port, q))
		if err != nil {
			t.Fatalf("GET %s: %v", q, err)
		}
		defer resp.Body.Close()
		var out map[string]string
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return out, resp.Header.Get("X-Rex-Link-Host")
	}

	gotA, hdrA := call("?code=cA&state=state-AAA")
	if gotA["backend"] != "worker-a" || hdrA != "worker-a" {
		t.Fatalf("state-AAA routed wrong: body=%v hdr=%q", gotA, hdrA)
	}
	gotB, hdrB := call("?code=cB&state=state-BBB")
	if gotB["backend"] != "worker-b" || hdrB != "worker-b" {
		t.Fatalf("state-BBB routed wrong: body=%v hdr=%q", gotB, hdrB)
	}
	// Missing state falls back to newest registered route (worker-b).
	gotFallback, _ := call("?code=cNone")
	if gotFallback["backend"] != "worker-b" {
		t.Fatalf("fallback routed wrong: %v", gotFallback)
	}

	delivMu.Lock()
	if len(deliveries) != 3 {
		t.Fatalf("expected 3 deliveries, got %d", len(deliveries))
	}
	delivMu.Unlock()

	// Cancelling worker-a closes only worker-a tunnel; worker-b stays live.
	if !mux.Cancel(rA.ID) {
		t.Fatalf("cancel A returned false")
	}
	tunMu.Lock()
	if !tunnels["worker-a"].isClosed() {
		t.Fatalf("expected worker-a tunnel closed")
	}
	if tunnels["worker-b"].isClosed() {
		t.Fatalf("expected worker-b tunnel still open")
	}
	tunMu.Unlock()

	// Cancelling worker-b closes worker-b tunnel and releases local port.
	if !mux.Cancel(rB.ID) {
		t.Fatalf("cancel B returned false")
	}
	tunMu.Lock()
	if !tunnels["worker-b"].isClosed() {
		t.Fatalf("expected worker-b tunnel closed")
	}
	tunMu.Unlock()

	// Verify port is released and can be rebound.
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("expected port %d released after cancel: %v", port, err)
	}
	_ = ln.Close()
}

func TestCallbackMux_RawTCPPassthrough(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "rlt-tcp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "echo.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 32)
		n, _ := conn.Read(buf)
		_, _ = conn.Write(append([]byte("ECHO:"), buf[:n]...))
	}()

	mux := NewCallbackMux(func(ctx context.Context, host string, remotePort int) (TunnelHandle, error) {
		return newMockTunnel(sock), nil
	}, nil)
	defer mux.Close()

	port := pickFreePort(t)
	if _, err := mux.Register(context.Background(), RouteRequest{
		Host:       "tls-host",
		RemotePort: 8443,
		LocalPort:  port,
	}); err != nil {
		t.Fatal(err)
	}

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Simulate non-HTTP binary TLS ClientHello header.
	payload := []byte{0x16, 0x03, 0x01, 0x00, 0x05, 'h', 'e', 'l', 'l', 'o'}
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	want := append([]byte("ECHO:"), payload...)
	if !bytes.Equal(got, want) {
		t.Fatalf("raw tcp got %q want %q", got, want)
	}
}

func TestCallbackMux_PortConflictAndReap(t *testing.T) {
	// Hold a port to trigger PortConflictError.
	blocker, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	busyPort := blocker.Addr().(*net.TCPAddr).Port

	var tun *mockTunnel
	mux := NewCallbackMux(func(ctx context.Context, host string, remotePort int) (TunnelHandle, error) {
		tun = newMockTunnel("/tmp/unused.sock")
		return tun, nil
	}, nil)
	defer mux.Close()

	_, err = mux.Register(context.Background(), RouteRequest{
		Host:       "host-1",
		RemotePort: 3118,
		LocalPort:  busyPort,
	})
	var pce *PortConflictError
	if !errors.As(err, &pce) {
		t.Fatalf("expected PortConflictError, got %v", err)
	}
	if tun == nil || !tun.isClosed() {
		t.Fatalf("expected unused tunnel closed on port conflict")
	}

	// Verify reaper expires a short-TTL route and closes listener + tunnel.
	freePort := pickFreePort(t)
	now := time.Now()
	var nowMu sync.Mutex
	mux.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	if _, err := mux.Register(context.Background(), RouteRequest{
		Host:       "host-2",
		RemotePort: 3118,
		LocalPort:  freePort,
		TTL:        10 * time.Second,
	}); err != nil {
		t.Fatal(err)
	}
	nowMu.Lock()
	now = now.Add(15 * time.Second)
	nowMu.Unlock()
	mux.reapOnce()

	if len(mux.ListRoutes()) != 0 {
		t.Fatalf("expected 0 routes after reap, got %d", len(mux.ListRoutes()))
	}
	if !tun.isClosed() {
		t.Fatalf("expected tunnel closed after reap")
	}
}

func TestParseRexEventLine(t *testing.T) {
	clickJSON := `{"type":"session_event","payload":{"session_id":"sess-1","event":{"type":"block_event","payload":{"block_id":"blk-9","creator_name":"com.superlogical.terminal","name":"url_clicked","payload":{"url":"http://localhost:8080/foo"}}}}}`
	ev, ok := parseRexEventLine([]byte(clickJSON))
	if !ok {
		t.Fatal("expected ok")
	}
	if ev.Type != "block_event" || ev.EventName != "url_clicked" || ev.SessionID != "sess-1" || ev.BlockID != "blk-9" || ev.URL != "http://localhost:8080/foo" {
		t.Fatalf("unexpected click event: %+v", ev)
	}

	scJSON := `{"type":"session_created","payload":{"session":{"session_id":"sess-2"}}}`
	ev2, ok := parseRexEventLine([]byte(scJSON))
	if !ok || ev2.Type != "session_created" || ev2.SessionID != "sess-2" {
		t.Fatalf("unexpected session_created: %+v", ev2)
	}

	hcJSON := `{"type":"hosts_changed","payload":{}}`
	ev3, ok := parseRexEventLine([]byte(hcJSON))
	if !ok || ev3.Type != "hosts_changed" {
		t.Fatalf("unexpected hosts_changed: %+v", ev3)
	}
}

func TestLabelFromArgv(t *testing.T) {
	if got := labelFromArgv("node", []string{"node", "/home/abe/.npm/_npx/123/node_modules/.bin/mcp-remote", "https://mcp.slack.com/mcp", "3118"}); got != "mcp-remote" {
		t.Fatalf("got %q want mcp-remote", got)
	}
	if got := labelFromArgv("sh", []string{"sh", "-c", "mcp-remote https://mcp.slack.com/mcp 3118"}); got != "mcp-remote" {
		t.Fatalf("got %q want mcp-remote", got)
	}
	if got := labelFromArgv("antigravity", []string{"/usr/local/bin/antigravity"}); got != "antigravity" {
		t.Fatalf("got %q want antigravity", got)
	}
}

func TestFindExactCaseRexBinaryAndPlist(t *testing.T) {
	root := t.TempDir()
	// Capitalized GUI binary must be ignored; exact lowercase "rex" must be found.
	macOSDir := filepath.Join(root, "MacOS")
	helperDir := filepath.Join(root, "Helpers", "Rex Server.app", "Contents", "MacOS")
	if err := os.MkdirAll(macOSDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(helperDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(macOSDir, "Rex"), []byte("gui"), 0o755); err != nil {
		t.Fatal(err)
	}
	wantBin := filepath.Join(helperDir, "rex")
	if err := os.WriteFile(wantBin, []byte("cli"), 0o755); err != nil {
		t.Fatal(err)
	}

	got := findExactCaseRexBinary(root, func(p string) bool {
		info, err := os.Stat(p)
		return err == nil && info.Mode()&0o111 != 0
	})
	if got != wantBin {
		t.Fatalf("findExactCaseRexBinary got %q want %q", got, wantBin)
	}

	plist := launchAgentPlist("/Users/test", "/Users/test/.local/bin/rex-link", helperDir)
	if !strings.Contains(plist, "<key>REX_BIN_DIR</key>") || !strings.Contains(plist, helperDir) {
		t.Fatalf("expected REX_BIN_DIR in plist:\n%s", plist)
	}
}

func TestRexCLI_ListHostsIgnoresStderrWarnings(t *testing.T) {
	dir := t.TempDir()
	fakeRex := filepath.Join(dir, "rex")
	script := `#!/bin/sh
echo "warning: home server unreachable, using cached hosts" >&2
printf '{"hosts":[{"id":"h1","label":"dev-box-1","endpoints":["dev-box-1:7297"]},{"id":"h2","label":"dev-box-2"}]}\n'
`
	if err := os.WriteFile(fakeRex, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cli := &RexCLI{Bin: fakeRex, StateDir: dir}
	hosts, err := cli.ListHosts(context.Background())
	if err != nil {
		t.Fatalf("ListHosts failed with stderr warning: %v", err)
	}
	if len(hosts) != 2 || hosts[0].Label != "dev-box-1" || hosts[1].Label != "dev-box-2" {
		t.Fatalf("unexpected hosts: %+v", hosts)
	}
}

func TestRexCLI_ListHostsNestedEnvelope(t *testing.T) {
	dir := t.TempDir()
	fakeRex := filepath.Join(dir, "rex")
	script := `#!/bin/sh
printf '{"home":{"this_machine":true},"hosts":[{"host":{"id":"host:1","label":"gpu-0","endpoints":["gpu-0.ts.net"]},"from":"home","held":false},{"host":{"id":"host:2","label":"gpu-2","endpoints":["gpu-2.ts.net"]},"from":"home","held":false}]}\n'
`
	if err := os.WriteFile(fakeRex, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cli := &RexCLI{Bin: fakeRex, StateDir: dir}
	hosts, err := cli.ListHosts(context.Background())
	if err != nil {
		t.Fatalf("ListHosts nested failed: %v", err)
	}
	if len(hosts) != 2 || hosts[0].Label != "gpu-0" || hosts[1].Label != "gpu-2" {
		t.Fatalf("unexpected nested hosts: %+v", hosts)
	}
	if len(hosts[0].Endpoints) != 1 || hosts[0].Endpoints[0] != "gpu-0.ts.net" {
		t.Fatalf("expected endpoints preserved, got %+v", hosts[0])
	}
}

func TestBridgeOpenTimeoutExceedsDaemonArmAndSurvivesClientCancel(t *testing.T) {
	if openBridgeTimeout <= daemonArmTimeout {
		t.Fatalf("openBridgeTimeout (%v) must exceed daemonArmTimeout (%v) so slow dial tunnels do not abort and fall back to native rex open", openBridgeTimeout, daemonArmTimeout)
	}

	stateDir, err := os.MkdirTemp("/tmp", "rld-arm-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(stateDir) })

	backendSock := startUnixHTTPBackend(t, "dev-gpu-0")
	cbPort := pickFreePort(t)
	slackURL := strings.Replace(sampleSlackOAuthURL, "3118", fmt.Sprintf("%d", cbPort), 1)

	d := NewDaemon(DaemonConfig{
		ListenAddr:  "127.0.0.1:0",
		StateDir:    stateDir,
		ConfirmMode: ConfirmOAuth,
		NoBrowser:   true,
		NoNotify:    true,
	}, nil)

	d.mux.Close()
	armStarted := make(chan struct{})
	releaseArm := make(chan struct{})
	d.mux = NewCallbackMux(func(ctx context.Context, host string, remotePort int) (TunnelHandle, error) {
		close(armStarted)
		select {
		case <-releaseArm:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return newMockTunnel(backendSock), nil
	}, d.handleDelivery)
	t.Cleanup(func() { d.mux.Close() })

	reqCtx, cancelReq := context.WithCancel(context.Background())
	body, _ := json.Marshal(OpenRequest{URL: slackURL, Hostname: "dev-gpu-0", Process: "mcp-remote"})
	httpReq := httptest.NewRequest(http.MethodPost, "http://rex-link.local/open", bytes.NewReader(body)).WithContext(reqCtx)
	rec := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		defer close(done)
		d.handleBridgeOpen("dev-gpu-0", rec, httpReq)
	}()

	<-armStarted
	// Cancel HTTP client request context mid-arm; daemon must still finish arming the forward.
	cancelReq()
	close(releaseArm)
	<-done

	routes := d.mux.ListRoutes()
	if len(routes) != 1 || routes[0].LocalPort != cbPort {
		t.Fatalf("expected forward on port %d to finish arming despite client cancel, got routes=%+v", cbPort, routes)
	}
}

func TestParseMacRexSyncPlist(t *testing.T) {
	syncJSON := `{
		"formatVersion": 1,
		"records": [
			{"name":"dev-gpu-1","locators":["dev-gpu-1.example.ts.net"],"preferredURL":"http://dev-gpu-1.example.ts.net:7297"},
			{"name":"dev-ssh-1","locators":["ssh://user@dev-ssh-1.example.ts.net"]},
			{"name":"offline-box","disconnected":true,"locators":["offline.example.ts.net"],"preferredURL":"http://offline.example.ts.net:7297"}
		]
	}`
	b64 := base64.StdEncoding.EncodeToString([]byte(syncJSON))
	plistXML := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Onboarding.firstRun</key>
	<string>done</string>
	<key>RexSync.servers</key>
	<data>
	%s
	</data>
	<key>Workspace.appearance</key>
	<string>system</string>
</dict>
</plist>`, b64)

	got, disc, err := parseMacRexSyncPlistDetailed([]byte(plistXML))
	if err != nil {
		t.Fatalf("parseMacRexSyncPlistDetailed: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 active hosts (disconnected skipped), got %+v", got)
	}
	if !isDisconnectedHost("offline-box", nil, disc) || !isDisconnectedHost("alias", []string{"http://offline.example.ts.net:7297"}, disc) {
		t.Fatalf("expected offline-box and its endpoint to be marked disconnected: %+v", disc)
	}
	if isDisconnectedHost("dev-gpu-1", []string{"dev-gpu-1.example.ts.net"}, disc) {
		t.Fatalf("did not expect active host dev-gpu-1 to be marked disconnected")
	}
	if got[0].Label != "dev-gpu-1" || got[0].Server != "http://dev-gpu-1.example.ts.net:7297" {
		t.Fatalf("unexpected host[0]: %+v", got[0])
	}
	if got[1].Label != "dev-ssh-1" || got[1].Server != "ssh://user@dev-ssh-1.example.ts.net" {
		t.Fatalf("unexpected host[1]: %+v", got[1])
	}
}

func TestDaemon_BridgeTrampolineCallbackAndDismiss(t *testing.T) {
	stateDir, err := os.MkdirTemp("/tmp", "rld-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(stateDir) })

	backendSock := startUnixHTTPBackend(t, "dev-worker-2")
	cbPort := pickFreePort(t)
	slackURL := strings.Replace(sampleSlackOAuthURL, "3118", fmt.Sprintf("%d", cbPort), 1)

	d := NewDaemon(DaemonConfig{
		ListenAddr:  "127.0.0.1:0",
		StateDir:    stateDir,
		ConfirmMode: ConfirmOAuth,
		NoBrowser:   true,
		NoNotify:    true,
	}, nil)
	d.mux.Close()
	d.mux = NewCallbackMux(func(ctx context.Context, host string, remotePort int) (TunnelHandle, error) {
		return newMockTunnel(backendSock), nil
	}, d.handleDelivery)

	var openedMu sync.Mutex
	var openedURLs []string
	d.openURL = func(target string) error {
		openedMu.Lock()
		openedURLs = append(openedURLs, target)
		openedMu.Unlock()
		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- d.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-runDone
	})

	// Wait for HTTP server to bind.
	deadline := time.Now().Add(3 * time.Second)
	for d.ListenAddr() == "127.0.0.1:0" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	uiBase := "http://" + d.ListenAddr()

	// Start host supervisor (bridge Unix socket without spawning rex subprocess).
	d.startHostSupervisor(ctx, HostTarget{Label: "dev-worker-2", Server: "dev-worker-2"})
	bridgeSock := filepath.Join(stateDir, "h", shortHash("dev-worker-2")+".sock")

	// 1. Ping bridge socket.
	pingInfo, err := pingBridge(bridgeSock)
	if err != nil || pingInfo["ok"] != true {
		t.Fatalf("pingBridge failed: info=%v err=%v", pingInfo, err)
	}

	// 2. Post remote Slack OAuth open request over bridge socket.
	resp, err := postOpenBridge(bridgeSock, OpenRequest{
		URL:           slackURL,
		Hostname:      "dev-worker-2",
		SessionID:     "sess-main",
		SessionLabel:  "main",
		Process:       "mcp-remote",
		ParentChain:   []string{"mcp-remote", "antigravity"},
		CWD:           "/home/user/project",
		PortReachable: true,
		TriggeredAt:   time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil || !resp.OK || resp.Action != "trampoline" || resp.ForwardPort != cbPort {
		t.Fatalf("unexpected open response: %+v err=%v", resp, err)
	}

	// 3. Rapid duplicate open within 3s deduplicates cleanly.
	dupResp, err := postOpenBridge(bridgeSock, OpenRequest{
		URL:      slackURL,
		Hostname: "dev-worker-2",
	})
	if err != nil || !dupResp.OK || dupResp.Action != "dedup" || dupResp.ID != resp.ID {
		t.Fatalf("expected dedup, got %+v err=%v", dupResp, err)
	}

	// 4. Verify trampoline HTML includes host, process, and callback status.
	openedMu.Lock()
	if len(openedURLs) != 1 || openedURLs[0] != uiBase+"/open/"+resp.ID {
		t.Fatalf("unexpected openedURLs: %v", openedURLs)
	}
	trampolineURL := openedURLs[0]
	openedMu.Unlock()

	htmlResp, err := http.Get(trampolineURL)
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, _ := io.ReadAll(htmlResp.Body)
	_ = htmlResp.Body.Close()
	htmlBody := string(htmlBytes)
	for _, want := range []string{
		"dev-worker-2",
		"mcp-remote",
		"Slack OAuth",
		fmt.Sprintf("localhost:%d", cbPort),
		"00000000-111",
	} {
		if !strings.Contains(htmlBody, want) {
			t.Fatalf("trampoline HTML missing %q", want)
		}
	}

	// 5. Clicking Continue (/go/<id>) issues 303 redirect to exact Slack OAuth URL.
	noFollow := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	goResp, err := noFollow.Post(uiBase+"/go/"+resp.ID, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = goResp.Body.Close()
	if goResp.StatusCode != http.StatusSeeOther || goResp.Header.Get("Location") != slackURL {
		t.Fatalf("unexpected /go response: status=%d loc=%q", goResp.StatusCode, goResp.Header.Get("Location"))
	}

	// 6. Browser callback returns to localhost:<cbPort> and hits remote backend.
	cbResp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/callback?code=oauth-ok&state=00000000-1111-2222-3333-444444444444", cbPort))
	if err != nil {
		t.Fatal(err)
	}
	var cbBody map[string]string
	_ = json.NewDecoder(cbResp.Body).Decode(&cbBody)
	_ = cbResp.Body.Close()
	if cbBody["backend"] != "dev-worker-2" || cbBody["code"] != "oauth-ok" {
		t.Fatalf("unexpected callback response: %v", cbBody)
	}

	// 7. Verify /api/status shows status="delivered" and dashboard renders 200.
	stResp, err := http.Get(uiBase + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	var snap daemonStatusSnapshot
	_ = json.NewDecoder(stResp.Body).Decode(&snap)
	_ = stResp.Body.Close()
	if len(snap.RecentLinks) != 1 || snap.RecentLinks[0].Status != "delivered" {
		t.Fatalf("expected delivered link in status, got %+v", snap.RecentLinks)
	}
	dashResp, err := http.Get(uiBase + "/")
	if err != nil || dashResp.StatusCode != http.StatusOK {
		t.Fatalf("dashboard failed: err=%v resp=%v", err, dashResp)
	}
	_ = dashResp.Body.Close()

	// 8. Second request dismissed via /dismiss/<id> cancels its route.
	cbPort2 := pickFreePort(t)
	slackURL2 := strings.Replace(sampleSlackOAuthURL, "3118", fmt.Sprintf("%d", cbPort2), 1)
	slackURL2 = strings.Replace(slackURL2, "00000000-1111-2222-3333-444444444444", "dismiss-state-999", 1)
	resp2, err := postOpenBridge(bridgeSock, OpenRequest{URL: slackURL2, Hostname: "dev-worker-2"})
	if err != nil || !resp2.OK {
		t.Fatalf("second open failed: %+v err=%v", resp2, err)
	}
	disResp, err := http.Post(uiBase+"/dismiss/"+resp2.ID, "", nil)
	if err != nil || disResp.StatusCode != http.StatusOK {
		t.Fatalf("dismiss failed: err=%v resp=%v", err, disResp)
	}
	_ = disResp.Body.Close()

	for _, rt := range d.mux.ListRoutes() {
		if rt.LocalPort == cbPort2 {
			t.Fatalf("expected dismissed route on port %d to be removed", cbPort2)
		}
	}
}

// TestLiveRex_EndToEndBridgeAndDialForward exercises real `rex forward new -R` and `-L`
// against a running local Rex server when available.
func TestLiveRex_EndToEndBridgeAndDialForward(t *testing.T) {
	stateDir, err := os.MkdirTemp("/tmp", "rllive-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(stateDir) })

	rex, err := NewRexCLI(stateDir)
	if err != nil {
		t.Skip("rex CLI not installed")
	}
	qCtx, qCancel := context.WithTimeout(context.Background(), 3*time.Second)
	sessions, err := rex.ListSessions(qCtx, "")
	qCancel()
	if err != nil || len(sessions) == 0 {
		t.Skipf("no live local rex session available: err=%v sessions=%d", err, len(sessions))
	}

	testSockRel := fmt.Sprintf("~/.cache/rex-link/test-bridge-%s.sock", randomID(4))
	testSockAbs := filepath.Join(homeDir(), ".cache", "rex-link", filepath.Base(testSockRel))
	rex.RemoteBridgeSock = testSockRel
	t.Cleanup(func() { _ = os.Remove(testSockAbs) })

	// Start a real remote TCP HTTP server simulating mcp-remote listening on 127.0.0.1:<remotePort>.
	remoteLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	remotePort := remoteLn.Addr().(*net.TCPAddr).Port
	remoteSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprintf(w, "LIVE_CALLBACK_OK state=%s code=%s", r.URL.Query().Get("state"), r.URL.Query().Get("code"))
		}),
	}
	go func() { _ = remoteSrv.Serve(remoteLn) }()
	t.Cleanup(func() {
		_ = remoteSrv.Close()
		_ = remoteLn.Close()
	})

	// Start Daemon supervising "@local" (the live Rex server on this machine).
	d := NewDaemon(DaemonConfig{
		ListenAddr:  "127.0.0.1:0",
		StateDir:    stateDir,
		ConfirmMode: ConfirmOAuth,
		HostsFilter: []string{"@local"},
		NoBrowser:   true,
		NoNotify:    true,
	}, rex)
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- d.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-runDone
	})

	// Wait for real `rex forward new -R ~/.cache/rex-link/test-bridge-*.sock:<apiSock>` to bind.
	deadline := time.Now().Add(8 * time.Second)
	var pingInfo map[string]any
	for time.Now().Before(deadline) {
		if info, err := pingBridge(testSockAbs); err == nil && info["ok"] == true {
			pingInfo = info
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if pingInfo == nil {
		t.Fatalf("live reverse bridge socket %s never came up", testSockAbs)
	}

	// Send a real `postOpenBridge` over the Rex `-R` reverse Unix socket tunnel.
	plainURL := "https://github.com/superlogical/rex"
	openResp, err := postOpenBridge(testSockAbs, OpenRequest{
		URL:         plainURL,
		Hostname:    "live-test-host",
		Process:     "go-test",
		TriggeredAt: time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil || !openResp.OK || openResp.Action != "direct" {
		t.Fatalf("live bridge open failed: resp=%+v err=%v", openResp, err)
	}

	// Now arm a real `rex forward new -L <unixSock>:127.0.0.1:<remotePort>` through CallbackMux
	// onto a separate free local port (avoiding self-machine port collision).
	localPort := pickFreePort(t)
	rt, err := d.mux.Register(ctx, RouteRequest{
		Host:        "@local",
		HostDisplay: "live-rex-host",
		RemotePort:  remotePort,
		LocalPort:   localPort,
		State:       "live-state-123",
	})
	if err != nil {
		t.Fatalf("live mux register failed: %v", err)
	}
	defer d.mux.Cancel(rt.ID)

	cbResp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/callback?state=live-state-123&code=live-code-789", localPort))
	if err != nil {
		t.Fatalf("live callback GET failed: %v", err)
	}
	body, _ := io.ReadAll(cbResp.Body)
	_ = cbResp.Body.Close()
	want := "LIVE_CALLBACK_OK state=live-state-123 code=live-code-789"
	if string(body) != want {
		t.Fatalf("live callback body got %q want %q", string(body), want)
	}
}

func TestCallbackMux_EOFExplainsAlreadyCompletedAndClosedRemotePort(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "rlt-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	closedSock := filepath.Join(sockDir, "closed.sock")
	eofLn, err := net.Listen("unix", closedSock)
	if err != nil {
		t.Fatalf("listen eof unix sock: %v", err)
	}
	// Simulate rex tunnel accepting then immediately closing on remote ECONNREFUSED -> EOF.
	go func() {
		for {
			c, err := eofLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	defer eofLn.Close()

	okSock := filepath.Join(sockDir, "ok.sock")
	okLn, err := net.Listen("unix", okSock)
	if err != nil {
		t.Fatalf("listen ok unix sock: %v", err)
	}
	okSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("OK"))
	})}
	go func() { _ = okSrv.Serve(okLn) }()
	defer okSrv.Close()

	var useEOF bool
	var mu sync.Mutex
	factory := func(ctx context.Context, host string, remotePort int) (TunnelHandle, error) {
		mu.Lock()
		sock := okSock
		if useEOF {
			sock = closedSock
		}
		mu.Unlock()
		return &mockTunnel{sock: sock, done: make(chan struct{})}, nil
	}

	mux := NewCallbackMux(factory, nil)
	defer mux.Close()
	port := pickFreePort(t)

	// 1. Never-completed route hitting EOF returns 502 with clear guidance.
	mu.Lock()
	useEOF = true
	mu.Unlock()
	rDead, err := mux.Register(context.Background(), RouteRequest{
		Host: "dead-host", HostDisplay: "dead-host", LocalPort: port, RemotePort: 3118, State: "st-dead",
	})
	if err != nil {
		t.Fatalf("register dead route: %v", err)
	}
	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/callback?state=st-dead", port))
	if err != nil {
		t.Fatalf("GET dead callback: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "no longer listening") {
		t.Fatalf("expected 502 'no longer listening', got status=%d body=%s", resp.StatusCode, string(body))
	}
	mux.Cancel(rDead.ID)

	// 2. Successful route followed by remote close -> duplicate tab gets 410 "Login already completed".
	mu.Lock()
	useEOF = false
	mu.Unlock()
	if _, err := mux.Register(context.Background(), RouteRequest{
		Host: "dup-host", HostDisplay: "dup-host", LocalPort: port, RemotePort: 3118, State: "st-ok",
	}); err != nil {
		t.Fatalf("register ok route: %v", err)
	}
	respOK, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/callback?state=st-ok", port))
	if err != nil {
		t.Fatalf("GET ok callback: %v", err)
	}
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on first callback, got %d", respOK.StatusCode)
	}

	// Shut down okSrv and swap unix socket to immediate-close EOF, simulating mcp-remote closing port 3118.
	_ = okSrv.Close()
	_ = os.Remove(okSock)
	eof2, err := net.Listen("unix", okSock)
	if err != nil {
		t.Fatalf("relisten eof2: %v", err)
	}
	defer eof2.Close()
	go func() {
		for {
			c, err := eof2.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	if _, err := mux.Register(context.Background(), RouteRequest{
		Host: "dup-host", HostDisplay: "dup-host", LocalPort: port, RemotePort: 3118, State: "st-dup",
	}); err != nil {
		t.Fatalf("register dup route: %v", err)
	}
	respDup, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/callback?state=st-dup", port))
	if err != nil {
		t.Fatalf("GET dup callback: %v", err)
	}
	dupBody, _ := io.ReadAll(respDup.Body)
	_ = respDup.Body.Close()
	if respDup.StatusCode != http.StatusGone || !strings.Contains(string(dupBody), "Login already completed") {
		t.Fatalf("expected 410 'Login already completed', got status=%d body=%s", respDup.StatusCode, string(dupBody))
	}
}
