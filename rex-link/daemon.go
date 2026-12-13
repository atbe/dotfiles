package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	defaultListenAddr = "127.0.0.1:7619"
	maxLinkHistory    = 50
	daemonArmTimeout  = 8 * time.Second
)

// ConfirmMode controls when the browser attribution trampoline page is shown.
type ConfirmMode string

const (
	ConfirmOAuth ConfirmMode = "oauth" // trampoline for OAuth/callback links; direct open for plain links
	ConfirmAll   ConfirmMode = "all"   // trampoline for every remote-initiated link
	ConfirmNever ConfirmMode = "never" // open directly + macOS notification only
)

// LinkRecord tracks a remote link opened via bridge or clicked in a terminal.
type LinkRecord struct {
	ID            string       `json:"id"`
	Kind          string       `json:"kind"` // "open" (via $BROWSER) or "click" (terminal.url_clicked)
	RexHost       string       `json:"rex_host"`
	HostID        string       `json:"host_id,omitempty"`
	Hostname      string       `json:"hostname"`
	SessionID     string       `json:"session_id,omitempty"`
	SessionLabel  string       `json:"session_label,omitempty"`
	WindowID      string       `json:"window_id,omitempty"`
	BlockID       string       `json:"block_id,omitempty"`
	JumpURL       string       `json:"jump_url,omitempty"`
	Process       string       `json:"process,omitempty"`
	ParentChain   []string     `json:"parent_chain,omitempty"`
	CWD           string       `json:"cwd,omitempty"`
	URL           string       `json:"url"`
	Callback      CallbackInfo `json:"callback"`
	RouteIDs      []string     `json:"route_ids,omitempty"`
	ForwardPorts  []int        `json:"forward_ports,omitempty"`
	ForwardError  string       `json:"forward_error,omitempty"`
	PortReachable bool         `json:"port_reachable,omitempty"`
	Status        string       `json:"status"` // "pending", "opened", "delivered", "dismissed"
	CreatedAt     time.Time    `json:"created_at"`
	DeliveredAt   time.Time    `json:"delivered_at,omitempty"`
	DeliveryNote  string       `json:"delivery_note,omitempty"`
}

// HostState summarizes live supervision status for one remote Rex host.
type HostState struct {
	Label         string    `json:"label"`
	Server        string    `json:"server,omitempty"`
	HostID        string    `json:"host_id,omitempty"`
	EventsActive  bool      `json:"events_active"`
	BridgeActive  bool      `json:"bridge_active"`
	BridgeSession string    `json:"bridge_session,omitempty"`
	LastError     string    `json:"last_error,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// DaemonConfig configures `rex-link daemon`.
type DaemonConfig struct {
	ListenAddr  string
	StateDir    string
	ConfirmMode ConfirmMode
	HostsFilter []string // optional explicit list of Rex host labels
	NoBrowser   bool     // for tests
	NoNotify    bool     // for tests
}

// Daemon supervises remote Rex hosts, reverse bridge sockets, callback forwards,
// and the local browser attribution UI.
type Daemon struct {
	cfg           DaemonConfig
	rex           *RexCLI
	jumpBackend   jumpRexBackend
	mux           *CallbackMux
	macHost       string
	logger        *log.Logger
	openURL       func(string) error
	notifyFn      func(title, subtitle, body string)
	activateAppFn func() error

	jumpMu sync.Mutex

	mu             sync.Mutex
	runCtx         context.Context
	localHostID    string
	records        map[string]*LinkRecord
	history        []string // newest first
	hosts          map[string]*hostSupervisor
	hostState      map[string]*HostState
	dedup          map[string]dedupEntry
	jumpTokens     map[string]jumpTokenEntry
	discoveryError string
}

type dedupEntry struct {
	id string
	at time.Time
}

type hostSupervisor struct {
	label    string
	server   string
	hostID   string
	cancel   context.CancelFunc
	apiLn    net.Listener
	apiSrv   *http.Server
	sockPath string
	done     chan struct{}
}

// NewDaemon constructs a Daemon.
func NewDaemon(cfg DaemonConfig, rex *RexCLI) *Daemon {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = defaultListenAddr
	}
	if cfg.StateDir == "" {
		cfg.StateDir = defaultStateDir()
	}
	if cfg.ConfirmMode == "" {
		cfg.ConfirmMode = ConfirmOAuth
	}
	macHost, _ := os.Hostname()

	d := &Daemon{
		cfg:           cfg,
		rex:           rex,
		macHost:       macHost,
		logger:        log.New(os.Stderr, "[rex-link] ", log.LstdFlags),
		records:       map[string]*LinkRecord{},
		hosts:         map[string]*hostSupervisor{},
		hostState:     map[string]*HostState{},
		dedup:         map[string]dedupEntry{},
		jumpTokens:    map[string]jumpTokenEntry{},
		activateAppFn: activateMacRexApp,
	}
	if rex != nil {
		d.jumpBackend = rex
	}

	d.openURL = func(target string) error {
		if cfg.NoBrowser {
			return nil
		}
		return openLocalBrowser(target)
	}
	d.notifyFn = func(title, subtitle, body string) {
		if cfg.NoNotify {
			return
		}
		sendDesktopNotification(title, subtitle, body)
	}

	d.mux = NewCallbackMux(d.openDialTunnel, d.handleDelivery)
	return d
}

// Run starts the local HTTP UI server and host supervisors until ctx is cancelled.
func (d *Daemon) Run(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Join(d.cfg.StateDir, "h"), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(d.cfg.StateDir, "t"), 0o700); err != nil {
		return err
	}

	if !isLoopbackBindAddr(d.cfg.ListenAddr) {
		return fmt.Errorf("listen %s: refusing non-loopback bind address (use 127.0.0.1:<port> or localhost:<port>)", d.cfg.ListenAddr)
	}
	ln, err := net.Listen("tcp4", d.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", d.cfg.ListenAddr, err)
	}
	d.mu.Lock()
	d.runCtx = ctx
	d.cfg.ListenAddr = ln.Addr().String()
	listenAddr := d.cfg.ListenAddr
	d.mu.Unlock()

	uiMux := http.NewServeMux()
	uiMux.HandleFunc("/", d.handleDashboard)
	uiMux.HandleFunc("/open/", d.handleTrampoline)
	uiMux.HandleFunc("/go/", d.handleGo)
	uiMux.HandleFunc("/dismiss/", d.handleDismiss)
	uiMux.HandleFunc("/jump", d.handleJump)
	uiMux.HandleFunc("/jump/exec", d.handleJumpExec)
	uiMux.HandleFunc("/api/status", d.handleStatusAPI)

	uiSrv := &http.Server{
		Handler:           d.withLoopbackHostGuard(uiMux),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		d.logger.Printf("listening on http://%s (confirm=%s)", listenAddr, d.cfg.ConfirmMode)
		if err := uiSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	// Reconcile remote hosts immediately, on hosts_changed, and periodically.
	if d.rex != nil {
		go d.probeLocalHostID(ctx)
		go d.watchHostsLoop(ctx)
	}

	select {
	case <-ctx.Done():
	case err := <-errCh:
		d.shutdown(uiSrv)
		return err
	}
	d.shutdown(uiSrv)
	return nil
}

func (d *Daemon) shutdown(uiSrv *http.Server) {
	d.mu.Lock()
	sups := make([]*hostSupervisor, 0, len(d.hosts))
	for _, s := range d.hosts {
		sups = append(sups, s)
	}
	d.hosts = map[string]*hostSupervisor{}
	d.mu.Unlock()

	for _, s := range sups {
		s.stop()
	}
	d.mux.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = uiSrv.Shutdown(ctx)
}

// ListenAddr returns the bound HTTP listen address (e.g. "127.0.0.1:7619").
func (d *Daemon) ListenAddr() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cfg.ListenAddr
}

func (d *Daemon) baseContext() context.Context {
	d.mu.Lock()
	ctx := d.runCtx
	d.mu.Unlock()
	if ctx != nil {
		return ctx
	}
	return context.Background()
}

func (d *Daemon) watchHostsLoop(ctx context.Context) {
	reconcile := func() {
		targets, err := d.discoverHosts(ctx)
		d.mu.Lock()
		if err != nil {
			d.discoveryError = err.Error()
		} else {
			d.discoveryError = ""
		}
		d.mu.Unlock()
		if err != nil {
			// Keep existing supervisors alive on transient discovery failures.
			return
		}
		d.reconcileHosts(ctx, targets)
	}
	reconcile()

	// Watch local Rex server for hosts_changed events.
	go func() {
		backoff := 2 * time.Second
		for ctx.Err() == nil {
			err := d.rex.StreamEvents(ctx, "", func(ev RexEvent) {
				if ev.Type == "hosts_changed" {
					reconcile()
				}
			})
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				d.logger.Printf("local events watch: %v", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < 30*time.Second {
					backoff *= 2
				}
			}
		}
	}()

	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			reconcile()
		}
	}
}

func (d *Daemon) discoverHosts(ctx context.Context) ([]HostTarget, error) {
	if len(d.cfg.HostsFilter) > 0 {
		out := make([]HostTarget, 0, len(d.cfg.HostsFilter))
		for _, h := range d.cfg.HostsFilter {
			h = strings.TrimSpace(h)
			if h != "" {
				out = append(out, HostTarget{Label: h, Server: h})
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
		return out, nil
	}

	seen := map[string]bool{}
	disconnected := map[string]bool{}
	var targets []HostTarget
	var errs []string

	// On macOS, Rex.app stores GUI-configured remote servers in UserDefaults
	// (`com.superlogical.rex` -> `RexSync.servers`) with exact PreferredURLs and
	// explicit `disconnected` state. Read it first so active GUI servers keep
	// their preferred endpoints and disconnected servers are not resurrected
	// from `rex hosts list`.
	if runtime.GOOS == "darwin" {
		mCtx, mCancel := context.WithTimeout(ctx, 4*time.Second)
		macTargets, macDisc, macErr := DiscoverMacRexAppHostsWithDisconnected(mCtx)
		mCancel()
		if macErr != nil {
			d.logger.Printf("Rex.app defaults discovery failed: %v", macErr)
			errs = append(errs, macErr.Error())
		} else {
			for k, v := range macDisc {
				if v {
					disconnected[k] = true
				}
			}
			for _, t := range macTargets {
				if t.Label == "" || seen[t.Label] {
					continue
				}
				seen[t.Label] = true
				targets = append(targets, t)
			}
		}
	}

	qCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	hosts, cliErr := d.rex.ListHosts(qCtx)
	cancel()
	if cliErr != nil {
		d.logger.Printf("rex hosts list failed: %v", cliErr)
		errs = append(errs, cliErr.Error())
	} else {
		for _, h := range hosts {
			label := strings.TrimSpace(h.Label)
			if label == "" || isDisconnectedHost(label, h.Endpoints, disconnected) {
				continue
			}
			if seen[label] {
				if hid := strings.TrimSpace(h.HostID); hid != "" {
					for i := range targets {
						if targets[i].Label == label && targets[i].HostID == "" {
							targets[i].HostID = hid
						}
					}
				}
				continue
			}
			seen[label] = true
			targets = append(targets, HostTarget{Label: label, Server: label, HostID: strings.TrimSpace(h.HostID)})
		}
	}

	if len(targets) == 0 && len(errs) > 0 {
		return nil, errors.New(strings.Join(errs, "; "))
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].Label < targets[j].Label })
	return targets, nil
}

func (d *Daemon) reconcileHosts(ctx context.Context, targets []HostTarget) {
	want := map[string]HostTarget{}
	for _, t := range targets {
		want[t.Label] = t
	}

	d.mu.Lock()
	var toStop []*hostSupervisor
	var toStart []HostTarget
	for label, sup := range d.hosts {
		t, ok := want[label]
		identityChanged := ok && t.HostID != "" && sup.hostID != "" && !strings.EqualFold(sup.hostID, t.HostID)
		if !ok || sup.server != t.Server || identityChanged {
			toStop = append(toStop, sup)
			delete(d.hosts, label)
			delete(d.hostState, label)
		}
	}
	for _, t := range targets {
		if sup, ok := d.hosts[t.Label]; !ok {
			toStart = append(toStart, t)
		} else if t.HostID != "" && sup.hostID == "" {
			sup.hostID = t.HostID
			if st, ok := d.hostState[t.Label]; ok {
				st.HostID = t.HostID
			}
		}
	}
	d.mu.Unlock()

	for _, sup := range toStop {
		d.logger.Printf("stopping supervisor for host %q", sup.label)
		sup.stop()
	}
	for _, t := range toStart {
		d.startHostSupervisor(ctx, t)
	}
}

func (d *Daemon) startHostSupervisor(parentCtx context.Context, target HostTarget) {
	label := target.Label
	server := target.Server
	if server == "" {
		server = label
	}
	sockPath := filepath.Join(d.cfg.StateDir, "h", shortHash(label)+".sock")
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		d.logger.Printf("host %q: listen api socket %s: %v", label, sockPath, err)
		return
	}
	_ = os.Chmod(sockPath, 0o600)

	hCtx, cancel := context.WithCancel(parentCtx)
	apiMux := http.NewServeMux()
	apiMux.HandleFunc("/open", func(w http.ResponseWriter, r *http.Request) {
		d.handleBridgeOpen(label, w, r)
	})
	apiMux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":       true,
			"rex_host": label,
			"mac_host": d.macHost,
			"ui_url":   "http://" + d.ListenAddr(),
		})
	})
	apiSrv := &http.Server{
		Handler:           apiMux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	sup := &hostSupervisor{
		label:    label,
		server:   server,
		hostID:   strings.TrimSpace(target.HostID),
		cancel:   cancel,
		apiLn:    ln,
		apiSrv:   apiSrv,
		sockPath: sockPath,
		done:     make(chan struct{}),
	}

	needsProbe := sup.hostID == ""
	d.mu.Lock()
	d.hosts[label] = sup
	d.hostState[label] = &HostState{Label: label, Server: server, HostID: sup.hostID, UpdatedAt: time.Now()}
	d.mu.Unlock()

	if needsProbe && d.rex != nil {
		go d.probeRemoteHostID(hCtx, sup)
	}

	go func() {
		_ = apiSrv.Serve(ln)
	}()

	go func() {
		defer close(sup.done)
		if d.rex != nil {
			d.superviseHost(hCtx, label, server, sockPath)
		} else {
			<-hCtx.Done()
		}
	}()
	d.logger.Printf("watching remote host %q (%s)", label, server)
}

func (s *hostSupervisor) stop() {
	s.cancel()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = s.apiSrv.Shutdown(ctx)
	_ = s.apiLn.Close()
	_ = os.Remove(s.sockPath)
	<-s.done
}

func (d *Daemon) updateHostState(label string, fn func(*HostState)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	st, ok := d.hostState[label]
	if !ok {
		st = &HostState{Label: label}
		d.hostState[label] = st
	}
	fn(st)
	st.UpdatedAt = time.Now()
}

func (d *Daemon) superviseHost(ctx context.Context, label, server, apiSock string) {
	sessionWake := make(chan struct{}, 1)
	wake := func() {
		select {
		case sessionWake <- struct{}{}:
		default:
		}
	}

	// Goroutine 1: Stream events from remote host (`terminal.url_clicked` + session lifecycle).
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		backoff := 2 * time.Second
		for ctx.Err() == nil {
			d.updateHostState(label, func(st *HostState) {
				st.EventsActive = true
				st.LastError = ""
			})
			err := d.rex.StreamEvents(ctx, server, func(ev RexEvent) {
				backoff = 2 * time.Second
				switch {
				case ev.Type == "session_created" || ev.Type == "session_destroyed":
					wake()
				case ev.Type == "block_event" && ev.EventName == "url_clicked" && ev.URL != "":
					go d.handleURLClicked(ctx, label, server, ev.SessionID, ev.BlockID, ev.URL)
				}
			})
			d.updateHostState(label, func(st *HostState) {
				st.EventsActive = false
				if err != nil && ctx.Err() == nil {
					st.LastError = err.Error()
				}
			})
			if ctx.Err() != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < 30*time.Second {
					backoff *= 2
				}
			}
		}
	}()

	// Goroutine 2: Maintain reverse Unix socket bridge (`-R ~/.cache/rex-link/bridge.sock:<apiSock>`).
	go func() {
		defer wg.Done()
		backoff := 2 * time.Second
		for ctx.Err() == nil {
			qCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
			sessions, err := d.rex.ListSessions(qCtx, server)
			cancel()
			if err != nil || len(sessions) == 0 {
				d.updateHostState(label, func(st *HostState) {
					st.BridgeActive = false
					st.BridgeSession = ""
					if err != nil {
						st.LastError = err.Error()
					}
				})
				wait := backoff
				if err == nil && len(sessions) == 0 {
					// No sessions on remote host right now; wake immediately on session_created.
					wait = 30 * time.Second
				}
				select {
				case <-ctx.Done():
					return
				case <-sessionWake:
					backoff = 2 * time.Second
				case <-time.After(wait):
					if err != nil && backoff < 30*time.Second {
						backoff *= 2
					}
				}
				continue
			}

			sessID := sessions[0].SessionID
			proc, err := d.rex.StartReverseBridge(ctx, server, sessID, apiSock)
			if err != nil {
				d.updateHostState(label, func(st *HostState) {
					st.BridgeActive = false
					st.LastError = err.Error()
				})
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
					if backoff < 30*time.Second {
						backoff *= 2
					}
				}
				continue
			}

			backoff = 2 * time.Second
			d.updateHostState(label, func(st *HostState) {
				st.BridgeActive = true
				st.BridgeSession = sessID
				st.LastError = ""
			})
			d.logger.Printf("host %q: reverse bridge active (session %s)", label, sessID)

			select {
			case <-ctx.Done():
				_ = proc.Close()
				return
			case <-proc.Done():
				d.updateHostState(label, func(st *HostState) {
					st.BridgeActive = false
					st.BridgeSession = ""
				})
			}

			select {
			case <-ctx.Done():
				return
			case <-sessionWake:
			case <-time.After(2 * time.Second):
			}
		}
	}()

	wg.Wait()
}

func (d *Daemon) openDialTunnel(ctx context.Context, host string, remotePort int) (TunnelHandle, error) {
	if d.rex == nil {
		return nil, errors.New("rex CLI unavailable")
	}
	d.mu.Lock()
	var sessID string
	server := host
	if st, ok := d.hostState[host]; ok {
		sessID = st.BridgeSession
		if st.Server != "" {
			server = st.Server
		}
	}
	d.mu.Unlock()
	if sessID == "" {
		qCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		sessions, err := d.rex.ListSessions(qCtx, server)
		cancel()
		if err == nil && len(sessions) > 0 {
			sessID = sessions[0].SessionID
		}
	}
	return d.rex.StartDialTunnel(ctx, server, sessID, remotePort)
}

// handleURLClicked responds to `terminal.url_clicked` on a remote host.
// Rex.app already opened the clicked URL; we immediately arm callback port forwarding.
func (d *Daemon) handleURLClicked(ctx context.Context, hostLabel, server, sessionID, blockID, rawURL string) {
	cb := ExtractCallbacksWithDaemonPort(rawURL, d.listenPort())
	ports := append([]int(nil), cb.Ports...)

	// If no explicit loopback port in the URL, check terminal listening ports ONLY for auth-like URLs.
	if len(ports) == 0 && cb.IsAuthLike && d.rex != nil && blockID != "" {
		qCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		list, err := d.rex.TerminalPorts(qCtx, server, sessionID, blockID)
		cancel()
		if err == nil {
			seen := map[int]bool{}
			for _, p := range list {
				if p.Port > 0 && isLoopbackHost(p.Address) && !seen[p.Port] {
					seen[p.Port] = true
					ports = append(ports, p.Port)
				}
			}
		}
	}

	if len(ports) == 0 {
		return
	}

	rec := &LinkRecord{
		ID:           randomID(8),
		Kind:         "click",
		RexHost:      hostLabel,
		Hostname:     hostLabel,
		SessionID:    sessionID,
		BlockID:      blockID,
		URL:          rawURL,
		Callback:     cb,
		Status:       "opened",
		CreatedAt:    time.Now(),
		ForwardPorts: ports,
	}

	armCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	for _, port := range ports {
		route, err := d.mux.Register(armCtx, RouteRequest{
			Host:        hostLabel,
			HostDisplay: hostLabel,
			RemotePort:  port,
			State:       cb.State,
			OriginURL:   rawURL,
			Session:     sessionID,
		})
		if err != nil {
			rec.ForwardError = err.Error()
			d.logger.Printf("click forward failed (%s:%d): %v", hostLabel, port, err)
			continue
		}
		rec.RouteIDs = append(rec.RouteIDs, route.ID)
	}

	d.storeRecord(rec)

	if rec.ForwardError != "" {
		d.notifyFn("Rex Link · "+hostLabel, "Forward failed", rec.ForwardError)
	} else {
		d.notifyFn(
			"Rex Link · "+hostLabel,
			cb.ServiceName,
			fmt.Sprintf("Forwarding localhost:%s -> %s", joinPorts(ports), hostLabel),
		)
	}
}

// handleBridgeOpen handles POST /open from a remote host's `rex-open` over its authenticated Unix socket.
func (d *Daemon) handleBridgeOpen(hostLabel string, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	defer r.Body.Close()
	var req OpenRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, OpenResponse{OK: false, Error: "invalid json"})
		return
	}
	req.URL = strings.TrimSpace(req.URL)
	if req.URL == "" {
		writeJSON(w, http.StatusBadRequest, OpenResponse{OK: false, Error: "url required"})
		return
	}

	// Deduplicate rapid duplicate opens of the same URL from the same host (3s window).
	dedupKey := hostLabel + "\x00" + req.URL
	d.mu.Lock()
	if prev, ok := d.dedup[dedupKey]; ok && time.Since(prev.at) < 3*time.Second {
		d.mu.Unlock()
		writeJSON(w, http.StatusOK, OpenResponse{OK: true, ID: prev.id, Action: "dedup", MacHost: d.macHost})
		return
	}
	d.mu.Unlock()

	cb := ExtractCallbacksWithDaemonPort(req.URL, d.listenPort())
	ports := append([]int(nil), cb.Ports...)
	if len(ports) == 0 && cb.IsAuthLike && len(req.ListeningPorts) > 0 {
		ports = append(ports, req.ListeningPorts...)
	}

	displayHost := hostLabel
	if req.Hostname != "" && req.Hostname != hostLabel {
		displayHost = fmt.Sprintf("%s (%s)", req.Hostname, hostLabel)
	}

	rec := &LinkRecord{
		ID:            randomID(8),
		Kind:          "open",
		RexHost:       hostLabel,
		Hostname:      req.Hostname,
		SessionID:     req.SessionID,
		SessionLabel:  req.SessionLabel,
		BlockID:       req.BlockID,
		Process:       req.Process,
		ParentChain:   req.ParentChain,
		CWD:           req.CWD,
		URL:           req.URL,
		Callback:      cb,
		ForwardPorts:  ports,
		PortReachable: req.PortReachable,
		Status:        "pending",
		CreatedAt:     time.Now(),
	}

	// Arm callback forwards immediately before opening the browser.
	// Use the daemon lifecycle context (not r.Context()) so a transient client
	// timeout or disconnect cannot abort an in-flight dial tunnel.
	if len(ports) > 0 {
		armCtx, cancel := context.WithTimeout(d.baseContext(), daemonArmTimeout)
		for _, port := range ports {
			route, err := d.mux.Register(armCtx, RouteRequest{
				Host:        hostLabel,
				HostDisplay: displayHost,
				RemotePort:  port,
				State:       cb.State,
				OriginURL:   req.URL,
				Process:     req.Process,
				Session:     firstNonEmpty(req.SessionLabel, req.SessionID),
			})
			if err != nil {
				rec.ForwardError = err.Error()
				d.logger.Printf("bridge forward failed (%s:%d): %v", hostLabel, port, err)
				continue
			}
			rec.RouteIDs = append(rec.RouteIDs, route.ID)
		}
		cancel()
	}

	needsTrampoline := false
	switch d.cfg.ConfirmMode {
	case ConfirmAll:
		needsTrampoline = true
	case ConfirmOAuth:
		needsTrampoline = cb.IsOAuthCallback || (cb.IsAuthLike && len(ports) > 0) || rec.ForwardError != ""
	case ConfirmNever:
		needsTrampoline = false
	}

	var openTarget string
	action := "direct"
	if needsTrampoline {
		openTarget = fmt.Sprintf("http://%s/open/%s", d.ListenAddr(), rec.ID)
		action = "trampoline"
	} else {
		openTarget = req.URL
		rec.Status = "opened"
		if len(ports) > 0 {
			action = "forwarded"
		}
	}

	d.storeRecord(rec)
	d.mu.Lock()
	d.dedup[dedupKey] = dedupEntry{id: rec.ID, at: time.Now()}
	d.mu.Unlock()

	subtitle := cb.ServiceName
	if req.Process != "" {
		subtitle = req.Process + " -> " + cb.ServiceName
	}
	body := displayHost
	if len(ports) > 0 {
		body = fmt.Sprintf("localhost:%s -> %s", joinPorts(ports), displayHost)
	}
	d.notifyFn("Rex Link · "+displayHost, subtitle, body)

	if err := d.openURL(openTarget); err != nil {
		d.logger.Printf("open browser failed: %v", err)
		writeJSON(w, http.StatusInternalServerError, OpenResponse{OK: false, Error: err.Error()})
		return
	}

	var firstPort int
	if len(ports) > 0 {
		firstPort = ports[0]
	}
	writeJSON(w, http.StatusOK, OpenResponse{
		OK:          true,
		ID:          rec.ID,
		Action:      action,
		MacHost:     d.macHost,
		ForwardPort: firstPort,
	})
}

func (d *Daemon) handleDelivery(ev DeliveryEvent) {
	note := fmt.Sprintf("%s %s -> %d", ev.Method, ev.Path, ev.Status)
	if ev.RawTCP {
		note = "TCP callback relayed"
	}

	d.mu.Lock()
	for _, rec := range d.records {
		for _, rid := range rec.RouteIDs {
			if rid == ev.Route.ID {
				rec.Status = "delivered"
				rec.DeliveredAt = time.Now()
				rec.DeliveryNote = note
			}
		}
	}
	d.mu.Unlock()

	d.logger.Printf("callback delivered to %s (localhost:%d): %s", ev.Route.HostDisplay, ev.Route.LocalPort, note)
	d.notifyFn(
		"Rex Callback Delivered · "+ev.Route.HostDisplay,
		fmt.Sprintf("localhost:%d -> %s:%d", ev.Route.LocalPort, ev.Route.Host, ev.Route.RemotePort),
		note,
	)
}

func (d *Daemon) probeLocalHostID(ctx context.Context) {
	if d.rex == nil {
		return
	}
	pCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	w, err := d.rex.Whoami(pCtx, "")
	if err != nil || w == nil || strings.TrimSpace(w.HostID) == "" {
		return
	}
	d.mu.Lock()
	d.localHostID = strings.TrimSpace(w.HostID)
	d.mu.Unlock()
}

func (d *Daemon) listenPort() int {
	_, portStr, err := net.SplitHostPort(d.ListenAddr())
	if err != nil {
		return defaultDaemonPort
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 {
		return defaultDaemonPort
	}
	return p
}

func (d *Daemon) probeRemoteHostID(ctx context.Context, sup *hostSupervisor) {
	if d.rex == nil || sup == nil {
		return
	}
	pCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	w, err := d.rex.Whoami(pCtx, sup.server)
	if err != nil || w == nil || strings.TrimSpace(w.HostID) == "" {
		return
	}
	hid := strings.TrimSpace(w.HostID)
	d.mu.Lock()
	if cur, ok := d.hosts[sup.label]; ok && cur == sup {
		if sup.hostID == "" {
			sup.hostID = hid
		}
		if st, ok := d.hostState[sup.label]; ok && st.HostID == "" {
			st.HostID = hid
			st.UpdatedAt = time.Now()
		}
	}
	d.mu.Unlock()
}

func (d *Daemon) storeRecord(rec *LinkRecord) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if rec.HostID == "" && rec.RexHost != "" {
		if st, ok := d.hostState[rec.RexHost]; ok && st.HostID != "" {
			rec.HostID = st.HostID
		}
	}
	if rec.JumpURL == "" {
		rec.JumpURL = BuildRecordJumpURL(*rec)
	}
	d.records[rec.ID] = rec
	d.history = append([]string{rec.ID}, d.history...)
	if len(d.history) > maxLinkHistory {
		for _, oldID := range d.history[maxLinkHistory:] {
			delete(d.records, oldID)
		}
		d.history = d.history[:maxLinkHistory]
	}
}

func (d *Daemon) handleTrampoline(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/open/")
	d.mu.Lock()
	rec, ok := d.records[id]
	var snap LinkRecord
	if ok {
		snap = *rec
	}
	d.mu.Unlock()
	if !ok {
		http.Error(w, "link request not found or expired", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = trampolineTmpl.Execute(w, trampolineView{
		Rec:          snap,
		DisplayHost:  firstNonEmpty(snap.Hostname, snap.RexHost),
		PortsLabel:   joinPorts(snap.ForwardPorts),
		StateShort:   shortState(snap.Callback.State),
		ParentJoined: strings.Join(snap.ParentChain, " <- "),
		TargetDomain: targetHost(snap.URL),
	})
}

func (d *Daemon) handleGo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/go/")
	d.mu.Lock()
	rec, ok := d.records[id]
	var target string
	if ok {
		rec.Status = "opened"
		target = rec.URL
	}
	d.mu.Unlock()
	if !ok || target == "" {
		http.Error(w, "link request not found", http.StatusNotFound)
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (d *Daemon) handleDismiss(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/dismiss/")
	d.mu.Lock()
	rec, ok := d.records[id]
	var routeIDs []string
	var host string
	if ok {
		rec.Status = "dismissed"
		routeIDs = append([]string(nil), rec.RouteIDs...)
		host = firstNonEmpty(rec.Hostname, rec.RexHost)
	}
	d.mu.Unlock()
	if !ok {
		http.Error(w, "link request not found", http.StatusNotFound)
		return
	}
	for _, rid := range routeIDs {
		d.mux.Cancel(rid)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><title>Dismissed · %s</title>
<style>body{font-family:-apple-system,system-ui,sans-serif;max-width:520px;margin:14vh auto;padding:0 20px;color:#111;background:#fafafa}@media(prefers-color-scheme:dark){body{color:#e5e5e5;background:#111}}a{color:#2563eb}</style></head>
<body><h2>Dismissed</h2><p>Cancelled callback forward for <strong>%s</strong>. You can close this tab.</p><p><a href="/">View rex-link dashboard</a></p></body></html>`,
		template.HTMLEscapeString(host), template.HTMLEscapeString(host))
}

func (d *Daemon) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	snap := d.statusSnapshot()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = dashboardTmpl.Execute(w, snap)
}

func (d *Daemon) handleStatusAPI(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, d.statusSnapshot())
}

type daemonStatusSnapshot struct {
	Version        string       `json:"version"`
	MacHost        string       `json:"mac_host"`
	ListenAddr     string       `json:"listen_addr"`
	ConfirmMode    ConfirmMode  `json:"confirm_mode"`
	DiscoveryError string       `json:"discovery_error,omitempty"`
	Hosts          []HostState  `json:"hosts"`
	Routes         []RouteInfo  `json:"routes"`
	RecentLinks    []LinkRecord `json:"recent_links"`
}

func (d *Daemon) statusSnapshot() daemonStatusSnapshot {
	d.mu.Lock()
	hosts := make([]HostState, 0, len(d.hostState))
	for _, st := range d.hostState {
		hosts = append(hosts, *st)
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Label < hosts[j].Label })

	links := make([]LinkRecord, 0, len(d.history))
	for _, id := range d.history {
		if rec, ok := d.records[id]; ok {
			links = append(links, *rec)
		}
	}
	listenAddr := d.cfg.ListenAddr
	discoveryErr := d.discoveryError
	d.mu.Unlock()

	return daemonStatusSnapshot{
		Version:        version,
		MacHost:        d.macHost,
		ListenAddr:     listenAddr,
		ConfirmMode:    d.cfg.ConfirmMode,
		DiscoveryError: discoveryErr,
		Hosts:          hosts,
		Routes:         d.mux.ListRoutes(),
		RecentLinks:    links,
	}
}

func runDaemon(cfg DaemonConfig) int {
	rex, err := NewRexCLI(cfg.StateDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "rex-link daemon: %v\n", err)
		return 1
	}
	d := NewDaemon(cfg, rex)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if err := d.Run(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "rex-link daemon: %v\n", err)
		return 1
	}
	return 0
}

func openLocalBrowser(target string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", target).Start()
	case "linux":
		if sysXDG := findSystemXDGOpen(); sysXDG != "" {
			return exec.Command(sysXDG, target).Start()
		}
		return errors.New("no local browser opener found")
	default:
		return fmt.Errorf("unsupported OS %s", runtime.GOOS)
	}
}

func sendDesktopNotification(title, subtitle, body string) {
	if runtime.GOOS != "darwin" {
		return
	}
	esc := func(s string) string {
		s = strings.ReplaceAll(s, `\`, `\\`)
		s = strings.ReplaceAll(s, `"`, `\"`)
		s = strings.ReplaceAll(s, "\n", " ")
		return s
	}
	script := fmt.Sprintf(`display notification "%s" with title "%s" subtitle "%s"`, esc(body), esc(title), esc(subtitle))
	_ = exec.Command("osascript", "-e", script).Start()
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func joinPorts(ports []int) string {
	if len(ports) == 0 {
		return ""
	}
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = fmt.Sprintf("%d", p)
	}
	return strings.Join(s, ",")
}

func shortState(st string) string {
	if len(st) <= 12 {
		return st
	}
	return st[:12] + "..."
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func targetHost(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

type trampolineView struct {
	Rec          LinkRecord
	DisplayHost  string
	PortsLabel   string
	StateShort   string
	ParentJoined string
	TargetDomain string
}

var trampolineTmpl = template.Must(template.New("trampoline").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>[{{.DisplayHost}}] {{.Rec.Callback.ServiceName}}</title>
<style>
  :root { --bg:#fafafa; --card:#fff; --fg:#111; --muted:#555; --border:#e5e5e5; --accent:#111; --accent-fg:#fff; --ok:#15803d; --warn:#b45309; --err:#b91c1c; }
  @media (prefers-color-scheme: dark) {
    :root { --bg:#0d0d0d; --card:#161616; --fg:#f3f3f3; --muted:#a1a1aa; --border:#27272a; --accent:#f3f3f3; --accent-fg:#111; --ok:#4ade80; --warn:#fbbf24; --err:#f87171; }
  }
  body { font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--fg); margin:0; padding:8vh 20px; }
  .card { max-width:600px; margin:0 auto; background:var(--card); border:1px solid var(--border); border-radius:12px; padding:24px 28px; }
  .eyebrow { font-size:12px; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); margin-bottom:6px; }
  h1 { font-size:24px; margin:0 0 18px; display:flex; align-items:center; gap:10px; flex-wrap:wrap; }
  .host-pill { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:15px; padding:4px 10px; border-radius:6px; border:1px solid var(--border); }
  dl { display:grid; grid-template-columns:120px 1fr; gap:10px 14px; margin:0 0 20px; font-size:14px; }
  dt { color:var(--muted); }
  dd { margin:0; word-break:break-all; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:13px; }
  .ok { color:var(--ok); }
  .warn { color:var(--warn); }
  .err { color:var(--err); }
  .actions { display:flex; gap:10px; margin-top:20px; }
  button { font:inherit; font-size:14px; font-weight:600; padding:10px 18px; border-radius:8px; cursor:pointer; border:1px solid var(--border); }
  .primary { background:var(--accent); color:var(--accent-fg); border-color:var(--accent); }
  .secondary { background:transparent; color:var(--fg); }
  details { margin-top:14px; font-size:12px; color:var(--muted); }
  details code { display:block; margin-top:6px; word-break:break-all; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
  .foot { margin-top:18px; font-size:12px; color:var(--muted); display:flex; justify-content:space-between; }
  .foot a { color:var(--muted); }
</style>
</head>
<body>
  <div class="card">
    <div class="eyebrow">Remote OAuth / Link Request</div>
    <h1><span>{{.Rec.Callback.ServiceName}}</span> <span class="host-pill">{{.DisplayHost}}</span></h1>
    <dl>
      <dt>Remote host</dt>
      <dd>{{.DisplayHost}}{{if and .Rec.RexHost (ne .Rec.RexHost .DisplayHost)}} (rex: {{.Rec.RexHost}}){{end}}</dd>
      {{if .Rec.Process}}<dt>Process</dt><dd>{{.Rec.Process}}{{if .ParentJoined}} ({{.ParentJoined}}){{end}}</dd>{{end}}
      {{if or .Rec.SessionLabel .Rec.SessionID}}<dt>Rex session</dt><dd>{{if .Rec.SessionLabel}}{{.Rec.SessionLabel}}{{else}}{{.Rec.SessionID}}{{end}}{{if .Rec.JumpURL}} · <a href="{{.Rec.JumpURL}}">Jump to pane</a>{{end}}</dd>{{end}}
      {{if .Rec.CWD}}<dt>Directory</dt><dd>{{.Rec.CWD}}</dd>{{end}}
      <dt>Destination</dt>
      <dd>{{.TargetDomain}}</dd>
      {{if .PortsLabel}}
      <dt>Callback</dt>
      <dd>
        {{if .Rec.ForwardError}}
          <span class="err">Forward error: {{.Rec.ForwardError}}</span>
        {{else}}
          <span class="ok">Active: localhost:{{.PortsLabel}} -&gt; {{.Rec.RexHost}}:{{.PortsLabel}}</span>{{if .StateShort}} (state {{.StateShort}}){{end}}
          {{if not .Rec.PortReachable}}<br><span class="warn">Note: port {{.PortsLabel}} was not yet accepting TCP on {{.DisplayHost}} when link opened</span>{{end}}
        {{end}}
      </dd>
      {{end}}
    </dl>
    <div class="actions">
      <form method="POST" action="/go/{{.Rec.ID}}">
        <button id="go-btn" class="primary" type="submit">Continue to {{.TargetDomain}}</button>
      </form>
      <form method="POST" action="/dismiss/{{.Rec.ID}}">
        <button id="dismiss-btn" class="secondary" type="submit">Dismiss</button>
      </form>
    </div>
    <details>
      <summary>Full URL</summary>
      <code>{{.Rec.URL}}</code>
    </details>
    <div class="foot">
      <span>Enter to continue · Esc to dismiss</span>
      <a href="/">Dashboard</a>
    </div>
  </div>
<script>
document.addEventListener("keydown", function(e) {
  if (e.key === "Enter" && !e.metaKey && !e.ctrlKey) { document.getElementById("go-btn").click(); }
  if (e.key === "Escape") { document.getElementById("dismiss-btn").click(); }
});
</script>
</body>
</html>`))

var dashboardTmpl = template.Must(template.New("dashboard").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>rex-link · {{.MacHost}}</title>
<style>
  :root { --bg:#fafafa; --card:#fff; --fg:#111; --muted:#555; --border:#e5e5e5; --ok:#15803d; --warn:#b45309; }
  @media (prefers-color-scheme: dark) {
    :root { --bg:#0d0d0d; --card:#161616; --fg:#f3f3f3; --muted:#a1a1aa; --border:#27272a; --ok:#4ade80; --warn:#fbbf24; }
  }
  body { font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--fg); max-width:920px; margin:32px auto; padding:0 20px; }
  h1 { font-size:20px; margin:0 0 6px; }
  .sub { font-size:13px; color:var(--muted); margin-bottom:24px; }
  h2 { font-size:14px; text-transform:uppercase; letter-spacing:.05em; color:var(--muted); margin:24px 0 10px; }
  table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:8px; overflow:hidden; font-size:13px; }
  th, td { text-align:left; padding:9px 12px; border-bottom:1px solid var(--border); }
  th { color:var(--muted); font-weight:600; }
  td code { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; }
  .ok { color:var(--ok); }
  .warn { color:var(--warn); }
  a { color:inherit; }
</style>
</head>
<body>
  <h1>rex-link</h1>
  <div class="sub">Client: <code>{{.MacHost}}</code> · Confirm mode: <code>{{.ConfirmMode}}</code> · v{{.Version}}</div>

  <h2>Remote Hosts ({{len .Hosts}})</h2>
  <table>
    <thead><tr><th>Host</th><th>Events</th><th>Reverse Bridge</th><th>Note</th></tr></thead>
    <tbody>
    {{range .Hosts}}
      <tr>
        <td><code>{{.Label}}</code></td>
        <td class="{{if .EventsActive}}ok{{else}}warn{{end}}">{{if .EventsActive}}connected{{else}}reconnecting{{end}}</td>
        <td class="{{if .BridgeActive}}ok{{else}}warn{{end}}">{{if .BridgeActive}}active{{else}}waiting{{end}}</td>
        <td><code>{{.LastError}}</code></td>
      </tr>
    {{else}}
      <tr><td colspan="4">No remote Rex hosts discovered.</td></tr>
    {{end}}
    </tbody>
  </table>

  <h2>Active Callback Forwards ({{len .Routes}})</h2>
  <table>
    <thead><tr><th>Local Port</th><th>Remote Host</th><th>State</th><th>Hits</th><th>Last</th></tr></thead>
    <tbody>
    {{range .Routes}}
      <tr>
        <td><code>localhost:{{.LocalPort}}</code></td>
        <td><code>{{.HostDisplay}}:{{.RemotePort}}</code></td>
        <td><code>{{.State}}</code></td>
        <td>{{.HitCount}}</td>
        <td><code>{{.LastPath}} {{if .LastStatus}}({{.LastStatus}}){{end}}</code></td>
      </tr>
    {{else}}
      <tr><td colspan="5">No active callback forwards.</td></tr>
    {{end}}
    </tbody>
  </table>

  <h2>Recent Links ({{len .RecentLinks}})</h2>
  <table>
    <thead><tr><th>Time</th><th>Host</th><th>Source</th><th>Service</th><th>Status</th></tr></thead>
    <tbody>
    {{range .RecentLinks}}
      <tr>
        <td><code>{{.CreatedAt.Format "15:04:05"}}</code></td>
        <td><code>{{if .Hostname}}{{.Hostname}}{{else}}{{.RexHost}}{{end}}</code>{{if .JumpURL}} · <a href="{{.JumpURL}}">jump</a>{{end}}</td>
        <td><code>{{if .Process}}{{.Process}}{{else}}{{.Kind}}{{end}}</code></td>
        <td><a href="/open/{{.ID}}">{{.Callback.ServiceName}}</a></td>
        <td><code>{{.Status}}{{if .DeliveryNote}} · {{.DeliveryNote}}{{end}}</code></td>
      </tr>
    {{else}}
      <tr><td colspan="5">No links recorded yet.</td></tr>
    {{end}}
    </tbody>
  </table>
</body>
</html>`))
