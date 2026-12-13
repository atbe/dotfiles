package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultRouteTTL        = 10 * time.Minute
	defaultCompletionGrace = 30 * time.Second
	defaultReapInterval    = 5 * time.Second
)

// PortConflictError indicates that another local process already holds the callback port.
type PortConflictError struct {
	Port int
	Err  error
}

func (e *PortConflictError) Error() string {
	return fmt.Sprintf("localhost:%d is already in use locally: %v", e.Port, e.Err)
}

func (e *PortConflictError) Unwrap() error { return e.Err }

// TunnelHandle represents a live Rex dial tunnel terminating at a local Unix socket.
type TunnelHandle interface {
	SocketPath() string
	Close() error
	Done() <-chan struct{}
}

// TunnelFactory opens a dial tunnel to (host, remotePort) terminating at a local Unix socket.
type TunnelFactory func(ctx context.Context, host string, remotePort int) (TunnelHandle, error)

// RouteRequest describes a callback forward to arm on the local machine.
type RouteRequest struct {
	Host        string
	HostDisplay string
	RemotePort  int
	LocalPort   int // defaults to RemotePort
	State       string
	OriginURL   string
	Process     string
	Session     string
	TTL         time.Duration
}

// RouteInfo is an immutable snapshot of an active or recently delivered route.
type RouteInfo struct {
	ID          string    `json:"id"`
	Host        string    `json:"host"`
	HostDisplay string    `json:"host_display"`
	LocalPort   int       `json:"local_port"`
	RemotePort  int       `json:"remote_port"`
	State       string    `json:"state,omitempty"`
	OriginURL   string    `json:"origin_url,omitempty"`
	Process     string    `json:"process,omitempty"`
	Session     string    `json:"session,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	HitCount    int       `json:"hit_count"`
	LastStatus  int       `json:"last_status,omitempty"`
	LastPath    string    `json:"last_path,omitempty"`
	CompletedAt time.Time `json:"completed_at,omitempty"`
	Active      bool      `json:"active"`
}

// DeliveryEvent reports a forwarded callback hit for notifications and logging.
type DeliveryEvent struct {
	Route  RouteInfo
	Method string
	Path   string
	Status int
	RawTCP bool
}

type tunnelKey struct {
	host       string
	remotePort int
}

type activeRoute struct {
	info        RouteInfo
	backendKey  tunnelKey
	backendSock string
	cancelled   bool
}

type portListener struct {
	port    int
	ln4     net.Listener
	ln6     net.Listener
	httpCh  *chanListener
	httpSrv *http.Server
	cancel  context.CancelFunc
}

// CallbackMux listens on localhost callback ports (IPv4 + IPv6) and routes
// incoming OAuth callbacks to the exact initiating remote host by OAuth state
// (with fallback to the most recent registration on that port).
type CallbackMux struct {
	factory         TunnelFactory
	onDelivery      func(DeliveryEvent)
	completionGrace time.Duration
	reapInterval    time.Duration
	now             func() time.Time

	mu            sync.Mutex
	routes        map[string]*activeRoute
	byPort        map[int][]*activeRoute // ordered oldest -> newest
	tunnels       map[tunnelKey]TunnelHandle
	listeners     map[int]*portListener
	lastCompleted map[tunnelKey]time.Time
	stopCh        chan struct{}
	closed        bool
}

// NewCallbackMux constructs a multiplexer with the given TunnelFactory.
func NewCallbackMux(factory TunnelFactory, onDelivery func(DeliveryEvent)) *CallbackMux {
	m := &CallbackMux{
		factory:         factory,
		onDelivery:      onDelivery,
		completionGrace: defaultCompletionGrace,
		reapInterval:    defaultReapInterval,
		now:             time.Now,
		routes:          map[string]*activeRoute{},
		byPort:          map[int][]*activeRoute{},
		tunnels:         map[tunnelKey]TunnelHandle{},
		listeners:       map[int]*portListener{},
		lastCompleted:   map[tunnelKey]time.Time{},
		stopCh:          make(chan struct{}),
	}
	go m.reapLoop()
	return m
}

// Close shuts down all local listeners and backend tunnels.
func (m *CallbackMux) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	close(m.stopCh)

	listeners := make([]*portListener, 0, len(m.listeners))
	for _, pl := range m.listeners {
		listeners = append(listeners, pl)
	}
	tunnels := make([]TunnelHandle, 0, len(m.tunnels))
	for _, t := range m.tunnels {
		tunnels = append(tunnels, t)
	}
	m.listeners = map[int]*portListener{}
	m.tunnels = map[tunnelKey]TunnelHandle{}
	m.routes = map[string]*activeRoute{}
	m.byPort = map[int][]*activeRoute{}
	m.mu.Unlock()

	for _, pl := range listeners {
		pl.close()
	}
	for _, t := range tunnels {
		_ = t.Close()
	}
}

// Register arms a callback route on localhost:<LocalPort> -> <Host>:127.0.0.1:<RemotePort>.
func (m *CallbackMux) Register(ctx context.Context, req RouteRequest) (RouteInfo, error) {
	if req.Host == "" {
		return RouteInfo{}, errors.New("host is required")
	}
	if req.RemotePort < 1 || req.RemotePort > 65535 {
		return RouteInfo{}, fmt.Errorf("invalid remote port %d", req.RemotePort)
	}
	localPort := req.LocalPort
	if localPort == 0 {
		localPort = req.RemotePort
	}
	if localPort < 1 || localPort > 65535 {
		return RouteInfo{}, fmt.Errorf("invalid local port %d", localPort)
	}
	ttl := req.TTL
	if ttl <= 0 {
		ttl = defaultRouteTTL
	}
	display := req.HostDisplay
	if display == "" {
		display = req.Host
	}

	// Ensure backend tunnel exists for (Host, RemotePort).
	tKey := tunnelKey{host: req.Host, remotePort: req.RemotePort}
	sockPath, err := m.ensureTunnel(ctx, tKey)
	if err != nil {
		return RouteInfo{}, err
	}

	// Ensure local loopback listener exists for localPort.
	if err := m.ensureListener(localPort); err != nil {
		m.cleanupUnusedTunnels()
		return RouteInfo{}, err
	}

	now := m.now()
	route := &activeRoute{
		info: RouteInfo{
			ID:          randomID(8),
			Host:        req.Host,
			HostDisplay: display,
			LocalPort:   localPort,
			RemotePort:  req.RemotePort,
			State:       req.State,
			OriginURL:   req.OriginURL,
			Process:     req.Process,
			Session:     req.Session,
			CreatedAt:   now,
			ExpiresAt:   now.Add(ttl),
			Active:      true,
		},
		backendKey:  tKey,
		backendSock: sockPath,
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return RouteInfo{}, errors.New("mux closed")
	}
	// Replace any older route with identical (port, state) so re-clicks refresh cleanly.
	if req.State != "" {
		kept := m.byPort[localPort][:0]
		for _, r := range m.byPort[localPort] {
			if r.info.State == req.State {
				r.cancelled = true
				r.info.Active = false
				delete(m.routes, r.info.ID)
				continue
			}
			kept = append(kept, r)
		}
		m.byPort[localPort] = kept
	}
	m.routes[route.info.ID] = route
	m.byPort[localPort] = append(m.byPort[localPort], route)
	snap := route.info
	m.mu.Unlock()

	return snap, nil
}

// Cancel removes a route by ID and cleans up idle listeners/tunnels.
func (m *CallbackMux) Cancel(routeID string) bool {
	m.mu.Lock()
	r, ok := m.routes[routeID]
	if !ok {
		m.mu.Unlock()
		return false
	}
	r.cancelled = true
	r.info.Active = false
	delete(m.routes, routeID)
	list := m.byPort[r.info.LocalPort]
	kept := list[:0]
	for _, item := range list {
		if item.info.ID != routeID {
			kept = append(kept, item)
		}
	}
	if len(kept) == 0 {
		delete(m.byPort, r.info.LocalPort)
	} else {
		m.byPort[r.info.LocalPort] = kept
	}
	m.mu.Unlock()

	m.cleanupUnused()
	return true
}

// ListRoutes returns a snapshot of currently active routes.
func (m *CallbackMux) ListRoutes() []RouteInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]RouteInfo, 0, len(m.routes))
	for _, r := range m.routes {
		if !r.cancelled {
			out = append(out, r.info)
		}
	}
	return out
}

func (m *CallbackMux) ensureTunnel(ctx context.Context, key tunnelKey) (string, error) {
	m.mu.Lock()
	if existing, ok := m.tunnels[key]; ok {
		select {
		case <-existing.Done():
			delete(m.tunnels, key)
		default:
			sock := existing.SocketPath()
			m.mu.Unlock()
			return sock, nil
		}
	}
	m.mu.Unlock()

	handle, err := m.factory(ctx, key.host, key.remotePort)
	if err != nil {
		return "", err
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = handle.Close()
		return "", errors.New("mux closed")
	}
	if existing, ok := m.tunnels[key]; ok {
		select {
		case <-existing.Done():
			m.tunnels[key] = handle
			sock := handle.SocketPath()
			m.mu.Unlock()
			return sock, nil
		default:
			sock := existing.SocketPath()
			m.mu.Unlock()
			_ = handle.Close()
			return sock, nil
		}
	}
	m.tunnels[key] = handle
	sock := handle.SocketPath()
	m.mu.Unlock()
	return sock, nil
}

func (m *CallbackMux) ensureListener(port int) error {
	m.mu.Lock()
	if _, ok := m.listeners[port]; ok {
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()

	ln4, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return &PortConflictError{Port: port, Err: err}
	}
	// Best-effort IPv6 loopback listener so macOS browsers trying ::1 first succeed.
	ln6, _ := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", port))

	ctx, cancel := context.WithCancel(context.Background())
	httpCh := newChanListener(ln4.Addr())
	pl := &portListener{
		port:   port,
		ln4:    ln4,
		ln6:    ln6,
		httpCh: httpCh,
		cancel: cancel,
	}
	pl.httpSrv = &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { m.serveHTTP(port, w, r) }),
		ReadHeaderTimeout: 10 * time.Second,
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		pl.close()
		return errors.New("mux closed")
	}
	if _, exists := m.listeners[port]; exists {
		m.mu.Unlock()
		pl.close()
		return nil
	}
	m.listeners[port] = pl
	m.mu.Unlock()

	go func() {
		_ = pl.httpSrv.Serve(httpCh)
	}()
	go m.acceptLoop(ctx, port, ln4, httpCh)
	if ln6 != nil {
		go m.acceptLoop(ctx, port, ln6, httpCh)
	}
	return nil
}

func (pl *portListener) close() {
	pl.cancel()
	if pl.ln4 != nil {
		_ = pl.ln4.Close()
	}
	if pl.ln6 != nil {
		_ = pl.ln6.Close()
	}
	pl.httpCh.Close()
	if pl.httpSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = pl.httpSrv.Shutdown(ctx)
	}
}

func (m *CallbackMux) acceptLoop(ctx context.Context, port int, ln net.Listener, httpCh *chanListener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go m.dispatchConn(port, conn, httpCh)
	}
}

func (m *CallbackMux) dispatchConn(port int, conn net.Conn, httpCh *chanListener) {
	br := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	prefix, err := br.Peek(8)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil && len(prefix) == 0 {
		_ = conn.Close()
		return
	}
	pc := &peekConn{Conn: conn, br: br}
	if looksLikeHTTP(prefix) {
		if !httpCh.Enqueue(pc) {
			_ = pc.Close()
		}
		return
	}
	// Raw TCP passthrough (e.g. HTTPS/TLS callback to https://localhost:<port>).
	m.relayRawTCP(port, pc)
}

func looksLikeHTTP(b []byte) bool {
	s := string(b)
	for _, verb := range []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH "} {
		if strings.HasPrefix(s, verb) || (len(s) < len(verb) && strings.HasPrefix(verb, s)) {
			return strings.HasPrefix(s, verb)
		}
	}
	return false
}

func (m *CallbackMux) resolveRoute(port int, state string) (*activeRoute, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	list := m.byPort[port]
	if len(list) == 0 {
		return nil, false
	}
	// 1. Exact OAuth state match (newest first).
	if state != "" {
		for i := len(list) - 1; i >= 0; i-- {
			r := list[i]
			if !r.cancelled && !now.After(r.info.ExpiresAt) && r.info.State == state {
				return r, true
			}
		}
	}
	// 2. Fallback to most recent active route on this port.
	for i := len(list) - 1; i >= 0; i-- {
		r := list[i]
		if !r.cancelled && !now.After(r.info.ExpiresAt) {
			return r, true
		}
	}
	return nil, false
}

func (m *CallbackMux) recordHit(r *activeRoute, method, path string, status int, rawTCP bool) {
	m.mu.Lock()
	now := m.now()
	r.info.HitCount++
	r.info.LastStatus = status
	r.info.LastPath = path
	isCallbackHit := rawTCP || (path != "/favicon.ico" && status > 0 && status < 500)
	if isCallbackHit && r.info.CompletedAt.IsZero() {
		r.info.CompletedAt = now
		m.lastCompleted[r.backendKey] = now
		graceEnd := now.Add(m.completionGrace)
		if graceEnd.Before(r.info.ExpiresAt) {
			r.info.ExpiresAt = graceEnd
		}
	}
	snap := r.info
	cb := m.onDelivery
	m.mu.Unlock()

	if cb != nil && isCallbackHit {
		cb(DeliveryEvent{
			Route:  snap,
			Method: method,
			Path:   path,
			Status: status,
			RawTCP: rawTCP,
		})
	}
}

func (m *CallbackMux) serveHTTP(port int, w http.ResponseWriter, r *http.Request) {
	state := strings.TrimSpace(r.URL.Query().Get("state"))
	route, ok := m.resolveRoute(port, state)
	if !ok {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = fmt.Fprintf(w, "rex-link: no active remote callback route on localhost:%d\n", port)
		return
	}

	sockPath := route.backendSock
	target := &url.URL{Scheme: "http", Host: fmt.Sprintf("localhost:%d", route.info.RemotePort)}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		},
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	origDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		origHost := req.Host
		origDirector(req)
		if origHost != "" {
			req.Host = origHost
		}
	}
	proxy.ModifyResponse = func(resp *http.Response) error {
		// Prevent browser keep-alive reuse across different remote hosts on the same port.
		resp.Header.Set("Connection", "close")
		resp.Header.Set("X-Rex-Link-Host", route.info.HostDisplay)
		return nil
	}
	proxy.ErrorHandler = func(rw http.ResponseWriter, req *http.Request, err error) {
		m.mu.Lock()
		completedAt := m.lastCompleted[route.backendKey]
		now := m.now()
		m.mu.Unlock()

		alreadyCompleted := !completedAt.IsZero() && now.Sub(completedAt) <= defaultRouteTTL
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		rw.Header().Set("Connection", "close")
		hostEsc := html.EscapeString(route.info.HostDisplay)
		errEsc := html.EscapeString(err.Error())

		if alreadyCompleted {
			rw.WriteHeader(http.StatusGone)
			_, _ = fmt.Fprintf(rw, `<!doctype html><html><head><meta charset="utf-8"><title>rex-link: already completed</title><style>body{font-family:system-ui,-apple-system,sans-serif;max-width:560px;margin:64px auto;padding:0 20px;line-height:1.5;color:#e5e7eb;background:#111317}code{background:#1f242d;padding:2px 6px;border-radius:4px}.card{background:#181c23;border:1px solid #2b3240;border-radius:10px;padding:20px 24px}.ok{color:#4ade80;font-weight:600}</style></head><body><div class="card"><div class="ok">Login already completed</div><p>A callback for <code>%s (localhost:%d)</code> already succeeded at %s and the remote server closed its port. You can close this duplicate tab.</p><p><small>Detail: <code>%s</code></small></p></div></body></html>`,
				hostEsc, route.info.RemotePort, html.EscapeString(completedAt.Format(time.Kitchen)), errEsc)
			return
		}

		rw.WriteHeader(http.StatusBadGateway)
		_, _ = fmt.Fprintf(rw, `<!doctype html><html><head><meta charset="utf-8"><title>rex-link: remote port closed</title><style>body{font-family:system-ui,-apple-system,sans-serif;max-width:560px;margin:64px auto;padding:0 20px;line-height:1.5;color:#e5e7eb;background:#111317}code{background:#1f242d;padding:2px 6px;border-radius:4px}.card{background:#181c23;border:1px solid #2b3240;border-radius:10px;padding:20px 24px}.warn{color:#f59e0b;font-weight:600}</style></head><body><div class="card"><div class="warn">Remote callback server is no longer listening</div><p><code>rex-link</code> reached <code>%s</code>, but nothing is accepting connections on <code>localhost:%d</code> anymore. The remote OAuth process either already completed in another tab, timed out, or exited.</p><p>Re-trigger login on <code>%s</code> if it has not completed yet.</p><p><small>Detail: <code>%s</code></small></p></div></body></html>`,
			hostEsc, route.info.RemotePort, hostEsc, errEsc)
	}

	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	proxy.ServeHTTP(rec, r)
	m.recordHit(route, r.Method, r.URL.Path, rec.status, false)
}

func (m *CallbackMux) relayRawTCP(port int, client net.Conn) {
	defer client.Close()
	route, ok := m.resolveRoute(port, "")
	if !ok {
		return
	}
	backend, err := net.DialTimeout("unix", route.backendSock, 5*time.Second)
	if err != nil {
		return
	}
	defer backend.Close()

	m.recordHit(route, "TCP", "", 200, true)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(backend, client)
		if cw, ok := backend.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, backend)
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}

func (m *CallbackMux) reapLoop() {
	ticker := time.NewTicker(m.reapInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.reapOnce()
		}
	}
}

func (m *CallbackMux) reapOnce() {
	m.mu.Lock()
	now := m.now()
	for port, list := range m.byPort {
		kept := list[:0]
		for _, r := range list {
			if r.cancelled || now.After(r.info.ExpiresAt) {
				r.info.Active = false
				delete(m.routes, r.info.ID)
				continue
			}
			kept = append(kept, r)
		}
		if len(kept) == 0 {
			delete(m.byPort, port)
		} else {
			m.byPort[port] = kept
		}
	}
	for k, ts := range m.lastCompleted {
		if now.Sub(ts) > defaultRouteTTL {
			delete(m.lastCompleted, k)
		}
	}
	m.mu.Unlock()

	m.cleanupUnused()
}

func (m *CallbackMux) cleanupUnused() {
	m.cleanupUnusedListeners()
	m.cleanupUnusedTunnels()
}

func (m *CallbackMux) cleanupUnusedListeners() {
	var toClose []*portListener
	m.mu.Lock()
	for port, pl := range m.listeners {
		if len(m.byPort[port]) == 0 {
			toClose = append(toClose, pl)
			delete(m.listeners, port)
		}
	}
	m.mu.Unlock()
	for _, pl := range toClose {
		pl.close()
	}
}

func (m *CallbackMux) cleanupUnusedTunnels() {
	var toClose []TunnelHandle
	m.mu.Lock()
	used := map[tunnelKey]bool{}
	for _, r := range m.routes {
		if !r.cancelled {
			used[r.backendKey] = true
		}
	}
	for k, t := range m.tunnels {
		if !used[k] {
			toClose = append(toClose, t)
			delete(m.tunnels, k)
		}
	}
	m.mu.Unlock()
	for _, t := range toClose {
		_ = t.Close()
	}
}

type peekConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *peekConn) Read(p []byte) (int, error) {
	return c.br.Read(p)
}

func (c *peekConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

type chanListener struct {
	addr   net.Addr
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{
		addr:   addr,
		ch:     make(chan net.Conn, 64),
		closed: make(chan struct{}),
	}
}

func (l *chanListener) Enqueue(c net.Conn) bool {
	select {
	case <-l.closed:
		return false
	case l.ch <- c:
		return true
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case c := <-l.ch:
		return c, nil
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func randomID(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
