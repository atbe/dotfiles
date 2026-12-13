package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"time"
)

const (
	jumpTokenTTL       = 60 * time.Second
	maxJumpTokens      = 64
	maxHostLabelLength = 128
)

// JumpTarget holds validated, canonical Rex identifiers extracted from a /jump URL.
type JumpTarget struct {
	Host      string `json:"host,omitempty"`
	HostID    string `json:"host_id,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	WindowID  string `json:"window_id,omitempty"`
	BlockID   string `json:"block_id,omitempty"`
}

// ResolvedHost is an allowlisted Rex server resolved from daemon host discovery.
type ResolvedHost struct {
	Label  string
	Server string // empty means local Rex server
	HostID string
	Local  bool
}

// JumpResult describes the outcome of executing a jump request.
type JumpResult struct {
	StatusCode           int
	OK                   bool
	Title                string
	Message              string
	FallbackNote         string
	RemoteControlBlocked bool
	HostLabel            string
	HostID               string
	SessionID            string
	SessionLabel         string
	WindowID             string
	WindowLabel          string
	BlockID              string
	ClientLabel          string
	CLIHint              string
	RetryURL             string
}

type jumpTokenEntry struct {
	Target    JumpTarget
	ExpiresAt time.Time
}

// jumpRexBackend abstracts Rex CLI calls needed by /jump for testability.
type jumpRexBackend interface {
	Whoami(ctx context.Context, server string) (*RexWhoami, error)
	InspectBlock(ctx context.Context, server, blockID string) (*RexBlockLocation, error)
	InspectSession(ctx context.Context, server, target string) (*RexSessionInfo, error)
	ListClients(ctx context.Context, server string) ([]RexClient, error)
	SelectSession(ctx context.Context, server, clientID, sessionID, windowID string) error
	Focus(ctx context.Context, server, sessionID, targetID string) error
}

// ParseJumpTarget strictly parses and normalizes query parameters for /jump.
func ParseJumpTarget(q url.Values) (JumpTarget, error) {
	allowed := map[string]bool{
		"host":    true,
		"host_id": true,
		"session": true,
		"window":  true,
		"block":   true,
	}
	for k, vals := range q {
		if !allowed[k] {
			return JumpTarget{}, fmt.Errorf("unknown query parameter %q", k)
		}
		if len(vals) > 1 {
			return JumpTarget{}, fmt.Errorf("duplicate query parameter %q", k)
		}
	}

	var out JumpTarget
	if rawHost := strings.TrimSpace(q.Get("host")); rawHost != "" {
		if !isValidHostLabel(rawHost) {
			return JumpTarget{}, fmt.Errorf("invalid host label %q", rawHost)
		}
		out.Host = rawHost
	}
	if rawHostID := strings.TrimSpace(q.Get("host_id")); rawHostID != "" {
		norm, err := normalizeUUID(rawHostID)
		if err != nil {
			return JumpTarget{}, fmt.Errorf("invalid host_id: %w", err)
		}
		out.HostID = norm
	}
	if rawSession := strings.TrimSpace(q.Get("session")); rawSession != "" {
		norm, err := normalizePrefixedID(rawSession, "session")
		if err != nil {
			return JumpTarget{}, fmt.Errorf("invalid session: %w", err)
		}
		out.SessionID = norm
	}
	if rawWindow := strings.TrimSpace(q.Get("window")); rawWindow != "" {
		norm, err := normalizePrefixedID(rawWindow, "window")
		if err != nil {
			return JumpTarget{}, fmt.Errorf("invalid window: %w", err)
		}
		out.WindowID = norm
	}
	if rawBlock := strings.TrimSpace(q.Get("block")); rawBlock != "" {
		norm, err := normalizePrefixedID(rawBlock, "block")
		if err != nil {
			return JumpTarget{}, fmt.Errorf("invalid block: %w", err)
		}
		out.BlockID = norm
	}

	if out.Host == "" && out.HostID == "" {
		return JumpTarget{}, errors.New("host or host_id is required")
	}
	if out.SessionID == "" && out.BlockID == "" {
		return JumpTarget{}, errors.New("session or block is required")
	}
	return out, nil
}

// BuildJumpURL builds a canonical /jump URL using url.Values.Encode.
// Returns "" if the target lacks a valid host/host_id or lacks both session and block.
func BuildJumpURL(baseURL string, t JumpTarget) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = "http://" + defaultListenAddr
	}
	host := strings.TrimSpace(t.Host)
	if host != "" && !isValidHostLabel(host) {
		host = ""
	}
	hostID := ""
	if strings.TrimSpace(t.HostID) != "" {
		if norm, err := normalizeUUID(t.HostID); err == nil {
			hostID = norm
		}
	}
	if host == "" && hostID == "" {
		return ""
	}
	if strings.TrimSpace(t.SessionID) == "" && strings.TrimSpace(t.BlockID) == "" {
		return ""
	}
	v := url.Values{}
	if host != "" {
		v.Set("host", host)
	}
	if hostID != "" {
		v.Set("host_id", hostID)
	}
	if t.SessionID != "" {
		v.Set("session", t.SessionID)
	}
	if t.WindowID != "" {
		v.Set("window", t.WindowID)
	}
	if t.BlockID != "" {
		v.Set("block", t.BlockID)
	}
	return base + "/jump?" + v.Encode()
}

// BuildRecordJumpURL builds a relative /jump URL for a LinkRecord when sufficient IDs exist.
func BuildRecordJumpURL(rec LinkRecord) string {
	host := strings.TrimSpace(rec.RexHost)
	if !isValidHostLabel(host) {
		host = strings.TrimSpace(rec.Hostname)
	}
	if !isValidHostLabel(host) {
		host = ""
	}
	hostID := ""
	if strings.TrimSpace(rec.HostID) != "" {
		if norm, err := normalizeUUID(rec.HostID); err == nil {
			hostID = norm
		}
	}
	if (host == "" && hostID == "") || (rec.SessionID == "" && rec.BlockID == "") {
		return ""
	}
	v := url.Values{}
	if host != "" {
		v.Set("host", host)
	}
	if hostID != "" {
		v.Set("host_id", hostID)
	}
	if rec.SessionID != "" {
		v.Set("session", rec.SessionID)
	}
	if rec.WindowID != "" {
		v.Set("window", rec.WindowID)
	}
	if rec.BlockID != "" {
		v.Set("block", rec.BlockID)
	}
	return "/jump?" + v.Encode()
}

func isValidHostLabel(s string) bool {
	if s == "" || len(s) > maxHostLabelLength {
		return false
	}
	if s == "@local" {
		return true
	}
	if strings.Contains(s, "://") {
		return false
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return false
		}
		switch r {
		case '/', '\\', ':', '@', '?', '#', '&', '=', '<', '>', '"', '\'':
			return false
		}
	}
	return true
}

func normalizePrefixedID(raw, prefix string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.Contains(trimmed, ":") {
		want := prefix + ":"
		if !strings.HasPrefix(trimmed, want) {
			return "", fmt.Errorf("expected %s:<uuid>", prefix)
		}
		trimmed = strings.TrimPrefix(trimmed, want)
	}
	u, err := normalizeUUID(trimmed)
	if err != nil {
		return "", err
	}
	return prefix + ":" + u, nil
}

func normalizeUUID(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) != 36 {
		return "", errors.New("must be 36-char UUID")
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return "", errors.New("malformed UUID hyphen")
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", errors.New("non-hex UUID character")
		}
	}
	return s, nil
}

// ResolveJumpHost resolves a JumpTarget strictly against known local/remote hosts.
// It never returns an untrusted query value as the `-S` server target.
func ResolveJumpHost(target JumpTarget, localHostID, macHost string, hosts map[string]HostTarget) (ResolvedHost, error) {
	var byID *ResolvedHost
	var byLabel *ResolvedHost

	if target.HostID != "" {
		if localHostID != "" && strings.EqualFold(target.HostID, localHostID) {
			byID = &ResolvedHost{Label: firstNonEmpty(macHost, "local"), Server: "", HostID: localHostID, Local: true}
		} else {
			for _, h := range hosts {
				if h.HostID != "" && strings.EqualFold(h.HostID, target.HostID) {
					byID = &ResolvedHost{Label: h.Label, Server: h.Server, HostID: h.HostID, Local: false}
					break
				}
			}
		}
	}

	if target.Host != "" {
		if isLocalHostMatch(target.Host, macHost) {
			byLabel = &ResolvedHost{Label: firstNonEmpty(macHost, target.Host), Server: "", HostID: localHostID, Local: true}
		} else if h, ok := hosts[target.Host]; ok {
			byLabel = &ResolvedHost{Label: h.Label, Server: h.Server, HostID: h.HostID, Local: false}
		} else {
			// Case-insensitive exact fallback on host label.
			for _, h := range hosts {
				if strings.EqualFold(h.Label, target.Host) {
					byLabel = &ResolvedHost{Label: h.Label, Server: h.Server, HostID: h.HostID, Local: false}
					break
				}
			}
		}
	}

	// Reject explicit identity contradiction (host_id points to host A, host label points to host B).
	if byID != nil && byLabel != nil {
		if byID.Local != byLabel.Local || (!byID.Local && byID.Server != byLabel.Server) {
			return ResolvedHost{}, fmt.Errorf("host identity mismatch: host_id matches %q but host label matches %q", byID.Label, byLabel.Label)
		}
	}

	// If host_id matched a known host, UUID wins across label renames.
	if byID != nil {
		return *byID, nil
	}
	// If host_id was specified and we resolved by label, reject if the resolved host has a different known HostID.
	if byLabel != nil {
		if target.HostID != "" && byLabel.HostID != "" && !strings.EqualFold(target.HostID, byLabel.HostID) {
			return ResolvedHost{}, fmt.Errorf("host_id %s does not match host %q (%s)", target.HostID, byLabel.Label, byLabel.HostID)
		}
		return *byLabel, nil
	}

	want := firstNonEmpty(target.Host, target.HostID)
	return ResolvedHost{}, fmt.Errorf("host %q is not in rex-link's discovered Rex hosts", want)
}

func isLocalHostMatch(label, macHost string) bool {
	if label == "@local" {
		return true
	}
	if macHost == "" {
		return false
	}
	normLabel := normalizeHostToken(label)
	normMac := normalizeHostToken(macHost)
	return normLabel != "" && normLabel == normMac
}

func normalizeHostToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, ".local")
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// PickLocalAppClient selects the connected macOS Rex.app client on this machine.
// Returns (client, ambiguous).
func PickLocalAppClient(clients []RexClient, macHost string, isLocal bool) (*RexClient, bool) {
	var macApps []RexClient
	for _, c := range clients {
		if c.Info.Kind != "app" {
			continue
		}
		if c.ConnectionState != "" && c.ConnectionState != "connected" {
			continue
		}
		if c.Info.Platform != "" && !strings.EqualFold(c.Info.Platform, "macos") && !strings.EqualFold(c.Info.Platform, "darwin") {
			continue
		}
		macApps = append(macApps, c)
	}
	if len(macApps) == 0 {
		return nil, false
	}

	sortByNewest := func(list []RexClient) {
		sort.SliceStable(list, func(i, j int) bool {
			return list[i].ConnectedAt > list[j].ConnectedAt
		})
	}

	wantTok := normalizeHostToken(macHost)
	var matched []RexClient
	for _, c := range macApps {
		if isLocal && c.Principal.Transport == "unix" {
			matched = append(matched, c)
			continue
		}
		if wantTok != "" {
			if normalizeHostToken(c.Principal.Node) == wantTok || normalizeHostToken(c.Info.Label) == wantTok {
				matched = append(matched, c)
				continue
			}
		}
	}
	if len(matched) > 0 {
		sortByNewest(matched)
		chosen := matched[0]
		return &chosen, false
	}

	// Only fall back to a sole connected client when we have no local Mac identity
	// to match against; never silently switch a different workstation's Rex app.
	if wantTok == "" && len(macApps) == 1 {
		chosen := macApps[0]
		return &chosen, false
	}
	if len(macApps) > 1 {
		return nil, true
	}
	return nil, false
}

func isLoopbackBindAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// withLoopbackHostGuard blocks DNS rebinding across all daemon HTTP routes.
func (d *Daemon) withLoopbackHostGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isAllowedLoopbackHostHeader(r.Host, d.ListenAddr()) {
			http.Error(w, "forbidden host header", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isAllowedLoopbackHostHeader(reqHost, listenAddr string) bool {
	reqHost = strings.TrimSpace(reqHost)
	if reqHost == "" {
		return false
	}
	h, port, err := net.SplitHostPort(reqHost)
	if err != nil {
		return false
	}
	_, wantPort, err := net.SplitHostPort(listenAddr)
	if err != nil || wantPort == "" || port != wantPort {
		return false
	}
	switch strings.ToLower(h) {
	case "127.0.0.1", "localhost", "::1":
		return true
	default:
		return false
	}
}

func isTrustedJumpReferrer(rawRef string) bool {
	rawRef = strings.TrimSpace(rawRef)
	if rawRef == "" {
		return true
	}
	u, err := url.Parse(rawRef)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "github.com", "linear.app", "app.slack.com", "notion.so", "www.notion.so", "127.0.0.1", "localhost", "::1":
		return true
	}
	if strings.HasSuffix(host, ".slack.com") || strings.HasSuffix(host, ".notion.site") {
		return true
	}
	return false
}

func shouldAutoSubmitJump(r *http.Request) bool {
	dest := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest")))
	mode := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")))
	site := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	user := strings.TrimSpace(r.Header.Get("Sec-Fetch-User"))
	if dest != "document" || mode != "navigate" {
		return false
	}
	if site == "same-origin" || site == "none" {
		return true
	}
	// Cross-site navigations require an explicit browser user gesture
	// (Sec-Fetch-User: ?1) and either a trusted referrer or an HTTPS->HTTP
	// stripped empty referrer (e.g., clicking a link on https://github.com).
	if user != "?1" {
		return false
	}
	return isTrustedJumpReferrer(r.Referer())
}

func (d *Daemon) mintJumpToken(target JumpTarget) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	tok := hex.EncodeToString(b)
	now := time.Now()

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.jumpTokens == nil {
		d.jumpTokens = map[string]jumpTokenEntry{}
	}
	for k, v := range d.jumpTokens {
		if now.After(v.ExpiresAt) {
			delete(d.jumpTokens, k)
		}
	}
	if len(d.jumpTokens) >= maxJumpTokens {
		for k := range d.jumpTokens {
			delete(d.jumpTokens, k)
			if len(d.jumpTokens) < maxJumpTokens {
				break
			}
		}
	}
	d.jumpTokens[tok] = jumpTokenEntry{
		Target:    target,
		ExpiresAt: now.Add(jumpTokenTTL),
	}
	return tok
}

func (d *Daemon) consumeJumpToken(tok string) (JumpTarget, bool) {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return JumpTarget{}, false
	}
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	entry, ok := d.jumpTokens[tok]
	if !ok {
		return JumpTarget{}, false
	}
	delete(d.jumpTokens, tok)
	if now.After(entry.ExpiresAt) {
		return JumpTarget{}, false
	}
	return entry.Target, true
}

func (d *Daemon) handleJump(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Sec-Purpose")), "prefetch") ||
		strings.Contains(strings.ToLower(r.Header.Get("Purpose")), "prefetch") {
		http.Error(w, "prefetch not allowed", http.StatusBadRequest)
		return
	}
	if dest := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest"))); dest != "" && dest != "document" {
		http.Error(w, "top-level document navigation required", http.StatusForbidden)
		return
	}
	if mode := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode"))); mode != "" && mode != "navigate" {
		http.Error(w, "navigation request required", http.StatusForbidden)
		return
	}

	target, err := ParseJumpTarget(r.URL.Query())
	if err != nil {
		d.renderJumpResult(w, JumpResult{
			StatusCode: http.StatusBadRequest,
			Title:      "Invalid Rex Jump Link",
			Message:    err.Error(),
		})
		return
	}

	tok := d.mintJumpToken(target)
	autoSubmit := shouldAutoSubmitJump(r)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
	_ = jumpGateTmpl.Execute(w, jumpGateView{
		Target:     target,
		Token:      tok,
		AutoSubmit: autoSubmit,
		DisplayID:  shortRexID(firstNonEmpty(target.BlockID, target.WindowID, target.SessionID)),
	})
}

func (d *Daemon) handleJumpExec(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	wantOrigin := "http://" + r.Host
	if origin != wantOrigin {
		http.Error(w, "invalid origin", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form body", http.StatusBadRequest)
		return
	}
	target, ok := d.consumeJumpToken(r.FormValue("token"))
	if !ok {
		d.renderJumpResult(w, JumpResult{
			StatusCode: http.StatusGone,
			Title:      "Jump Link Expired",
			Message:    "This single-use jump token expired or was already used. Click the original link again.",
		})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	res := d.executeJump(ctx, target)
	if !res.OK {
		res.RetryURL = BuildJumpURL("http://"+r.Host, target)
	}
	d.renderJumpResult(w, res)
}

func (d *Daemon) snapshotHostsForJump() (localHostID string, hosts map[string]HostTarget) {
	d.mu.Lock()
	defer d.mu.Unlock()
	localHostID = d.localHostID
	hosts = make(map[string]HostTarget, len(d.hosts))
	for label, sup := range d.hosts {
		hostID := sup.hostID
		if st, ok := d.hostState[label]; ok && st.HostID != "" {
			hostID = st.HostID
		}
		hosts[label] = HostTarget{
			Label:  label,
			Server: sup.server,
			HostID: hostID,
		}
	}
	return localHostID, hosts
}

func (d *Daemon) executeJump(ctx context.Context, target JumpTarget) JumpResult {
	d.jumpMu.Lock()
	defer d.jumpMu.Unlock()

	localHostID, hosts := d.snapshotHostsForJump()
	resolved, err := ResolveJumpHost(target, localHostID, d.macHost, hosts)
	if err != nil {
		return JumpResult{
			StatusCode: http.StatusNotFound,
			Title:      "Rex Host Not Found",
			Message:    err.Error(),
			HostLabel:  firstNonEmpty(target.Host, target.HostID),
			HostID:     target.HostID,
			SessionID:  target.SessionID,
			WindowID:   target.WindowID,
			BlockID:    target.BlockID,
		}
	}

	backend := d.jumpBackend
	if backend == nil && d.rex != nil {
		backend = d.rex
	}
	if backend == nil {
		return JumpResult{
			StatusCode: http.StatusServiceUnavailable,
			Title:      "Rex CLI Unavailable",
			Message:    "rex-link daemon has no configured rex CLI backend.",
			HostLabel:  resolved.Label,
			CLIHint:    buildJumpCLIHint(resolved.Label, target.SessionID, target.WindowID, target.BlockID),
		}
	}

	// Step 1: Verify live location (block -> window -> session fallback chain).
	liveSessionID := target.SessionID
	liveWindowID := target.WindowID
	liveBlockID := ""
	var sessionLabel, windowLabel, fallbackNote string
	var lastInspectErr error

	if target.BlockID != "" {
		loc, bErr := backend.InspectBlock(ctx, resolved.Server, target.BlockID)
		if bErr == nil && loc != nil && loc.SessionID != "" {
			liveSessionID = loc.SessionID
			if loc.WindowID != "" {
				liveWindowID = loc.WindowID
			}
			liveBlockID = loc.BlockID
		} else {
			lastInspectErr = bErr
		}
	}

	if liveSessionID != "" {
		sInfo, sErr := backend.InspectSession(ctx, resolved.Server, liveSessionID)
		if sErr == nil && sInfo != nil {
			sessionLabel = sInfo.Label
			if liveBlockID == "" {
				// Block was not found (or not specified); check whether requested window still exists.
				if target.BlockID != "" {
					fallbackNote = "Pane closed; jumped to its surviving window."
				}
				windowFound := false
				for _, w := range sInfo.Windows {
					if liveWindowID != "" && w.WindowID == liveWindowID {
						windowFound = true
						windowLabel = w.Label
						break
					}
				}
				if !windowFound {
					if liveWindowID != "" {
						fallbackNote = "Pane and tab closed; jumped to surviving session."
					}
					liveWindowID = ""
				}
			} else {
				for _, w := range sInfo.Windows {
					if w.WindowID == liveWindowID {
						windowLabel = w.Label
						break
					}
				}
			}
		} else if liveBlockID == "" {
			// Neither block nor session resolved.
			return classifyInspectFailure(resolved, target, firstNonNilErr(sErr, lastInspectErr))
		}
	} else {
		return classifyInspectFailure(resolved, target, lastInspectErr)
	}

	// Step 2: Select connected macOS Rex.app client on this machine.
	clients, cErr := backend.ListClients(ctx, resolved.Server)
	if cErr != nil {
		return JumpResult{
			StatusCode:   http.StatusServiceUnavailable,
			Title:        "Could Not Reach Rex Server",
			Message:      cErr.Error(),
			HostLabel:    resolved.Label,
			HostID:       resolved.HostID,
			SessionID:    liveSessionID,
			SessionLabel: sessionLabel,
			WindowID:     liveWindowID,
			WindowLabel:  windowLabel,
			BlockID:      liveBlockID,
			CLIHint:      buildJumpCLIHint(resolved.Label, liveSessionID, liveWindowID, liveBlockID),
		}
	}

	client, ambiguous := PickLocalAppClient(clients, d.macHost, resolved.Local)
	if ambiguous {
		return JumpResult{
			StatusCode:   http.StatusConflict,
			Title:        "Multiple Rex Apps Connected",
			Message:      "Multiple macOS Rex apps are connected to this server and none uniquely matched this Mac. Focus manually with the command below.",
			HostLabel:    resolved.Label,
			HostID:       resolved.HostID,
			SessionID:    liveSessionID,
			SessionLabel: sessionLabel,
			WindowID:     liveWindowID,
			WindowLabel:  windowLabel,
			BlockID:      liveBlockID,
			CLIHint:      buildJumpCLIHint(resolved.Label, liveSessionID, liveWindowID, liveBlockID),
		}
	}

	if client == nil {
		msg := "Open Rex on this Mac and ensure it is connected to " + resolved.Label + ", then retry."
		if d.macHost != "" {
			msg = fmt.Sprintf("No connected Rex app matched this Mac (%s) on %s. Open Rex on this Mac and retry.", d.macHost, resolved.Label)
		}
		return JumpResult{
			StatusCode:   http.StatusServiceUnavailable,
			OK:           false,
			Title:        "No Connected Rex App Client",
			Message:      msg,
			FallbackNote: fallbackNote,
			HostLabel:    resolved.Label,
			HostID:       resolved.HostID,
			SessionID:    liveSessionID,
			SessionLabel: sessionLabel,
			WindowID:     liveWindowID,
			WindowLabel:  windowLabel,
			BlockID:      liveBlockID,
			CLIHint:      buildJumpCLIHint(resolved.Label, liveSessionID, liveWindowID, liveBlockID),
		}
	}

	// Step 3: Execute session.select on Rex.app + server-side focus on exact block.
	clientLabel := firstNonEmpty(client.Info.Label, client.Principal.Node, client.ClientID)
	selectErr := backend.SelectSession(ctx, resolved.Server, client.ClientID, liveSessionID, liveWindowID)

	var focusErr error
	focusTarget := firstNonEmpty(liveBlockID, liveWindowID)
	if focusTarget != "" && (selectErr == nil || isRemoteControlError(selectErr)) {
		focusErr = backend.Focus(ctx, resolved.Server, liveSessionID, focusTarget)
	}

	if d.activateAppFn != nil {
		_ = d.activateAppFn()
	}

	if selectErr != nil {
		if isRemoteControlError(selectErr) {
			msg := "Rex refused session.select because Remote Control is disabled. Enable Remote Control in Rex Settings so 1-click links can switch sessions automatically."
			if focusTarget != "" && focusErr == nil {
				msg = "Rex refused session.select because Remote Control is disabled. Server-side pane focus was still applied; enable Remote Control in Rex Settings so 1-click links can switch sessions automatically."
			} else if focusErr != nil {
				msg = "Rex refused session.select because Remote Control is disabled, and server-side pane focus also failed (" + focusErr.Error() + "). Enable Remote Control in Rex Settings."
			}
			return JumpResult{
				StatusCode:           http.StatusOK,
				OK:                   false,
				RemoteControlBlocked: true,
				Title:                "Enable Remote Control in Rex",
				Message:              msg,
				FallbackNote:         selectErr.Error(),
				HostLabel:            resolved.Label,
				HostID:               resolved.HostID,
				SessionID:            liveSessionID,
				SessionLabel:         sessionLabel,
				WindowID:             liveWindowID,
				WindowLabel:          windowLabel,
				BlockID:              liveBlockID,
				ClientLabel:          clientLabel,
				CLIHint:              buildJumpCLIHint(resolved.Label, liveSessionID, liveWindowID, liveBlockID),
			}
		}
		return JumpResult{
			StatusCode:   http.StatusBadGateway,
			OK:           false,
			Title:        "Rex Jump Failed",
			Message:      selectErr.Error(),
			FallbackNote: fallbackNote,
			HostLabel:    resolved.Label,
			HostID:       resolved.HostID,
			SessionID:    liveSessionID,
			SessionLabel: sessionLabel,
			WindowID:     liveWindowID,
			WindowLabel:  windowLabel,
			BlockID:      liveBlockID,
			ClientLabel:  clientLabel,
			CLIHint:      buildJumpCLIHint(resolved.Label, liveSessionID, liveWindowID, liveBlockID),
		}
	}

	if focusErr != nil {
		return JumpResult{
			StatusCode:   http.StatusOK,
			OK:           false,
			Title:        "Switched Session (Pane Focus Failed)",
			Message:      fmt.Sprintf("Switched %s to the session, but focusing the target pane failed: %v", firstNonEmpty(clientLabel, "Rex"), focusErr),
			FallbackNote: fallbackNote,
			HostLabel:    resolved.Label,
			HostID:       resolved.HostID,
			SessionID:    liveSessionID,
			SessionLabel: sessionLabel,
			WindowID:     liveWindowID,
			WindowLabel:  windowLabel,
			BlockID:      liveBlockID,
			ClientLabel:  clientLabel,
			CLIHint:      buildJumpCLIHint(resolved.Label, liveSessionID, liveWindowID, liveBlockID),
		}
	}

	return JumpResult{
		StatusCode:   http.StatusOK,
		OK:           true,
		Title:        "Jumped to Rex",
		Message:      "Focused target in " + firstNonEmpty(clientLabel, "Rex") + ".",
		FallbackNote: fallbackNote,
		HostLabel:    resolved.Label,
		HostID:       resolved.HostID,
		SessionID:    liveSessionID,
		SessionLabel: sessionLabel,
		WindowID:     liveWindowID,
		WindowLabel:  windowLabel,
		BlockID:      liveBlockID,
		ClientLabel:  clientLabel,
		CLIHint:      buildJumpCLIHint(resolved.Label, liveSessionID, liveWindowID, liveBlockID),
	}
}

func classifyInspectFailure(resolved ResolvedHost, target JumpTarget, err error) JumpResult {
	msg := "target no longer exists on " + resolved.Label
	code := http.StatusGone
	title := "Rex Session Closed"
	if err != nil {
		msg = err.Error()
		low := strings.ToLower(msg)
		if !strings.Contains(low, "not found") && !strings.Contains(low, "no such") && !strings.Contains(low, "unknown") {
			code = http.StatusServiceUnavailable
			title = "Could Not Reach Rex Server"
		}
	}
	return JumpResult{
		StatusCode: code,
		OK:         false,
		Title:      title,
		Message:    msg,
		HostLabel:  resolved.Label,
		HostID:     resolved.HostID,
		SessionID:  target.SessionID,
		WindowID:   target.WindowID,
		BlockID:    target.BlockID,
		CLIHint:    buildJumpCLIHint(resolved.Label, target.SessionID, target.WindowID, target.BlockID),
	}
}

func isRemoteControlError(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "remote control") ||
		strings.Contains(low, "permission denied") ||
		strings.Contains(low, "not allowed") ||
		strings.Contains(low, "refused")
}

func firstNonNilErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

func shellQuoteArg(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '-' || r == '_' || r == '.' || r == ':' || r == '=' || r == '@' || r == '/' {
			continue
		}
		safe = false
		break
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func buildJumpCLIHint(host, sessionID, windowID, blockID string) string {
	var parts []string
	parts = append(parts, "rex")
	if host != "" && host != "@local" {
		parts = append(parts, "-S", shellQuoteArg(host))
	}
	if sessionID != "" {
		cmd := append(append([]string(nil), parts...), "do", "session.select", shellQuoteArg("session_id="+sessionID))
		if windowID != "" {
			cmd = append(cmd, shellQuoteArg("window_id="+windowID))
		}
		if blockID != "" {
			return strings.Join(cmd, " ") + " && " + strings.Join(append(parts, "focus", "-s", shellQuoteArg(sessionID), shellQuoteArg(blockID)), " ")
		}
		return strings.Join(cmd, " ")
	}
	if blockID != "" {
		return strings.Join(append(parts, "focus", shellQuoteArg(blockID)), " ")
	}
	return strings.Join(append(parts, "ls"), " ")
}

func shortRexID(id string) string {
	if id == "" {
		return ""
	}
	if idx := strings.IndexByte(id, ':'); idx >= 0 && len(id) > idx+9 {
		return id[:idx+9]
	}
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func activateMacRexApp() error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// Activate whichever Rex build (Release, Preview, Snapshot) is currently running
	// by bundle ID rather than hardcoding `open -a Rex`.
	script := `tell application "System Events"
  set rexProcs to every application process whose bundle identifier starts with "com.superlogical.rex" or bundle identifier is "com.superlogical.terminal"
  if (count of rexProcs) > 0 then
    set frontmost of item 1 of rexProcs to true
    return "ok"
  end if
end tell
return "none"`
	out, err := exec.CommandContext(ctx, "osascript", "-e", script).Output()
	if err == nil && strings.TrimSpace(string(out)) == "ok" {
		return nil
	}
	for _, bid := range []string{"com.superlogical.rex", "com.superlogical.rex.preview", "com.superlogical.rex.snapshot"} {
		if err := exec.CommandContext(ctx, "open", "-b", bid).Run(); err == nil {
			return nil
		}
	}
	return exec.CommandContext(ctx, "open", "-a", "Rex").Run()
}

func (d *Daemon) renderJumpResult(w http.ResponseWriter, res JumpResult) {
	code := res.StatusCode
	if code == 0 {
		code = http.StatusOK
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
	w.WriteHeader(code)
	_ = jumpResultTmpl.Execute(w, res)
}

// ProvenanceInfo holds structured terminal/host identity for PR Provenance blocks.
type ProvenanceInfo struct {
	Mux          string `json:"mux"` // "rex", "tmux", or "shell"
	Host         string `json:"host"`
	HostID       string `json:"host_id,omitempty"`
	SessionID    string `json:"session_id,omitempty"`
	SessionLabel string `json:"session_label,omitempty"`
	WindowID     string `json:"window_id,omitempty"`
	WindowLabel  string `json:"window_label,omitempty"`
	BlockID      string `json:"block_id,omitempty"`
	BlockShort   string `json:"block_short,omitempty"`
	TmuxTarget   string `json:"tmux_target,omitempty"`
	JumpURL      string `json:"jump_url,omitempty"`
	Markdown     string `json:"markdown"`
}

// runProvenance implements `rex-link provenance [--md|--json|--url]` and `rex-link url`.
func runProvenance(args []string, defaultMode string) int {
	fs := flag.NewFlagSet("provenance", flag.ContinueOnError)
	mdOut := fs.Bool("md", false, "output compact Markdown snippet")
	mdLong := fs.Bool("markdown", false, "output compact Markdown snippet")
	jsonOut := fs.Bool("json", false, "output structured JSON")
	urlOut := fs.Bool("url", false, "output raw jump URL only")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	mode := defaultMode
	switch {
	case *jsonOut:
		mode = "json"
	case *urlOut:
		mode = "url"
	case *mdOut || *mdLong:
		mode = "md"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	info := collectProvenance(ctx)

	switch mode {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		_ = enc.Encode(info)
	case "url":
		if info.JumpURL == "" {
			return 1
		}
		fmt.Println(info.JumpURL)
	default:
		fmt.Println(info.Markdown)
	}
	return 0
}

func collectProvenance(ctx context.Context) ProvenanceInfo {
	hostname, _ := os.Hostname()
	host := hostname
	uiURL := "http://" + defaultListenAddr

	if bridgeInfo, err := pingBridge(defaultBridgeSockPath()); err == nil {
		if rh, ok := bridgeInfo["rex_host"].(string); ok && strings.TrimSpace(rh) != "" {
			host = strings.TrimSpace(rh)
		}
		if u, ok := bridgeInfo["ui_url"].(string); ok && strings.TrimSpace(u) != "" {
			uiURL = strings.TrimSpace(u)
		}
	}

	blockEnvRaw := strings.TrimSpace(os.Getenv("REX_BLOCK"))
	blockEnv := ""
	if blockEnvRaw != "" {
		if norm, err := normalizePrefixedID(blockEnvRaw, "block"); err == nil {
			blockEnv = norm
		}
	}

	var whoami *RexWhoami
	var rexCLI *RexCLI
	if r, err := NewRexCLI(defaultStateDir()); err == nil {
		rexCLI = r
		if w, wErr := r.Whoami(ctx, ""); wErr == nil && w != nil {
			whoami = w
		}
	}

	if (whoami != nil && (whoami.SessionID != "" || whoami.BlockID != "")) || blockEnv != "" {
		info := ProvenanceInfo{
			Mux:     "rex",
			Host:    firstNonEmpty(host, hostname),
			BlockID: blockEnv,
		}
		if whoami != nil {
			info.HostID = whoami.HostID
			info.SessionID = whoami.SessionID
			info.WindowID = whoami.WindowID
			info.BlockID = firstNonEmpty(whoami.BlockID, blockEnv)
		}
		inspectTarget := firstNonEmpty(info.BlockID, info.SessionID)
		if rexCLI != nil && inspectTarget != "" {
			if sInfo, sErr := rexCLI.InspectSession(ctx, "", inspectTarget); sErr == nil && sInfo != nil {
				if info.SessionID == "" {
					info.SessionID = sInfo.SessionID
				}
				info.SessionLabel = sInfo.Label
				for _, win := range sInfo.Windows {
					if info.WindowID != "" && win.WindowID == info.WindowID {
						info.WindowLabel = win.Label
						break
					}
					for _, bid := range win.BlockIDs {
						if info.BlockID != "" && bid == info.BlockID {
							info.WindowID = win.WindowID
							info.WindowLabel = win.Label
							break
						}
					}
				}
			}
		}
		info.BlockShort = shortRexID(info.BlockID)
		if info.SessionID != "" || info.BlockID != "" {
			info.JumpURL = BuildJumpURL(uiURL, JumpTarget{
				Host:      info.Host,
				HostID:    info.HostID,
				SessionID: info.SessionID,
				WindowID:  info.WindowID,
				BlockID:   info.BlockID,
			})
		}
		info.Markdown = formatProvenanceMarkdown(info)
		return info
	}

	if strings.TrimSpace(os.Getenv("TMUX")) != "" {
		tmuxArgs := []string{"display-message"}
		if pane := strings.TrimSpace(os.Getenv("TMUX_PANE")); pane != "" {
			tmuxArgs = append(tmuxArgs, "-t", pane)
		}
		tmuxArgs = append(tmuxArgs, "-p", "#S:#I.#P (#W)")
		if out, err := exec.CommandContext(ctx, "tmux", tmuxArgs...).Output(); err == nil {
			target := strings.TrimSpace(string(out))
			if target != "" {
				info := ProvenanceInfo{
					Mux:        "tmux",
					Host:       firstNonEmpty(host, hostname),
					TmuxTarget: target,
				}
				info.Markdown = formatProvenanceMarkdown(info)
				return info
			}
		}
	}

	info := ProvenanceInfo{
		Mux:  "shell",
		Host: firstNonEmpty(host, hostname),
	}
	info.Markdown = formatProvenanceMarkdown(info)
	return info
}

func formatProvenanceMarkdown(info ProvenanceInfo) string {
	switch info.Mux {
	case "rex":
		label := formatRexLabel(info)
		parts := []string{fmt.Sprintf("`%s`", info.Host)}
		if info.JumpURL != "" {
			parts = append(parts, fmt.Sprintf("Rex [%s](%s)", escapeMarkdownLabel(label), info.JumpURL))
		} else {
			parts = append(parts, fmt.Sprintf("Rex `%s`", label))
		}
		if info.BlockShort != "" {
			parts = append(parts, fmt.Sprintf("`%s`", info.BlockShort))
		}
		return strings.Join(parts, " · ")
	case "tmux":
		return fmt.Sprintf("`%s` · tmux `%s`", info.Host, info.TmuxTarget)
	default:
		return fmt.Sprintf("`%s`", info.Host)
	}
}

func formatRexLabel(info ProvenanceInfo) string {
	s := firstNonEmpty(info.SessionLabel, shortRexID(info.SessionID))
	w := firstNonEmpty(info.WindowLabel, shortRexID(info.WindowID))
	switch {
	case s != "" && w != "":
		return s + " / " + w
	case s != "":
		return s
	case w != "":
		return w
	default:
		return firstNonEmpty(info.BlockShort, "pane")
	}
}

func escapeMarkdownLabel(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `[`, `\[`, `]`, `\]`)
	return r.Replace(s)
}

type jumpGateView struct {
	Target     JumpTarget
	Token      string
	AutoSubmit bool
	DisplayID  string
}

var jumpGateTmpl = template.Must(template.New("jump-gate").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Jump to Rex · {{if .Target.Host}}{{.Target.Host}}{{else}}{{.Target.HostID}}{{end}}</title>
<style>
  :root { --bg:#fafafa; --card:#fff; --fg:#111; --muted:#555; --border:#e5e5e5; --accent:#111; --accent-fg:#fff; }
  @media (prefers-color-scheme: dark) {
    :root { --bg:#0d0d0d; --card:#161616; --fg:#f3f3f3; --muted:#a1a1aa; --border:#27272a; --accent:#f3f3f3; --accent-fg:#111; }
  }
  body { font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--fg); margin:0; padding:10vh 20px; }
  .card { max-width:540px; margin:0 auto; background:var(--card); border:1px solid var(--border); border-radius:12px; padding:24px 28px; }
  .eyebrow { font-size:12px; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); margin-bottom:6px; }
  h1 { font-size:20px; margin:0 0 14px; }
  dl { display:grid; grid-template-columns:96px 1fr; gap:8px 12px; margin:0 0 18px; font-size:13px; }
  dt { color:var(--muted); }
  dd { margin:0; word-break:break-all; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
  button { font:inherit; font-size:14px; font-weight:600; padding:10px 18px; border-radius:8px; cursor:pointer; background:var(--accent); color:var(--accent-fg); border:1px solid var(--accent); }
  .muted { font-size:12px; color:var(--muted); margin-top:12px; }
</style>
</head>
<body>
  <div class="card">
    <div class="eyebrow">rex-link</div>
    <h1>{{if .AutoSubmit}}Jumping to Rex...{{else}}Confirm Jump to Rex{{end}}</h1>
    <dl>
      {{if .Target.Host}}<dt>Host</dt><dd>{{.Target.Host}}</dd>{{end}}
      {{if .Target.HostID}}<dt>Host ID</dt><dd>{{.Target.HostID}}</dd>{{end}}
      {{if .Target.SessionID}}<dt>Session</dt><dd>{{.Target.SessionID}}</dd>{{end}}
      {{if .Target.WindowID}}<dt>Window</dt><dd>{{.Target.WindowID}}</dd>{{end}}
      {{if .Target.BlockID}}<dt>Block</dt><dd>{{.Target.BlockID}}</dd>{{end}}
    </dl>
    <form id="jump-form" method="POST" action="/jump/exec">
      <input type="hidden" name="token" value="{{.Token}}">
      <button type="submit">Jump to {{.DisplayID}}</button>
    </form>
    {{if not .AutoSubmit}}<div class="muted">Cross-origin or non-browser request requires explicit confirmation.</div>{{end}}
  </div>
  {{if .AutoSubmit}}<script>document.getElementById("jump-form").submit();</script>{{end}}
</body>
</html>`))

var jumpResultTmpl = template.Must(template.New("jump-result").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}} · rex-link</title>
<style>
  :root { --bg:#fafafa; --card:#fff; --fg:#111; --muted:#555; --border:#e5e5e5; --ok:#15803d; --warn:#b45309; --err:#b91c1c; }
  @media (prefers-color-scheme: dark) {
    :root { --bg:#0d0d0d; --card:#161616; --fg:#f3f3f3; --muted:#a1a1aa; --border:#27272a; --ok:#4ade80; --warn:#fbbf24; --err:#f87171; }
  }
  body { font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--fg); margin:0; padding:10vh 20px; }
  .card { max-width:580px; margin:0 auto; background:var(--card); border:1px solid var(--border); border-radius:12px; padding:24px 28px; }
  .eyebrow { font-size:12px; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); margin-bottom:6px; }
  h1 { font-size:20px; margin:0 0 10px; }
  .ok { color:var(--ok); }
  .warn { color:var(--warn); }
  .err { color:var(--err); }
  p { font-size:14px; line-height:1.5; margin:0 0 14px; }
  dl { display:grid; grid-template-columns:96px 1fr; gap:8px 12px; margin:0 0 16px; font-size:13px; }
  dt { color:var(--muted); }
  dd { margin:0; word-break:break-all; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
  pre { background:var(--bg); border:1px solid var(--border); border-radius:8px; padding:10px 12px; font-size:12px; overflow-x:auto; margin:12px 0; }
  .foot { margin-top:16px; font-size:12px; color:var(--muted); display:flex; justify-content:space-between; }
  .foot a { color:var(--muted); }
</style>
</head>
<body>
  <div class="card">
    <div class="eyebrow">rex-link</div>
    <h1 class="{{if .OK}}ok{{else if .RemoteControlBlocked}}warn{{else}}err{{end}}">{{.Title}}</h1>
    <p>{{.Message}}</p>
    {{if .FallbackNote}}<p class="warn">{{.FallbackNote}}</p>{{end}}
    <dl>
      {{if .HostLabel}}<dt>Host</dt><dd>{{.HostLabel}}{{if .HostID}} ({{.HostID}}){{end}}</dd>{{end}}
      {{if or .SessionLabel .SessionID}}<dt>Session</dt><dd>{{if .SessionLabel}}{{.SessionLabel}} ({{.SessionID}}){{else}}{{.SessionID}}{{end}}</dd>{{end}}
      {{if or .WindowLabel .WindowID}}<dt>Window</dt><dd>{{if .WindowLabel}}{{.WindowLabel}} ({{.WindowID}}){{else}}{{.WindowID}}{{end}}</dd>{{end}}
      {{if .BlockID}}<dt>Block</dt><dd>{{.BlockID}}</dd>{{end}}
      {{if .ClientLabel}}<dt>Client</dt><dd>{{.ClientLabel}}</dd>{{end}}
    </dl>
    {{if .CLIHint}}<pre><code>{{.CLIHint}}</code></pre>{{end}}
    <div class="foot">
      <span>{{if .OK}}You can close this tab.{{else if .RetryURL}}<a href="{{.RetryURL}}">Retry jump</a>{{else}}Manual command shown above.{{end}}</span>
      <a href="/">Dashboard</a>
    </div>
  </div>
  {{if and .OK (not .FallbackNote)}}<script>setTimeout(function(){ window.close(); }, 900);</script>{{end}}
</body>
</html>`))
