package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

const remoteBridgeSockRel = "~/.cache/rex-link/bridge.sock"

// RexHost represents a configured remote Rex server from `rex hosts list --json`.
type RexHost struct {
	ID        string   `json:"id"`
	Label     string   `json:"label"`
	Endpoints []string `json:"endpoints"`
	HostID    string   `json:"host_id"`
}

// HostTarget pairs a human-readable host label with the exact `-S` server target.
type HostTarget struct {
	Label  string
	Server string
	HostID string
}

// RexSession represents a live session on a Rex server.
type RexSession struct {
	SessionID string `json:"session_id"`
	Label     string `json:"label"`
}

// RexWhoami represents `rex whoami --json` output.
type RexWhoami struct {
	Account    string `json:"account"`
	HostID     string `json:"host_id"`
	InstanceID string `json:"instance_id"`
	SessionID  string `json:"session_id"`
	WindowID   string `json:"window_id"`
	BlockID    string `json:"block_id"`
}

// RexBlockLocation represents live session/window placement from `rex block inspect --json`.
type RexBlockLocation struct {
	SessionID string `json:"session_id"`
	WindowID  string `json:"window_id"`
	BlockID   string `json:"block_id"`
	Label     string `json:"label"`
	HostID    string `json:"host_id"`
}

// RexWindowInfo represents one window inside `rex session inspect --json`.
type RexWindowInfo struct {
	WindowID       string   `json:"window_id"`
	Label          string   `json:"label"`
	FocusedBlockID string   `json:"focused_block_id"`
	BlockIDs       []string `json:"block_ids,omitempty"`
}

// RexSessionInfo represents `rex session inspect --json`.
type RexSessionInfo struct {
	SessionID      string          `json:"session_id"`
	Label          string          `json:"label"`
	ActiveWindowID string          `json:"active_window_id"`
	Windows        []RexWindowInfo `json:"windows"`
}

// RexClient represents a connected client from `rex client ls --json`.
type RexClient struct {
	ClientID        string `json:"client_id"`
	ConnectionState string `json:"connection_state"`
	ConnectedAt     string `json:"connected_at"`
	Info            struct {
		Kind     string `json:"kind"`
		Platform string `json:"platform"`
		Name     string `json:"name"`
		Version  string `json:"version"`
		Label    string `json:"label"`
	} `json:"info"`
	Principal struct {
		Kind      string `json:"kind"`
		Transport string `json:"transport"`
		Node      string `json:"node"`
		Display   string `json:"display"`
	} `json:"principal"`
	SessionIDs []string `json:"session_ids"`
}

// RexPortEntry represents a listening TCP port reported by `com.superlogical.terminal.ports`.
type RexPortEntry struct {
	Port     int    `json:"port"`
	Address  string `json:"address"`
	Protocol string `json:"protocol"`
	PID      int    `json:"pid"`
}

// RexEvent represents a decoded event from `rex events --all --json`.
type RexEvent struct {
	Type        string
	SessionID   string
	BlockID     string
	CreatorName string
	EventName   string
	URL         string
}

// RexCLI wraps the `rex` CLI binary.
type RexCLI struct {
	Bin              string
	StateDir         string
	RemoteBridgeSock string // defaults to remoteBridgeSockRel ("~/.cache/rex-link/bridge.sock")
}

// NewRexCLI locates the real `rex` CLI binary (never macOS Rex.app GUI or rex-link itself).
func NewRexCLI(stateDir string) (*RexCLI, error) {
	bin := findRexCLI()
	if bin == "" {
		return nil, errors.New("rex CLI binary not found")
	}
	return &RexCLI{Bin: bin, StateDir: stateDir}, nil
}

func findRexCLI() string {
	selfPath, _ := os.Executable()
	if selfPath != "" {
		if resolved, err := filepath.EvalSymlinks(selfPath); err == nil {
			selfPath = resolved
		}
	}
	isUsable := func(p string) bool {
		if p == "" {
			return false
		}
		info, err := os.Stat(p)
		if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
			return false
		}
		if selfPath != "" {
			if resolved, err := filepath.EvalSymlinks(p); err == nil && resolved == selfPath {
				return false
			}
		}
		return true
	}

	if envDir := strings.TrimSpace(os.Getenv("REX_BIN_DIR")); envDir != "" {
		cand := filepath.Join(envDir, "rex")
		if isUsable(cand) {
			return cand
		}
	}
	if p, err := exec.LookPath("rex"); err == nil && isUsable(p) {
		return p
	}
	home := homeDir()
	for _, cand := range []string{
		"/usr/bin/rex",
		"/usr/local/bin/rex",
		"/opt/homebrew/bin/rex",
		"/home/linuxbrew/.linuxbrew/bin/rex",
		filepath.Join(home, ".local", "bin", "rex"),
	} {
		if isUsable(cand) {
			return cand
		}
	}

	// macOS fallback: scan Rex.app bundle and Application Support for an exact
	// lowercase "rex" executable (never the capitalized "Rex" GUI binary on
	// case-insensitive APFS).
	for _, root := range []string{
		filepath.Join(home, "Library", "Application Support", "com.superlogical.rex"),
		filepath.Join(home, "Library", "Application Support", "Rex"),
		"/Applications/Rex.app/Contents",
		filepath.Join(home, "Applications", "Rex.app", "Contents"),
		"/Applications/Rex Preview.app/Contents",
		"/Applications/Rex Snapshot.app/Contents",
	} {
		if found := findExactCaseRexBinary(root, isUsable); found != "" {
			return found
		}
	}
	return ""
}

func findExactCaseRexBinary(root string, isUsable func(string) bool) string {
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return ""
	}
	rootDepth := strings.Count(filepath.Clean(root), string(filepath.Separator))
	var found string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || found != "" {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == "Frameworks" || name == "PlugIns" || name == "_CodeSignature" || strings.HasSuffix(name, ".lproj") {
				return filepath.SkipDir
			}
			if strings.Count(filepath.Clean(p), string(filepath.Separator))-rootDepth > 6 {
				return filepath.SkipDir
			}
			return nil
		}
		// Exact lowercase match avoids matching "Rex" GUI executable on case-insensitive APFS.
		if d.Name() == "rex" && isUsable(p) {
			found = p
			return fs.SkipAll
		}
		return nil
	})
	return found
}

func (c *RexCLI) baseArgs(server string, args ...string) []string {
	return c.baseArgsWithClient(server, "", args...)
}

func (c *RexCLI) baseArgsWithClient(server, clientID string, args ...string) []string {
	out := []string{"--autostart=false", "--color=never"}
	if server != "" && server != "@local" {
		out = append(out, "-S", server)
	}
	if clientID != "" {
		out = append(out, "-C", clientID)
	}
	return append(out, args...)
}

func (c *RexCLI) run(ctx context.Context, server string, args ...string) ([]byte, error) {
	return c.runWithClient(ctx, server, "", args...)
}

func (c *RexCLI) runWithClient(ctx context.Context, server, clientID string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, c.Bin, c.baseArgsWithClient(server, clientID, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = strings.TrimSpace(stdout.String())
		}
		return stdout.Bytes(), fmt.Errorf("rex %s: %w: %s", strings.Join(args, " "), err, detail)
	}
	return stdout.Bytes(), nil
}

// ListHosts queries the local Rex server's configured remote hosts.
func (c *RexCLI) ListHosts(ctx context.Context) ([]RexHost, error) {
	out, err := c.run(ctx, "", "hosts", "list", "--json", "--timeout", "5s")
	if err != nil {
		return nil, err
	}
	type rawHostEntry struct {
		RexHost
		Host *RexHost `json:"host"`
	}
	var resp struct {
		Hosts []rawHostEntry `json:"hosts"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		return nil, fmt.Errorf("parse hosts list: %w", err)
	}
	hosts := make([]RexHost, 0, len(resp.Hosts))
	for _, entry := range resp.Hosts {
		h := entry.RexHost
		if entry.Host != nil {
			h = *entry.Host
		}
		if strings.TrimSpace(h.Label) == "" && len(h.Endpoints) == 0 && strings.TrimSpace(h.ID) == "" {
			continue
		}
		hosts = append(hosts, h)
	}
	return hosts, nil
}

// DiscoverMacRexAppHosts reads GUI-configured remote servers from macOS
// UserDefaults (`com.superlogical.rex` -> `RexSync.servers`).
func DiscoverMacRexAppHosts(ctx context.Context) ([]HostTarget, error) {
	targets, _, err := DiscoverMacRexAppHostsWithDisconnected(ctx)
	return targets, err
}

// DiscoverMacRexAppHostsWithDisconnected reads active GUI-configured remote
// servers plus the set of explicitly disconnected host labels/endpoints.
func DiscoverMacRexAppHostsWithDisconnected(ctx context.Context) ([]HostTarget, map[string]bool, error) {
	if runtime.GOOS != "darwin" {
		return nil, nil, nil
	}
	cmd := exec.CommandContext(ctx, "defaults", "export", "com.superlogical.rex", "-")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, nil, fmt.Errorf("defaults export com.superlogical.rex: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return parseMacRexSyncPlistDetailed(stdout.Bytes())
}

// parseMacRexSyncPlist extracts active (non-disconnected) servers from an XML
// macOS plist exported via `defaults export com.superlogical.rex -`.
func parseMacRexSyncPlist(plistXML []byte) ([]HostTarget, error) {
	targets, _, err := parseMacRexSyncPlistDetailed(plistXML)
	return targets, err
}

func parseMacRexSyncPlistDetailed(plistXML []byte) ([]HostTarget, map[string]bool, error) {
	dec := xml.NewDecoder(bytes.NewReader(plistXML))
	depth := 0
	var currentKey string
	var rawData string
	found := false

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("parse plist xml: %w", err)
		}
		switch el := tok.(type) {
		case xml.StartElement:
			switch el.Name.Local {
			case "dict":
				depth++
			case "key":
				if depth == 1 {
					var k string
					if err := dec.DecodeElement(&k, &el); err != nil {
						return nil, nil, err
					}
					currentKey = k
				}
			case "data":
				if depth == 1 && currentKey == "RexSync.servers" {
					var b64 string
					if err := dec.DecodeElement(&b64, &el); err != nil {
						return nil, nil, err
					}
					rawData = b64
					found = true
				}
			default:
				if depth == 1 && currentKey != "" {
					currentKey = ""
				}
			}
		case xml.EndElement:
			if el.Name.Local == "dict" {
				depth--
			}
		}
		if found {
			break
		}
	}

	if !found || strings.TrimSpace(rawData) == "" {
		return nil, nil, nil
	}
	cleaned := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' || r == ' ' {
			return -1
		}
		return r
	}, rawData)
	jsonBytes, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		return nil, nil, fmt.Errorf("decode RexSync.servers base64: %w", err)
	}

	var payload struct {
		Records []struct {
			Name         string   `json:"name"`
			PreferredURL string   `json:"preferredURL"`
			Locators     []string `json:"locators"`
			Disconnected bool     `json:"disconnected"`
		} `json:"records"`
	}
	if err := json.Unmarshal(jsonBytes, &payload); err != nil {
		return nil, nil, fmt.Errorf("parse RexSync.servers json: %w", err)
	}

	var targets []HostTarget
	seen := map[string]bool{}
	disconnected := map[string]bool{}
	for _, rec := range payload.Records {
		if rec.Disconnected {
			if n := normalizeHostMatchKey(rec.Name); n != "" {
				disconnected[n] = true
			}
			if u := normalizeHostMatchKey(rec.PreferredURL); u != "" {
				disconnected[u] = true
			}
			for _, loc := range rec.Locators {
				if l := normalizeHostMatchKey(loc); l != "" {
					disconnected[l] = true
				}
			}
			continue
		}
		server := strings.TrimSpace(rec.PreferredURL)
		if server == "" && len(rec.Locators) > 0 {
			server = strings.TrimSpace(rec.Locators[0])
		}
		if server == "" {
			continue
		}
		label := strings.TrimSpace(rec.Name)
		if label == "" {
			label = server
		}
		if seen[label] {
			continue
		}
		seen[label] = true
		targets = append(targets, HostTarget{Label: label, Server: server})
	}
	return targets, disconnected, nil
}

func normalizeHostMatchKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "ssh://")
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "https://")
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	return strings.TrimSpace(s)
}

func isDisconnectedHost(label string, endpoints []string, disconnected map[string]bool) bool {
	if len(disconnected) == 0 {
		return false
	}
	if k := normalizeHostMatchKey(label); k != "" && disconnected[k] {
		return true
	}
	for _, ep := range endpoints {
		if k := normalizeHostMatchKey(ep); k != "" && disconnected[k] {
			return true
		}
	}
	return false
}

// ListSessions returns active sessions on the target Rex server (empty server = local).
func (c *RexCLI) ListSessions(ctx context.Context, server string) ([]RexSession, error) {
	out, err := c.run(ctx, server, "session", "ls", "--json", "--timeout", "5s")
	if err != nil {
		return nil, err
	}
	var resp struct {
		Sessions []RexSession `json:"sessions"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		return nil, fmt.Errorf("parse sessions: %w", err)
	}
	return resp.Sessions, nil
}

// TerminalPorts returns listening loopback TCP ports for a terminal block.
func (c *RexCLI) TerminalPorts(ctx context.Context, server, sessionID, blockID string) ([]RexPortEntry, error) {
	args := []string{"block", "call", "--timeout", "3s"}
	if sessionID != "" {
		args = append(args, "-s", sessionID)
	}
	if blockID != "" {
		args = append(args, "-b", blockID)
	}
	args = append(args, "ports", "{}")
	out, err := c.run(ctx, server, args...)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Ports []RexPortEntry `json:"ports"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		return nil, fmt.Errorf("parse terminal ports: %w", err)
	}
	return resp.Ports, nil
}

// BlockContext resolves the human-readable session label for a local REX_BLOCK.
func (c *RexCLI) BlockContext(ctx context.Context, blockID string) (sessionID, sessionLabel string) {
	if blockID == "" {
		return "", ""
	}
	info, err := c.InspectSession(ctx, "", blockID)
	if err != nil || info == nil {
		return "", ""
	}
	return info.SessionID, info.Label
}

// Whoami queries `rex [-S server] whoami --json` for host/session/window/block IDs.
func (c *RexCLI) Whoami(ctx context.Context, server string) (*RexWhoami, error) {
	out, err := c.run(ctx, server, "--timeout", "4s", "whoami", "--json")
	if err != nil {
		return nil, err
	}
	var resp RexWhoami
	if err := json.Unmarshal(out, &resp); err != nil {
		return nil, fmt.Errorf("parse whoami: %w", err)
	}
	return &resp, nil
}

// InspectBlock queries live placement for a block (follows tabs moved across sessions).
func (c *RexCLI) InspectBlock(ctx context.Context, server, blockID string) (*RexBlockLocation, error) {
	if blockID == "" {
		return nil, errors.New("empty block id")
	}
	out, err := c.run(ctx, server, "--timeout", "4s", "block", "inspect", blockID, "--json")
	if err != nil {
		return nil, err
	}
	var resp struct {
		SessionID string `json:"session_id"`
		Block     struct {
			BlockID  string `json:"block_id"`
			Label    string `json:"label"`
			WindowID string `json:"window_id"`
			HostID   string `json:"host_id"`
		} `json:"block"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		return nil, fmt.Errorf("parse block inspect: %w", err)
	}
	return &RexBlockLocation{
		SessionID: resp.SessionID,
		WindowID:  resp.Block.WindowID,
		BlockID:   firstNonEmpty(resp.Block.BlockID, blockID),
		Label:     resp.Block.Label,
		HostID:    resp.Block.HostID,
	}, nil
}

// InspectSession queries session metadata and window layouts.
func (c *RexCLI) InspectSession(ctx context.Context, server, target string) (*RexSessionInfo, error) {
	args := []string{"--timeout", "4s", "session", "inspect"}
	if target != "" {
		args = append(args, target)
	}
	args = append(args, "--json")
	out, err := c.run(ctx, server, args...)
	if err != nil {
		return nil, err
	}
	type rawBlock struct {
		BlockID string `json:"block_id"`
	}
	type rawLayer struct {
		Blocks []rawBlock `json:"blocks"`
	}
	type rawWindow struct {
		WindowID       string     `json:"window_id"`
		Label          string     `json:"label"`
		FocusedBlockID string     `json:"focused_block_id"`
		Layers         []rawLayer `json:"layers"`
	}
	type rawSession struct {
		SessionID      string      `json:"session_id"`
		Label          string      `json:"label"`
		ActiveWindowID string      `json:"active_window_id"`
		Windows        []rawWindow `json:"windows"`
	}
	var resp struct {
		rawSession
		Session *rawSession `json:"session"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		return nil, fmt.Errorf("parse session inspect: %w", err)
	}
	src := resp.rawSession
	if src.SessionID == "" && resp.Session != nil {
		src = *resp.Session
	}
	info := &RexSessionInfo{
		SessionID:      src.SessionID,
		Label:          src.Label,
		ActiveWindowID: src.ActiveWindowID,
		Windows:        make([]RexWindowInfo, 0, len(src.Windows)),
	}
	for _, w := range src.Windows {
		wi := RexWindowInfo{
			WindowID:       w.WindowID,
			Label:          w.Label,
			FocusedBlockID: w.FocusedBlockID,
		}
		for _, l := range w.Layers {
			for _, b := range l.Blocks {
				if b.BlockID != "" {
					wi.BlockIDs = append(wi.BlockIDs, b.BlockID)
				}
			}
		}
		info.Windows = append(info.Windows, wi)
	}
	return info, nil
}

// ListClients queries connected Rex clients on server.
func (c *RexCLI) ListClients(ctx context.Context, server string) ([]RexClient, error) {
	out, err := c.run(ctx, server, "--timeout", "4s", "client", "ls", "--json")
	if err != nil {
		return nil, err
	}
	var resp struct {
		Clients []RexClient `json:"clients"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		return nil, fmt.Errorf("parse client ls: %w", err)
	}
	return resp.Clients, nil
}

// SelectSession asks a connected Rex app client to switch to sessionID (and optional windowID).
func (c *RexCLI) SelectSession(ctx context.Context, server, clientID, sessionID, windowID string) error {
	args := []string{"--timeout", "4s", "do", "session.select", "session_id=" + sessionID}
	if windowID != "" {
		args = append(args, "window_id="+windowID)
	}
	_, err := c.runWithClient(ctx, server, clientID, args...)
	return err
}

// Focus moves server-side focus inside sessionID to targetID (block or window ID).
func (c *RexCLI) Focus(ctx context.Context, server, sessionID, targetID string) error {
	args := []string{"--timeout", "4s", "focus"}
	if sessionID != "" {
		args = append(args, "-s", sessionID)
	}
	args = append(args, targetID)
	_, err := c.run(ctx, server, args...)
	return err
}

// rexTunnelProcess wraps a running `rex forward new` subprocess.
type rexTunnelProcess struct {
	cmd      *exec.Cmd
	sockPath string
	done     chan struct{}
	once     sync.Once
}

func (p *rexTunnelProcess) SocketPath() string { return p.sockPath }
func (p *rexTunnelProcess) Done() <-chan struct{} { return p.done }

func (p *rexTunnelProcess) Close() error {
	p.once.Do(func() {
		if p.cmd != nil && p.cmd.Process != nil {
			_ = p.cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-p.done:
			case <-time.After(2 * time.Second):
				_ = p.cmd.Process.Kill()
				<-p.done
			}
		}
		if p.sockPath != "" {
			_ = os.Remove(p.sockPath)
		}
	})
	return nil
}

// StartDialTunnel opens a `-L <localSock>:127.0.0.1:<remotePort>` tunnel to server.
func (c *RexCLI) StartDialTunnel(ctx context.Context, server, sessionID string, remotePort int) (TunnelHandle, error) {
	tunnelDir := filepath.Join(c.StateDir, "t")
	if err := os.MkdirAll(tunnelDir, 0o700); err != nil {
		return nil, err
	}
	// Keep Unix socket path short (<104 bytes on macOS).
	sockName := fmt.Sprintf("%s-%d-%s.sock", shortHash(server), remotePort, randomID(3))
	sockPath := filepath.Join(tunnelDir, sockName)
	_ = os.Remove(sockPath)

	args := []string{"forward", "new"}
	if sessionID != "" {
		args = append(args, "-s", sessionID)
	}
	args = append(args, "-L", fmt.Sprintf("%s:127.0.0.1:%d", sockPath, remotePort))
	cmd := exec.Command(c.Bin, c.baseArgs(server, args...)...)
	var stderrBuf limitedBuffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start rex dial tunnel: %w", err)
	}

	proc := &rexTunnelProcess{
		cmd:      cmd,
		sockPath: sockPath,
		done:     make(chan struct{}),
	}
	go func() {
		_ = cmd.Wait()
		close(proc.done)
	}()

	// Wait for Rex to bind the local Unix socket.
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(40 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := os.Stat(sockPath); err == nil {
			return proc, nil
		}
		select {
		case <-proc.done:
			return nil, fmt.Errorf("rex dial tunnel exited early: %s", strings.TrimSpace(stderrBuf.String()))
		case <-ctx.Done():
			_ = proc.Close()
			return nil, ctx.Err()
		case <-deadline.C:
			_ = proc.Close()
			return nil, fmt.Errorf("timed out waiting for rex dial tunnel socket (%s): %s", sockPath, strings.TrimSpace(stderrBuf.String()))
		case <-tick.C:
		}
	}
}

// StartReverseBridge opens a `-R ~/.cache/rex-link/bridge.sock:<localAPISock>` tunnel on server.
func (c *RexCLI) StartReverseBridge(ctx context.Context, server, sessionID, localAPISock string) (*rexTunnelProcess, error) {
	remoteSock := c.RemoteBridgeSock
	if remoteSock == "" {
		remoteSock = remoteBridgeSockRel
	}
	args := []string{"forward", "new"}
	if sessionID != "" {
		args = append(args, "-s", sessionID)
	}
	args = append(args, "-R", fmt.Sprintf("%s:%s", remoteSock, localAPISock))
	cmd := exec.CommandContext(ctx, c.Bin, c.baseArgs(server, args...)...)
	var stderrBuf limitedBuffer
	cmd.Stderr = &stderrBuf
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start rex reverse bridge: %w", err)
	}
	proc := &rexTunnelProcess{
		cmd:  cmd,
		done: make(chan struct{}),
	}
	go func() {
		_ = cmd.Wait()
		close(proc.done)
	}()
	return proc, nil
}

// StreamEvents streams newline-delimited JSON events from `rex [-S server] events --all --json`.
func (c *RexCLI) StreamEvents(ctx context.Context, server string, onEvent func(RexEvent)) error {
	cmd := exec.CommandContext(ctx, c.Bin, c.baseArgs(server, "events", "--all", "--json")...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderrBuf limitedBuffer
	cmd.Stderr = &stderrBuf
	if err := cmd.Start(); err != nil {
		return err
	}

	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if ev, ok := parseRexEventLine([]byte(line)); ok {
			onEvent(ev)
		}
	}
	scanErr := sc.Err()
	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if scanErr != nil && !errors.Is(scanErr, io.EOF) {
		return scanErr
	}
	if waitErr != nil {
		return fmt.Errorf("rex events (%s): %w: %s", server, waitErr, strings.TrimSpace(stderrBuf.String()))
	}
	return nil
}

// parseRexEventLine unwraps Rex's event envelopes (`session_event` -> `block_event`).
func parseRexEventLine(raw []byte) (RexEvent, bool) {
	var top struct {
		Type    string          `json:"type"`
		Payload json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal(raw, &top); err != nil || top.Type == "" {
		return RexEvent{}, false
	}

	ev := RexEvent{Type: top.Type}
	switch top.Type {
	case "session_created", "session_destroyed":
		var p struct {
			SessionID string `json:"session_id"`
			Session   *struct {
				SessionID string `json:"session_id"`
			} `json:"session"`
		}
		if json.Unmarshal(top.Payload, &p) == nil {
			ev.SessionID = p.SessionID
			if ev.SessionID == "" && p.Session != nil {
				ev.SessionID = p.Session.SessionID
			}
		}
		return ev, true

	case "hosts_changed":
		return ev, true

	case "session_event":
		var sp struct {
			SessionID string `json:"session_id"`
			Event     struct {
				Type    string          `json:"type"`
				Payload json.RawMessage `json:"payload"`
			} `json:"event"`
		}
		if err := json.Unmarshal(top.Payload, &sp); err != nil {
			return RexEvent{}, false
		}
		ev.SessionID = sp.SessionID
		ev.Type = sp.Event.Type
		if sp.Event.Type == "block_event" {
			var bp struct {
				BlockID     string          `json:"block_id"`
				CreatorName string          `json:"creator_name"`
				Name        string          `json:"name"`
				Payload     json.RawMessage `json:"payload"`
			}
			if err := json.Unmarshal(sp.Event.Payload, &bp); err == nil {
				ev.BlockID = bp.BlockID
				ev.CreatorName = bp.CreatorName
				ev.EventName = bp.Name
				if bp.Name == "url_clicked" {
					var up struct {
						URL string `json:"url"`
					}
					if json.Unmarshal(bp.Payload, &up) == nil {
						ev.URL = up.URL
					}
				}
			}
		}
		return ev, true
	}

	return ev, true
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

func homeDir() string {
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h
	}
	return os.Getenv("HOME")
}

func defaultStateDir() string {
	if d := strings.TrimSpace(os.Getenv("REX_LINK_STATE_DIR")); d != "" {
		return d
	}
	return filepath.Join(homeDir(), ".local", "state", "rex-link")
}

func defaultBridgeSockPath() string {
	if p := strings.TrimSpace(os.Getenv("REX_LINK_BRIDGE_SOCK")); p != "" {
		return p
	}
	return filepath.Join(homeDir(), ".cache", "rex-link", "bridge.sock")
}

type limitedBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	const maxBytes = 4096
	if len(b.buf) < maxBytes {
		rem := maxBytes - len(b.buf)
		if len(p) > rem {
			b.buf = append(b.buf, p[:rem]...)
		} else {
			b.buf = append(b.buf, p...)
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}
