package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// OpenRequest is sent from a remote host's `rex-open` / `rex-link open` over
// the reverse Unix socket bridge to the Mac daemon.
type OpenRequest struct {
	URL            string   `json:"url"`
	Hostname       string   `json:"hostname"`
	BlockID        string   `json:"block_id,omitempty"`
	SessionID      string   `json:"session_id,omitempty"`
	SessionLabel   string   `json:"session_label,omitempty"`
	Process        string   `json:"process,omitempty"`
	ParentChain    []string `json:"parent_chain,omitempty"`
	CWD            string   `json:"cwd,omitempty"`
	ListeningPorts []int    `json:"listening_ports,omitempty"`
	PortReachable  bool     `json:"port_reachable,omitempty"`
	TriggeredAt    string   `json:"triggered_at"`
}

// OpenResponse is returned by the Mac daemon over the bridge socket.
type OpenResponse struct {
	OK          bool   `json:"ok"`
	ID          string `json:"id,omitempty"`
	Action      string `json:"action,omitempty"` // "trampoline", "direct", "forwarded"
	Error       string `json:"error,omitempty"`
	MacHost     string `json:"mac_host,omitempty"`
	ForwardPort int    `json:"forward_port,omitempty"`
}

// runOpen implements `rex-link open <args>` and the `rex-open` symlink entrypoint.
// It bridges HTTP/HTTPS URLs with full host/process provenance to the Mac daemon
// when the reverse bridge socket is active, and falls back seamlessly to real `rex open`.
func runOpen(args []string) int {
	if len(args) == 0 {
		return fallbackRexOpen(args)
	}

	// Only intercept a single HTTP/HTTPS URL with no CLI flags.
	// Local files, multiple args, or `-v`/`--client` flags pass directly to real `rex open`.
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return fallbackRexOpen(args)
	}
	rawURL := strings.TrimSpace(args[0])
	u, err := url.Parse(rawURL)
	if err != nil || !isWebScheme(u.Scheme) || u.Host == "" {
		return fallbackRexOpen(args)
	}

	bridgeSock := defaultBridgeSockPath()
	if _, err := os.Stat(bridgeSock); err != nil {
		return fallbackRexOpen(args)
	}

	req := buildOpenRequest(rawURL)
	resp, err := postOpenBridge(bridgeSock, req)
	if err != nil || !resp.OK {
		// Fail open so link opening never breaks if Mac daemon is away.
		return fallbackRexOpen(args)
	}
	appendOpenLog(req, resp)
	return 0
}

func buildOpenRequest(rawURL string) OpenRequest {
	hostname, _ := os.Hostname()
	cwd, _ := os.Getwd()
	blockID := strings.TrimSpace(os.Getenv("REX_BLOCK"))
	proc, chain := inspectCallerProcess()
	cb := ExtractCallbacks(rawURL)

	req := OpenRequest{
		URL:         rawURL,
		Hostname:    hostname,
		BlockID:     blockID,
		Process:     proc,
		ParentChain: chain,
		CWD:         cwd,
		TriggeredAt: time.Now().UTC().Format(time.RFC3339),
	}

	// Fast bounded metadata enrichment (never block link opening for >400ms).
	if rex, err := NewRexCLI(defaultStateDir()); err == nil && blockID != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		req.SessionID, req.SessionLabel = rex.BlockContext(ctx, blockID)
		if len(cb.Ports) == 0 && cb.IsAuthLike {
			if ports, err := rex.TerminalPorts(ctx, "", req.SessionID, blockID); err == nil {
				for _, p := range ports {
					if p.Port > 0 && isLoopbackHost(p.Address) {
						req.ListeningPorts = append(req.ListeningPorts, p.Port)
					}
				}
			}
		}
		cancel()
	}

	checkPorts := cb.Ports
	if len(checkPorts) == 0 {
		checkPorts = req.ListeningPorts
	}
	for _, p := range checkPorts {
		if probeLocalPort(p) {
			req.PortReachable = true
			break
		}
	}

	return req
}

func probeLocalPort(port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 120*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

const openBridgeTimeout = 12 * time.Second

func postOpenBridge(sockPath string, payload OpenRequest) (OpenResponse, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return OpenResponse{}, err
	}
	client := &http.Client{
		Timeout: openBridgeTimeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				d.Timeout = 600 * time.Millisecond
				return d.DialContext(ctx, "unix", sockPath)
			},
			DisableKeepAlives: true,
		},
	}
	httpReq, err := http.NewRequest(http.MethodPost, "http://rex-link.local/open", bytes.NewReader(body))
	if err != nil {
		return OpenResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpResp, err := client.Do(httpReq)
	if err != nil {
		return OpenResponse{}, err
	}
	defer httpResp.Body.Close()

	var out OpenResponse
	if err := json.NewDecoder(httpResp.Body).Decode(&out); err != nil {
		return OpenResponse{}, err
	}
	if httpResp.StatusCode >= 400 && out.Error == "" {
		out.Error = httpResp.Status
	}
	return out, nil
}

func pingBridge(sockPath string) (map[string]any, error) {
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				d.Timeout = 500 * time.Millisecond
				return d.DialContext(ctx, "unix", sockPath)
			},
			DisableKeepAlives: true,
		},
	}
	resp, err := client.Get("http://rex-link.local/ping")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func fallbackRexOpen(args []string) int {
	// Outside a Rex terminal with a local GUI and no active bridge, defer to system xdg-open.
	if strings.TrimSpace(os.Getenv("REX_BLOCK")) == "" &&
		(strings.TrimSpace(os.Getenv("DISPLAY")) != "" || strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) != "") {
		if sysXDG := findSystemXDGOpen(); sysXDG != "" {
			return execPassthrough(sysXDG, args)
		}
	}
	rexBin := findRexCLI()
	if rexBin == "" {
		if sysXDG := findSystemXDGOpen(); sysXDG != "" {
			return execPassthrough(sysXDG, args)
		}
		fmt.Fprintln(os.Stderr, "rex-link: rex CLI not found")
		return 1
	}
	cmdArgs := append([]string{"open"}, args...)
	cmd := exec.Command(rexBin, cmdArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "rex-link: fallback rex open failed: %v\n", err)
		return 1
	}
	return 0
}

func execPassthrough(bin string, args []string) int {
	cmd := exec.Command(bin, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		return 1
	}
	return 0
}

func findSystemXDGOpen() string {
	for _, cand := range []string{"/usr/bin/xdg-open", "/bin/xdg-open"} {
		if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return cand
		}
	}
	return ""
}

// inspectCallerProcess walks ancestors on Linux /proc to identify who triggered
// `rex-open` (e.g. `mcp-remote` -> `antigravity` -> `zsh`).
func inspectCallerProcess() (string, []string) {
	if runtime.GOOS != "linux" {
		return "", nil
	}
	var chain []string
	pid := os.Getppid()
	seen := map[int]bool{}
	for depth := 0; depth < 8 && pid > 1 && !seen[pid]; depth++ {
		seen[pid] = true
		label, ppid := readLinuxProc(pid)
		if label != "" {
			chain = append(chain, label)
		}
		if ppid <= 1 || label == "rex" || label == "systemd" || label == "sshd" {
			break
		}
		pid = ppid
	}
	if len(chain) == 0 {
		return "", nil
	}
	// Pick first non-wrapper process as primary initiator.
	primary := chain[0]
	for _, name := range chain {
		if !isWrapperProcess(name) {
			primary = name
			break
		}
	}
	return primary, chain
}

func isWrapperProcess(name string) bool {
	switch strings.ToLower(name) {
	case "sh", "dash", "bash", "zsh", "fish", "xdg-open", "rex-open", "rex-link", "env", "npx", "npm":
		return true
	default:
		return false
	}
}

func readLinuxProc(pid int) (label string, ppid int) {
	statBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "", 0
	}
	stat := string(statBytes)
	openParen := strings.IndexByte(stat, '(')
	closeParen := strings.LastIndexByte(stat, ')')
	if openParen < 0 || closeParen <= openParen {
		return "", 0
	}
	comm := stat[openParen+1 : closeParen]
	fields := strings.Fields(stat[closeParen+1:])
	if len(fields) >= 2 {
		ppid, _ = strconv.Atoi(fields[1])
	}

	// Enrich interpreter processes (node/python/bun/ruby) with script name (e.g. mcp-remote).
	if cmdBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil && len(cmdBytes) > 0 {
		parts := bytes.Split(cmdBytes, []byte{0})
		var argv []string
		for _, p := range parts {
			if len(p) > 0 {
				argv = append(argv, string(p))
			}
		}
		if enriched := labelFromArgv(comm, argv); enriched != "" {
			return enriched, ppid
		}
	}
	return comm, ppid
}

func labelFromArgv(comm string, argv []string) string {
	if len(argv) == 0 {
		return comm
	}
	base0 := filepath.Base(argv[0])
	switch strings.ToLower(base0) {
	case "node", "bun", "deno", "python", "python3", "ruby", "perl", "sh", "bash":
		for _, arg := range argv[1:] {
			if arg == "" || strings.HasPrefix(arg, "-") {
				continue
			}
			// Handle `sh -c 'mcp-remote' ...` or `node .../mcp-remote ...`.
			tok := strings.Trim(strings.Fields(arg)[0], `'"`)
			b := filepath.Base(tok)
			if b != "" && b != "." && b != "/" {
				return b
			}
		}
	}
	if base0 != "" {
		return base0
	}
	return comm
}

func appendOpenLog(req OpenRequest, resp OpenResponse) {
	stateDir := defaultStateDir()
	_ = os.MkdirAll(stateDir, 0o700)
	logPath := filepath.Join(stateDir, "open.log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintf(f, "%s action=%s proc=%q port=%d url=%q\n",
		time.Now().Format(time.RFC3339), resp.Action, req.Process, resp.ForwardPort, req.URL)
}
