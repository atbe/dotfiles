package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultACPForkTimeout  = 25 * time.Second
	defaultACPCloseTimeout = 3 * time.Second
)

type jsonRPCRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type jsonRPCMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *int            `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

// extractAgyACPFlags copies store-scoping flags from a running agy process so
// `agy acp --stdio` targets the exact same Gemini/AppData store.
func extractAgyACPFlags(rawArgs []string) []string {
	var out []string
	storeFlags := map[string]bool{
		"--gemini-dir":    true,
		"--gemini_dir":    true,
		"--app-data-dir":  true,
		"--app_data_dir":  true,
		"--cli-dir-name":  true,
		"--cli_dir_name":  true,
	}
	for i := 1; i < len(rawArgs); i++ {
		a := rawArgs[i]
		if a == "--" {
			break
		}
		name, val, hasEq := strings.Cut(a, "=")
		if !storeFlags[name] {
			continue
		}
		if hasEq {
			if strings.TrimSpace(val) != "" {
				out = append(out, a)
			}
		} else if i+1 < len(rawArgs) {
			out = append(out, name, rawArgs[i+1])
			i++
		}
	}
	return out
}

// findAgyBinary locates the agy / antigravity executable in PATH or standard install dirs.
func findAgyBinary() string {
	for _, name := range []string{"agy", "antigravity"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	home := homeDir()
	for _, cand := range []string{
		filepath.Join(home, ".local", "bin", "agy"),
		"/opt/homebrew/bin/agy",
		"/home/linuxbrew/.linuxbrew/bin/agy",
		"/usr/local/bin/agy",
	} {
		if _, err := exec.LookPath(cand); err == nil {
			return cand
		}
	}
	return ""
}

// acpForkSession forks an Antigravity CLI conversation headlessly using
// `agy acp --stdio` (`initialize` -> `session/fork` -> `session/close`).
// The original conversation is never opened interactively in the destination
// pane and remains untouched even if it is mid-turn.
func acpForkSession(ctx context.Context, agyBin, origSessionID, targetCWD string, extraFlags []string) (string, error) {
	if agyBin == "" {
		agyBin = findAgyBinary()
	}
	if agyBin == "" {
		return "", fmt.Errorf("agy binary not found in PATH")
	}
	if !uuidRe.MatchString(origSessionID) {
		return "", fmt.Errorf("invalid source agy conversation id: %q", origSessionID)
	}
	if targetCWD == "" {
		return "", fmt.Errorf("target cwd is required for agy ACP fork")
	}

	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultACPForkTimeout)
		defer cancel()
	}

	cmdArgs := append([]string{"acp", "--stdio"}, extraFlags...)
	cmd := exec.CommandContext(ctx, agyBin, cmdArgs...)
	cmd.Dir = targetCWD

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return "", fmt.Errorf("acp stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", fmt.Errorf("acp stdout pipe: %w", err)
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start %s acp: %w", agyBin, err)
	}

	cleanup := func() {
		_ = stdin.Close()
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-done
		}
	}
	defer cleanup()

	newID, err := acpForkOverPipes(ctx, stdin, stdout, origSessionID, targetCWD)
	if err != nil {
		stderrTail := strings.TrimSpace(stderrBuf.String())
		if len(stderrTail) > 240 {
			stderrTail = stderrTail[len(stderrTail)-240:]
		}
		if stderrTail != "" {
			return "", fmt.Errorf("%w (acp stderr: %s)", err, stderrTail)
		}
		return "", err
	}
	return newID, nil
}

// acpForkOverPipes executes the ACP JSON-RPC handshake and session/fork + session/close
// exchange over generic streams so it can be thoroughly unit-tested without spawning agy.
func acpForkOverPipes(ctx context.Context, w io.Writer, r io.Reader, origSessionID, targetCWD string) (string, error) {
	reader := bufio.NewReaderSize(r, 256*1024)

	writeReq := func(req jsonRPCRequest) error {
		b, err := json.Marshal(req)
		if err != nil {
			return err
		}
		b = append(b, '\n')
		_, err = w.Write(b)
		return err
	}

	readResp := func(wantID int, timeout time.Duration) (jsonRPCMessage, error) {
		type readRes struct {
			msg jsonRPCMessage
			err error
		}
		ch := make(chan readRes, 1)
		go func() {
			for {
				line, err := reader.ReadBytes('\n')
				trimmed := bytes.TrimSpace(line)
				if len(trimmed) > 0 {
					var msg jsonRPCMessage
					if jerr := json.Unmarshal(trimmed, &msg); jerr == nil && msg.ID != nil && *msg.ID == wantID {
						ch <- readRes{msg: msg}
						return
					}
				}
				if err != nil {
					ch <- readRes{err: err}
					return
				}
			}
		}()

		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return jsonRPCMessage{}, ctx.Err()
		case <-timer.C:
			return jsonRPCMessage{}, fmt.Errorf("timed out waiting for ACP response id=%d", wantID)
		case rr := <-ch:
			if rr.err != nil {
				if errors.Is(rr.err, io.EOF) {
					return jsonRPCMessage{}, fmt.Errorf("ACP server closed stdout before responding to id=%d", wantID)
				}
				return jsonRPCMessage{}, rr.err
			}
			return rr.msg, nil
		}
	}

	// 1. Initialize and verify fork capability.
	if err := writeReq(jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "initialize",
		Params: map[string]any{
			"protocolVersion":    1,
			"clientCapabilities": map[string]any{},
			"clientInfo": map[string]any{
				"name":    "rex-resume",
				"version": version,
			},
		},
	}); err != nil {
		return "", fmt.Errorf("acp send initialize: %w", err)
	}
	initMsg, err := readResp(1, 15*time.Second)
	if err != nil {
		return "", fmt.Errorf("acp initialize: %w", err)
	}
	if initMsg.Error != nil {
		return "", fmt.Errorf("acp initialize error (%d): %s", initMsg.Error.Code, initMsg.Error.Message)
	}
	if !acpSupportsFork(initMsg.Result) {
		return "", fmt.Errorf("installed agy ACP server does not advertise session/fork capability")
	}

	// 2. Fork the conversation headlessly.
	if err := writeReq(jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      2,
		Method:  "session/fork",
		Params: map[string]any{
			"sessionId":  origSessionID,
			"cwd":        targetCWD,
			"mcpServers": []any{},
		},
	}); err != nil {
		return "", fmt.Errorf("acp send session/fork: %w", err)
	}
	forkMsg, err := readResp(2, 20*time.Second)
	if err != nil {
		return "", fmt.Errorf("acp session/fork: %w", err)
	}
	if forkMsg.Error != nil {
		return "", fmt.Errorf("acp session/fork error (%d): %s", forkMsg.Error.Code, forkMsg.Error.Message)
	}

	var forkResult struct {
		SessionID string `json:"sessionId"`
	}
	if err := json.Unmarshal(forkMsg.Result, &forkResult); err != nil {
		return "", fmt.Errorf("parse acp session/fork result: %w", err)
	}
	newID := strings.TrimSpace(forkResult.SessionID)
	if !uuidRe.MatchString(newID) {
		return "", fmt.Errorf("acp session/fork returned invalid sessionId: %q", newID)
	}
	if newID == origSessionID {
		return "", fmt.Errorf("acp session/fork returned same sessionId as source (%s)", origSessionID)
	}

	// 3. Best-effort session/close so the ACP server releases any in-memory session state cleanly.
	if err := writeReq(jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      3,
		Method:  "session/close",
		Params: map[string]any{
			"sessionId": newID,
		},
	}); err == nil {
		_, _ = readResp(3, defaultACPCloseTimeout)
	}

	return newID, nil
}

func acpSupportsFork(initResult json.RawMessage) bool {
	var parsed struct {
		AgentCapabilities struct {
			SessionCapabilities map[string]any `json:"sessionCapabilities"`
			SessionCapsSnake    map[string]any `json:"session_capabilities"`
		} `json:"agentCapabilities"`
		SessionCapabilities map[string]any `json:"sessionCapabilities"`
	}
	if err := json.Unmarshal(initResult, &parsed); err != nil {
		return false
	}
	if parsed.AgentCapabilities.SessionCapabilities != nil {
		if _, ok := parsed.AgentCapabilities.SessionCapabilities["fork"]; ok {
			return true
		}
	}
	if parsed.AgentCapabilities.SessionCapsSnake != nil {
		if _, ok := parsed.AgentCapabilities.SessionCapsSnake["fork"]; ok {
			return true
		}
	}
	if parsed.SessionCapabilities != nil {
		if _, ok := parsed.SessionCapabilities["fork"]; ok {
			return true
		}
	}
	return false
}
