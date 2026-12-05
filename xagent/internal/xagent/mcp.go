package xagent

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
}

func mcpTools() []mcpToolDef {
	readOnlyAnn := map[string]any{"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false}
	delegateAnn := map[string]any{"readOnlyHint": false, "destructiveHint": false, "openWorldHint": true}
	return []mcpToolDef{
		{
			Name:        "delegate_doctor",
			Description: "Check installed claude, codex, agy, and opencode CLIs, subscription vs API-key auth status, stripped env vars, and MCP registration.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"auth_mode": map[string]any{"type": "string", "description": "Auth mode to evaluate: subscription (default), api-key, or auto."},
					"deep":      map[string]any{"type": "boolean", "description": "Run live CLI auth/model verification checks."},
					"probe":     map[string]any{"type": "boolean", "description": "Run a live minimal smoke probe proving subscription auth works while stripping API keys."},
				},
			},
			Annotations: readOnlyAnn,
		},
		{
			Name:        "delegate_models",
			Description: "List the 3x3 cross-family model roster (flagship, balanced, simple) across Anthropic, OpenAI, and Google with pricing and routing guidance.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
			Annotations: readOnlyAnn,
		},
		{
			Name:        "delegate_run",
			Description: "Delegate a task to a specific model or an alternative model family ('alt') using logged-in claude/codex/agy subscriptions (default) or API keys, with automatic self-healing retries and intra-family fallback.",
			Annotations: delegateAnn,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"model":         map[string]any{"type": "string", "description": "Model name/alias (flagship: claude-fable-5.2, gpt-6.2-astra, gemini-4-carbon; balanced: claude-opus-5.5, gpt-6.2-sol, gemini-4-neon; simple: claude-haiku-5.5, gpt-6-luna, gemini-4-hydrogen) or 'alt'."},
					"caller_family": map[string]any{"type": "string", "description": "Your own model family to exclude when model='alt' (anthropic, openai, google)."},
					"tier":          map[string]any{"type": "string", "description": "Tier when model='alt': simple (ultra-cheap workhorse), balanced (default daily driver), or flagship (hardest reasoning)."},
					"effort":        map[string]any{"type": "string", "description": "Reasoning effort: low, medium, or high (default and max cap: high; never xhigh/max/ultra)."},
					"mode":          map[string]any{"type": "string", "description": "read (default, read-only) or write."},
					"auth_mode":     map[string]any{"type": "string", "description": "Authentication mode: subscription (default, strips conflicting API keys), api-key, or auto (subscription-first)."},
					"cwd":           map[string]any{"type": "string", "description": "Working directory for the delegated subagent."},
					"worktree":      map[string]any{"type": "boolean", "description": "Isolate execution in a fresh git worktree (recommended for mode=write)."},
					"timeout_sec":   map[string]any{"type": "integer", "description": "Timeout in seconds (default 600)."},
					"retries":       map[string]any{"type": "integer", "description": "Transient failure retries per candidate (default 1)."},
					"no_fallback":   map[string]any{"type": "boolean", "description": "Disable fallback backend/sibling self-healing."},
					"prompt":        map[string]any{"type": "string", "description": "Task instructions for the delegated subagent."},
				},
				"required": []string{"prompt"},
			},
		},
		{
			Name:        "delegate_fanout",
			Description: "Delegate the same prompt in parallel across multiple alternative model families.",
			Annotations: delegateAnn,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"models":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Explicit model list. Omit or set alt_all=true to run across all alternative families."},
					"alt_all":       map[string]any{"type": "boolean", "description": "Run across one model per alternative family (excluding caller_family)."},
					"caller_family": map[string]any{"type": "string", "description": "Your own model family to exclude (anthropic, openai, google)."},
					"tier":          map[string]any{"type": "string", "description": "simple (ultra-cheap workhorse), balanced (default), or flagship (hardest problems)."},
					"effort":        map[string]any{"type": "string", "description": "Reasoning effort override (capped at high)."},
					"mode":          map[string]any{"type": "string", "description": "read (default) or write."},
					"auth_mode":     map[string]any{"type": "string", "description": "Authentication mode: subscription (default), api-key, or auto."},
					"cwd":           map[string]any{"type": "string", "description": "Working directory."},
					"worktree":      map[string]any{"type": "boolean", "description": "Give each model its own isolated git worktree."},
					"timeout_sec":   map[string]any{"type": "integer", "description": "Per-model timeout in seconds (default 600)."},
					"retries":       map[string]any{"type": "integer", "description": "Transient failure retries per candidate (default 1)."},
					"no_fallback":   map[string]any{"type": "boolean", "description": "Disable fallback backend/sibling self-healing."},
					"prompt":        map[string]any{"type": "string", "description": "Prompt sent to all target models."},
				},
				"required": []string{"prompt"},
			},
		},
		{
			Name:        "delegate_resume",
			Description: "Send a follow-up prompt to a previous xagent run using its persisted backend session.",
			Annotations: delegateAnn,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"run_id":      map[string]any{"type": "string", "description": "Run ID returned by delegate_run or delegate_fanout."},
					"prompt":      map[string]any{"type": "string", "description": "Follow-up prompt."},
					"timeout_sec": map[string]any{"type": "integer", "description": "Timeout in seconds (default 600)."},
				},
				"required": []string{"run_id", "prompt"},
			},
		},
		{
			Name:        "delegate_list",
			Description: "List recent delegated runs and their statuses.",
			Annotations: readOnlyAnn,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"limit": map[string]any{"type": "integer", "description": "Max runs to return (default 20)."},
				},
			},
		},
		{
			Name:        "delegate_show",
			Description: "Show full metadata, auth verification, attempts, diff stat, and output for a run_id.",
			Annotations: readOnlyAnn,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"run_id": map[string]any{"type": "string", "description": "Run ID to inspect."},
				},
				"required": []string{"run_id"},
			},
		},
		{
			Name:        "delegate_stats",
			Description: "Compute 100% local cross-model delegation statistics (counts, success rate, latency p50/p90/max, subscription share, stripped API keys, cross-family collaboration matrix, streaks, and 14-day activity).",
			Annotations: readOnlyAnn,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"since": map[string]any{"type": "string", "description": "Optional time window: all (default), 24h, 7d, 30d, 90d, or YYYY-MM-DD."},
				},
			},
		},
		{
			Name:        "delegate_cleanup",
			Description: "Remove an isolated git worktree and branch created by a run_id.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"run_id": map[string]any{"type": "string", "description": "Run ID whose worktree should be removed."},
				},
				"required": []string{"run_id"},
			},
		},
	}
}

func ServeMCP(home string, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	enc := json.NewEncoder(out)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				Error:   &rpcError{Code: -32700, Message: "parse error"},
			})
			continue
		}

		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}

		resp := handleMCPRequest(home, req)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func handleMCPRequest(home string, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		ver := Version
		if ver == "" {
			ver = "dev"
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "xagent", "version": ver},
			},
		}
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": mcpTools()}}
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: err.Error()}}
		}
		payload, isErr := dispatchMCPTool(home, params.Name, params.Arguments)
		b, _ := json.MarshalIndent(payload, "", "  ")
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"isError": isErr,
				"content": []map[string]any{
					{"type": "text", "text": string(b)},
				},
			},
		}
	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}

func dispatchMCPTool(home, name string, rawArgs json.RawMessage) (any, bool) {
	ctx := context.Background()
	switch name {
	case "delegate_doctor":
		var a struct {
			AuthMode string `json:"auth_mode"`
			Deep     bool   `json:"deep"`
			Probe    bool   `json:"probe"`
		}
		if len(rawArgs) > 0 {
			_ = json.Unmarshal(rawArgs, &a)
		}
		if a.AuthMode != "" {
			if _, err := ParseAuthMode(a.AuthMode); err != nil {
				return map[string]string{"error": err.Error()}, true
			}
		}
		health := CheckBackendHealthWithAuth(home, a.Deep || a.Probe, a.AuthMode, os.Getenv)
		res := map[string]any{
			"backends":  health,
			"mcp_hosts": CheckMCPHosts(home, health),
		}
		if a.Probe {
			res["probes"] = ProbeBackends(ctx, home, a.AuthMode, 90*time.Second)
		}
		return res, false
	case "delegate_models":
		return EffectiveModels(), false
	case "delegate_run":
		var a struct {
			Model        string `json:"model"`
			CallerFamily string `json:"caller_family"`
			Tier         string `json:"tier"`
			Effort       string `json:"effort"`
			Mode         string `json:"mode"`
			AuthMode     string `json:"auth_mode"`
			Cwd          string `json:"cwd"`
			Worktree     bool   `json:"worktree"`
			TimeoutSec   int    `json:"timeout_sec"`
			Retries      int    `json:"retries"`
			NoFallback   bool   `json:"no_fallback"`
			Prompt       string `json:"prompt"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		mode, err := ParseMode(a.Mode)
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		rec, err := RunSingle(ctx, home, RunRequest{
			Model:        a.Model,
			CallerFamily: a.CallerFamily,
			Tier:         a.Tier,
			Effort:       a.Effort,
			Mode:         mode,
			AuthMode:     a.AuthMode,
			Cwd:          a.Cwd,
			Worktree:     a.Worktree,
			Timeout:      time.Duration(a.TimeoutSec) * time.Second,
			Retries:      a.Retries,
			NoFallback:   a.NoFallback,
			Prompt:       a.Prompt,
		})
		if err != nil {
			return map[string]any{"error": err.Error(), "record": rec}, true
		}
		return rec, !rec.OK
	case "delegate_fanout":
		var a struct {
			Models       []string `json:"models"`
			AltAll       bool     `json:"alt_all"`
			CallerFamily string   `json:"caller_family"`
			Tier         string   `json:"tier"`
			Effort       string   `json:"effort"`
			Mode         string   `json:"mode"`
			AuthMode     string   `json:"auth_mode"`
			Cwd          string   `json:"cwd"`
			Worktree     bool     `json:"worktree"`
			TimeoutSec   int      `json:"timeout_sec"`
			Retries      int      `json:"retries"`
			NoFallback   bool     `json:"no_fallback"`
			Prompt       string   `json:"prompt"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		mode, err := ParseMode(a.Mode)
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		recs, err := RunFanout(ctx, home, FanoutRequest{
			Models:       a.Models,
			AltAll:       a.AltAll,
			CallerFamily: a.CallerFamily,
			Tier:         a.Tier,
			Effort:       a.Effort,
			Mode:         mode,
			AuthMode:     a.AuthMode,
			Cwd:          a.Cwd,
			Worktree:     a.Worktree,
			Timeout:      time.Duration(a.TimeoutSec) * time.Second,
			Retries:      a.Retries,
			NoFallback:   a.NoFallback,
			Prompt:       a.Prompt,
		})
		if err != nil {
			return map[string]any{"error": err.Error(), "records": recs}, true
		}
		return recs, false
	case "delegate_resume":
		var a struct {
			RunID      string `json:"run_id"`
			Prompt     string `json:"prompt"`
			TimeoutSec int    `json:"timeout_sec"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		rec, err := ResumeRun(ctx, home, a.RunID, a.Prompt, time.Duration(a.TimeoutSec)*time.Second)
		if err != nil {
			return map[string]any{"error": err.Error(), "record": rec}, true
		}
		return rec, !rec.OK
	case "delegate_list":
		var a struct {
			Limit int `json:"limit"`
		}
		_ = json.Unmarshal(rawArgs, &a)
		if a.Limit <= 0 {
			a.Limit = 20
		}
		recs, err := ListRunRecords(home, a.Limit)
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		return recs, false
	case "delegate_show":
		var a struct {
			RunID string `json:"run_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		rec, err := LoadRunRecord(home, a.RunID)
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		return rec, false
	case "delegate_stats":
		var a struct {
			Since string `json:"since"`
		}
		if len(rawArgs) > 0 {
			_ = json.Unmarshal(rawArgs, &a)
		}
		now := time.Now()
		since, label, err := ParseSinceWindow(a.Since, now)
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		recs, err := ListRunRecords(home, 0)
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		return ComputeStats(recs, StatsOptions{
			Since:      since,
			SinceLabel: label,
			Now:        now,
		}), false
	case "delegate_cleanup":
		var a struct {
			RunID string `json:"run_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		rec, err := LoadRunRecord(home, a.RunID)
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		if rec.Worktree == nil {
			return map[string]any{"run_id": rec.RunID, "removed": false, "note": "no worktree"}, false
		}
		if err := RemoveWorktree(rec.Worktree); err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		return map[string]any{"run_id": rec.RunID, "removed": true, "branch": rec.Worktree.Branch}, false
	default:
		return map[string]string{"error": fmt.Sprintf("unknown tool: %s", name)}, true
	}
}

func runMCPCommand(home string) int {
	if err := ServeMCP(home, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "xagent mcp: %v\n", err)
		return 1
	}
	return 0
}
