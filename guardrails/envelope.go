package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

const (
	CLIClaude = "claude"
	CLICodex  = "codex"
	CLIAgy    = "agy"

	EventPreTool  = "pre-tool"
	EventPostTool = "post-tool"
	EventStop     = "stop"
)

// HookInput is the normalized representation of a hook payload across Claude,
// Codex, and AGY.
type HookInput struct {
	CLI                string
	Event              string
	ToolName           string
	Command            string
	CWD                string
	MCPServer          string
	MCPTool            string
	MCPArgs            map[string]any
	RawArgs            string
	ToolError          string
	ConversationID     string
	RootConversationID string
	TerminationReason  string
	ExecutionNum       int
	TranscriptPath     string
	ModelName          string

	// File tool fields populated for read/edit/write tools across CLIs.
	FilePath       string
	FileToolKind   string // "read", "edit", "write", or ""
	EditOld        string
	EditNew        string
	EditPairs      [][2]string
	WriteContent   string
	ReadStartLine  int
	ReadEndLine    int
	ReadByteOffset int
	ReadHasStart   bool
	ReadHasEnd     bool
	ReadHasOffset  bool
}

// Decision is the result of evaluating a PreToolUse hook.
type Decision struct {
	Allow  bool
	Reason string
	Rule   string
	Repo   string
}

func allowDecision() Decision {
	return Decision{Allow: true}
}

func denyDecision(rule, reason string) Decision {
	return Decision{Allow: false, Rule: rule, Reason: reason}
}

func denyDecisionWithRepo(rule, reason, repo string) Decision {
	return Decision{Allow: false, Rule: rule, Reason: reason, Repo: repo}
}

type claudeCodexPayload struct {
	SessionID    string          `json:"session_id"`
	ToolName     string          `json:"tool_name"`
	ToolInput    json.RawMessage `json:"tool_input"`
	Arguments    json.RawMessage `json:"arguments"`
	CWD          string          `json:"cwd"`
	Error        string          `json:"error"`
	ToolResponse json.RawMessage `json:"tool_response"`
}

type agyPayload struct {
	ToolCall *struct {
		ID   string          `json:"id"`
		Name string          `json:"name"`
		Args json.RawMessage `json:"args"`
	} `json:"toolCall"`
	ConversationID     string   `json:"conversationId"`
	RootConversationID string   `json:"rootConversationId"`
	TerminationReason  string   `json:"terminationReason"`
	ExecutionNum       int      `json:"executionNum"`
	ContinuationActive bool     `json:"continuationActive"`
	FullyIdle          bool     `json:"fullyIdle"`
	TranscriptPath     string   `json:"transcriptPath"`
	ModelName          string   `json:"modelName"`
	CWD                string   `json:"cwd"`
	WorkspacePaths     []string `json:"workspacePaths"`
	Error              string   `json:"error"`
}

// ParseHookInput decodes stdin JSON according to cli and normalizes it.
func ParseHookInput(cli, event string, data []byte) (*HookInput, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty hook payload")
	}

	switch cli {
	case CLIClaude, CLICodex:
		var p claudeCodexPayload
		if err := json.Unmarshal(trimmed, &p); err != nil {
			return nil, fmt.Errorf("invalid %s JSON: %w", cli, err)
		}
		in := &HookInput{
			CLI:            cli,
			Event:          event,
			ToolName:       p.ToolName,
			CWD:            p.CWD,
			ToolError:      p.Error,
			ConversationID: p.SessionID,
		}
		rawArgs := p.ToolInput
		if len(bytes.TrimSpace(rawArgs)) == 0 || bytes.Equal(bytes.TrimSpace(rawArgs), []byte("null")) {
			rawArgs = p.Arguments
		}
		argsMap := decodeJSONMap(rawArgs)
		in.MCPArgs = argsMap
		if len(rawArgs) > 0 {
			in.RawArgs = string(rawArgs)
		}
		if isShellTool(cli, p.ToolName) {
			in.Command = extractCommandFromMap(argsMap)
		}
		populateFileToolFields(in, cli, p.ToolName, argsMap)
		in.MCPServer, in.MCPTool = splitMCPToolName(p.ToolName)
		if in.MCPServer == "" && p.ToolName == "call_mcp_tool" && argsMap != nil {
			in.MCPServer = stringFromMap(argsMap, "ServerName", "server_name", "serverName")
			in.MCPTool = stringFromMap(argsMap, "ToolName", "tool_name", "toolName")
			if nested, ok := argsMap["Arguments"]; ok {
				if m := anyToMap(nested); m != nil {
					in.MCPArgs = m
				}
			}
		}
		return in, nil

	case CLIAgy:
		var p agyPayload
		if err := json.Unmarshal(trimmed, &p); err != nil {
			return nil, fmt.Errorf("invalid agy JSON: %w", err)
		}
		cwd := p.CWD
		if cwd == "" && len(p.WorkspacePaths) > 0 {
			cwd = p.WorkspacePaths[0]
		}
		in := &HookInput{
			CLI:                cli,
			Event:              event,
			CWD:                cwd,
			ToolError:          p.Error,
			ConversationID:     p.ConversationID,
			RootConversationID: p.RootConversationID,
			TerminationReason:  p.TerminationReason,
			ExecutionNum:       p.ExecutionNum,
			TranscriptPath:     p.TranscriptPath,
			ModelName:          p.ModelName,
		}
		if p.ToolCall == nil {
			return in, nil
		}
		in.ToolName = p.ToolCall.Name
		argsMap := decodeJSONMap(p.ToolCall.Args)
		if len(p.ToolCall.Args) > 0 {
			in.RawArgs = string(p.ToolCall.Args)
		}
		if isShellTool(cli, in.ToolName) {
			in.Command = stringFromMap(argsMap, "CommandLine", "command_line", "command")
		}
		populateFileToolFields(in, cli, in.ToolName, argsMap)
		if in.ToolName == "call_mcp_tool" && argsMap != nil {
			in.MCPServer = stringFromMap(argsMap, "ServerName", "server_name", "serverName")
			in.MCPTool = stringFromMap(argsMap, "ToolName", "tool_name", "toolName")
			if nested, ok := argsMap["Arguments"]; ok {
				if m := anyToMap(nested); m != nil {
					in.MCPArgs = m
				}
				if b, err := json.Marshal(nested); err == nil {
					in.RawArgs = string(b)
				}
			} else if nested, ok := argsMap["arguments"]; ok {
				if m := anyToMap(nested); m != nil {
					in.MCPArgs = m
				}
				if b, err := json.Marshal(nested); err == nil {
					in.RawArgs = string(b)
				}
			}
		} else {
			in.MCPArgs = argsMap
			in.MCPServer, in.MCPTool = splitMCPToolName(in.ToolName)
		}
		return in, nil

	default:
		return nil, fmt.Errorf("unsupported cli %q", cli)
	}
}

func isShellTool(cli, toolName string) bool {
	if toolName == "" {
		return false
	}
	lower := strings.ToLower(toolName)
	switch cli {
	case CLIClaude:
		return lower == "bash"
	case CLICodex:
		return lower == "bash" || lower == "shell" || lower == "exec_command" || lower == "shell_command"
	case CLIAgy:
		return lower == "run_command"
	default:
		return false
	}
}

func splitMCPToolName(name string) (server, tool string) {
	if strings.HasPrefix(name, "mcp__") {
		rest := strings.TrimPrefix(name, "mcp__")
		if idx := strings.Index(rest, "__"); idx > 0 {
			return rest[:idx], rest[idx+2:]
		}
	}
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "slack_") {
		return "slack", name
	}
	return "", ""
}

func decodeJSONMap(raw json.RawMessage) map[string]any {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(trimmed, &m); err == nil {
		return m
	}
	// Some CLIs encode arguments as a JSON string containing an object.
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil && s != "" {
		if err := json.Unmarshal([]byte(s), &m); err == nil {
			return m
		}
	}
	return nil
}

func anyToMap(v any) map[string]any {
	switch x := v.(type) {
	case map[string]any:
		return x
	case string:
		var m map[string]any
		if err := json.Unmarshal([]byte(x), &m); err == nil {
			return m
		}
	}
	return nil
}

func intFromMap(m map[string]any, keys ...string) (int, bool) {
	if m == nil {
		return 0, false
	}
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case float64:
			return int(x), true
		case int:
			return x, true
		case int64:
			return int(x), true
		}
	}
	return 0, false
}

func populateFileToolFields(in *HookInput, cli, toolName string, argsMap map[string]any) {
	if in == nil || argsMap == nil || toolName == "" {
		return
	}
	lower := strings.ToLower(toolName)
	switch {
	case lower == "read_file" || lower == "view_file" || lower == "read":
		in.FileToolKind = "read"
		in.FilePath = stringFromMap(argsMap, "Path", "file_path", "AbsolutePath", "path")
		if v, ok := intFromMap(argsMap, "StartLine", "offset", "start_line"); ok {
			in.ReadStartLine = v
			in.ReadHasStart = true
		}
		if v, ok := intFromMap(argsMap, "EndLine", "end_line"); ok {
			in.ReadEndLine = v
			in.ReadHasEnd = true
		} else if limit, ok := intFromMap(argsMap, "limit"); ok {
			start := 1
			if in.ReadHasStart && in.ReadStartLine > 0 {
				start = in.ReadStartLine
			}
			in.ReadEndLine = start + limit - 1
			in.ReadHasEnd = true
		}
		if v, ok := intFromMap(argsMap, "ByteOffset", "byte_offset"); ok {
			in.ReadByteOffset = v
			in.ReadHasOffset = true
		}

	case lower == "edit_file" || lower == "edit" || lower == "multiedit" || lower == "replace_file_content":
		in.FileToolKind = "edit"
		in.FilePath = stringFromMap(argsMap, "Path", "file_path", "TargetFile", "path")
		if lower == "multiedit" {
			if rawEdits, ok := argsMap["edits"].([]any); ok {
				for _, item := range rawEdits {
					em, ok := item.(map[string]any)
					if !ok {
						continue
					}
					oldStr := stringFromMap(em, "old_string", "Target", "oldString")
					newStr := stringFromMap(em, "new_string", "Replacement", "newString")
					in.EditPairs = append(in.EditPairs, [2]string{oldStr, newStr})
				}
			}
		} else {
			in.EditOld = stringFromMap(argsMap, "Target", "old_string", "TargetContent", "oldString")
			in.EditNew = stringFromMap(argsMap, "Replacement", "new_string", "ReplacementContent", "newString")
			in.EditPairs = [][2]string{{in.EditOld, in.EditNew}}
		}

	case lower == "write_file" || lower == "write" || lower == "write_to_file":
		in.FileToolKind = "write"
		in.FilePath = stringFromMap(argsMap, "Path", "file_path", "TargetFile", "path")
		in.WriteContent = stringFromMap(argsMap, "Content", "content", "CodeContent")
	}
	_ = cli
}

func stringFromMap(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok {
				return s
			}
		}
	}
	return ""
}

func extractCommandFromMap(m map[string]any) string {
	if m == nil {
		return ""
	}
	for _, key := range []string{"command", "cmd", "CommandLine"} {
		v, ok := m[key]
		if !ok {
			continue
		}
		switch x := v.(type) {
		case string:
			return x
		case []any:
			parts := make([]string, 0, len(x))
			for _, item := range x {
				if s, ok := item.(string); ok {
					parts = append(parts, s)
				}
			}
			if len(parts) >= 3 && isShellBinary(parts[0]) && (parts[1] == "-c" || parts[1] == "-lc" || parts[1] == "-cl") {
				return parts[2]
			}
			if len(parts) > 0 {
				return shellJoin(parts)
			}
		}
	}
	return ""
}

func shellJoin(parts []string) string {
	out := make([]string, len(parts))
	for i, p := range parts {
		if p == "" {
			out[i] = "''"
			continue
		}
		if strings.ContainsAny(p, " \t\n'\"\\$`|&;<>()!*?") {
			out[i] = "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
		} else {
			out[i] = p
		}
	}
	return strings.Join(out, " ")
}

type claudeDenyOutput struct {
	HookSpecificOutput claudeHookSpecificOutput `json:"hookSpecificOutput"`
}

type claudeHookSpecificOutput struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason"`
}

type agyDecisionOutput struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
}

// WriteStopHookOutput serializes a Stop hook verdict for the target CLI.
func WriteStopHookOutput(w io.Writer, cli string, dec StopDecision) error {
	if cli != CLIAgy {
		return nil
	}
	out := agyDecisionOutput{Decision: "allow"}
	if dec.Continue {
		out.Decision = "continue"
		out.Reason = dec.Reason
	}
	b, err := json.Marshal(out)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", b)
	return err
}

// WriteHookOutput serializes the hook verdict in the exact envelope expected by
// the target CLI and event.
func WriteHookOutput(w io.Writer, cli, event string, dec Decision) error {
	if event == EventPostTool {
		if cli == CLIAgy {
			_, err := io.WriteString(w, "{}\n")
			return err
		}
		return nil
	}

	switch cli {
	case CLIClaude, CLICodex:
		if dec.Allow {
			return nil
		}
		out := claudeDenyOutput{
			HookSpecificOutput: claudeHookSpecificOutput{
				HookEventName:            "PreToolUse",
				PermissionDecision:       "deny",
				PermissionDecisionReason: dec.Reason,
			},
		}
		b, err := json.Marshal(out)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "%s\n", b)
		return err

	case CLIAgy:
		out := agyDecisionOutput{Decision: "allow"}
		if !dec.Allow {
			out.Decision = "deny"
			out.Reason = dec.Reason
		}
		b, err := json.Marshal(out)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "%s\n", b)
		return err

	default:
		return fmt.Errorf("unsupported cli %q", cli)
	}
}
