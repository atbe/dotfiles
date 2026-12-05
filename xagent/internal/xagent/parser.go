package xagent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strings"
)

type UsageSummary struct {
	InputTokens  int     `json:"input_tokens,omitempty"`
	OutputTokens int     `json:"output_tokens,omitempty"`
	CachedTokens int     `json:"cached_tokens,omitempty"`
	TotalCostUSD float64 `json:"total_cost_usd,omitempty"`
}

type ParsedResult struct {
	SessionID string
	Output    string
	IsError   bool
	Usage     UsageSummary
}

// ParseClaudeJSON parses `claude -p --output-format json` stdout.
func ParseClaudeJSON(stdout []byte) ParsedResult {
	obj := extractLastJSONObject(stdout)
	if len(obj) == 0 {
		return ParsedResult{Output: strings.TrimSpace(string(stdout))}
	}
	var payload struct {
		SessionID    string  `json:"session_id"`
		Result       string  `json:"result"`
		IsError      bool    `json:"is_error"`
		TotalCostUSD float64 `json:"total_cost_usd"`
		Usage        struct {
			InputTokens     int `json:"input_tokens"`
			OutputTokens    int `json:"output_tokens"`
			CacheReadTokens int `json:"cache_read_input_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(obj, &payload); err != nil {
		return ParsedResult{Output: strings.TrimSpace(string(stdout))}
	}
	return ParsedResult{
		SessionID: payload.SessionID,
		Output:    strings.TrimSpace(payload.Result),
		IsError:   payload.IsError,
		Usage: UsageSummary{
			InputTokens:  payload.Usage.InputTokens,
			OutputTokens: payload.Usage.OutputTokens,
			CachedTokens: payload.Usage.CacheReadTokens,
			TotalCostUSD: payload.TotalCostUSD,
		},
	}
}

// ParseCodexJSONL parses `codex exec --json` stdout JSONL plus optional `-o` last-message file.
func ParseCodexJSONL(stdout []byte, lastMsgFile string) ParsedResult {
	var res ParsedResult
	var messages []string

	scanner := bufio.NewScanner(bytes.NewReader(stdout))
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var ev struct {
			Type     string `json:"type"`
			ThreadID string `json:"thread_id"`
			Item     struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"item"`
			Usage struct {
				InputTokens       int `json:"input_tokens"`
				CachedInputTokens int `json:"cached_input_tokens"`
				OutputTokens      int `json:"output_tokens"`
			} `json:"usage"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		switch ev.Type {
		case "thread.started":
			if ev.ThreadID != "" {
				res.SessionID = ev.ThreadID
			}
		case "item.completed":
			if ev.Item.Type == "agent_message" && strings.TrimSpace(ev.Item.Text) != "" {
				messages = append(messages, strings.TrimSpace(ev.Item.Text))
			}
		case "turn.completed":
			res.Usage.InputTokens += ev.Usage.InputTokens
			res.Usage.CachedTokens += ev.Usage.CachedInputTokens
			res.Usage.OutputTokens += ev.Usage.OutputTokens
		case "error", "turn.failed":
			res.IsError = true
			if ev.Message != "" {
				messages = append(messages, ev.Message)
			}
		}
	}

	if strings.TrimSpace(lastMsgFile) != "" {
		res.Output = strings.TrimSpace(lastMsgFile)
	} else if len(messages) > 0 {
		res.Output = messages[len(messages)-1]
	} else {
		res.Output = strings.TrimSpace(string(stdout))
	}
	return res
}

// ParseAgyJSON parses `agy --output-format json --print=...` stdout,
// tolerating leading warning lines before the JSON object.
func ParseAgyJSON(stdout []byte) ParsedResult {
	obj := extractLastJSONObject(stdout)
	if len(obj) == 0 {
		return ParsedResult{Output: strings.TrimSpace(string(stdout))}
	}
	var payload struct {
		ConversationID string `json:"conversation_id"`
		Status         string `json:"status"`
		Response       string `json:"response"`
		Error          string `json:"error"`
		DeniedActions  []struct {
			Action      string `json:"action"`
			DisplayName string `json:"display_name"`
		} `json:"denied_actions"`
		Usage struct {
			InputTokens     int `json:"input_tokens"`
			OutputTokens    int `json:"output_tokens"`
			CacheReadTokens int `json:"cache_read_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(obj, &payload); err != nil {
		return ParsedResult{Output: strings.TrimSpace(string(stdout))}
	}
	out := strings.TrimSpace(payload.Response)
	if out == "" && payload.Error != "" {
		out = strings.TrimSpace(payload.Error)
	}
	isErr := strings.EqualFold(payload.Status, "ERROR") || strings.EqualFold(payload.Status, "FAILED") || payload.Error != ""
	if out == "" && len(payload.DeniedActions) > 0 {
		var names []string
		for _, da := range payload.DeniedActions {
			if da.Action != "" {
				names = append(names, da.Action)
			} else if da.DisplayName != "" {
				names = append(names, da.DisplayName)
			}
		}
		out = "agy headless mode denied tool action(s): " + strings.Join(names, ", ")
		isErr = true
	}
	return ParsedResult{
		SessionID: payload.ConversationID,
		Output:    out,
		IsError:   isErr,
		Usage: UsageSummary{
			InputTokens:  payload.Usage.InputTokens,
			OutputTokens: payload.Usage.OutputTokens,
			CachedTokens: payload.Usage.CacheReadTokens,
		},
	}
}

// extractLastJSONObject finds the last valid top-level JSON object line or suffix in stdout.
func extractLastJSONObject(data []byte) []byte {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] == '{' && json.Valid(trimmed) {
		return trimmed
	}
	lines := bytes.Split(trimmed, []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		line := bytes.TrimSpace(lines[i])
		if len(line) > 0 && line[0] == '{' && json.Valid(line) {
			return line
		}
	}
	// Fallback: try from the last '{' on a line start to end (multi-line JSON).
	for i := len(lines) - 1; i >= 0; i-- {
		line := bytes.TrimSpace(lines[i])
		if len(line) > 0 && line[0] == '{' {
			joined := bytes.Join(lines[i:], []byte("\n"))
			if json.Valid(joined) {
				return joined
			}
		}
	}
	return nil
}
