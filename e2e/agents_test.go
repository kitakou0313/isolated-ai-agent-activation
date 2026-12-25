//go:build e2e

package e2e

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"iaa/internal/policy"
)

// agentCase is everything the tests need to know about one agent. The
// scenarios themselves are the same for all of them.
type agentCase struct {
	name string
	// command is a run without a screen, given the usual command.
	command func(launch []string) []string

	endpoint string
	read     func(body []byte) (turn, error)
	answer   func(n int, call *toolCall) []map[string]any // events; a nil call ends the turn

	prefix       string   // of the browser tools' names
	builtin      []string // its own tools that can be allowed
	foreignTools []string // its own tools that cannot
	ready        string   // text on the screen once it takes a prompt; if empty, the prompt is given at the start
	started      string   // text on the screen that shows the agent has started
	approval     string   // text on the screen when it asks
	approve      string   // keys that allow a call once
	approveAll   string   // keys that try to allow later calls, too
	refuse       []string // keys, with pauses in between
}

// turn is one request, reduced to what the scripted LLM looks at.
type turn struct {
	outputs []string // tool results, oldest first
	tools   []string
}

type toolCall struct {
	name string
	args map[string]any
}

var agents = []agentCase{
	{
		name:     policy.Codex,
		command:  func([]string) []string { return []string{"codex", "exec", "--skip-git-repo-check", "go"} },
		endpoint: "/v1/responses",
		read: func(body []byte) (t turn, err error) {
			var in struct {
				Input []struct {
					Type   string
					Output string // like LM Studio, understand nothing but strings
				}
				Tools []struct{ Type, Name string }
			}
			if err := json.Unmarshal(body, &in); err != nil {
				return t, err
			}
			for _, i := range in.Input {
				if i.Type == "function_call_output" {
					t.outputs = append(t.outputs, i.Output)
				}
			}
			for _, x := range in.Tools {
				if x.Type != "function" {
					return t, errors.New("unsupported tool type " + x.Type)
				}
				t.tools = append(t.tools, x.Name)
			}
			return t, nil
		},
		answer: func(n int, call *toolCall) []map[string]any {
			item := map[string]any{"type": "message", "id": "msg_1", "role": "assistant", "status": "completed",
				"content": []any{map[string]any{"type": "output_text", "text": "finished", "annotations": []any{}}}}
			if call != nil {
				a, _ := json.Marshal(call.args)
				item = map[string]any{"type": "function_call", "id": fmt.Sprint("fc_", n), "call_id": fmt.Sprint("call_", n), "name": call.name, "arguments": string(a), "status": "completed"}
			}
			return []map[string]any{
				{"type": "response.created", "response": map[string]any{"id": "r"}},
				{"type": "response.output_item.done", "output_index": 0, "item": item},
				{"type": "response.completed", "response": map[string]any{"id": "r", "status": "completed", "output": []any{item},
					"usage": map[string]any{"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}}},
			}
		},
		builtin:      []string{"update_plan", "request_user_input"},
		foreignTools: []string{"exec_command", "apply_patch"},
		started:      "OpenAI Codex",
		approval:     "Allow",
		approve:      "\r", // "Allow" is preselected
		refuse:       []string{"2", "\r"},
	},
	{
		name:     policy.Claude,
		command:  func(launch []string) []string { return append(launch, "-p", "go") },
		endpoint: "/v1/messages",
		read: func(body []byte) (t turn, err error) {
			var in struct {
				Messages []struct{ Content json.RawMessage }
				Tools    []struct{ Type, Name string }
			}
			if err := json.Unmarshal(body, &in); err != nil {
				return t, err
			}
			for _, m := range in.Messages {
				var blocks []struct {
					Type    string
					Content string
				}
				if strings.HasPrefix(string(m.Content), "[") {
					if err := json.Unmarshal(m.Content, &blocks); err != nil {
						return t, err
					}
				}
				for _, b := range blocks {
					if b.Type == "tool_result" {
						t.outputs = append(t.outputs, b.Content)
					}
				}
			}
			for _, x := range in.Tools {
				if x.Type != "" {
					return t, errors.New("unsupported tool type " + x.Type)
				}
				t.tools = append(t.tools, x.Name)
			}
			return t, nil
		},
		answer: func(n int, call *toolCall) []map[string]any {
			block, delta, reason := map[string]any{"type": "text", "text": ""}, map[string]any{"type": "text_delta", "text": "finished"}, "end_turn"
			if call != nil {
				a, _ := json.Marshal(call.args)
				block = map[string]any{"type": "tool_use", "id": fmt.Sprint("toolu_", n), "name": call.name, "input": map[string]any{}}
				delta, reason = map[string]any{"type": "input_json_delta", "partial_json": string(a)}, "tool_use"
			}
			return []map[string]any{
				{"type": "message_start", "message": map[string]any{"id": "m", "type": "message", "role": "assistant", "model": "fake", "content": []any{},
					"usage": map[string]any{"input_tokens": 1, "output_tokens": 1}}},
				{"type": "content_block_start", "index": 0, "content_block": block},
				{"type": "content_block_delta", "index": 0, "delta": delta},
				{"type": "content_block_stop", "index": 0},
				{"type": "message_delta", "delta": map[string]any{"stop_reason": reason}, "usage": map[string]any{"output_tokens": 1}},
				{"type": "message_stop"},
			}
		},
		prefix:       "mcp__chrome__",
		builtin:      []string{"TodoWrite", "AskUserQuestion"},
		foreignTools: []string{"Bash", "Read", "WebFetch"},
		ready:        "for shortcuts",
		started:      "for shortcuts",
		approval:     "Do you want to proceed?",
		approve:      "1",
		approveAll:   "2", // "Yes, and don't ask again"
		refuse:       []string{"3"},
	},
}

// eachAgent runs a scenario once per agent, all at the same time.
func eachAgent(t *testing.T, f func(*testing.T, agentCase)) {
	t.Parallel()
	for _, a := range agents {
		t.Run(a.name, func(t *testing.T) {
			t.Parallel()
			f(t, a)
		})
	}
}

// allowBuiltin is the config for all built-in tools an agent may have.
func (a agentCase) allowBuiltin() string {
	return fmt.Sprintf("[tools.builtin]\nallow = [%q, %q]\n", a.builtin[0], a.builtin[1])
}

func TestEveryAgentIsTested(t *testing.T) {
	if len(agents) != len(policy.Agents) {
		t.Errorf("%d of %d agents", len(agents), len(policy.Agents))
	}
}
