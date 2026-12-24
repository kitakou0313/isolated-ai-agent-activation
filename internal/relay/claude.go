package relay

import (
	"encoding/json"
	"io"
	"strings"

	"iaa/internal/policy"
)

// claude is the Messages API as Claude Code uses it. The LLM streams a tool
// call's arguments in pieces, so the relay holds a call back until all of it
// has arrived and passed the check.
type claude struct{}

func (claude) path() string { return "/messages" }

func (claude) headers() map[string]string {
	return map[string]string{"anthropic-version": "2023-06-01"}
}

func (claude) failure(message string) object {
	return object{"type": "error", "error": object{"type": "invalid_request_error", "message": message}}
}

func (c claude) probe(tools ...policy.Tool) object {
	list := []any{}
	for _, t := range tools {
		name := t.Name
		if t.Browser {
			name = claudeBrowserPrefix + name
		}
		list = append(list, object{"name": name, "input_schema": object{"type": "object"}})
	}
	return object{"max_tokens": 1, "messages": []any{}, "tools": list}
}

func (c claude) rewrite(in object, g *gate) (*rewritten, *blocked) {
	// Left out on purpose: metadata identifies the user, and the rest are
	// features of Anthropic's own service.
	out := pick(in, "max_tokens", "stop_sequences", "temperature", "top_p", "top_k")
	if m, ok := in["thinking"].(object); ok {
		out["thinking"] = pick(m, "type", "budget_tokens")
	}
	switch s := in["system"].(type) {
	case nil:
	case string:
		out["system"] = s
	default:
		blocks, b := c.blocks(s, "system")
		if b != nil {
			return nil, b
		}
		out["system"] = blocks.other
	}
	tools, b := c.tools(in["tools"], g)
	if b != nil {
		return nil, b
	}
	if len(tools) > 0 {
		out["tools"] = tools
		if v := in["tool_choice"]; v != nil {
			choice, b := c.toolChoice(v, g.offered)
			if b != nil {
				return nil, b
			}
			out["tool_choice"] = choice
		}
	}

	list, ok := in["messages"].([]any)
	if !ok {
		return nil, &blocked{"llm", "request", "messages must be a list"}
	}
	req := &rewritten{body: out}
	messages := []any{}
	for _, v := range list {
		m, _ := v.(object)
		role, _ := m["role"].(string)
		if role != "user" && role != "assistant" && role != "system" {
			return nil, &blocked{"llm", "message role " + role, "unknown role"}
		}
		if s, ok := m["content"].(string); ok {
			messages = append(messages, object{"role": role, "content": s})
			req.answered = req.answered || role == "assistant"
			continue
		}
		blocks, b := c.blocks(m["content"], role)
		if b != nil {
			return nil, b
		}
		if len(blocks.results) > 0 {
			req.results, req.answered = append(req.results, blocks.results...), false
		}
		if content := blocks.all(); len(content) > 0 {
			messages = append(messages, object{"role": role, "content": content})
			req.answered = req.answered || role == "assistant"
		}
	}
	out["messages"] = messages
	return req, nil
}

// claudeBlocks is the content of one message. The API wants tool results
// first; the images they contained follow them.
type claudeBlocks struct {
	results       []toolResult
	images, other []any
}

func (b claudeBlocks) all() []any {
	all := []any{}
	for _, r := range b.results {
		all = append(all, r.item)
	}
	return append(append(all, b.images...), b.other...)
}

func (c claude) blocks(v any, where string) (claudeBlocks, *blocked) {
	out := claudeBlocks{other: []any{}}
	list, ok := v.([]any)
	if !ok {
		return out, &blocked{"llm", where + " content", "must be text or a list"}
	}
	for _, e := range list {
		m, _ := e.(object)
		switch typ, _ := m["type"].(string); typ {
		case "text":
			out.other = append(out.other, pick(m, "type", "text"))
		case "image":
			img, b := c.image(m)
			if b != nil {
				return out, b
			}
			out.other = append(out.other, img)
		case "tool_use":
			out.other = append(out.other, pick(m, "type", "id", "name", "input"))
		case "tool_result":
			text, images := splitResult(m["content"], "text", "image")
			item := pick(m, "type", "tool_use_id", "is_error")
			item["content"] = text
			id, _ := m["tool_use_id"].(string)
			out.results = append(out.results, toolResult{id, item, "content"})
			if len(images) > 0 {
				out.images = append(out.images, object{"type": "text", "text": imageLabel})
			}
			for _, i := range images {
				img, b := c.image(i)
				if b != nil {
					return out, b
				}
				out.images = append(out.images, img)
			}
		case "thinking", "redacted_thinking":
			// Local models do not need their earlier reasoning back.
		default:
			return out, &blocked{"llm", "content block " + typ, "unknown type"}
		}
	}
	return out, nil
}

// image accepts only inline images: an address would make the LLM server
// fetch it, from outside the container's restrictions.
func (claude) image(m object) (object, *blocked) {
	src, _ := m["source"].(object)
	if src["type"] != "base64" {
		return nil, &blocked{"llm", "image", "only inline images are supported"}
	}
	return object{"type": "image", "source": pick(src, "type", "media_type", "data")}, nil
}

const claudeBrowserPrefix = policy.BrowserNamespace + "__"

// tool identifies a tool by the name Claude Code gives it.
func (claude) tool(name string) policy.Tool {
	if n, ok := strings.CutPrefix(name, claudeBrowserPrefix); ok {
		return policy.Tool{Browser: true, Name: n}
	}
	return policy.Tool{Name: name}
}

func (c claude) tools(v any, g *gate) ([]any, *blocked) {
	out := []any{}
	if v == nil {
		return out, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, &blocked{"tool", "tools", "must be a list"}
	}
	for _, e := range list {
		t, _ := e.(object)
		name, _ := t["name"].(string)
		id := c.tool(name)
		// Any other type is a tool that the LLM's server would run itself.
		if typ, set := t["type"]; set && typ != "custom" {
			s, _ := typ.(string)
			return nil, &blocked{"tool", id.String() + " (" + s + ")", "not on the allowlist"}
		}
		keep, b := g.admit(name, id)
		if b != nil {
			return nil, b
		}
		if keep {
			out = append(out, pick(t, "name", "description", "input_schema"))
		}
	}
	return out, nil
}

func (claude) toolChoice(v any, o toolset) (object, *blocked) {
	m, _ := v.(object)
	switch m["type"] {
	case "auto", "any", "none":
		return pick(m, "type", "disable_parallel_tool_use"), nil
	case "tool":
		name, _ := m["name"].(string)
		if _, ok := o[name]; ok {
			return pick(m, "type", "name", "disable_parallel_tool_use"), nil
		}
	}
	return nil, &blocked{"tool", "tool_choice", "unsupported form"}
}

func (claude) newChecker(o toolset) checker {
	return &claudeChecker{offered: o, open: map[string]*claudeBlock{}}
}

type claudeChecker struct {
	offered toolset
	open    map[string]*claudeBlock // by index
}

// claudeBlock is a content block that is still being streamed.
type claudeBlock struct {
	tool *policy.Tool // nil unless this is a tool call, which is held back
	head object
	args strings.Builder
}

func (c *claudeChecker) check(ev object) ([]object, []policy.Tool, *blocked) {
	malformed := &blocked{"llm", "response", "malformed content block"}
	n, _ := ev["index"].(json.Number)
	index := n.String()
	block := c.open[index]

	switch typ, _ := ev["type"].(string); typ {
	case "message_start":
		m, _ := ev["message"].(object)
		if list, ok := m["content"].([]any); m["content"] != nil && (!ok || len(list) > 0) {
			return nil, nil, &blocked{"llm", "response", "content outside of a content block"}
		}
		return []object{pick(ev, "type", "message")}, nil, nil
	case "message_delta", "message_stop", "ping", "error":
		return []object{pick(ev, "type", "delta", "usage", "error")}, nil, nil

	case "content_block_start":
		if index == "" || block != nil {
			return nil, nil, malformed
		}
		head, _ := ev["content_block"].(object)
		block = &claudeBlock{head: head}
		switch typ, _ := head["type"].(string); typ {
		case "text", "thinking", "redacted_thinking":
		case "tool_use":
			name, _ := head["name"].(string)
			t, b := c.offered.called(name)
			if b != nil {
				return nil, nil, b
			}
			block.tool = &t
		default:
			return nil, nil, &blocked{"tool", typ, "output type not allowed"}
		}
		c.open[index] = block
		if block.tool != nil {
			return nil, nil, nil
		}
		return []object{pick(ev, "type", "index", "content_block")}, nil, nil

	case "content_block_delta":
		delta, _ := ev["delta"].(object)
		if block == nil || delta == nil || (delta["type"] == "input_json_delta") != (block.tool != nil) {
			return nil, nil, malformed
		}
		if block.tool == nil {
			return []object{pick(ev, "type", "index", "delta")}, nil, nil
		}
		s, _ := delta["partial_json"].(string)
		if block.args.Len()+len(s) > maxRequest {
			return nil, nil, &blocked{"tool", block.tool.String(), "arguments too large"}
		}
		block.args.WriteString(s)
		return nil, nil, nil

	case "content_block_stop":
		if block == nil {
			return nil, nil, malformed
		}
		delete(c.open, index)
		stop := pick(ev, "type", "index")
		if block.tool == nil {
			return []object{stop}, nil, nil
		}
		args, ok := block.arguments()
		if !ok {
			return nil, nil, &blocked{"tool", block.tool.String(), "arguments are not a JSON object"}
		}
		if b := checkCall(*block.tool, args); b != nil {
			return nil, nil, b
		}
		head := pick(block.head, "type", "id", "name")
		head["input"] = object{}
		return []object{
			{"type": "content_block_start", "index": n, "content_block": head},
			{"type": "content_block_delta", "index": n, "delta": object{"type": "input_json_delta", "partial_json": args}},
			stop,
		}, []policy.Tool{*block.tool}, nil
	}
	return nil, nil, nil // nothing the agent needs to know about
}

// arguments returns the complete arguments, written anew so that the agent
// cannot read them differently than the check did.
func (b *claudeBlock) arguments() (string, bool) {
	args, _ := b.head["input"].(object) // some servers send them all at once
	if s := b.args.String(); strings.TrimSpace(s) != "" {
		args = nil
		dec := json.NewDecoder(strings.NewReader(s))
		dec.UseNumber()
		if dec.Decode(&args) != nil {
			return "", false
		}
		if _, err := dec.Token(); err != io.EOF {
			return "", false
		}
	}
	if args == nil {
		args = object{}
	}
	out, err := json.Marshal(args)
	return string(out), err == nil
}
