package relay

import (
	"strings"

	"iaa/internal/policy"
)

// codex is the Responses API as Codex uses it. Codex groups tools into
// namespaces, which LM Studio silently ignores, so they are flattened for the
// LLM and restored in its calls.
type codex struct{}

func (codex) path() string               { return "/responses" }
func (codex) headers() map[string]string { return nil }

func (codex) failure(message string) object {
	return object{"type": "response.failed", "response": object{
		"id": "iaa", "object": "response", "status": "failed", "output": []any{},
		"error": object{"code": "iaa_blocked", "message": message},
	}}
}

func (codex) probe(tools ...policy.Tool) object {
	list := []any{}
	for _, t := range tools {
		list = append(list, object{"type": "function", "name": t.Name})
	}
	return object{"input": []any{}, "tools": list}
}

func (c codex) rewrite(in object, g *gate) (*rewritten, *blocked) {
	out := pick(in, "instructions", "parallel_tool_calls", "text", "max_output_tokens", "temperature", "top_p")
	out["store"] = false
	if m, ok := in["reasoning"].(object); ok && m["effort"] != nil {
		out["reasoning"] = object{"effort": m["effort"]}
	}
	switch c := in["tool_choice"].(type) {
	case nil:
	case string:
		out["tool_choice"] = c
	default:
		return nil, &blocked{"tool", "tool_choice", "unsupported form"}
	}
	tools, b := c.tools(in["tools"], g)
	if b != nil {
		return nil, b
	}
	if len(tools) > 0 {
		out["tools"] = tools
	} else {
		delete(out, "tool_choice")
		delete(out, "parallel_tool_calls")
	}

	items, ok := in["input"].([]any)
	if !ok {
		return nil, &blocked{"llm", "request", "input must be a list"}
	}
	req := &rewritten{body: out}
	input, images := []any{}, []any{}
	flushImages := func() {
		if len(images) > 0 {
			input = append(input, object{"type": "message", "role": "user", "content": images})
			images = []any{}
		}
	}
	for _, it := range items {
		m, _ := it.(object)
		typ, _ := m["type"].(string)
		if typ != "function_call_output" {
			flushImages()
		}
		switch typ {
		case "message":
			input = append(input, pick(m, "type", "role", "content"))
			req.answered = req.answered || m["role"] == "assistant"
		case "function_call":
			input = append(input, pick(m, "type", "call_id", "name", "arguments"))
			req.answered = true
		case "function_call_output":
			text, imgs := splitResult(m["output"], "input_text", "input_image")
			item := object{"type": typ, "call_id": m["call_id"], "output": text}
			input = append(input, item)
			id, _ := m["call_id"].(string)
			req.results, req.answered = append(req.results, toolResult{id, item, "output"}), false
			if len(imgs) > 0 {
				images = append(images, object{"type": "input_text", "text": imageLabel})
			}
			for _, i := range imgs {
				images = append(images, pick(i, "type", "image_url"))
			}
		case "reasoning":
			// Local models do not need their earlier reasoning back.
		default:
			return nil, &blocked{"llm", "input item " + typ, "unknown type"}
		}
	}
	flushImages()
	out["input"] = input
	return req, nil
}

// tool identifies a tool by Codex's namespace and name.
func (codex) tool(namespace, name string) policy.Tool {
	switch {
	case namespace == policy.BrowserNamespace:
		return policy.Tool{Browser: true, Name: name}
	case namespace == "", namespace == "message_user" && name == "request_user_input":
		return policy.Tool{Name: name}
	}
	return policy.Tool{Name: namespace + "/" + name} // on no list
}

func (c codex) tools(v any, g *gate) ([]any, *blocked) {
	flat := []any{}
	if v == nil {
		return flat, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, &blocked{"tool", "tools", "must be a list"}
	}
	add := func(ns string, t object) *blocked {
		name, _ := t["name"].(string)
		id := c.tool(ns, name)
		if typ, _ := t["type"].(string); typ != "function" {
			return &blocked{"tool", id.String() + " (" + typ + ")", "not on the allowlist"}
		}
		keep, b := g.admit(name, id)
		if keep {
			flat = append(flat, pick(t, "type", "name", "description", "parameters", "strict"))
		}
		return b
	}
	for _, e := range list {
		t, _ := e.(object)
		if typ, _ := t["type"].(string); typ != "namespace" {
			if b := add("", t); b != nil {
				return nil, b
			}
			continue
		}
		ns, _ := t["name"].(string)
		sub, _ := t["tools"].([]any)
		if ns == "" {
			return nil, &blocked{"tool", "namespace", "has no name"}
		}
		for _, s := range sub {
			m, _ := s.(object)
			if b := add(ns, m); b != nil {
				return nil, b
			}
		}
	}
	return flat, nil
}

func (codex) newChecker(o toolset) checker { return codexChecker{o} }

type codexChecker struct{ offered toolset }

func (c codexChecker) check(ev object) (pass []object, calls []policy.Tool, b *blocked) {
	typ, _ := ev["type"].(string)
	if !strings.HasPrefix(typ, "response.") && typ != "error" {
		return nil, nil, nil
	}
	if v, ok := ev["item"]; ok {
		done := typ == "response.output_item.done"
		t, b := c.item(v, done)
		if b != nil {
			return nil, nil, b
		}
		if t != nil && done {
			calls = append(calls, *t)
		}
	}
	if res, ok := ev["response"].(object); ok {
		delete(res, "tools") // the flattened echo would only confuse Codex
		if out, ok := res["output"]; ok && out != nil {
			list, ok := out.([]any)
			if !ok {
				return nil, nil, &blocked{"llm", "response", "malformed output"}
			}
			for _, v := range list {
				if _, b := c.item(v, true); b != nil {
					return nil, nil, b
				}
			}
		}
	}
	return []object{ev}, calls, nil
}

// item verifies one output item and restores Codex's namespaced name.
func (c codexChecker) item(v any, complete bool) (*policy.Tool, *blocked) {
	m, _ := v.(object)
	switch typ, _ := m["type"].(string); typ {
	case "message", "reasoning":
		return nil, nil
	case "function_call":
		name, _ := m["name"].(string)
		t, b := c.offered.called(name)
		if b != nil {
			return nil, b
		}
		if t.Browser {
			m["namespace"] = policy.BrowserNamespace
		} else {
			delete(m, "namespace")
		}
		if complete {
			args, _ := m["arguments"].(string)
			if b := checkCall(t, args); b != nil {
				return nil, b
			}
		}
		return &t, nil
	default:
		return nil, &blocked{"tool", typ, "output type not allowed"}
	}
}
