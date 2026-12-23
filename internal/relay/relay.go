// Package relay sits between Codex and the LLM. It is the enforcement point
// for "only this model" and "only these tools": every request and every tool
// call the model makes is checked here, outside the container Codex runs in.
//
// It also translates two things LM Studio cannot digest: namespaced tools,
// which it silently ignores, become plain functions, and tool results made of
// parts become a string, with images moved to a user message that follows.
package relay

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"iaa/internal/audit"
	"iaa/internal/policy"
)

const maxRequest = 64 << 20

type Relay struct {
	policy *policy.Policy
	log    *audit.Log
	client *http.Client
	notes  notes
}

func New(p *policy.Policy, log *audit.Log) *Relay {
	return &Relay{policy: p, log: log, notes: notes{byCall: map[string]string{}}, client: &http.Client{
		Transport: &http.Transport{Proxy: nil, ResponseHeaderTimeout: 30 * time.Minute},
		// A redirect could lead to a different LLM.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

type object = map[string]any

// toolID is a tool as Codex names it.
type toolID struct{ namespace, name string }

func (t toolID) String() string {
	if t.namespace == "" {
		return t.name
	}
	return t.namespace + "/" + t.name
}

func (r *Relay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	switch {
	case req.Method == http.MethodGet && req.URL.Path == "/v1/models":
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(object{"object": "list", "data": []object{{"id": r.policy.Model, "object": "model"}}})
	case req.Method == http.MethodPost && req.URL.Path == "/v1/responses":
		r.responses(w, req)
	default:
		r.deny(w, "llm", req.Method+" "+req.URL.Path, "endpoint not allowed")
	}
}

func (r *Relay) deny(w http.ResponseWriter, component, target, reason string) {
	r.log.Block(component, target, reason)
	httpError(w, http.StatusBadRequest, "iaa_blocked", fmt.Sprintf("iaa blocked %s: %s", target, reason))
}

func httpError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(object{"error": object{"message": msg, "type": "invalid_request_error", "code": code}})
}

type blocked struct{ component, target, reason string }

func (b *blocked) Error() string { return b.target + ": " + b.reason }

func (r *Relay) responses(w http.ResponseWriter, req *http.Request) {
	if e := req.Header.Get("Content-Encoding"); e != "" && e != "identity" {
		r.deny(w, "llm", "request", "compressed requests cannot be checked")
		return
	}
	var in object
	dec := json.NewDecoder(http.MaxBytesReader(w, req.Body, maxRequest))
	dec.UseNumber()
	if err := dec.Decode(&in); err != nil {
		r.deny(w, "llm", "request", "not valid JSON")
		return
	}
	out, tools, err := r.rewriteRequest(in)
	if err != nil {
		var b *blocked
		errors.As(err, &b)
		r.deny(w, b.component, b.target, b.reason)
		return
	}
	body, _ := json.Marshal(out)
	up, err := http.NewRequestWithContext(req.Context(), http.MethodPost, r.policy.LLMBaseURL+"/responses", bytes.NewReader(body))
	if err != nil {
		httpError(w, http.StatusBadGateway, "llm_error", err.Error())
		return
	}
	up.Header.Set("Content-Type", "application/json")
	up.Header.Set("Accept", "text/event-stream")
	res, err := r.client.Do(up)
	if err != nil {
		httpError(w, http.StatusBadGateway, "llm_error", "iaa: the LLM is unreachable: "+err.Error())
		return
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 4<<10))
		code := res.StatusCode
		if code < 400 {
			code = http.StatusBadGateway
		}
		httpError(w, code, "llm_error", "LLM error: "+string(msg))
		return
	}
	if !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		httpError(w, http.StatusBadGateway, "llm_error", "iaa: the LLM did not return an event stream")
		return
	}
	r.log.Allow("llm", r.host()+" "+r.policy.Model)
	w.Header().Set("Content-Type", "text/event-stream")
	r.stream(w, res.Body, tools)
}

func (r *Relay) host() string {
	u, _ := url.Parse(r.policy.LLMBaseURL)
	return u.Host
}

// rewriteRequest builds the upstream request from scratch: anything not
// understood is either dropped or refused, never passed through.
func (r *Relay) rewriteRequest(in object) (object, map[string]toolID, error) {
	if m, _ := in["model"].(string); m != r.policy.Model {
		return nil, nil, &blocked{"llm", "model " + m, "not the configured model"}
	}
	if s, _ := in["stream"].(bool); !s {
		return nil, nil, &blocked{"llm", "request", "only streaming requests are supported"}
	}
	out := object{"model": r.policy.Model, "stream": true, "store": false}
	for _, k := range []string{"instructions", "parallel_tool_calls", "text", "max_output_tokens", "temperature", "top_p"} {
		if v, ok := in[k]; ok && v != nil {
			out[k] = v
		}
	}
	if m, ok := in["reasoning"].(object); ok && m["effort"] != nil {
		out["reasoning"] = object{"effort": m["effort"]}
	}
	switch c := in["tool_choice"].(type) {
	case nil:
	case string:
		out["tool_choice"] = c
	default:
		return nil, nil, &blocked{"tool", "tool_choice", "unsupported form"}
	}

	tools, flat, err := r.rewriteTools(in["tools"])
	if err != nil {
		return nil, nil, err
	}
	if len(flat) > 0 {
		out["tools"] = flat
	} else {
		delete(out, "tool_choice")
		delete(out, "parallel_tool_calls")
	}

	items, ok := in["input"].([]any)
	if !ok {
		return nil, nil, &blocked{"llm", "request", "input must be a list"}
	}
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
		case "function_call":
			input = append(input, pick(m, "type", "call_id", "name", "arguments"))
		case "function_call_output":
			text, imgs := splitOutput(m["output"])
			input = append(input, object{"type": typ, "call_id": m["call_id"], "output": text})
			if len(imgs) > 0 {
				images = append(append(images, object{"type": "input_text", "text": "[image returned by the tool]"}), imgs...)
			}
		case "reasoning":
			// Local models do not need their earlier reasoning back.
		default:
			return nil, nil, &blocked{"llm", "input item " + typ, "unknown type"}
		}
	}
	flushImages()
	r.notes.annotate(input)
	out["input"] = input
	return out, tools, nil
}

// splitOutput separates a tool result into its text and its images.
func splitOutput(v any) (string, []any) {
	list, ok := v.([]any)
	if !ok {
		s, _ := v.(string)
		return s, nil
	}
	var texts []string
	var images []any
	for _, e := range list {
		p, _ := e.(object)
		switch p["type"] {
		case "input_text":
			s, _ := p["text"].(string)
			texts = append(texts, s)
		case "input_image":
			images = append(images, pick(p, "type", "image_url"))
		}
	}
	return strings.Join(texts, "\n"), images
}

func (r *Relay) rewriteTools(v any) (map[string]toolID, []any, error) {
	ids, flat := map[string]toolID{}, []any{}
	if v == nil {
		return ids, flat, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, nil, &blocked{"tool", "tools", "must be a list"}
	}
	add := func(ns string, t object) error {
		name, _ := t["name"].(string)
		id := toolID{ns, name}
		if typ, _ := t["type"].(string); typ != "function" {
			return &blocked{"tool", id.String() + " (" + typ + ")", "not on the allowlist"}
		}
		if ns == "" && policy.StrippedTools[name] {
			return nil
		}
		if !r.policy.AllowsTool(ns, name) {
			return &blocked{"tool", id.String(), "not on the allowlist"}
		}
		if _, dup := ids[name]; dup {
			return &blocked{"tool", id.String(), "duplicate tool name"}
		}
		ids[name] = id
		flat = append(flat, pick(t, "type", "name", "description", "parameters", "strict"))
		return nil
	}
	for _, e := range list {
		t, _ := e.(object)
		if typ, _ := t["type"].(string); typ != "namespace" {
			if err := add("", t); err != nil {
				return nil, nil, err
			}
			continue
		}
		ns, _ := t["name"].(string)
		sub, _ := t["tools"].([]any)
		if ns == "" {
			return nil, nil, &blocked{"tool", "namespace", "has no name"}
		}
		for _, s := range sub {
			m, _ := s.(object)
			if err := add(ns, m); err != nil {
				return nil, nil, err
			}
		}
	}
	return ids, flat, nil
}

func pick(m object, keys ...string) object {
	o := object{}
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			o[k] = v
		}
	}
	return o
}

// stream forwards the LLM's events, checking each tool call before Codex can
// see it. On a violation the stream ends with response.failed.
func (r *Relay) stream(w http.ResponseWriter, body io.Reader, tools map[string]toolID) {
	rc := http.NewResponseController(w)
	send := func(ev object) {
		b, _ := json.Marshal(ev)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev["type"], b)
		rc.Flush()
	}
	fail := func(component, target, reason string) {
		r.log.Block(component, target, reason)
		send(object{"type": "response.failed", "response": object{
			"id": "iaa", "object": "response", "status": "failed", "output": []any{},
			"error": object{"code": "iaa_blocked", "message": fmt.Sprintf("iaa blocked %s: %s", target, reason)},
		}})
	}
	br := bufio.NewReaderSize(body, 64<<10)
	var data []byte
	for {
		line, err := br.ReadBytes('\n')
		trimmed := bytes.TrimRight(line, "\r\n")
		if d, ok := bytes.CutPrefix(trimmed, []byte("data:")); ok {
			data = append(append(data, bytes.TrimPrefix(d, []byte(" "))...), '\n')
			if len(data) > maxRequest {
				fail("llm", "response", "event too large")
				return
			}
		}
		if len(trimmed) == 0 && len(data) > 0 {
			raw := bytes.TrimSpace(data)
			data = nil
			if !bytes.Equal(raw, []byte("[DONE]")) {
				var ev object
				dec := json.NewDecoder(bytes.NewReader(raw))
				dec.UseNumber()
				if dec.Decode(&ev) != nil {
					fail("llm", "response", "malformed event")
					return
				}
				typ, _ := ev["type"].(string)
				if strings.HasPrefix(typ, "response.") || typ == "error" {
					if b := r.checkEvent(typ, ev, tools); b != nil {
						fail(b.component, b.target, b.reason)
						return
					}
					send(ev)
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func (r *Relay) checkEvent(typ string, ev object, tools map[string]toolID) *blocked {
	if v, ok := ev["item"]; ok {
		id, b := checkItem(v, tools, typ == "response.output_item.done")
		if b != nil {
			return b
		}
		if id != nil && typ == "response.output_item.done" {
			r.log.Allow("tool", id.String())
		}
	}
	if res, ok := ev["response"].(object); ok {
		delete(res, "tools") // the flattened echo would only confuse Codex
		if out, ok := res["output"]; ok && out != nil {
			list, ok := out.([]any)
			if !ok {
				return &blocked{"llm", "response", "malformed output"}
			}
			for _, v := range list {
				if _, b := checkItem(v, tools, true); b != nil {
					return b
				}
			}
		}
	}
	return nil
}

// checkItem verifies one output item and restores Codex's namespaced name.
func checkItem(v any, tools map[string]toolID, complete bool) (*toolID, *blocked) {
	m, _ := v.(object)
	switch typ, _ := m["type"].(string); typ {
	case "message", "reasoning":
		return nil, nil
	case "function_call":
		name, _ := m["name"].(string)
		id, ok := tools[name]
		if !ok {
			return nil, &blocked{"tool", name, "called by the LLM but not on the allowlist"}
		}
		if id.namespace != "" {
			m["namespace"] = id.namespace
		} else {
			delete(m, "namespace")
		}
		if complete && id.namespace == policy.MCPNamespace {
			if why := CheckArguments(m["arguments"]); why != "" {
				return nil, &blocked{"tool", id.String(), why}
			}
		}
		return &id, nil
	default:
		return nil, &blocked{"tool", typ, "output type not allowed"}
	}
}

// CheckArguments refuses the ways a permitted tool could carry JavaScript. The
// MCP server refuses them too; this is the layer the LLM cannot influence.
func CheckArguments(v any) string {
	s, _ := v.(string)
	if strings.TrimSpace(s) == "" {
		return ""
	}
	var args object
	if json.Unmarshal([]byte(s), &args) != nil {
		return "" // Codex rejects malformed arguments itself
	}
	for k, v := range args {
		if strings.EqualFold(k, "initScript") {
			return "initScript would run JavaScript"
		}
		if !strings.EqualFold(k, "url") {
			continue
		}
		raw, _ := v.(string)
		u, err := url.Parse(strings.TrimSpace(raw))
		if raw == "" || (err == nil && u.Scheme == "") {
			continue // back, forward, reload, or a URL the MCP server rejects
		}
		if err != nil || (u.Scheme != "http" && u.Scheme != "https" && raw != "about:blank") {
			return "URL scheme not allowed"
		}
	}
	return ""
}
