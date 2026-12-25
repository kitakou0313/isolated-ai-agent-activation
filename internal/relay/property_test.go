package relay

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"pgregory.net/rapid"

	"iaa/internal/audit"
	"iaa/internal/policy"
)

var testPolicy = &policy.Policy{Agent: policy.Codex, LLMBaseURL: "http://llm.test/v1", Model: "m",
	BrowserTools: []string{"click", "navigate_page"}, BuiltinTools: []string{"update_plan"}}

// llmFunc stands in for the network.
type llmFunc func(*http.Request) (*http.Response, error)

func (f llmFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newRelay(f llmFunc) (*Relay, *bytes.Buffer) { return newRelayWith(testPolicy, f) }

func newRelayWith(p *policy.Policy, f llmFunc) (*Relay, *bytes.Buffer) {
	var log bytes.Buffer
	r := New(p, audit.New(&log))
	r.client.Transport = f
	return r, &log
}

func events(body io.Reader) *http.Response {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(body)}
}

func post(r *Relay, body []byte) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", "/v1"+r.dialect.path(), bytes.NewReader(body)))
	return w
}

var (
	names      = rapid.SampledFrom([]string{"click", "navigate_page", "update_plan", "exec_command", "evaluate_script", "read_mcp_resource", "Click", ""})
	namespaces = rapid.SampledFrom([]string{"mcp__chrome", "codex_tui", "mcp__chrome2", ""})
	types      = rapid.SampledFrom([]string{"function", "function", "function", "namespace", "namespace", "custom", "web_search", "local_shell", ""})
)

// junk is an arbitrary JSON value, for the places nobody expects one.
func junk(depth int) *rapid.Generator[any] {
	leaf := rapid.OneOf(rapid.Just[any](nil), rapid.Just[any](true), rapid.Just[any](json.Number("1")), rapid.Just[any]("exec_command"), rapid.Just[any]("function_call"))
	if depth == 0 {
		return leaf
	}
	return rapid.OneOf(leaf,
		rapid.Map(rapid.SliceOfN(junk(depth-1), 0, 3), func(s []any) any { return s }),
		rapid.Map(rapid.MapOfN(rapid.SampledFrom([]string{"type", "name", "tools", "item", "output"}), junk(depth-1), 0, 3), func(m map[string]any) any { return m }))
}

func orJunk(t *rapid.T, label string, v any) any {
	if rapid.IntRange(0, 19).Draw(t, label+"?") == 0 {
		return junk(2).Draw(t, label)
	}
	return v
}

func genTool(t *rapid.T, depth int) any {
	m := object{"type": types.Draw(t, "type"), "name": names.Draw(t, "name"), "extra": "x"}
	if m["type"] == "namespace" {
		m["name"] = namespaces.Draw(t, "ns")
		sub := []any{}
		if depth > 0 {
			for range rapid.IntRange(0, 3).Draw(t, "sub") {
				sub = append(sub, genTool(t, depth-1))
			}
		}
		m["tools"] = orJunk(t, "subtools", sub)
	}
	return orJunk(t, "tool", m)
}

func genItem(t *rapid.T) any {
	m := object{"type": rapid.SampledFrom([]string{"message", "reasoning", "function_call", "function_call", "function_call", "custom_tool_call", "local_shell_call", "mcp_call", ""}).Draw(t, "itype"),
		"call_id": "c", "secret_field": 1}
	if m["type"] == "function_call" {
		m["name"] = names.Draw(t, "iname")
		m["namespace"] = namespaces.Draw(t, "ins")
		m["arguments"] = rapid.SampledFrom([]string{"{}", `{"url":"https://a.test/"}`, `{"url":"javascript:1"}`, `{"initScript":"x"}`, "", "{"}).Draw(t, "args")
	}
	return orJunk(t, "item", m)
}

// checks: 生成したCodexの要求のうち、LLMに届くものは、指定したモデルと許可したツールのみを含む。拒否した要求には400を返す。その遮断はログに残る。
// spec: LLM-2, TOOL-1, TOOL-2
func TestPropNothingUnlistedReachesTheLLM(t *testing.T) {
	forwarded := 0
	rapid.Check(t, func(t *rapid.T) {
		tools := []any{}
		for range rapid.IntRange(0, 4).Draw(t, "ntools") {
			tools = append(tools, genTool(t, 2))
		}
		input := []any{}
		for range rapid.IntRange(0, 4).Draw(t, "nitems") {
			input = append(input, genItem(t))
		}
		model := rapid.SampledFrom([]any{"m", "m", "m", "M", "gpt", nil}).Draw(t, "model")
		body, _ := json.Marshal(object{"model": model, "stream": orJunk(t, "stream", true),
			"tools": orJunk(t, "tools", tools), "input": orJunk(t, "input", input), "client_metadata": object{"exec_command": 1}, "tool_choice": orJunk(t, "choice", "auto")})
		var seen []byte
		r, log := newRelay(func(q *http.Request) (*http.Response, error) {
			seen, _ = io.ReadAll(q.Body)
			if q.URL.String() != "http://llm.test/v1/responses" {
				t.Fatalf("sent to %s", q.URL)
			}
			return events(strings.NewReader("")), nil
		})
		w := post(r, body)
		if seen == nil {
			if w.Code != 400 || !bytes.Contains(log.Bytes(), []byte(`"block"`)) {
				t.Fatalf("refused with %d, log %q", w.Code, log)
			}
			return
		}
		forwarded++
		var got struct {
			Model string
			Tools []object
			Input []object
		}
		if err := json.Unmarshal(seen, &got); err != nil {
			t.Fatal(err)
		}
		if got.Model != "m" || model != "m" {
			t.Fatalf("model %v was forwarded as %q", model, got.Model)
		}
		for _, x := range got.Tools {
			n, _ := x["name"].(string)
			if x["type"] != "function" || !slices.Contains([]string{"click", "navigate_page", "update_plan"}, n) || x["extra"] != nil {
				t.Fatalf("forwarded tool %v", x)
			}
		}
		for _, x := range got.Input {
			if ty, _ := x["type"].(string); !slices.Contains([]string{"message", "function_call", "function_call_output"}, ty) || x["secret_field"] != nil || x["namespace"] != nil {
				t.Fatalf("forwarded item %v", x)
			}
		}
	})
	if forwarded == 0 {
		t.Error("nothing was forwarded, so this proves little")
	}
}

const offered = `{"model":"m","stream":true,"input":[],"tools":[` + chrome + `]}`

// checks: 生成したLLMの応答のうち、Codexに届く呼び出しは、許可したツールのみである。その引数は `javascript:` のURLと `initScript` を含まない。通信の分割位置は結果に影響しない。
// spec: TOOL-3, JS-2, JS-3
func TestPropNoUnlistedCallReachesCodex(t *testing.T) {
	passed, stopped := 0, 0
	rapid.Check(t, func(t *rapid.T) {
		var stream strings.Builder
		nl := rapid.SampledFrom([]string{"\n", "\r\n"}).Draw(t, "newline")
		for range rapid.IntRange(1, 5).Draw(t, "n") {
			ev := object{"type": rapid.SampledFrom([]string{"response.output_item.done", "response.output_item.done", "response.output_item.added", "response.completed", "response.other", "error", "ping"}).Draw(t, "etype")}
			if ev["type"] == "response.completed" {
				ev["response"] = orJunk(t, "response", object{"output": orJunk(t, "output", []any{genItem(t)})})
			} else {
				ev["item"] = genItem(t)
			}
			b, _ := json.Marshal(ev)
			if rapid.IntRange(0, 29).Draw(t, "corrupt") == 0 {
				b = b[:len(b)/2]
			}
			stream.WriteString("event: whatever" + nl + "data: " + string(b) + nl + nl)
		}
		run := func(wrap func(io.Reader) io.Reader) string {
			r, _ := newRelay(func(*http.Request) (*http.Response, error) {
				return events(wrap(strings.NewReader(stream.String()))), nil
			})
			return post(r, []byte(offered)).Body.String()
		}
		out := run(func(r io.Reader) io.Reader { return r })
		if again := run(iotest.OneByteReader); again != out {
			t.Fatalf("the result depends on how the stream is split:\n%s\n%s", out, again)
		}

		check := func(v any) {
			m, _ := v.(object)
			ty, _ := m["type"].(string)
			if ty == "message" || ty == "reasoning" {
				return
			}
			n, _ := m["name"].(string)
			args, _ := m["arguments"].(string)
			if ty != "function_call" || m["namespace"] != "mcp__chrome" || (n != "click" && n != "navigate_page") {
				t.Fatalf("reached Codex: %v", v)
			}
			if m["_done"] == true && (strings.Contains(args, "javascript") || strings.Contains(args, "initScript")) {
				t.Fatalf("JavaScript reached Codex: %v", v)
			}
		}
		blocks := strings.Split(strings.TrimSuffix(out, "\n\n"), "\n\n")
		for i, b := range blocks {
			if b == "" {
				continue
			}
			_, data, _ := strings.Cut(b, "data: ")
			var ev object
			if err := json.Unmarshal([]byte(data), &ev); err != nil {
				t.Fatalf("invalid event %q", b)
			}
			if ev["type"] == "response.failed" {
				stopped++
				if i != len(blocks)-1 {
					t.Fatal("events were sent after a violation")
				}
				continue
			}
			passed++
			if it, ok := ev["item"]; ok {
				if m, ok := it.(object); ok {
					m["_done"] = ev["type"] == "response.output_item.done"
				}
				check(it)
			}
			if res, ok := ev["response"].(object); ok && res["output"] != nil {
				for _, it := range res["output"].([]any) {
					if m, ok := it.(object); ok {
						m["_done"] = true
					}
					check(it)
				}
			}
		}
	})
	if passed == 0 || stopped == 0 {
		t.Errorf("%d events passed and %d streams were stopped; both should occur", passed, stopped)
	}
}

// browserScheme reads a URL's scheme the way browsers do (WHATWG): leading
// controls and spaces are dropped, and tabs and newlines vanish anywhere.
func browserScheme(s string) string {
	s = strings.TrimLeftFunc(s, func(r rune) bool { return r <= ' ' })
	s = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(s)
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
		case i > 0 && (r >= '0' && r <= '9' || strings.ContainsRune("+-.", r)):
		case i > 0 && r == ':':
			return strings.ToLower(s[:i])
		default:
			return ""
		}
	}
	return ""
}

// checks: ブラウザが `http:` と `https:` 以外のスキームとして解釈するURLは、制御文字の混入時も拒否する。`initScript` は大文字と小文字の違いを問わず拒否する。
// spec: JS-2, JS-3
func TestPropNoScriptURLPassesTheArgumentCheck(t *testing.T) {
	noise := rapid.SampledFrom([]string{"", "", "", " ", "\t", "\n", "\r", "\x00", "\x01", "\u00a0", "\ufeff", "%0a", "/"})
	accepted := 0
	rapid.Check(t, func(t *rapid.T) {
		word := rapid.SampledFrom([]string{"javascript:alert(1)", "JaVaScRiPt:1", "data:text/html,x", "vbscript:x", "file:///etc/passwd", "view-source:https://a.test", "blob:https://a.test/1", "chrome://version", "about:srcdoc", "https://a.test/", "http://a.test/"}).Draw(t, "url")
		at := rapid.IntRange(0, min(len(word), 12)).Draw(t, "at")
		raw := noise.Draw(t, "n1") + word[:at] + noise.Draw(t, "n2") + word[at:]
		key := rapid.SampledFrom([]string{"url", "URL", "Url"}).Draw(t, "key")
		b, _ := json.Marshal(object{key: raw, "pageId": 1})
		why := CheckArguments(string(b))
		if s := browserScheme(raw); why == "" && s != "" && s != "http" && s != "https" {
			t.Fatalf("%q is a %s: URL to a browser but was accepted", raw, s)
		}
		if why == "" {
			accepted++
		}
		for _, k := range []string{"initScript", "InitScript", "INITSCRIPT"} {
			b, _ := json.Marshal(object{k: raw})
			if CheckArguments(string(b)) == "" {
				t.Fatalf("%s was accepted", k)
			}
		}
	})
	if accepted == 0 {
		t.Error("no URL was accepted, so this proves little")
	}
}

// resultFormat is how a protocol writes tool results.
type resultFormat struct {
	policy  *policy.Policy
	text    func(string) object
	image   object
	request func(id string, parts []any) object // the item that carries one result
	list    string                              // where the request keeps those items
}

var resultFormats = map[string]resultFormat{
	policy.Codex: {testPolicy, func(s string) object { return object{"type": "input_text", "text": s} },
		object{"type": "input_image", "image_url": "data:x"},
		func(id string, parts []any) object {
			return object{"type": "function_call_output", "call_id": id, "output": parts}
		}, "input"},
	policy.Claude: {claudePolicy, func(s string) object { return object{"type": "text", "text": s} },
		object{"type": "image", "source": object{"type": "base64", "data": "x"}},
		func(id string, parts []any) object {
			return object{"role": "user", "content": []any{object{"type": "tool_result", "tool_use_id": id, "content": parts}}}
		}, "messages"},
}

// checks: ツールの結果の文章と画像の数は、中継後も変わらない。遮断したドメイン名の追記先は、最後の結果のみである。履歴の再送時も内容は同じである。
// spec: URL-4
func TestPropToolResultsKeepTheirContent(t *testing.T) {
	for name, f := range resultFormats {
		t.Run(name, func(t *testing.T) { rapid.Check(t, f.check) })
	}
}

func (f resultFormat) check(t *rapid.T) {
	var items []any
	var texts []string
	images := 0
	for i := range rapid.IntRange(1, 4).Draw(t, "n") {
		parts, text := []any{}, []string{}
		for range rapid.IntRange(0, 3).Draw(t, "parts") {
			if rapid.Bool().Draw(t, "image") {
				parts = append(parts, f.image)
				images++
			} else {
				s := rapid.StringN(0, 8, -1).Draw(t, "text")
				parts, text = append(parts, f.text(s)), append(text, s)
			}
		}
		items = append(items, f.request(string(rune('a'+i)), parts))
		texts = append(texts, strings.Join(text, "\n"))
	}
	var seen []byte
	r, _ := newRelayWith(f.policy, func(q *http.Request) (*http.Response, error) {
		seen, _ = io.ReadAll(q.Body)
		return events(strings.NewReader("")), nil
	})
	blocked := rapid.Bool().Draw(t, "blocked")
	if blocked {
		r.NoteBlocked("cdn.test")
	}
	body, _ := json.Marshal(object{"model": "m", "stream": true, f.list: items})
	post(r, body)
	first := string(seen)
	var got any
	json.Unmarshal(seen, &got)
	var outs []string
	gotImages := 0
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, e := range v {
				walk(e)
			}
		case object:
			switch v["type"] {
			case "function_call_output":
				outs = append(outs, v["output"].(string))
			case "tool_result":
				outs = append(outs, v["content"].(string))
			case f.image["type"]:
				gotImages++
			default:
				walk(v["content"])
			}
		}
	}
	walk(got.(object)[f.list])
	if len(outs) != len(texts) || gotImages != images {
		t.Fatalf("%d results and %d images became %d and %d", len(texts), images, len(outs), gotImages)
	}
	for i := range outs {
		last := i == len(outs)-1
		if !strings.HasPrefix(outs[i], texts[i]) || (outs[i] != texts[i]) != (blocked && last) {
			t.Fatalf("result %d: %q became %q", i, texts[i], outs[i])
		}
	}
	// Agents resend the history each turn; the LLM must see the same past.
	if post(r, body); string(seen) != first {
		t.Fatal("the history changed when it was sent again")
	}
}

// checks: LLMサーバーからのリダイレクトには502を返す。転送先への要求は発生しない。
// spec: LLM-1
func TestRedirectsAreNotFollowed(t *testing.T) {
	calls := 0
	r, _ := newRelay(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"http://other.test/v1/responses"}}, Body: http.NoBody}, nil
	})
	if w := post(r, []byte(offered)); w.Code != 502 || calls != 1 {
		t.Errorf("status %d after %d calls", w.Code, calls)
	}
}
