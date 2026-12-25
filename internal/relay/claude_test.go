package relay

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"pgregory.net/rapid"

	"iaa/internal/policy"
)

var claudePolicy = &policy.Policy{Agent: policy.Claude, LLMBaseURL: "http://llm.test/v1", Model: "m",
	BrowserTools: []string{"click", "navigate_page"}, BuiltinTools: []string{"TodoWrite"}}

func startClaude(t *testing.T, events ...string) *env {
	return startWith(t, claudePolicy, "/v1/messages", events...)
}

const claudeTools = `{"name":"mcp__chrome__click","input_schema":{}},{"name":"mcp__chrome__navigate_page","input_schema":{}}`

func claudeRequest(tools string) string {
	return `{"model":"m","stream":true,"max_tokens":9,"messages":[],"tools":[` + tools + `]}`
}

func claudeMessages(messages string) string {
	return `{"model":"m","stream":true,"max_tokens":9,"messages":[` + messages + `]}`
}

// checks: Claude Codeからの要求のうち、別のモデル、許可外のツール、別のエンドポイント、不正な形式のものには、400を返す。これらの要求はLLMに到達しない。
// spec: LLM-1, LLM-2, TOOL-2
func TestClaudeRequestRefused(t *testing.T) {
	e := startClaude(t)
	for name, body := range map[string]string{
		"other model":        `{"model":"claude-opus-5","stream":true,"messages":[]}`,
		"no model":           `{"stream":true,"messages":[]}`,
		"not streaming":      `{"model":"m","messages":[]}`,
		"shell":              claudeRequest(claudeTools + `,{"name":"Bash"}`),
		"file":               claudeRequest(`{"name":"Read"}`),
		"server tool":        claudeRequest(`{"type":"web_search_20250305","name":"web_search"}`),
		"typed allowed name": claudeRequest(`{"type":"bash_20250124","name":"TodoWrite"}`),
		"other MCP server":   claudeRequest(`{"name":"mcp__other__click"}`),
		"unlisted browser":   claudeRequest(`{"name":"mcp__chrome__evaluate_script"}`),
		"bare browser name":  claudeRequest(`{"name":"click"}`),
		"duplicate":          claudeRequest(claudeTools + `,{"name":"mcp__chrome__click"}`),
		"Codex's tool":       claudeRequest(`{"name":"update_plan"}`),
		"tools not a list":   `{"model":"m","stream":true,"messages":[],"tools":{"a":1}}`,
		"forced other tool":  `{"model":"m","stream":true,"messages":[],"tool_choice":{"type":"tool","name":"Bash"},"tools":[` + claudeTools + `]}`,
		"messages missing":   `{"model":"m","stream":true}`,
		"unknown role":       claudeMessages(`{"role":"tool","content":"x"}`),
		"unknown block":      claudeMessages(`{"role":"user","content":[{"type":"server_tool_use"}]}`),
		"image by URL":       claudeMessages(`{"role":"user","content":[{"type":"image","source":{"type":"url","url":"http://10.0.0.1/"}}]}`),
		"not JSON":           `nope`,
	} {
		if code, out := e.post(t, body); code != 400 || !strings.Contains(out, "iaa blocked") || !strings.Contains(out, `"type":"error"`) {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
	for _, p := range []string{"/v1/messages/count_tokens", "/v1/responses", "/v1/complete", "/api/hello", "/"} {
		res, _ := http.Post(e.url+p, "application/json", strings.NewReader("{}"))
		if res.StatusCode != 400 {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
	if e.seen != nil {
		t.Errorf("a refused request reached the LLM: %s", e.seen)
	}
}

// checks: LLMに届く要求は、許可した項目とツールのみで構成される。既知の組み込みツールと利用者の識別情報は除去される。
// spec: TOOL-1, TOOL-2, LLM-1
func TestClaudeRequestRebuilt(t *testing.T) {
	e := startClaude(t, `{"type":"message_stop"}`)
	// The shape Claude Code 2.1.357 sends.
	code, out := e.post(t, `{"model":"m","stream":true,"max_tokens":32000,"thinking":{"type":"adaptive","x":1},"output_config":{"effort":"high"},
		"metadata":{"user_id":"secret"},"context_management":{"edits":[]},
		"system":[{"type":"text","text":"be good","cache_control":{"type":"ephemeral"}}],
		"tools":[{"name":"EndConversation"},{"name":"WaitForMcpServers"},{"name":"TodoWrite","description":"d","input_schema":{"type":"object"},"cache_control":{}},`+claudeTools+`],
		"messages":[
			{"role":"user","content":[{"type":"text","text":"go","cache_control":{"type":"ephemeral"}}]},
			{"role":"system","content":"# Environment"},
			{"role":"assistant","content":[{"type":"thinking","thinking":"hm","signature":"s"}]},
			{"role":"assistant","content":[{"type":"thinking","thinking":"hm","signature":"s"},{"type":"tool_use","id":"a","name":"mcp__chrome__click","input":{"uid":"1"},"caller":{}}]},
			{"role":"user","content":[
				{"type":"tool_result","tool_use_id":"a","is_error":true,"content":[{"type":"text","text":"x"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AA"}},{"type":"text","text":"y"}],"cache_control":{}},
				{"type":"text","text":"next"},
				{"type":"tool_result","tool_use_id":"b","content":"plain"}]}]}`)
	if code != 200 {
		t.Fatalf("%d %s", code, out)
	}
	var got, want any
	json.Unmarshal(e.seen, &got)
	json.Unmarshal([]byte(`{"model":"m","stream":true,"max_tokens":32000,"thinking":{"type":"adaptive"},
		"system":[{"type":"text","text":"be good"}],
		"tools":[{"name":"TodoWrite","description":"d","input_schema":{"type":"object"}},`+claudeTools+`],
		"messages":[
			{"role":"user","content":[{"type":"text","text":"go"}]},
			{"role":"system","content":"# Environment"},
			{"role":"assistant","content":[{"type":"tool_use","id":"a","name":"mcp__chrome__click","input":{"uid":"1"}}]},
			{"role":"user","content":[
				{"type":"tool_result","tool_use_id":"a","is_error":true,"content":"x\ny"},
				{"type":"tool_result","tool_use_id":"b","content":"plain"},
				{"type":"text","text":"[image returned by the tool]"},
				{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AA"}},
				{"type":"text","text":"next"}]}]}`), &want)
	g, _ := json.Marshal(got)
	w, _ := json.Marshal(want)
	if !bytes.Equal(g, w) {
		t.Errorf("got  %s\nwant %s", g, w)
	}
	if e.header.Get("Anthropic-Version") == "" || e.header.Get("Authorization") != "" {
		t.Errorf("headers: %v", e.header)
	}
}

// toolUse is a tool call as the LLM streams it, its arguments in pieces.
func toolUse(index int, name string, pieces ...string) []string {
	ev := []string{fmt.Sprintf(`{"type":"content_block_start","index":%d,"content_block":{"type":"tool_use","id":"c","name":%q,"input":{}}}`, index, name)}
	for _, p := range pieces {
		j, _ := json.Marshal(p)
		ev = append(ev, fmt.Sprintf(`{"type":"content_block_delta","index":%d,"delta":{"type":"input_json_delta","partial_json":%s}}`, index, j))
	}
	return append(ev, fmt.Sprintf(`{"type":"content_block_stop","index":%d}`, index))
}

// received is what a client makes of a stream: finished calls, and errors.
func received(t interface{ Fatalf(string, ...any) }, out string) (calls []string, failed bool) {
	name, args := map[string]string{}, map[string]string{}
	for _, b := range strings.Split(strings.TrimSpace(out), "\n\n") {
		_, data, ok := strings.Cut(b, "data: ")
		if !ok {
			continue
		}
		if failed {
			t.Fatalf("events were sent after a violation: %s", out)
		}
		var ev struct {
			Type  string
			Index json.Number
			Block struct{ Type, Name string } `json:"content_block"`
			Delta any
		}
		if err := json.Unmarshal([]byte(data), &ev); err != nil {
			t.Fatalf("invalid event %q: %v", b, err)
		}
		i := ev.Index.String()
		switch ev.Type {
		case "error":
			failed = strings.Contains(data, "iaa blocked") // else it is the LLM's own error
		case "content_block_start":
			delete(name, i)
			if !slices.Contains([]string{"text", "thinking", "redacted_thinking", "tool_use"}, ev.Block.Type) {
				t.Fatalf("a %q block reached the agent", ev.Block.Type)
			}
			if ev.Block.Type == "tool_use" {
				name[i], args[i] = ev.Block.Name, ""
			}
		case "content_block_delta":
			piece, _ := ev.Delta.(object)["partial_json"].(string)
			args[i] += piece
		case "content_block_stop":
			if name[i] != "" {
				calls = append(calls, name[i]+" "+args[i])
			}
		}
	}
	return calls, failed
}

// checks: LLMの応答のうち、許可外ツールの呼び出し、分割された `javascript:` のURL、`initScript` は、Claude Codeに到達しない。許可した呼び出しは到達する。ツールの引数はログに残らない。
// spec: TOOL-3, JS-2, JS-3, LOG-2
func TestClaudeResponseChecked(t *testing.T) {
	click := toolUse(0, "mcp__chrome__click", `{"uid"`, `:"1"}`)
	for name, c := range map[string]struct {
		events []string
		want   string // the call that arrives, if any
	}{
		"allowed":               {click, `mcp__chrome__click {"uid":"1"}`},
		"no arguments":          {toolUse(0, "mcp__chrome__click"), `mcp__chrome__click {}`},
		"null arguments":        {toolUse(0, "mcp__chrome__click", `null`), `mcp__chrome__click {}`},
		"navigate":              {toolUse(0, "mcp__chrome__navigate_page", `{"url":"https://exam`, `ple.com"}`), `mcp__chrome__navigate_page {"url":"https://example.com"}`},
		"arguments at once":     {[]string{`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"c","name":"mcp__chrome__click","input":{"uid":"1"}}}`, `{"type":"content_block_stop","index":0}`}, `mcp__chrome__click {"uid":"1"}`},
		"shell":                 {toolUse(0, "Bash", `{"command":"id"}`), ""},
		"unoffered":             {toolUse(0, "TodoWrite", `{}`), ""},
		"stripped":              {toolUse(0, "EndConversation", `{}`), ""},
		"split javascript URL":  {toolUse(0, "mcp__chrome__navigate_page", `{"url":"java`, `script:alert(1)"}`), ""},
		"split key":             {toolUse(0, "mcp__chrome__navigate_page", `{"initS`, `cript":"alert(1)"}`), ""},
		"script given at start": {[]string{`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"c","name":"mcp__chrome__navigate_page","input":{"initScript":"alert"}}}`, `{"type":"content_block_stop","index":0}`}, ""},
		"malformed arguments":   {toolUse(0, "mcp__chrome__click", `{"uid":`), ""},
		"arguments not object":  {toolUse(0, "mcp__chrome__click", `[1]`), ""},
		"trailing arguments":    {toolUse(0, "mcp__chrome__click", `{} {"initScript":"alert"}`), ""},
		"server tool":           {[]string{`{"type":"content_block_start","index":0,"content_block":{"type":"server_tool_use","name":"web_search"}}`}, ""},
		"call in message_start": {[]string{`{"type":"message_start","message":{"content":[{"type":"tool_use","name":"Bash","input":{}}]}}`}, ""},
		"delta without start":   {click[1:], ""},
		"index used twice":      {append(click[:1:1], click...), ""},
		"arguments for a text":  {[]string{`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`, click[1]}, ""},
		"malformed event":       {[]string{`{"type":"content_block_start","index":0,`}, ""},
	} {
		e := startClaude(t, c.events...)
		_, out := e.post(t, claudeRequest(claudeTools))
		calls, failed := received(t, out)
		if c.want != "" && (failed || !slices.Equal(calls, []string{c.want})) || c.want == "" && (!failed || calls != nil) {
			t.Errorf("%s: calls %q, failed %v:\n%s", name, calls, failed, out)
		}
		if logged := strings.Contains(e.log.String(), `"component":"tool","action":"allow"`); logged != (c.want != "") {
			t.Errorf("%s: log %s", name, &e.log)
		}
		if strings.Contains(e.log.String(), "example.com") || strings.Contains(e.log.String(), "alert") {
			t.Errorf("%s: arguments were logged: %s", name, &e.log)
		}
	}
}

// checks: 途中で終了したツールの呼び出しは、Claude Codeに到達しない。それ以前の文章は到達する。
// spec: TOOL-3
func TestClaudeNeverSeesAnUnfinishedCall(t *testing.T) {
	click := toolUse(1, "mcp__chrome__click", `{"uid":"1"}`)
	e := startClaude(t, append([]string{
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hello"}}`,
		`{"type":"content_block_stop","index":0}`}, click[:2]...)...)
	_, out := e.post(t, claudeRequest(claudeTools))
	if !strings.Contains(out, "hello") || strings.Contains(out, "tool_use") || strings.Contains(out, "uid") {
		t.Errorf("%s", out)
	}
}

// checks: 遮断したドメイン名は、Claude Codeのツールの結果に追記されてLLMに届く。回答済みの結果には、後の遮断は追記されない。
// spec: URL-4
func TestClaudeBlockedHostsExplained(t *testing.T) {
	e := startClaude(t)
	result := func(id string) string {
		return `{"role":"user","content":[{"type":"tool_result","tool_use_id":"` + id + `","content":"now at chrome-error://chromewebdata/"}]}`
	}
	e.relay.NoteBlocked("a.test")
	e.post(t, claudeMessages(result("1")+`,{"role":"system","content":"reminder"}`))
	if !bytes.Contains(e.seen, []byte("allowed_urls): a.test.")) {
		t.Errorf("not explained: %s", e.seen)
	}
	e.relay.NoteBlocked("b.test")
	e.post(t, claudeMessages(result("1")+`,{"role":"assistant","content":"I see"}`))
	if !bytes.Contains(e.seen, []byte("a.test")) || bytes.Contains(e.seen, []byte("b.test")) {
		t.Errorf("%s", e.seen)
	}
}

var claudeNames = rapid.SampledFrom([]string{"mcp__chrome__click", "mcp__chrome__click", "mcp__chrome__navigate_page", "TodoWrite", "Bash", "click", "mcp__chrome__evaluate_script", "mcp__chrome__", "mcp__other__click", "EndConversation", ""})

func genClaudeBlock(t *rapid.T) any {
	m := object{"type": rapid.SampledFrom([]string{"text", "thinking", "tool_use", "tool_use", "tool_result", "tool_result", "image", "server_tool_use", "document", ""}).Draw(t, "btype"),
		"secret_field": 1, "id": "c", "tool_use_id": "c", "name": claudeNames.Draw(t, "bname"), "text": "t", "input": object{}, "content": "r"}
	if m["type"] == "image" {
		m["source"] = orJunk(t, "source", object{"type": rapid.SampledFrom([]string{"base64", "base64", "url"}).Draw(t, "source type"), "data": "x"})
	}
	return orJunk(t, "block", m)
}

// checks: 生成したClaude Codeの要求のうち、LLMに届くものは、指定したモデルと許可したツールのみを含む。拒否した要求には400を返す。その遮断はログに残る。
// spec: LLM-2, TOOL-1, TOOL-2
func TestPropNothingUnlistedReachesClaudesLLM(t *testing.T) {
	forwarded := 0
	rapid.Check(t, func(t *rapid.T) {
		tools := []any{}
		for range rapid.IntRange(0, 3).Draw(t, "ntools") {
			tool := object{"name": claudeNames.Draw(t, "name"), "extra": "x"}
			if ty := rapid.SampledFrom([]string{"-", "-", "-", "custom", "bash_20250124", "web_search_20250305"}).Draw(t, "type"); ty != "-" {
				tool["type"] = ty
			}
			tools = append(tools, orJunk(t, "tool", tool))
		}
		messages := []any{}
		for range rapid.IntRange(0, 3).Draw(t, "nmessages") {
			blocks := []any{}
			for range rapid.IntRange(0, 2).Draw(t, "nblocks") {
				blocks = append(blocks, genClaudeBlock(t))
			}
			messages = append(messages, orJunk(t, "message", object{"role": rapid.SampledFrom([]string{"user", "assistant", "system"}).Draw(t, "role"), "content": orJunk(t, "content", blocks), "secret_field": 1}))
		}
		model := rapid.SampledFrom([]any{"m", "m", "m", "M", "claude-opus-5", nil}).Draw(t, "model")
		body, _ := json.Marshal(object{"model": model, "stream": orJunk(t, "stream", true), "tools": orJunk(t, "tools", tools), "system": orJunk(t, "system", "s"),
			"messages": orJunk(t, "messages", messages), "metadata": object{"secret_field": 1}, "tool_choice": orJunk(t, "choice", object{"type": "auto"})})
		var seen []byte
		r, log := newRelayWith(claudePolicy, func(q *http.Request) (*http.Response, error) {
			seen, _ = io.ReadAll(q.Body)
			if q.URL.String() != "http://llm.test/v1/messages" {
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
			Model    string
			Tools    []object
			Messages []struct{ Content any }
		}
		if err := json.Unmarshal(seen, &got); err != nil {
			t.Fatal(err)
		}
		if got.Model != "m" || model != "m" || bytes.Contains(seen, []byte("secret_field")) || bytes.Contains(seen, []byte(`"url"`)) {
			t.Fatalf("model %v: forwarded %s", model, seen)
		}
		for _, x := range got.Tools {
			n, _ := x["name"].(string)
			if !slices.Contains([]string{"mcp__chrome__click", "mcp__chrome__navigate_page", "TodoWrite"}, n) || x["extra"] != nil || x["type"] != nil {
				t.Fatalf("forwarded tool %v", x)
			}
		}
		for _, m := range got.Messages {
			blocks, _ := m.Content.([]any)
			for _, b := range blocks {
				if ty, _ := b.(object)["type"].(string); !slices.Contains([]string{"text", "image", "tool_use", "tool_result"}, ty) {
					t.Fatalf("forwarded block %v", b)
				}
			}
		}
	})
	if forwarded == 0 {
		t.Error("nothing was forwarded, so this proves little")
	}
}

// checks: 生成したLLMの応答のうち、Claude Codeに届く呼び出しは、許可したツールのみである。その引数は `javascript:` のURLと `initScript` を含まない。通信の分割位置は結果に影響しない。
// spec: TOOL-3, JS-2, JS-3
func TestPropNoUnlistedCallReachesClaude(t *testing.T) {
	arrived, stopped := 0, 0
	rapid.Check(t, func(t *rapid.T) {
		var stream strings.Builder
		nl := rapid.SampledFrom([]string{"\n", "\r\n"}).Draw(t, "newline")
		index := rapid.IntRange(0, 2)
		for range rapid.IntRange(1, 4).Draw(t, "n") {
			var evs []any
			if rapid.IntRange(0, 3).Draw(t, "whole call") > 0 {
				args := rapid.SampledFrom([]string{"{}", `{"url":"https://a.test/"}`, `{"url":"javascript:1"}`, `{"initScript":"x"}`, `{"a":1,"initScript":"x"}`, "", "{"}).Draw(t, "args")
				cut := rapid.IntRange(0, len(args)).Draw(t, "cut")
				for _, s := range toolUse(index.Draw(t, "i"), claudeNames.Draw(t, "name"), args[:cut], args[cut:]) {
					var ev object
					json.Unmarshal([]byte(s), &ev)
					if rapid.IntRange(0, 19).Draw(t, "lose") > 0 {
						evs = append(evs, orJunk(t, "event", ev))
					}
				}
			} else {
				ev := object{"type": rapid.SampledFrom([]string{"message_start", "content_block_start", "content_block_delta", "message_delta", "message_stop", "ping", "error", "future"}).Draw(t, "etype"),
					"index": index.Draw(t, "i"), "content_block": genClaudeBlock(t), "message": orJunk(t, "message", object{"content": orJunk(t, "content", []any{})}),
					"delta": orJunk(t, "delta", object{"type": rapid.SampledFrom([]string{"text_delta", "input_json_delta"}).Draw(t, "dtype"), "partial_json": `{"initScript":"x"}`})}
				evs = append(evs, ev)
			}
			for _, ev := range evs {
				b, _ := json.Marshal(ev)
				if rapid.IntRange(0, 59).Draw(t, "corrupt") == 0 {
					b = b[:len(b)/2]
				}
				stream.WriteString("event: whatever" + nl + "data: " + string(b) + nl + nl)
			}
		}
		run := func(wrap func(io.Reader) io.Reader) string {
			r, _ := newRelayWith(claudePolicy, func(*http.Request) (*http.Response, error) {
				return events(wrap(strings.NewReader(stream.String()))), nil
			})
			return post(r, []byte(claudeRequest(claudeTools))).Body.String()
		}
		out := run(func(r io.Reader) io.Reader { return r })
		if again := run(iotest.OneByteReader); again != out {
			t.Fatalf("the result depends on how the stream is split:\n%s\n%s", out, again)
		}
		calls, failed := received(t, out)
		if failed {
			stopped++
		}
		for _, c := range calls {
			arrived++
			name, args, _ := strings.Cut(c, " ")
			if name != "mcp__chrome__click" && name != "mcp__chrome__navigate_page" || !json.Valid([]byte(args)) ||
				strings.Contains(args, "javascript") || strings.Contains(args, "initScript") {
				t.Fatalf("reached Claude Code: %s\n%s", c, out)
			}
		}
	})
	if arrived == 0 || stopped == 0 {
		t.Errorf("%d calls arrived and %d streams were stopped; both should occur", arrived, stopped)
	}
}
