package relay

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"iaa/internal/audit"
	"iaa/internal/policy"
)

type env struct {
	relay  *Relay
	url    string
	path   string // the endpoint the agent uses
	seen   []byte // last request that reached the LLM
	header http.Header
	log    bytes.Buffer
}

// start runs a relay in front of a fake LLM that answers with events.
func start(t *testing.T, events ...string) *env {
	return startWith(t, testPolicy, "/v1/responses", events...)
}

func startWith(t *testing.T, p *policy.Policy, path string, events ...string) *env {
	e := &env{path: path}
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.seen, _ = io.ReadAll(r.Body)
		e.header = r.Header
		w.Header().Set("Content-Type", "text/event-stream")
		for _, ev := range events {
			fmt.Fprintf(w, "data: %s\n\n", ev)
		}
	}))
	t.Cleanup(llm.Close)
	own := *p
	own.LLMBaseURL = llm.URL + "/v1"
	e.relay = New(&own, audit.New(&e.log))
	s := httptest.NewServer(e.relay)
	t.Cleanup(s.Close)
	e.url = s.URL
	return e
}

func (e *env) post(t *testing.T, body string) (int, string) {
	res, err := http.Post(e.url+e.path, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

const chrome = `{"type":"namespace","name":"mcp__chrome","tools":[{"type":"function","name":"click"},{"type":"function","name":"navigate_page"}]}`

func request(tools string) string {
	return `{"model":"m","stream":true,"input":[],"tools":[` + tools + `]}`
}

// checks: Codexからの要求のうち、別のモデル、許可外のツール、別のエンドポイント、不正な形式のものには、400を返す。これらの要求はLLMに到達しない。
// spec: LLM-1, LLM-2, TOOL-2
func TestRequestRefused(t *testing.T) {
	e := start(t)
	for name, body := range map[string]string{
		"other model":         `{"model":"gpt","stream":true,"input":[]}`,
		"no model":            `{"stream":true,"input":[]}`,
		"not streaming":       `{"model":"m","input":[]}`,
		"shell":               request(chrome + `,{"type":"function","name":"exec_command"}`),
		"hosted tool":         request(`{"type":"web_search"}`),
		"custom tool":         request(`{"type":"custom","name":"apply_patch"}`),
		"custom allowed name": request(`{"type":"custom","name":"update_plan"}`),
		"other namespace":     request(`{"type":"namespace","name":"x","tools":[{"type":"function","name":"click"}]}`),
		"unlisted browser":    request(`{"type":"namespace","name":"mcp__chrome","tools":[{"type":"function","name":"evaluate_script"}]}`),
		"nested namespace":    request(`{"type":"namespace","name":"mcp__chrome","tools":[` + chrome + `]}`),
		"tools not a list":    `{"model":"m","stream":true,"input":[],"tools":{"a":1}}`,
		"tools as input item": `{"model":"m","stream":true,"input":[{"type":"additional_tools","tools":[]}]}`,
		"not JSON":            `nope`,
	} {
		if code, out := e.post(t, body); code != 400 || !strings.Contains(out, "iaa") {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
	for _, p := range []string{"/v1/chat/completions", "/v1/messages", "/v1/responses/compact", "/api/v0/models", "/"} {
		res, _ := http.Post(e.url+p, "application/json", strings.NewReader("{}"))
		if res.StatusCode != 400 {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
	if e.seen != nil {
		t.Errorf("a refused request reached the LLM: %s", e.seen)
	}
}

// checks: 無効化できない既知の組み込みツールは、Codexの要求から除去される。要求自体は、許可したツールとともにLLMに到達する。
// spec: TOOL-2
func TestRequestFlattened(t *testing.T) {
	e := start(t, `{"type":"response.completed","response":{"output":[]}}`)
	code, _ := e.post(t, `{"model":"m","stream":true,"client_metadata":{"id":"secret"},"tools":[{"type":"function","name":"read_mcp_resource"},`+chrome+`],
		"input":[{"type":"reasoning"},{"type":"function_call","namespace":"mcp__chrome","name":"click","call_id":"c","arguments":"{}"}]}`)
	var got struct {
		Input []object
		Tools []object
	}
	json.Unmarshal(e.seen, &got)
	if code != 200 || len(got.Tools) != 2 || got.Tools[0]["name"] != "click" || len(got.Input) != 1 || got.Input[0]["namespace"] != nil {
		t.Errorf("%d %s", code, e.seen)
	}
	if bytes.Contains(e.seen, []byte("secret")) || bytes.Contains(e.seen, []byte("read_mcp_resource")) {
		t.Errorf("not stripped: %s", e.seen)
	}
}

func TestToolResultsSimplified(t *testing.T) {
	e := start(t)
	e.post(t, `{"model":"m","stream":true,"input":[
		{"type":"function_call_output","call_id":"1","output":[{"type":"input_text","text":"a"},{"type":"input_text","text":"b"},{"type":"input_image","image_url":"data:x"}]},
		{"type":"function_call_output","call_id":"2","output":"plain"},
		{"type":"message","role":"user","content":[]}]}`)
	var got struct{ Input []object }
	json.Unmarshal(e.seen, &got)
	if len(got.Input) != 4 || got.Input[0]["output"] != "a\nb" || got.Input[1]["output"] != "plain" ||
		got.Input[2]["role"] != "user" || !bytes.Contains(e.seen, []byte("data:x")) {
		t.Errorf("%s", e.seen)
	}
}

// checks: 遮断したドメイン名は、Codexのツールの結果に追記されてLLMに届く。追記は該当する結果のみに付く。回答済みの結果は変わらない。
// spec: URL-4
func TestBlockedHostsExplained(t *testing.T) {
	e := start(t)
	out := func(id string) string {
		return `{"type":"function_call_output","call_id":"` + id + `","output":"now at chrome-error://chromewebdata/"}`
	}
	outputs := func(items string) (got []string) {
		e.post(t, `{"model":"m","stream":true,"input":[`+items+`]}`)
		var in struct{ Input []object }
		json.Unmarshal(e.seen, &in)
		for _, i := range in.Input {
			if s, ok := i["output"].(string); ok {
				got = append(got, s)
			}
		}
		return got
	}
	e.relay.NoteBlocked("a.test")
	if g := outputs(out("1")); !strings.Contains(g[0], "allowed_urls): a.test.") {
		t.Errorf("not explained: %q", g)
	}
	// The note stays with its own result and does not spread to later ones.
	if g := outputs(out("1") + "," + out("2")); !strings.Contains(g[0], "a.test") || strings.Contains(g[1], "[iaa]") {
		t.Errorf("%q", g)
	}
	// A result the LLM has already answered is not changed afterwards.
	e.relay.NoteBlocked("b.test")
	if g := outputs(out("3") + `,{"type":"message","role":"assistant","content":[]}`); strings.Contains(g[0], "b.test") {
		t.Errorf("%q", g)
	}
}

func call(typ, name, args string) string {
	a, _ := json.Marshal(args)
	return fmt.Sprintf(`{"type":"response.output_item.%s","item":{"type":"function_call","call_id":"c","name":%q,"arguments":%s}}`, typ, name, a)
}

// checks: LLMの応答のうち、許可外ツールの呼び出し、`javascript:` などのURL、`initScript` は、Codexに到達しない。許可した呼び出しは到達する。ツールの引数はログに残らない。
// spec: TOOL-3, JS-2, JS-3, LOG-2
func TestResponseChecked(t *testing.T) {
	for name, c := range map[string]struct {
		event string
		ok    bool
	}{
		"allowed":            {call("done", "click", `{"uid":"1"}`), true},
		"navigate":           {call("done", "navigate_page", `{"url":"https://example.com"}`), true},
		"reload":             {call("done", "navigate_page", `{"type":"reload"}`), true},
		"shell":              {call("done", "exec_command", `{"cmd":"id"}`), false},
		"shell, early event": {call("added", "exec_command", ``), false},
		"stripped tool":      {call("done", "read_mcp_resource", `{}`), false},
		"allowed, unoffered": {call("done", "update_plan", `{}`), false},
		"javascript URL":     {call("done", "navigate_page", `{"url":" JavaScript:alert(1)"}`), false},
		"data URL":           {call("done", "navigate_page", `{"url":"data:text/html,x"}`), false},
		"file URL":           {call("done", "navigate_page", `{"url":"file:///etc/passwd"}`), false},
		"control characters": {call("done", "navigate_page", `{"url":"java\nscript:alert(1)"}`), false},
		"initScript":         {call("done", "navigate_page", `{"url":"https://example.com","initScript":"x"}`), false},
		"custom tool call":   {`{"type":"response.output_item.done","item":{"type":"custom_tool_call","name":"click"}}`, false},
		"local shell call":   {`{"type":"response.output_item.done","item":{"type":"local_shell_call"}}`, false},
		"only in completed":  {`{"type":"response.completed","response":{"output":[{"type":"function_call","name":"exec_command"}]}}`, false},
		"malformed":          {`{"type":"response.output_item.done","item":`, false},
	} {
		e := start(t, c.event)
		_, out := e.post(t, request(chrome))
		if c.ok {
			if !strings.Contains(out, `"namespace":"mcp__chrome"`) || strings.Contains(out, "response.failed") {
				t.Errorf("%s: %s", name, out)
			}
		} else if !strings.Contains(out, "response.failed") || strings.Contains(out, "event: response.output_item") || strings.Contains(out, "event: response.completed") {
			t.Errorf("%s: %s", name, out)
		}
		if strings.Contains(e.log.String(), "example.com") || strings.Contains(e.log.String(), "alert") {
			t.Errorf("%s: arguments were logged: %s", name, e.log.String())
		}
	}
}
