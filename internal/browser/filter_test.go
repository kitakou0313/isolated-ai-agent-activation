package browser

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"pgregory.net/rapid"
)

type object = map[string]any

// server answers like an MCP server and records which tools were run.
func server(tools []string, result any) (in io.WriteCloser, out io.Reader, ran *[]string) {
	ran = &[]string{}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go func() {
		defer outW.Close()
		sc := bufio.NewScanner(inR)
		for sc.Scan() {
			var m struct {
				ID     any
				Method string
				Params struct{ Name string }
			}
			json.Unmarshal(sc.Bytes(), &m)
			var res any = object{}
			switch m.Method {
			case "tools/list":
				list := []any{}
				for _, t := range tools {
					list = append(list, object{"name": t, "description": "d"})
				}
				res = object{"tools": list, "nextCursor": "c"}
			case "tools/call":
				*ran = append(*ran, m.Params.Name)
				res = result
			}
			if m.ID == nil {
				continue
			}
			b, _ := json.Marshal(object{"jsonrpc": "2.0", "id": m.ID, "result": res})
			fmt.Fprintf(outW, "%s\n", b)
		}
	}()
	return inW, outR, ran
}

func run(t interface{ Fatalf(string, ...any) }, allowed, offered []string, result any, lines ...string) (replies []object, ran []string) {
	sin, sout, r := server(offered, result)
	var out strings.Builder
	if err := Filter(allowed, strings.NewReader(strings.Join(lines, "\n")+"\n"), &out, sin, sout); err != nil {
		t.Fatalf("%v", err)
	}
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if l == "" {
			continue
		}
		var m object
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("invalid reply %q", l)
		}
		replies = append(replies, m)
	}
	return replies, *r
}

func byID(replies []object, id any) object {
	for _, m := range replies {
		if m["id"] == id {
			return m
		}
	}
	return nil
}

func call(id int, name string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":{}}}`, id, name)
}

// checks: MCPサーバーのツール一覧には、許可したツールのみが残る。許可外の呼び出しはエラーとなる。その呼び出しはMCPサーバーに到達しない。
// spec: TOOL-1, TOOL-3
func TestPropOnlyAllowedToolsAreListedAndRun(t *testing.T) {
	names := []string{"click", "take_snapshot", "upload_file", "evaluate_script", "Click", ""}
	rapid.Check(t, func(t *rapid.T) {
		allowed := rapid.SliceOfDistinct(rapid.SampledFrom(names[:3]), rapid.ID[string]).Draw(t, "allowed")
		calls := rapid.SliceOfN(rapid.SampledFrom(names), 0, 4).Draw(t, "calls")
		lines := []string{`{"jsonrpc":"2.0","id":"list","method":"tools/list"}`}
		var want []string
		for i, n := range calls {
			lines = append(lines, call(i, n))
			if slices.Contains(allowed, n) {
				want = append(want, n)
			}
		}
		replies, ran := run(t, allowed, names, object{"content": []any{}}, lines...)
		if !slices.Equal(ran, want) {
			t.Fatalf("ran %q, want %q", ran, want)
		}
		if len(replies) != len(lines) {
			t.Fatalf("%d replies to %d requests", len(replies), len(lines))
		}
		res := byID(replies, "list")["result"].(object)
		for _, x := range res["tools"].([]any) {
			if !slices.Contains(allowed, x.(object)["name"].(string)) {
				t.Fatalf("listed %v", x)
			}
		}
		if len(res["tools"].([]any)) != len(allowed) || res["nextCursor"] != "c" {
			t.Fatalf("allowed %q, listed %v", allowed, res)
		}
		for i, n := range calls {
			if refused := byID(replies, float64(i))["error"] != nil; refused == slices.Contains(allowed, n) {
				t.Fatalf("%q: refused %v", n, refused)
			}
		}
	})
}

// checks: 一括要求、不正なJSON、名前の重複、引数のない呼び出し、応答不要の通知による呼び出しは、MCPサーバーで実行されない。
// spec: TOOL-3
func TestAmbiguousMessagesDoNotReachTheServer(t *testing.T) {
	for name, line := range map[string]string{
		"batch":         "[" + call(1, "evaluate_script") + "]",
		"not JSON":      `nope`,
		"two names":     `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"click","name":"evaluate_script"}}`,
		"no parameters": `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`,
		"notification":  `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"evaluate_script"}}`,
	} {
		if _, ran := run(t, []string{"click"}, nil, object{}, line); len(ran) != 0 {
			t.Errorf("%s: ran %q", name, ran)
		}
	}
}

func TestLongResultsAreShortened(t *testing.T) {
	long := strings.Repeat("あ", MaxText)
	result := object{"content": []any{object{"type": "text", "text": "short"}, object{"type": "text", "text": long},
		object{"type": "image", "data": "x"}, object{"type": "text", "text": "tail"}}}
	replies, _ := run(t, []string{"click"}, nil, result, call(1, "click"))
	parts := replies[0]["result"].(object)["content"].([]any)
	total := 0
	for _, p := range parts {
		s, _ := p.(object)["text"].(string)
		total += utf8.RuneCountInString(s)
	}
	cut := parts[1].(object)["text"].(string)
	if parts[0].(object)["text"] != "short" || !strings.HasPrefix(cut, "ああ") || !strings.Contains(cut, "[iaa]") || !utf8.ValidString(cut) ||
		total > MaxText+500 || parts[2].(object)["data"] != "x" {
		t.Errorf("%d characters in %d parts", total, len(parts))
	}
	// Results that fit are left alone.
	replies, _ = run(t, []string{"click"}, nil, object{"content": []any{object{"type": "text", "text": "ok"}}, "isError": true}, call(1, "click"))
	if b, _ := json.Marshal(replies[0]["result"]); string(b) != `{"content":[{"text":"ok","type":"text"}],"isError":true}` {
		t.Errorf("%s", b)
	}
}
