package agent

import (
	"encoding/json"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
	"pgregory.net/rapid"

	"iaa/internal/policy"
)

func genSpec(t *rapid.T, agent string) Spec {
	rules := policy.Agents[agent]
	return Spec{
		Model:         rapid.StringMatching(`[a-z"\\\n./-]{1,12}`).Draw(t, "model"),
		ContextWindow: rapid.SampledFrom([]int{0, 4096, 32768}).Draw(t, "context"),
		BrowserTools: rapid.MapOf(rapid.SampledFrom(slices.Sorted(maps.Keys(policy.BrowserTools))),
			rapid.SampledFrom(rules.Modes)).Draw(t, "tools"),
		BuiltinTools: rapid.SliceOfDistinct(rapid.SampledFrom(rules.Builtin), rapid.ID[string]).Draw(t, "builtin"),
	}
}

// checks: 起動コマンドは、指定したエージェントのものである。生成する設定ファイルの場所はホームディレクトリの内側に限られる。未知のエージェントはエラーとなる。
// spec: AGT-1
func TestEveryAgentCanBeLaunched(t *testing.T) {
	for _, name := range policy.AgentNames() {
		l, err := Prepare(name, Spec{Model: "m"})
		if err != nil || len(l.Command) == 0 || l.Command[0] != name {
			t.Errorf("%s: %v %v", name, l.Command, err)
		}
		for f := range l.Files {
			if !filepath.IsLocal(f) {
				t.Errorf("%s writes outside the home directory: %s", name, f)
			}
		}
	}
	if _, err := Prepare("gemini", Spec{Model: "m"}); err == nil {
		t.Error("an unknown agent was accepted")
	}
}

// checks: 生成したCodexの設定のモデル、ツール、確認モードは、指定に一致する。MCPサーバーはブラウザ操作用の1つのみである。指定のない機能は有効化されない。
// spec: TOOL-5, TOOL-6, APR-1, APR-2, APR-3
func TestPropCodexConfigFollowsTheSpec(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		s := genSpec(t, policy.Codex)
		l, err := Prepare(policy.Codex, s)
		if err != nil {
			t.Fatal(err)
		}
		var x struct {
			Model      string
			Context    int `toml:"model_context_window"`
			Features   map[string]bool
			MCPServers map[string]struct {
				Command string
				Args    []string
				Enabled []string `toml:"enabled_tools"`
				Tools   map[string]struct {
					Mode string `toml:"approval_mode"`
				}
			} `toml:"mcp_servers"`
			Tools map[string]struct{ Enabled bool }
		}
		if _, err := toml.Decode(l.Files[".codex/config.toml"], &x); err != nil {
			t.Fatalf("%v\n%v", err, l.Files)
		}
		if x.Model != s.Model || x.Context != s.ContextWindow || len(x.MCPServers) != 1 {
			t.Fatalf("model %q, context %d, %d MCP servers", x.Model, x.Context, len(x.MCPServers))
		}
		chrome := x.MCPServers["chrome"]
		if !slices.Equal(chrome.Enabled, slices.Sorted(maps.Keys(s.BrowserTools))) || !slices.Equal(append([]string{chrome.Command}, chrome.Args...), BrowserCommand) {
			t.Fatalf("%+v", chrome)
		}
		for n, m := range s.BrowserTools {
			if chrome.Tools[n].Mode != m {
				t.Fatalf("%s: got mode %q, want %q", n, chrome.Tools[n].Mode, m)
			}
		}
		for f, on := range x.Features {
			if on && (f != "default_mode_request_user_input" || !slices.Contains(s.BuiltinTools, "request_user_input")) {
				t.Fatalf("feature %s is on", f)
			}
		}
		if x.Tools["update_plan"].Enabled != slices.Contains(s.BuiltinTools, "update_plan") {
			t.Fatal("update_plan does not follow the spec")
		}
	})
}

// checks: 生成したClaude Codeの設定のツールと確認モードは、指定に一致する。役割ごとのモデル名は、すべて指定したモデルとなる。
// spec: LLM-2, TOOL-5, APR-1, APR-2, APR-3
func TestPropClaudeSettingsFollowTheSpec(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		s := genSpec(t, policy.Claude)
		l, err := Prepare(policy.Claude, s)
		if err != nil {
			t.Fatal(err)
		}
		var x struct {
			Permissions map[string][]string
		}
		if err := json.Unmarshal([]byte(l.Files[".claude/settings.json"]), &x); err != nil {
			t.Fatal(err)
		}
		want := map[string][]string{"allow": {}, "ask": {}}
		for _, n := range slices.Sorted(maps.Keys(s.BrowserTools)) {
			list := map[string]string{"approve": "allow", "prompt": "ask"}[s.BrowserTools[n]]
			want[list] = append(want[list], "mcp__chrome__"+n)
		}
		if !slices.Equal(x.Permissions["allow"], want["allow"]) || !slices.Equal(x.Permissions["ask"], want["ask"]) {
			t.Fatalf("permissions %v, want %v", x.Permissions, want)
		}
		i := slices.Index(l.Command, "--tools")
		if i < 0 || i+1 >= len(l.Command) || l.Command[i+1] != strings.Join(s.BuiltinTools, ",") {
			t.Fatalf("command %q does not offer exactly %v", l.Command, s.BuiltinTools)
		}
		// Claude Code picks models by role; every role must get the same one.
		for _, k := range []string{"ANTHROPIC_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_FABLE_MODEL"} {
			if l.Env[k] != s.Model {
				t.Fatalf("%s = %q", k, l.Env[k])
			}
		}
		if _, set := l.Env["CLAUDE_CODE_MAX_CONTEXT_TOKENS"]; set != (s.ContextWindow > 0) {
			t.Fatalf("context window %d: %v", s.ContextWindow, l.Env)
		}
	})
}
