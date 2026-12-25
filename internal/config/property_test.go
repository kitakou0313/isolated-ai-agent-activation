package config

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"iaa/internal/policy"
)

func genConfig(t *rapid.T) *Config {
	var names []string
	for n := range policy.BrowserTools {
		names = append(names, n)
	}
	slices.Sort(names)
	c := &Config{}
	c.Agent.Name = rapid.SampledFrom(policy.AgentNames()).Draw(t, "agent")
	c.LLM.Model = rapid.StringMatching(`[a-z"\\\n./-]{1,12}`).Draw(t, "model")
	c.LLM.BaseURL = rapid.SampledFrom([]string{"http://host.docker.internal:1234/v1", "https://llm.a.test/v1", "http://10.0.0.5:80/v1/"}).Draw(t, "llm")
	c.Browser.AllowedURLs = rapid.SliceOfN(rapid.SampledFrom([]string{"https://a.test/*", "https://*.a.test/x/*", "http://10.0.0.5/*",
		"http://host.docker.internal:3000/*", "http://host.docker.internal:1234/*", "https://*.co.jp/*"}), 1, 3).Draw(t, "urls")
	c.Tools.Browser = rapid.MapOf(rapid.SampledFrom(append(names, "evaluate_script", "upload_file")),
		rapid.SampledFrom([]string{"approve", "prompt", "auto", "writes", "deny"})).Draw(t, "tools")
	c.Tools.Builtin.Allow = rapid.SliceOfDistinct(rapid.SampledFrom([]string{"update_plan", "request_user_input", "TodoWrite", "AskUserQuestion", "exec_command"}), rapid.ID[string]).Draw(t, "builtin")
	return c
}

// checks: 生成した設定の受理と拒否は、ツール、確認モード、URLの規則から求めた期待値に一致する。受理した設定の許可ツールは、初期値と指定の合成に一致する。許可URLはすべてChromeの起動引数に含まれる。
// spec: AGT-1, TOOL-4, TOOL-5, APR-3, URL-2, NET-5, CFG-1
func TestPropAcceptedConfigs(t *testing.T) {
	accepted := 0
	rapid.Check(t, func(t *rapid.T) {
		c := genConfig(t)
		_, js := c.Tools.Browser["evaluate_script"]
		_, up := c.Tools.Browser["upload_file"]
		urls := strings.Join(c.Browser.AllowedURLs, " ")
		reachesLLM := map[string]string{
			"http://host.docker.internal:1234/v1": "host.docker.internal:1234",
			"https://llm.a.test/v1":               "*.a.test",
			"http://10.0.0.5:80/v1/":              "10.0.0.5",
		}[c.LLM.BaseURL]
		rules, foreign := policy.Agents[c.Agent.Name], false
		for _, n := range c.Tools.Builtin.Allow {
			foreign = foreign || !slices.Contains(rules.Builtin, n)
		}
		for _, m := range c.Tools.Browser {
			foreign = foreign || m != "deny" && !slices.Contains(rules.Modes, m)
		}
		wantErr := js || up || foreign ||
			strings.Contains(urls, "co.jp") || strings.Contains(urls, reachesLLM)
		if err := c.validate(); (err != nil) != wantErr {
			t.Fatalf("validate() = %v, want error: %v\n%+v", err, wantErr, c)
		} else if err != nil {
			return
		}
		accepted++
		if err := c.Policy().Validate(); err != nil {
			t.Fatalf("the gateway would refuse this config: %v", err)
		}

		want := map[string]string{}
		for n, info := range policy.BrowserTools {
			if m, set := c.Tools.Browser[n]; set && m != "deny" {
				want[n] = m
			} else if !set && info.Default {
				want[n] = info.Mode
			}
		}
		if !maps.Equal(c.ToolModes(), want) || !slices.Equal(c.Policy().BrowserTools, slices.Sorted(maps.Keys(want))) {
			t.Fatalf("allowed %v, want %v", c.ToolModes(), want)
		}
		for _, u := range c.Browser.AllowedURLs {
			if !slices.Contains(c.MCPArgs(), "--allowedUrlPattern="+u) {
				t.Fatalf("Chrome was not given %s", u)
			}
		}
	})
	if accepted == 0 {
		t.Error("no config was accepted, so this proves little")
	}
}

// checks: 移動と読み取りのツールの初期値は「確認なし」である。操作のツールの初期値は「毎回確認」である。初期状態で無効なツールの初期値も「毎回確認」である。
// spec: APR-1, APR-2
func TestDefaultModes(t *testing.T) {
	ask := []string{"click", "drag", "fill", "fill_form", "type_text", "press_key", "handle_dialog"}
	free := []string{"navigate_page", "new_page", "list_pages", "select_page", "close_page", "wait_for", "take_snapshot", "take_screenshot", "hover"}
	m := (&Config{}).ToolModes()
	for _, n := range ask {
		if m[n] != "prompt" {
			t.Errorf("%s: %q", n, m[n])
		}
	}
	for _, n := range free {
		if m[n] != "approve" {
			t.Errorf("%s: %q", n, m[n])
		}
	}
	if len(m) != len(ask)+len(free) {
		t.Errorf("unexpected defaults: %v", m)
	}
	for n, info := range policy.BrowserTools {
		if !info.Default && info.Mode != "prompt" {
			t.Errorf("optional tool %s does not ask by default", n)
		}
	}
}
