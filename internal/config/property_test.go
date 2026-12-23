package config

import (
	"slices"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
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
	c.LLM.Model = rapid.StringMatching(`[a-z"\\\n./-]{1,12}`).Draw(t, "model")
	c.LLM.BaseURL = rapid.SampledFrom([]string{"http://host.docker.internal:1234/v1", "https://llm.a.test/v1", "http://10.0.0.5:80/v1/"}).Draw(t, "llm")
	c.Browser.AllowedURLs = rapid.SliceOfN(rapid.SampledFrom([]string{"https://a.test/*", "https://*.a.test/x/*", "http://10.0.0.5/*",
		"http://host.docker.internal:3000/*", "http://host.docker.internal:1234/*", "https://*.co.jp/*"}), 1, 3).Draw(t, "urls")
	c.Tools.Browser = rapid.MapOf(rapid.SampledFrom(append(names, "evaluate_script", "upload_file")),
		rapid.SampledFrom([]string{"approve", "prompt", "auto", "writes", "deny"})).Draw(t, "tools")
	c.Tools.Builtin.Allow = rapid.SliceOfDistinct(rapid.SampledFrom([]string{"update_plan", "request_user_input", "exec_command"}), rapid.ID[string]).Draw(t, "builtin")
	return c
}

// spec: TOOL-4, TOOL-5, TOOL-6, APR-1, APR-2, APR-3, URL-2, NET-5, CFG-1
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
		wantErr := js || up || slices.Contains(c.Tools.Builtin.Allow, "exec_command") ||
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
		s, err := c.CodexTOML(0)
		if err != nil {
			t.Fatal(err)
		}
		var x struct {
			Model      string
			Features   map[string]bool
			MCPServers map[string]struct {
				Args    []string
				Enabled []string `toml:"enabled_tools"`
				Tools   map[string]struct {
					Mode string `toml:"approval_mode"`
				}
			} `toml:"mcp_servers"`
			Tools map[string]struct{ Enabled bool }
		}
		if _, err := toml.Decode(s, &x); err != nil {
			t.Fatalf("%v\n%s", err, s)
		}
		if x.Model != c.LLM.Model || len(x.MCPServers) != 1 {
			t.Fatalf("model %q, %d MCP servers", x.Model, len(x.MCPServers))
		}
		chrome := x.MCPServers["chrome"]
		if len(chrome.Enabled) != len(want) || len(c.Policy().BrowserTools) != len(want) {
			t.Fatalf("enabled %v, want %v", chrome.Enabled, want)
		}
		for n, m := range want {
			if chrome.Tools[n].Mode != m || !slices.Contains(chrome.Enabled, n) || !slices.Contains(c.Policy().BrowserTools, n) {
				t.Fatalf("%s: got mode %q, want %q", n, chrome.Tools[n].Mode, m)
			}
		}
		for f, on := range x.Features {
			if on && f != "default_mode_request_user_input" {
				t.Fatalf("feature %s is on", f)
			}
		}
		if x.Tools["update_plan"].Enabled != slices.Contains(c.Tools.Builtin.Allow, "update_plan") {
			t.Fatal("update_plan does not follow the config")
		}
		for _, u := range c.Browser.AllowedURLs {
			if !slices.Contains(chrome.Args, "--allowedUrlPattern="+u) {
				t.Fatalf("Chrome was not given %s", u)
			}
		}
	})
	if accepted == 0 {
		t.Error("no config was accepted, so this proves little")
	}
}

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
