package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

const valid = `
[llm]
base_url = "http://host.docker.internal:1234/v1"
model = "m"
[browser]
allowed_urls = ["https://example.com/*"]
`

func load(t *testing.T, s string) (*Config, error) {
	p := filepath.Join(t.TempDir(), "c.toml")
	os.WriteFile(p, []byte(s), 0o600)
	return Load(p)
}

// spec: CFG-1, URL-2, NET-5, TOOL-4
func TestRejects(t *testing.T) {
	for name, s := range map[string]string{
		"empty":             "",
		"unknown key":       valid + "typo = 1\n",
		"unknown section":   valid + "[network]\nallow = [\"x\"]\n",
		"no llm":            "[browser]\nallowed_urls = [\"https://example.com/*\"]\n",
		"no urls":           strings.Replace(valid, `"https://example.com/*"`, "", 1),
		"all sites":         strings.Replace(valid, "example.com", "*", 1),
		"public suffix":     strings.Replace(valid, "example.com", "*.co.jp", 1),
		"llm via browser":   strings.Replace(valid, "https://example.com", "http://host.docker.internal:1234", 1),
		"localhost llm":     strings.Replace(valid, "host.docker.internal", "localhost", 1),
		"credentials":       strings.Replace(valid, "host.docker", "u:p@host.docker", 1),
		"javascript":        valid + "[tools.browser]\nevaluate_script = \"prompt\"\n",
		"bad mode":          valid + "[tools.browser]\nclick = \"yes\"\n",
		"shell":             valid + "[tools.builtin]\nallow = [\"exec_command\"]\n",
		"browser as builtn": valid + "[tools.builtin]\nallow = [\"click\"]\n",
	} {
		if _, err := load(t, s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// spec: TOOL-5, APR-3
func TestToolsAndCodexConfig(t *testing.T) {
	c, err := load(t, valid+"[tools.browser]\nclick = \"auto\"\ndrag = \"deny\"\nlist_console_messages = \"prompt\"\n[tools.builtin]\nallow = [\"update_plan\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	m := c.ToolModes()
	if m["click"] != "auto" || m["fill"] != "prompt" || m["take_snapshot"] != "approve" || m["list_console_messages"] != "prompt" {
		t.Errorf("modes: %v", m)
	}
	if _, ok := m["drag"]; ok {
		t.Error("drag was not denied")
	}
	s, err := c.CodexTOML(4096)
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	if _, err := toml.Decode(s, &back); err != nil {
		t.Fatal(err)
	}
	if back["features"].(map[string]any)["shell_tool"] != false || back["model_context_window"] != int64(4096) {
		t.Errorf("codex config:\n%s", s)
	}
	if err := c.Policy().Validate(); err != nil {
		t.Error(err)
	}
}
