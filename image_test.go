package iaa

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"

	"iaa/internal/agent"
	"iaa/internal/policy"
)

func imageFile(t *testing.T, name string) string {
	b, err := BuildContext.ReadFile("image/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// checks: Dockerfileの各エージェント用ステージは、対応するエージェントのパッケージを含む。他のステージは、そのパッケージを含まない。
// spec: AGT-1
func TestEveryAgentHasAnImageOfItsOwn(t *testing.T) {
	stages := map[string]string{}
	for _, s := range strings.Split("\n"+imageFile(t, "Dockerfile"), "\nFROM ")[1:] {
		first, _, _ := strings.Cut(s, "\n")
		_, name, _ := strings.Cut(first, " AS ")
		stages[name] = s
	}
	packages := map[string]string{policy.Codex: "@openai/codex", policy.Claude: "@anthropic-ai/claude-code"}
	for _, name := range policy.AgentNames() {
		if !strings.Contains(stages["agent-"+name], packages[name]) {
			t.Errorf("no stage installs %s", name)
		}
	}
	for stage, text := range stages {
		for name, pkg := range packages {
			if stage != "agent-"+name && strings.Contains(text, pkg) {
				t.Errorf("stage %s contains %s", stage, name)
			}
		}
	}
}

// checks: 両エージェントの管理設定が許可するMCPサーバーは1つのみである。その起動コマンドは、ブラウザ操作用のコマンドに一致する。
// spec: TOOL-6
func TestAgentsMayOnlyStartTheBrowserServer(t *testing.T) {
	var codex struct {
		Servers map[string]struct {
			Identity struct{ Command string }
		} `toml:"mcp_servers"`
	}
	if _, err := toml.Decode(imageFile(t, "codex/requirements.toml"), &codex); err != nil {
		t.Fatal(err)
	}
	if len(codex.Servers) != 1 || codex.Servers[policy.BrowserServer].Identity.Command != agent.BrowserCommand[0] {
		t.Errorf("codex: %+v", codex)
	}
	var claude struct {
		Servers map[string]struct {
			Command string
			Args    []string
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal([]byte(imageFile(t, "claude/managed-mcp.json")), &claude); err != nil {
		t.Fatal(err)
	}
	s := claude.Servers[policy.BrowserServer]
	if len(claude.Servers) != 1 || !slices.Equal(append([]string{s.Command}, s.Args...), agent.BrowserCommand) {
		t.Errorf("claude: %+v", claude)
	}
}

// checks: Claude Codeの管理設定は、自動モード、確認の省略モード、フックを無効化している。
// spec: APR-2
func TestClaudeCannotLeaveAskingMode(t *testing.T) {
	var s struct {
		Auto        string `json:"disableAutoMode"`
		Hooks       bool   `json:"disableAllHooks"`
		Permissions struct {
			Bypass string `json:"disableBypassPermissionsMode"`
		}
	}
	if err := json.Unmarshal([]byte(imageFile(t, "claude/managed-settings.json")), &s); err != nil {
		t.Fatal(err)
	}
	if s.Auto != "disable" || s.Permissions.Bypass != "disable" || !s.Hooks {
		t.Errorf("%+v", s)
	}
}
