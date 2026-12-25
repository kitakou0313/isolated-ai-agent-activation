package policy

import (
	"slices"
	"testing"
)

// checks: 許可できる組み込みツールは、そのエージェント自身のものに限られる。シェル、ファイル操作、他のエージェントのツールは拒否する。未知のエージェント名も拒否する。
// spec: AGT-1, TOOL-4
func TestEachAgentHasItsOwnBuiltinTools(t *testing.T) {
	check := func(agent string, builtin ...string) error {
		p := Policy{Agent: agent, LLMBaseURL: "http://x/v1", Model: "m", AllowedURLs: []string{"https://a.test/*"}, BuiltinTools: builtin}
		return p.Validate()
	}
	for _, c := range []struct {
		agent, tool string
		ok          bool
	}{
		{Codex, "update_plan", true},
		{Codex, "TodoWrite", false},
		{Codex, "exec_command", false},
		{Claude, "TodoWrite", true},
		{Claude, "AskUserQuestion", true},
		{Claude, "update_plan", false},
		{Claude, "Bash", false},
		{Claude, "Read", false},
		{Claude, "WebFetch", false},
		{Claude, "EndConversation", false},
	} {
		if err := check(c.agent, c.tool); (err == nil) != c.ok {
			t.Errorf("%s with %s: %v", c.agent, c.tool, err)
		}
	}
	for _, agent := range []string{"", "Codex", "gemini"} {
		if check(agent) == nil {
			t.Errorf("agent %q was accepted", agent)
		}
	}
}

func TestAgentRulesAreConsistent(t *testing.T) {
	for name, a := range Agents {
		for _, tool := range a.Stripped {
			if slices.Contains(a.Builtin, tool) {
				t.Errorf("%s: %s is both allowed and stripped", name, tool)
			}
		}
		for tool, info := range BrowserTools {
			if !slices.Contains(a.Modes, info.Mode) {
				t.Errorf("%s does not support the default mode of %s", name, tool)
			}
		}
	}
}
