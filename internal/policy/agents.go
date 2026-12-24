package policy

import (
	"slices"
	"sort"
)

// Names of the supported agents, as written in the config file.
const (
	Codex  = "codex"
	Claude = "claude"
)

// AgentRules is what the rules need to know about one agent. Adding an agent
// takes an entry here, a dialect in package relay, a launcher in package
// agent, and a stage in image/Dockerfile.
type AgentRules struct {
	Title string
	// Modes are the approval modes the agent can carry out.
	Modes []string
	// Builtin lists the agent's own tools that may ever be allowed.
	Builtin []string
	// Stripped lists the agent's own tools that no setting turns off. The relay
	// removes them from requests, so the LLM never learns about them.
	Stripped []string
}

var Agents = map[string]AgentRules{
	Codex: {
		Title:    "Codex",
		Modes:    []string{ModeApprove, ModePrompt, ModeWrites, ModeAuto},
		Builtin:  []string{"update_plan", "request_user_input"},
		Stripped: []string{"list_mcp_resources", "list_mcp_resource_templates", "read_mcp_resource"},
	},
	Claude: {
		Title:    "Claude Code",
		Modes:    []string{ModeApprove, ModePrompt},
		Builtin:  []string{"TodoWrite", "AskUserQuestion"},
		Stripped: []string{"ListMcpResourcesTool", "ReadMcpResourceTool", "ReadMcpResourceDirTool", "WaitForMcpServers", "EndConversation"},
	},
}

// AgentNames returns the supported agents in a fixed order.
func AgentNames() []string {
	names := make([]string, 0, len(Agents))
	for n := range Agents {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Strips reports whether a tool must be removed from requests.
func (a AgentRules) Strips(t Tool) bool {
	return !t.Browser && slices.Contains(a.Stripped, t.Name)
}
