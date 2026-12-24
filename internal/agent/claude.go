package agent

import (
	"encoding/json"
	"strconv"
	"strings"

	"iaa/internal/policy"
)

// claude configures Claude Code. Its browser MCP server and the settings that
// do not depend on the config are in image/claude.
func claude(s Spec) (Launch, error) {
	allow, ask := []string{}, []string{}
	for _, name := range s.browserTools() {
		rule := policy.BrowserNamespace + "__" + name
		if s.BrowserTools[name] == policy.ModeApprove {
			allow = append(allow, rule)
		} else {
			ask = append(ask, rule) // outranks any approval given for later calls
		}
	}
	type m = map[string]any
	settings, err := json.Marshal(m{"permissions": m{"allow": allow, "ask": ask}})
	if err != nil {
		return Launch{}, err
	}
	// Skips the introduction and the question whether to trust the directory.
	state, err := json.Marshal(m{
		"hasCompletedOnboarding": true,
		"projects":               m{workDir: m{"hasTrustDialogAccepted": true}},
	})
	if err != nil {
		return Launch{}, err
	}

	env := map[string]string{
		"ANTHROPIC_BASE_URL":   relayURL,
		"ANTHROPIC_AUTH_TOKEN": "iaa", // the relay ignores it; without one, Claude Code asks for a login

		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
		"DISABLE_UPDATES":                          "1",
		"CLAUDE_CODE_ATTRIBUTION_HEADER":           "0",
		"CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS":   "1",
		// The relay refuses requests that are not streamed.
		"CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK": "1",

		"ENABLE_TOOL_SEARCH":                      "false",
		"CLAUDE_CODE_ENABLE_TASKS":                "0", // TodoWrite instead of four Task tools
		"CLAUDE_CODE_DISABLE_AUTO_MEMORY":         "1",
		"CLAUDE_CODE_DISABLE_CLAUDE_MDS":          "1",
		"CLAUDE_CODE_DISABLE_BUNDLED_SKILLS":      "1",
		"CLAUDE_CODE_DISABLE_BACKGROUND_TASKS":    "1",
		"CLAUDE_CODE_DISABLE_MCP_TASK_BACKGROUND": "1",
		"CLAUDE_CODE_DISABLE_TERMINAL_TITLE":      "1",
		"CLAUDE_CODE_ENABLE_PROMPT_SUGGESTION":    "false",
		"CLAUDE_CODE_ENABLE_AWAY_SUMMARY":         "0",

		// Local models can take minutes to read a long prompt.
		"MAX_MCP_OUTPUT_TOKENS":         "100000", // package browser limits results already
		"API_TIMEOUT_MS":                "1800000",
		"CLAUDE_STREAM_IDLE_TIMEOUT_MS": "1800000",
		"MCP_TIMEOUT":                   "60000",
		"MCP_TOOL_TIMEOUT":              "120000",
	}
	// Claude Code uses different models for different jobs. Here is only one.
	for _, k := range []string{"ANTHROPIC_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL",
		"ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_FABLE_MODEL"} {
		env[k] = s.Model
	}
	if s.ContextWindow > 0 {
		env["CLAUDE_CODE_MAX_CONTEXT_TOKENS"] = strconv.Itoa(s.ContextWindow)
		// The default of 32000 leaves no room for the conversation.
		env["CLAUDE_CODE_MAX_OUTPUT_TOKENS"] = strconv.Itoa(min(s.ContextWindow/4, 32000))
	}
	return Launch{
		Command: []string{"claude", "--tools", strings.Join(s.BuiltinTools, ","), "--system-prompt-file", instructions},
		Env:     env,
		Files:   map[string]string{".claude/settings.json": string(settings), ".claude.json": string(state)},
	}, nil
}
