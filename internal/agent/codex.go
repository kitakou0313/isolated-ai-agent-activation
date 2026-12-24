package agent

import (
	"bytes"
	"slices"

	"github.com/BurntSushi/toml"

	"iaa/internal/policy"
)

// Features switched off in Codex. The relay is what guarantees that no other
// tool gets through; this keeps Codex from offering them to begin with.
var disabledFeatures = []string{
	"apps", "browser_use", "browser_use_external", "browser_use_full_cdp_access",
	"code_mode_host", "computer_use", "daemon_auto_start", "daemon_updates",
	"enable_request_compression", "external_agent_memory_import", "goals", "hooks",
	"image_generation", "in_app_browser", "in_app_updates", "memories", "multi_agent_v2",
	"plugin_sharing", "plugins", "remote_plugin", "shell_snapshot", "shell_tool",
	"skill_mcp_dependency_install", "sleep_tool", "statsig_gates", "tool_suggest",
	"unified_exec", "unified_exec_tty", "view_image", "workspace_dependencies",
}

func codex(s Spec) (Launch, error) {
	type m = map[string]any
	features := m{}
	for _, f := range disabledFeatures {
		features[f] = false
	}
	allows := func(tool string) bool { return slices.Contains(s.BuiltinTools, tool) }
	features["default_mode_request_user_input"] = allows("request_user_input")

	tools := m{}
	for name, mode := range s.BrowserTools {
		tools[name] = m{"approval_mode": mode}
	}

	root := m{
		"model": s.Model, "model_provider": "iaa",
		"approval_policy": "on-request", "sandbox_mode": "read-only", "web_search": "disabled",
		"check_for_update_on_startup": false, "suppress_unstable_features_warning": true,
		"model_instructions_file":          instructions,
		"include_permissions_instructions": false, "include_apps_instructions": false,
		"include_environment_context": false, "project_doc_max_bytes": 0,
		"analytics": m{"enabled": false}, "feedback": m{"enabled": false},
		"history": m{"persistence": "none"}, "agents": m{"enabled": false},
		"skills": m{"include_instructions": false, "bundled": m{"enabled": false}},
		"tools": m{
			"update_plan":                     m{"enabled": allows("update_plan")},
			"experimental_request_user_input": m{"enabled": allows("request_user_input")},
		},
		"features": features,
		"projects": m{workDir: m{"trust_level": "trusted"}},
		"model_providers": m{"iaa": m{
			"name": "iaa relay", "base_url": relayURL + "/v1", "wire_api": "responses",
			"stream_idle_timeout_ms": 1800000, "stream_max_retries": 2, "supports_websockets": false,
		}},
		"mcp_servers": m{policy.BrowserServer: m{
			"command": BrowserCommand[0], "args": BrowserCommand[1:],
			"env":           m{"DISPLAY": ":99", "HOME": home},
			"enabled_tools": s.browserTools(), "tools": tools,
			"default_tools_approval_mode": "prompt",
			"required":                    true, "startup_timeout_sec": 60, "tool_timeout_sec": 120,
		}},
	}
	if s.ContextWindow > 0 {
		root["model_context_window"] = s.ContextWindow
	}
	var b bytes.Buffer
	err := toml.NewEncoder(&b).Encode(root)
	return Launch{Command: []string{"codex"}, Files: map[string]string{".codex/config.toml": b.String()}}, err
}
