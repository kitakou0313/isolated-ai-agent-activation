// Package config reads the user's TOML file and turns it into the gateway
// policy and Codex's own configuration.
package config

import (
	"bytes"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
	"golang.org/x/net/publicsuffix"

	"iaa/internal/policy"
)

type Config struct {
	LLM struct {
		BaseURL       string `toml:"base_url"`
		Model         string `toml:"model"`
		ContextWindow int    `toml:"context_window"`
	} `toml:"llm"`
	Browser struct {
		AllowedURLs []string `toml:"allowed_urls"`
	} `toml:"browser"`
	Tools struct {
		Browser map[string]string `toml:"browser"`
		Builtin struct {
			Allow []string `toml:"allow"`
		} `toml:"builtin"`
	} `toml:"tools"`
}

// Load reads and validates a config file.
func Load(path string) (*Config, error) {
	var c Config
	md, err := toml.DecodeFile(path, &c)
	if err != nil {
		return nil, err
	}
	if extra := md.Undecoded(); len(extra) > 0 {
		return nil, fmt.Errorf("unknown setting %q", extra[0].String())
	}
	return &c, c.validate()
}

func (c *Config) validate() error {
	if c.LLM.BaseURL == "" || c.LLM.Model == "" {
		return fmt.Errorf("[llm] needs both base_url and model")
	}
	c.LLM.BaseURL = strings.TrimRight(c.LLM.BaseURL, "/")
	u, err := url.Parse(c.LLM.BaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" {
		return fmt.Errorf("[llm] base_url %q must be a plain http(s) URL such as http://host.docker.internal:1234/v1", c.LLM.BaseURL)
	}
	if ip := net.ParseIP(u.Hostname()); u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback()) {
		return fmt.Errorf("[llm] base_url: use host.docker.internal instead of %s; inside a container it means the container itself", u.Hostname())
	}
	if c.LLM.ContextWindow < 0 {
		return fmt.Errorf("[llm] context_window must be positive")
	}
	if len(c.Browser.AllowedURLs) == 0 {
		return fmt.Errorf("[browser] allowed_urls needs at least one pattern")
	}
	llmPort := 80
	if u.Scheme == "https" {
		llmPort = 443
	}
	if u.Port() != "" {
		fmt.Sscan(u.Port(), &llmPort)
	}
	for _, s := range c.Browser.AllowedURLs {
		p, err := policy.ParsePattern(s)
		if err != nil {
			return err
		}
		if p.Wildcard {
			if suffix, icann := publicsuffix.PublicSuffix(p.Host); icann && suffix == p.Host {
				return fmt.Errorf("allowed_urls: %q: the wildcard covers all of .%s", s, suffix)
			}
		}
		if p.MatchHost(u.Hostname(), llmPort) {
			return fmt.Errorf("allowed_urls: %q would let the browser reach the LLM server", s)
		}
	}
	for name, mode := range c.Tools.Browser {
		if _, ok := policy.BrowserTools[name]; !ok {
			return fmt.Errorf("[tools.browser] %q can never be allowed", name)
		}
		switch mode {
		case policy.ModeApprove, policy.ModePrompt, policy.ModeWrites, policy.ModeAuto, "deny":
		default:
			return fmt.Errorf("[tools.browser] %s = %q: use approve, prompt, writes, auto or deny", name, mode)
		}
	}
	for _, name := range c.Tools.Builtin.Allow {
		if !policy.BuiltinTools[name] {
			return fmt.Errorf("[tools.builtin] %q can never be allowed", name)
		}
	}
	return nil
}

// ToolModes returns the approval mode of every allowed browser tool.
func (c *Config) ToolModes() map[string]string {
	m := map[string]string{}
	for name, info := range policy.BrowserTools {
		if info.Default {
			m[name] = info.Mode
		}
	}
	for name, mode := range c.Tools.Browser {
		if mode == "deny" {
			delete(m, name)
		} else {
			m[name] = mode
		}
	}
	return m
}

func (c *Config) Policy() *policy.Policy {
	p := &policy.Policy{
		LLMBaseURL:   c.LLM.BaseURL,
		Model:        c.LLM.Model,
		AllowedURLs:  c.Browser.AllowedURLs,
		BuiltinTools: append([]string{}, c.Tools.Builtin.Allow...),
	}
	for name := range c.ToolModes() {
		p.BrowserTools = append(p.BrowserTools, name)
	}
	sort.Strings(p.BrowserTools)
	return p
}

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

// CodexTOML renders config.toml for the Codex inside the container.
func (c *Config) CodexTOML(contextWindow int) (string, error) {
	type m = map[string]any
	features := m{}
	for _, f := range disabledFeatures {
		features[f] = false
	}
	allow := map[string]bool{}
	for _, t := range c.Tools.Builtin.Allow {
		allow[t] = true
	}
	features["default_mode_request_user_input"] = allow["request_user_input"]

	modes, tools, names := c.ToolModes(), m{}, []string{}
	for name, mode := range modes {
		names = append(names, name)
		tools[name] = m{"approval_mode": mode}
	}
	sort.Strings(names)

	root := m{
		"model": c.LLM.Model, "model_provider": "iaa",
		"approval_policy": "on-request", "sandbox_mode": "read-only", "web_search": "disabled",
		"check_for_update_on_startup": false, "suppress_unstable_features_warning": true,
		"model_instructions_file":          "/etc/iaa/instructions.md",
		"include_permissions_instructions": false, "include_apps_instructions": false,
		"include_environment_context": false, "project_doc_max_bytes": 0,
		"analytics": m{"enabled": false}, "feedback": m{"enabled": false},
		"history": m{"persistence": "none"}, "agents": m{"enabled": false},
		"skills": m{"include_instructions": false, "bundled": m{"enabled": false}},
		"tools": m{
			"update_plan":                     m{"enabled": allow["update_plan"]},
			"experimental_request_user_input": m{"enabled": allow["request_user_input"]},
		},
		"features": features,
		"projects": m{"/home/agent/work": m{"trust_level": "trusted"}},
		"model_providers": m{"iaa": m{
			"name": "iaa relay", "base_url": "http://gateway:8081/v1", "wire_api": "responses",
			"stream_idle_timeout_ms": 1800000, "stream_max_retries": 2, "supports_websockets": false,
		}},
		"mcp_servers": m{"chrome": m{
			"command": "chrome-devtools-mcp", "args": c.MCPArgs(),
			"env":           m{"DISPLAY": ":99", "HOME": "/home/agent"},
			"enabled_tools": names, "tools": tools,
			"default_tools_approval_mode": "prompt",
			"required":                    true, "startup_timeout_sec": 60, "tool_timeout_sec": 120,
		}},
	}
	if contextWindow > 0 {
		root["model_context_window"] = contextWindow
	}
	var b bytes.Buffer
	err := toml.NewEncoder(&b).Encode(root)
	return b.String(), err
}

// MCPArgs are the flags for chrome-devtools-mcp.
func (c *Config) MCPArgs() []string {
	args := []string{
		"--isolated", "--javascriptEvaluation=false", "--fileNavigations=false",
		"--usageStatistics=false", "--performanceCrux=false",
		"--proxyServer=http://gateway:8080",
		// Without this, Chrome would connect to loopback addresses directly.
		"--chromeArg=--proxy-bypass-list=<-loopback>",
		"--chromeArg=--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--chromeArg=--disable-quic",
		"--chromeArg=--log-net-log=/tmp/iaa/netlog", // read by iaa-guard netlog
		"--chromeArg=--start-maximized",
	}
	for _, u := range c.Browser.AllowedURLs {
		args = append(args, "--allowedUrlPattern="+u)
	}
	return args
}
