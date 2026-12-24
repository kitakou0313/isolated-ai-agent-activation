// Package config reads the user's TOML file and turns it into the gateway
// policy and the agent's own configuration.
package config

import (
	"fmt"
	"net"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
	"golang.org/x/net/publicsuffix"

	"iaa/internal/agent"
	"iaa/internal/policy"
)

// modeDeny takes a tool off the list, whichever agent is used.
const modeDeny = "deny"

type Config struct {
	Agent struct {
		Name string `toml:"name"`
	} `toml:"agent"`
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
	rules, ok := policy.Agents[c.Agent.Name]
	if !ok {
		return fmt.Errorf("[agent] name = %q: use %s", c.Agent.Name, strings.Join(policy.AgentNames(), " or "))
	}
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
		if mode != modeDeny && !slices.Contains(rules.Modes, mode) {
			return fmt.Errorf("[tools.browser] %s = %q: %s supports %s and %s", name, mode, rules.Title, strings.Join(rules.Modes, ", "), modeDeny)
		}
	}
	for _, name := range c.Tools.Builtin.Allow {
		if !slices.Contains(rules.Builtin, name) {
			return fmt.Errorf("[tools.builtin] %q can never be allowed for %s", name, rules.Title)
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
		if mode == modeDeny {
			delete(m, name)
		} else {
			m[name] = mode
		}
	}
	return m
}

func (c *Config) Policy() *policy.Policy {
	p := &policy.Policy{
		Agent:        c.Agent.Name,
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

// Launch returns how to start the configured agent. The context window is the
// one the LLM server reported; the config takes precedence over it.
func (c *Config) Launch(contextWindow int) (agent.Launch, error) {
	if c.LLM.ContextWindow > 0 {
		contextWindow = c.LLM.ContextWindow
	}
	return agent.Prepare(c.Agent.Name, agent.Spec{
		Model: c.LLM.Model, ContextWindow: contextWindow,
		BrowserTools: c.ToolModes(), BuiltinTools: c.Tools.Builtin.Allow,
	})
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
