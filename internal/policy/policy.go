// Package policy holds the rules shared by the launcher and the gateway.
package policy

import (
	"fmt"
	"net/url"
)

// MCPNamespace is the namespace Codex gives the browser MCP server's tools.
const MCPNamespace = "mcp__chrome"

// Policy is what the gateway enforces. It is passed to containers as JSON.
type Policy struct {
	LLMBaseURL   string   `json:"llm_base_url"`
	Model        string   `json:"model"`
	AllowedURLs  []string `json:"allowed_urls"`
	BrowserTools []string `json:"browser_tools"`
	BuiltinTools []string `json:"builtin_tools"`
}

// Validate re-checks the parts the gateway relies on, so that a bad policy
// stops the gateway instead of silently widening access.
func (p *Policy) Validate() error {
	u, err := url.Parse(p.LLMBaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("invalid LLM base URL %q", p.LLMBaseURL)
	}
	if p.Model == "" {
		return fmt.Errorf("model is required")
	}
	if len(p.AllowedURLs) == 0 {
		return fmt.Errorf("at least one allowed URL is required")
	}
	for _, s := range p.AllowedURLs {
		if _, err := ParsePattern(s); err != nil {
			return err
		}
	}
	for _, t := range p.BrowserTools {
		if _, ok := BrowserTools[t]; !ok {
			return fmt.Errorf("browser tool %q can never be allowed", t)
		}
	}
	for _, t := range p.BuiltinTools {
		if !BuiltinTools[t] {
			return fmt.Errorf("built-in tool %q can never be allowed", t)
		}
	}
	return nil
}

// AllowsTool reports whether a tool, as named by Codex, is on the allowlist.
func (p *Policy) AllowsTool(namespace, name string) bool {
	list := p.BuiltinTools
	switch {
	case namespace == MCPNamespace:
		list = p.BrowserTools
	case namespace == "":
	case namespace == "message_user" && name == "request_user_input":
	default:
		return false
	}
	for _, t := range list {
		if t == name {
			return true
		}
	}
	return false
}
