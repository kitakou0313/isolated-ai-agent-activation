// Package policy holds the rules shared by the launcher and the gateway.
package policy

import (
	"fmt"
	"net/url"
	"slices"
)

// Policy is what the gateway enforces. It is passed to containers as JSON.
type Policy struct {
	Agent        string   `json:"agent"`
	LLMBaseURL   string   `json:"llm_base_url"`
	Model        string   `json:"model"`
	AllowedURLs  []string `json:"allowed_urls"`
	BrowserTools []string `json:"browser_tools"`
	BuiltinTools []string `json:"builtin_tools"`
}

// Validate re-checks the parts the gateway relies on, so that a bad policy
// stops the gateway instead of silently widening access.
func (p *Policy) Validate() error {
	agent, ok := Agents[p.Agent]
	if !ok {
		return fmt.Errorf("unknown agent %q", p.Agent)
	}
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
		if !slices.Contains(agent.Builtin, t) {
			return fmt.Errorf("built-in tool %q can never be allowed for %s", t, agent.Title)
		}
	}
	return nil
}

// Allows reports whether a tool is on the allowlist.
func (p *Policy) Allows(t Tool) bool {
	if t.Browser {
		return slices.Contains(p.BrowserTools, t.Name)
	}
	return slices.Contains(p.BuiltinTools, t.Name)
}
