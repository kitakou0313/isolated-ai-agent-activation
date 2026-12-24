package relay

import (
	"encoding/json"
	"net/url"
	"strings"

	"iaa/internal/policy"
)

// gate decides which of the tools an agent offers may reach the LLM. It keeps
// the ones that did, by the name the LLM knows them by.
type gate struct {
	policy  *policy.Policy
	offered toolset
}

type toolset map[string]policy.Tool

// admit checks one tool. A tool may also be dropped silently (false, nil).
func (g *gate) admit(name string, t policy.Tool) (bool, *blocked) {
	switch {
	case policy.Agents[g.policy.Agent].Strips(t):
		return false, nil
	case !g.policy.Allows(t):
		return false, &blocked{"tool", t.String(), "not on the allowlist"}
	}
	if _, dup := g.offered[name]; dup {
		return false, &blocked{"tool", t.String(), "duplicate tool name"}
	}
	g.offered[name] = t
	return true, nil
}

// called looks up a tool the LLM wants to use.
func (o toolset) called(name string) (policy.Tool, *blocked) {
	t, ok := o[name]
	if !ok {
		return t, &blocked{"tool", name, "called by the LLM but not on the allowlist"}
	}
	return t, nil
}

// checkCall refuses calls whose arguments could carry JavaScript.
func checkCall(t policy.Tool, arguments string) *blocked {
	if t.Browser {
		if why := CheckArguments(arguments); why != "" {
			return &blocked{"tool", t.String(), why}
		}
	}
	return nil
}

// CheckArguments refuses the ways a permitted tool could carry JavaScript. The
// MCP server refuses them too; this is the layer the LLM cannot influence.
func CheckArguments(s string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	var args object
	if json.Unmarshal([]byte(s), &args) != nil {
		return "" // the agent rejects malformed arguments itself
	}
	for k, v := range args {
		if strings.EqualFold(k, "initScript") {
			return "initScript would run JavaScript"
		}
		if !strings.EqualFold(k, "url") {
			continue
		}
		raw, _ := v.(string)
		u, err := url.Parse(strings.TrimSpace(raw))
		if raw == "" || (err == nil && u.Scheme == "") {
			continue // back, forward, reload, or a URL the MCP server rejects
		}
		if err != nil || (u.Scheme != "http" && u.Scheme != "https" && raw != "about:blank") {
			return "URL scheme not allowed"
		}
	}
	return ""
}
