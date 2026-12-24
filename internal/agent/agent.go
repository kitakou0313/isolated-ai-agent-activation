// Package agent knows how to start each agent inside its container: which
// command to run, and with which settings.
//
// The settings make an agent behave. What guarantees that it does is outside
// of its reach, in packages relay and proxy.
package agent

import (
	"fmt"
	"maps"
	"slices"

	"iaa/internal/policy"
)

// Spec is what the user's config asks of an agent.
type Spec struct {
	Model         string
	ContextWindow int               // 0 when unknown
	BrowserTools  map[string]string // approval mode by tool
	BuiltinTools  []string
}

// Launch is how to start an agent.
type Launch struct {
	Command []string
	Env     map[string]string
	Files   map[string]string // contents by path, relative to the home directory
}

// BrowserCommand starts the browser MCP server. The agents' managed settings
// in image/ allow no other one.
var BrowserCommand = []string{"iaa-guard", "browser"}

const (
	relayURL     = "http://gateway:8081"
	instructions = "/etc/iaa/instructions.md"
	home         = "/home/agent"
	workDir      = home + "/work"
)

var launchers = map[string]func(Spec) (Launch, error){
	policy.Codex:  codex,
	policy.Claude: claude,
}

// Prepare returns how to start the named agent.
func Prepare(name string, s Spec) (Launch, error) {
	launch, ok := launchers[name]
	if !ok {
		return Launch{}, fmt.Errorf("unknown agent %q", name)
	}
	return launch(s)
}

func (s Spec) browserTools() []string { return slices.Sorted(maps.Keys(s.BrowserTools)) }
