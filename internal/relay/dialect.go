package relay

import (
	"strings"

	"iaa/internal/policy"
)

// dialect is the protocol one agent speaks with the LLM. The relay itself only
// knows that requests are JSON objects and answers are streams of them.
type dialect interface {
	// path is the one endpoint in use, relative to the LLM's base URL.
	path() string
	// headers are sent to the LLM along with the request.
	headers() map[string]string
	// rewrite builds the upstream request from scratch: anything not understood
	// is either dropped or refused, never passed through. The caller has checked
	// the model and adds it afterwards.
	rewrite(in object, g *gate) (*rewritten, *blocked)
	// newChecker returns the check for one answer.
	newChecker(toolset) checker
	// failure is the event that ends an answer with an error.
	failure(message string) object
	// probe is a minimal request offering the given tools.
	probe(tools ...policy.Tool) object
}

// checker inspects an answer event by event. It returns what the agent may
// see, and the tool calls that were let through with it.
type checker interface {
	check(ev object) (pass []object, calls []policy.Tool, b *blocked)
}

var dialects = map[string]dialect{
	policy.Codex:  codex{},
	policy.Claude: claude{},
}

type rewritten struct {
	body    object
	results []toolResult
	// answered is whether the LLM has already reacted to the last result.
	answered bool
}

// toolResult is a tool's output inside a request body.
type toolResult struct {
	callID string
	item   object
	key    string // where item holds the text
}

func (t toolResult) text() string {
	s, _ := t.item[t.key].(string)
	return s
}

func (t toolResult) add(note string) { t.item[t.key] = t.text() + note }

const imageLabel = "[image returned by the tool]"

// splitResult separates a tool result into its text and its images. Local LLM
// servers only understand results that are plain strings.
func splitResult(v any, textType, imageType string) (string, []object) {
	list, ok := v.([]any)
	if !ok {
		s, _ := v.(string)
		return s, nil
	}
	var texts []string
	var images []object
	for _, e := range list {
		p, _ := e.(object)
		switch p["type"] {
		case textType:
			s, _ := p["text"].(string)
			texts = append(texts, s)
		case imageType:
			images = append(images, p)
		}
	}
	return strings.Join(texts, "\n"), images
}

func pick(m object, keys ...string) object {
	o := object{}
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			o[k] = v
		}
	}
	return o
}
