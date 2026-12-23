package relay

import (
	"slices"
	"strings"
	"sync"
	"time"
)

// notes tells the LLM why a page failed. Chrome shows blocked URLs as an
// ordinary network error, which models misread as a fault of the site.
type notes struct {
	mu      sync.Mutex
	pending []string          // hosts blocked since the last tool result
	byCall  map[string]string // notes stay attached, as Codex resends the history
}

const maxNoteHosts = 5

// NoteBlocked records a host that Chrome refused to load from.
func (r *Relay) NoteBlocked(host string) {
	r.notes.mu.Lock()
	defer r.notes.mu.Unlock()
	if len(r.notes.pending) < maxNoteHosts && !slices.Contains(r.notes.pending, host) {
		r.notes.pending = append(r.notes.pending, host)
	}
}

func (n *notes) hasPending() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.pending) > 0
}

// annotate adds notes to the tool results in input. New ones go to the last
// result, and only while the LLM has not answered it yet.
func (n *notes) annotate(input []any) {
	var outputs []object
	last := -1
	for i, it := range input {
		if m := it.(object); m["type"] == "function_call_output" {
			outputs, last = append(outputs, m), i
		}
	}
	if last < 0 {
		return
	}
	newest := outputs[len(outputs)-1]
	fresh := true
	for _, it := range input[last+1:] {
		if m := it.(object); m["role"] == "assistant" || m["type"] == "function_call" {
			fresh = false
		}
	}
	if s, _ := newest["output"].(string); fresh && (strings.Contains(s, "chrome-error:") || strings.Contains(s, "ERR_INTERNET_DISCONNECTED")) {
		// The report travels separately and may be a moment behind.
		for range 10 {
			if n.hasPending() {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if id, _ := newest["call_id"].(string); fresh && id != "" && len(n.pending) > 0 {
		n.byCall[id] = "\n\n[iaa] Blocked by the user's access restrictions (not in allowed_urls): " + strings.Join(n.pending, ", ") +
			". The sites themselves are not at fault. If this matters for the task, tell the user which host was blocked; they can add it to allowed_urls and restart."
		n.pending = nil
	}
	for _, m := range outputs {
		id, _ := m["call_id"].(string)
		if note, ok := n.byCall[id]; ok {
			s, _ := m["output"].(string)
			m["output"] = s + note
		}
	}
}
