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
	byCall  map[string]string // notes stay attached, as agents resend the history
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

// annotate adds notes to the tool results in a request. New ones go to the
// last result, and only while the LLM has not answered it yet.
func (n *notes) annotate(req *rewritten) {
	if len(req.results) == 0 {
		return
	}
	newest, fresh := req.results[len(req.results)-1], !req.answered
	if s := newest.text(); fresh && (strings.Contains(s, "chrome-error:") || strings.Contains(s, "ERR_INTERNET_DISCONNECTED")) {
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
	if id := newest.callID; fresh && id != "" && len(n.pending) > 0 {
		n.byCall[id] = "\n\n[iaa] Blocked by the user's access restrictions (not in allowed_urls): " + strings.Join(n.pending, ", ") +
			". The sites themselves are not at fault. If this matters for the task, tell the user which host was blocked; they can add it to allowed_urls and restart."
		n.pending = nil
	}
	for _, t := range req.results {
		if note, ok := n.byCall[t.callID]; ok {
			t.add(note)
		}
	}
}
