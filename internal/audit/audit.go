// Package audit writes the allow/block log. It records destinations and tool
// names only: never prompts, tool arguments, paths or page contents.
package audit

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

type Entry struct {
	Time      string `json:"time"`
	Component string `json:"component"` // llm, tool, network (the proxy), browser (Chrome itself)
	Action    string `json:"action"`    // allow, block
	Target    string `json:"target"`
	Reason    string `json:"reason,omitempty"`
}

type Log struct {
	mu sync.Mutex
	w  io.Writer
	// Repeated network entries are dropped for a minute: pages retry a lot.
	recent map[Entry]time.Time // the key has no Time
}

func New(w io.Writer) *Log { return &Log{w: w, recent: map[Entry]time.Time{}} }

func (l *Log) write(component, action, target, reason string) {
	if len(target) > 200 {
		target = target[:200]
	}
	now := time.Now()
	b, _ := json.Marshal(Entry{now.Format(time.RFC3339), component, action, target, reason})
	l.mu.Lock()
	defer l.mu.Unlock()
	if component == "network" || component == "browser" {
		key := Entry{"", component, action, target, reason}
		if now.Sub(l.recent[key]) < time.Minute {
			return
		}
		if len(l.recent) > 10000 {
			clear(l.recent)
		}
		l.recent[key] = now
	}
	l.w.Write(append(b, '\n'))
}

func (l *Log) Allow(component, target string)         { l.write(component, "allow", target, "") }
func (l *Log) Block(component, target, reason string) { l.write(component, "block", target, reason) }
