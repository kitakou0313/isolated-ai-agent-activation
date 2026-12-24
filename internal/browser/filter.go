// Package browser narrows the browser MCP server down to the allowed tools.
// Not every agent can do that itself, and no agent has to: each of them talks
// to the server through Filter.
package browser

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sync"
)

// MaxText is how many characters of text one tool result may have. Claude Code
// moves longer results to a file, which the LLM has no tool to read, and they
// would fill most of a local model's context anyway.
const MaxText = 40000

const maxMessage = 64 << 20

type message = map[string]any

type filter struct {
	allowed []string

	mu      sync.Mutex
	out     io.Writer         // to the agent
	methods map[string]string // of the requests still unanswered, by ID
}

// Filter passes messages between an agent and the server until the server
// closes its output. Messages are written anew, so that both sides read the
// same thing in them as the check did.
func Filter(allowed []string, in io.Reader, out io.Writer, serverIn io.WriteCloser, serverOut io.Reader) error {
	f := &filter{allowed: allowed, out: out, methods: map[string]string{}}
	go func() {
		defer serverIn.Close()
		eachMessage(in, func(m message) error {
			if !f.request(m) {
				return nil
			}
			return write(serverIn, m)
		})
	}()
	return eachMessage(serverOut, func(m message) error {
		f.response(m)
		return f.reply(m)
	})
}

func eachMessage(r io.Reader, handle func(message) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, maxMessage)
	for sc.Scan() {
		var m message
		dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		dec.UseNumber()
		if dec.Decode(&m) != nil || m == nil {
			continue
		}
		if err := handle(m); err != nil {
			return err
		}
	}
	return sc.Err()
}

func write(w io.Writer, m message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

func (f *filter) reply(m message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return write(f.out, m)
}

// request reports whether a message from the agent may go to the server. If
// not, the agent gets an error.
func (f *filter) request(m message) bool {
	id, method := m["id"], m["method"]
	if method == "tools/call" {
		params, _ := m["params"].(message)
		name, _ := params["name"].(string)
		if !slices.Contains(f.allowed, name) {
			if id != nil {
				f.reply(message{"jsonrpc": "2.0", "id": id, "error": message{
					"code": -32602, "message": fmt.Sprintf("iaa: tool %q is not allowed", name)}})
			}
			return false
		}
	}
	if s, ok := method.(string); ok && id != nil {
		f.mu.Lock()
		f.methods[fmt.Sprint(id)] = s
		f.mu.Unlock()
	}
	return true
}

// response adjusts a message from the server.
func (f *filter) response(m message) {
	if m["method"] != nil || m["id"] == nil {
		return // the server's own request or notification
	}
	id := fmt.Sprint(m["id"])
	f.mu.Lock()
	method := f.methods[id]
	delete(f.methods, id)
	f.mu.Unlock()
	result, _ := m["result"].(message)
	switch method {
	case "tools/list":
		list, _ := result["tools"].([]any)
		result["tools"] = slices.DeleteFunc(list, func(v any) bool {
			t, _ := v.(message)
			name, _ := t["name"].(string)
			return !slices.Contains(f.allowed, name)
		})
	case "tools/call":
		shorten(result)
	}
}

// shorten cuts the text in a tool result down to MaxText characters.
func shorten(result message) {
	left := MaxText
	parts, _ := result["content"].([]any)
	for _, v := range parts {
		p, _ := v.(message)
		s, ok := p["text"].(string)
		if !ok {
			continue
		}
		r := []rune(s)
		if len(r) > left {
			p["text"] = string(r[:left]) + fmt.Sprintf("\n[iaa] The result was too long; the last %d characters are missing.", len(r)-left)
			r = r[:left]
		}
		left -= len(r)
	}
}
