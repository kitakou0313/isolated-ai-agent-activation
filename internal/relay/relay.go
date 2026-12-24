// Package relay sits between the agent and the LLM. It is the enforcement point
// for "only this model" and "only these tools": every request and every tool
// call the model makes is checked here, outside the container the agent runs in.
//
// What differs between agents is the protocol; see dialect.
package relay

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"iaa/internal/audit"
	"iaa/internal/policy"
)

const maxRequest = 64 << 20

type Relay struct {
	policy  *policy.Policy
	dialect dialect
	log     *audit.Log
	client  *http.Client
	notes   notes
}

func New(p *policy.Policy, log *audit.Log) *Relay {
	return &Relay{policy: p, dialect: dialects[p.Agent], log: log, notes: notes{byCall: map[string]string{}}, client: &http.Client{
		Transport: &http.Transport{Proxy: nil, ResponseHeaderTimeout: 30 * time.Minute},
		// A redirect could lead to a different LLM.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

type object = map[string]any

func (r *Relay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	switch {
	case req.Method == http.MethodGet && req.URL.Path == "/v1/models":
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(object{"object": "list", "data": []object{{"id": r.policy.Model, "object": "model"}}})
	case req.Method == http.MethodPost && req.URL.Path == "/v1"+r.dialect.path():
		r.relay(w, req)
	default:
		r.deny(w, "llm", req.Method+" "+req.URL.Path, "endpoint not allowed")
	}
}

func (r *Relay) deny(w http.ResponseWriter, component, target, reason string) {
	b := &blocked{component, target, reason}
	r.log.Block(component, target, reason)
	httpError(w, http.StatusBadRequest, "iaa_blocked", b.message())
}

func httpError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(object{"type": "error", "error": object{"message": msg, "type": "invalid_request_error", "code": code}})
}

type blocked struct{ component, target, reason string }

func (b *blocked) message() string { return fmt.Sprintf("iaa blocked %s: %s", b.target, b.reason) }

func (r *Relay) relay(w http.ResponseWriter, req *http.Request) {
	if e := req.Header.Get("Content-Encoding"); e != "" && e != "identity" {
		r.deny(w, "llm", "request", "compressed requests cannot be checked")
		return
	}
	var in object
	dec := json.NewDecoder(http.MaxBytesReader(w, req.Body, maxRequest))
	dec.UseNumber()
	if err := dec.Decode(&in); err != nil {
		r.deny(w, "llm", "request", "not valid JSON")
		return
	}
	g := &gate{policy: r.policy, offered: toolset{}}
	out, b := r.rewrite(in, g)
	if b != nil {
		r.deny(w, b.component, b.target, b.reason)
		return
	}
	body, _ := json.Marshal(out)
	up, err := http.NewRequestWithContext(req.Context(), http.MethodPost, r.policy.LLMBaseURL+r.dialect.path(), bytes.NewReader(body))
	if err != nil {
		httpError(w, http.StatusBadGateway, "llm_error", err.Error())
		return
	}
	up.Header.Set("Content-Type", "application/json")
	up.Header.Set("Accept", "text/event-stream")
	for k, v := range r.dialect.headers() {
		up.Header.Set(k, v)
	}
	res, err := r.client.Do(up)
	if err != nil {
		httpError(w, http.StatusBadGateway, "llm_error", "iaa: the LLM is unreachable: "+err.Error())
		return
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 4<<10))
		code := res.StatusCode
		if code < 400 {
			code = http.StatusBadGateway
		}
		httpError(w, code, "llm_error", "LLM error: "+string(msg))
		return
	}
	if !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		httpError(w, http.StatusBadGateway, "llm_error", "iaa: the LLM did not return an event stream")
		return
	}
	r.log.Allow("llm", r.host()+" "+r.policy.Model)
	w.Header().Set("Content-Type", "text/event-stream")
	r.stream(w, res.Body, r.dialect.newChecker(g.offered))
}

func (r *Relay) host() string {
	u, _ := url.Parse(r.policy.LLMBaseURL)
	return u.Host
}

func (r *Relay) rewrite(in object, g *gate) (object, *blocked) {
	if m, _ := in["model"].(string); m != r.policy.Model {
		return nil, &blocked{"llm", "model " + m, "not the configured model"}
	}
	if s, _ := in["stream"].(bool); !s {
		return nil, &blocked{"llm", "request", "only streaming requests are supported"}
	}
	out, b := r.dialect.rewrite(in, g)
	if b != nil {
		return nil, b
	}
	r.notes.annotate(out)
	out.body["model"], out.body["stream"] = r.policy.Model, true
	return out.body, nil
}

// Probe returns a request that only asks for the given model and tools, to
// find out whether the relay refuses it.
func Probe(agent, model string, tools ...policy.Tool) (path string, body []byte) {
	d := dialects[agent]
	req := d.probe(tools...)
	req["model"], req["stream"] = model, true
	body, _ = json.Marshal(req)
	return "/v1" + d.path(), body
}

// stream forwards the LLM's events, checking each tool call before the
// agent can see it. On a violation the stream ends with a failure.
func (r *Relay) stream(w http.ResponseWriter, body io.Reader, c checker) {
	rc := http.NewResponseController(w)
	send := func(ev object) {
		b, _ := json.Marshal(ev)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev["type"], b)
		rc.Flush()
	}
	fail := func(b *blocked) {
		r.log.Block(b.component, b.target, b.reason)
		send(r.dialect.failure(b.message()))
	}
	br := bufio.NewReaderSize(body, 64<<10)
	var data []byte
	for {
		line, err := br.ReadBytes('\n')
		trimmed := bytes.TrimRight(line, "\r\n")
		if d, ok := bytes.CutPrefix(trimmed, []byte("data:")); ok {
			data = append(append(data, bytes.TrimPrefix(d, []byte(" "))...), '\n')
			if len(data) > maxRequest {
				fail(&blocked{"llm", "response", "event too large"})
				return
			}
		}
		if len(trimmed) == 0 && len(data) > 0 {
			raw := bytes.TrimSpace(data)
			data = nil
			if !bytes.Equal(raw, []byte("[DONE]")) {
				var ev object
				dec := json.NewDecoder(bytes.NewReader(raw))
				dec.UseNumber()
				if dec.Decode(&ev) != nil {
					fail(&blocked{"llm", "response", "malformed event"})
					return
				}
				pass, calls, b := c.check(ev)
				if b != nil {
					fail(b)
					return
				}
				for _, t := range calls {
					r.log.Allow("tool", t.String())
				}
				for _, ev := range pass {
					send(ev)
				}
			}
		}
		if err != nil {
			return
		}
	}
}
