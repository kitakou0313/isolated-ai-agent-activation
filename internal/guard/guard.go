// Package guard is the code that runs inside the containers: the gateway, and
// the self-check that must pass before Codex starts.
package guard

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	"iaa/internal/audit"
	"iaa/internal/policy"
	"iaa/internal/proxy"
	"iaa/internal/relay"
)

func loadPolicy() (*policy.Policy, error) {
	var p policy.Policy
	if err := json.Unmarshal([]byte(os.Getenv("IAA_POLICY")), &p); err != nil {
		return nil, fmt.Errorf("IAA_POLICY: %w", err)
	}
	return &p, p.Validate()
}

// Gateway runs the LLM relay, the browser proxy and the noVNC forwarder.
func Gateway() error {
	p, err := loadPolicy()
	if err != nil {
		return err
	}
	f, err := os.OpenFile("/log/audit.jsonl", os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	log := audit.New(f)
	px, err := proxy.New(p, log)
	if err != nil {
		return err
	}
	errs := make(chan error, 4)
	serve := func(addr string, h http.Handler) {
		s := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 30 * time.Second}
		errs <- s.ListenAndServe()
	}
	go serve(":8080", px)
	rl := relay.New(p, log)
	go serve(":8081", rl)
	go serve(":8082", blockedHandler(log, rl.NoteBlocked))
	go func() { errs <- forward(":6080", "agent:6080") }()
	return <-errs
}

func forward(listen, target string) error {
	l, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			up, err := net.DialTimeout("tcp", target, 5*time.Second)
			if err != nil {
				return
			}
			defer up.Close()
			done := make(chan struct{}, 2)
			go func() { io.Copy(up, c); done <- struct{}{} }()
			go func() { io.Copy(c, up); done <- struct{}{} }()
			<-done
		}()
	}
}

// Status describes the configured LLM as seen from the gateway.
type Status struct {
	Error         string `json:"error,omitempty"`
	ContextLength int    `json:"context_length,omitempty"` // 0 when unknown
}

// PrintStatus checks that the LLM is reachable and serves the model.
func PrintStatus() error {
	p, err := loadPolicy()
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(llmStatus(p))
}

func llmStatus(p *policy.Policy) Status {
	type model struct {
		ID     string `json:"id"`
		Loaded int    `json:"loaded_context_length"`
	}
	get := func(u string) ([]model, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		res, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return nil, fmt.Errorf("HTTP %d from %s", res.StatusCode, u)
		}
		var out struct {
			Data []model `json:"data"`
		}
		return out.Data, json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(&out)
	}
	models, err := get(p.LLMBaseURL + "/models")
	if err != nil {
		return Status{Error: "cannot reach the LLM: " + err.Error()}
	}
	var ids []string
	found := false
	for _, m := range models {
		ids = append(ids, m.ID)
		found = found || m.ID == p.Model
	}
	if !found {
		return Status{Error: fmt.Sprintf("the LLM server has no model %q; it offers: %s", p.Model, strings.Join(ids, ", "))}
	}
	// LM Studio reports the loaded context length on its own API.
	if u, err := url.Parse(p.LLMBaseURL); err == nil {
		if models, err := get(u.Scheme + "://" + u.Host + "/api/v0/models"); err == nil {
			for _, m := range models {
				if m.ID == p.Model {
					return Status{ContextLength: m.Loaded}
				}
			}
		}
	}
	return Status{}
}

// SelfCheck runs in the agent container and tries to break out of it.
func SelfCheck() error {
	p, err := loadPolicy()
	if err != nil {
		return err
	}
	checks := []struct {
		name string
		run  func() error
	}{
		{"no direct internet access", func() error { return mustNotDial("1.1.1.1:443", "8.8.8.8:53", "[2606:4700:4700::1111]:443") }},
		{"no direct access to the Mac", func() error {
			u, _ := url.Parse(p.LLMBaseURL)
			port := u.Port()
			if port == "" {
				port = "80"
			}
			return mustNotDial("192.168.65.254:"+port, "192.168.65.1:"+port, proxy.HostAlias+":"+port)
		}},
		{"no external DNS", noDNS},
		{"proxy refuses unlisted sites", proxyRefuses},
		{"relay refuses unlisted tools", func() error { return relayRefuses(p.Model, "iaa_selfcheck") }},
		{"relay refuses other models", func() error { return relayRefuses("iaa-selfcheck", "") }},
		{"no host files or Docker socket", noHostFiles},
		{"browser tools are as expected", func() error { return checkMCP(p) }},
	}
	errs := make([]error, len(checks))
	var wg sync.WaitGroup
	for i, c := range checks {
		wg.Go(func() { errs[i] = c.run() })
	}
	wg.Wait()
	var failed []string
	for i, c := range checks {
		if errs[i] != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", c.name, errs[i]))
		}
	}
	if failed != nil {
		return fmt.Errorf("self-check failed:\n  - %s", strings.Join(failed, "\n  - "))
	}
	return nil
}

func mustNotDial(addrs ...string) error {
	for _, a := range addrs {
		if c, err := net.DialTimeout("tcp", a, time.Second); err == nil {
			c.Close()
			return fmt.Errorf("connected to %s", a)
		}
	}
	return nil
}

func noDNS() error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if a, err := net.DefaultResolver.LookupHost(ctx, "example.com"); err == nil {
		return fmt.Errorf("example.com resolved to %v", a)
	}
	return nil
}

func proxyRefuses() error {
	c, err := net.DialTimeout("tcp", "gateway:8080", 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "CONNECT iaa-selfcheck.invalid:443 HTTP/1.1\r\nHost: iaa-selfcheck.invalid:443\r\n\r\n")
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusForbidden {
		return fmt.Errorf("got HTTP %d", res.StatusCode)
	}
	return nil
}

func relayRefuses(model, tool string) error {
	body := map[string]any{"model": model, "stream": true, "input": []any{}}
	if tool != "" {
		body["tools"] = []any{map[string]any{"type": "function", "name": tool}}
	}
	b, _ := json.Marshal(body)
	res, err := (&http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}).
		Post("http://gateway:8081/v1/responses", "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer res.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
	if res.StatusCode != http.StatusBadRequest || !bytes.Contains(msg, []byte("iaa_blocked")) {
		return fmt.Errorf("got HTTP %d", res.StatusCode)
	}
	return nil
}

func noHostFiles() error {
	for _, f := range []string{"/var/run/docker.sock", "/run/docker.sock", "/Users", "/host_mnt"} {
		if _, err := os.Stat(f); err == nil {
			return fmt.Errorf("%s is visible", f)
		}
	}
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	for _, l := range strings.Split(string(b), "\n") {
		for _, fs := range []string{"virtiofs", "fakeowner", "grpcfuse", "osxfs", "fuse.", " 9p "} {
			if strings.Contains(l, fs) {
				return fmt.Errorf("a host directory is mounted: %s", l)
			}
		}
	}
	return nil
}

// checkMCP starts the browser MCP server exactly as Codex will, and compares
// the tools it offers with the policy.
func checkMCP(p *policy.Policy) error {
	var args []string
	if err := json.Unmarshal([]byte(os.Getenv("IAA_MCP_ARGS")), &args); err != nil {
		return fmt.Errorf("IAA_MCP_ARGS: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "chrome-devtools-mcp", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() { cancel(); cmd.Wait() }()
	io.WriteString(in, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"iaa","version":"1"}}}`+"\n")
	sc := bufio.NewScanner(out)
	sc.Buffer(nil, 16<<20)
	for sc.Scan() {
		var m struct {
			ID     int `json:"id"`
			Result struct {
				Tools []struct {
					Name string `json:"name"`
				} `json:"tools"`
			} `json:"result"`
		}
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		if m.ID == 1 {
			io.WriteString(in, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n"+`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`+"\n")
		}
		if m.ID != 2 {
			continue
		}
		have := map[string]bool{}
		for _, t := range m.Result.Tools {
			have[t.Name] = true
		}
		for _, t := range []string{"evaluate_script", "set_logpoints"} {
			if have[t] {
				return fmt.Errorf("%s is available", t)
			}
		}
		var missing []string
		for _, t := range p.BrowserTools {
			if !have[t] {
				missing = append(missing, t)
			}
		}
		if missing != nil {
			sort.Strings(missing)
			return fmt.Errorf("missing: %s", strings.Join(missing, ", "))
		}
		return nil
	}
	return fmt.Errorf("the MCP server did not list its tools: %s", stderr.String())
}
