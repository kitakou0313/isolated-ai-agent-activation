package guard

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"iaa/internal/browser"
)

const mcpServer = "chrome-devtools-mcp"

// browserFile tells Browser what to do. The environment cannot, as the agent
// starts without any of iaa's variables.
const browserFile = "/tmp/iaa/browser.json"

type browserSetup struct {
	Args  []string `json:"args"`  // for the MCP server
	Tools []string `json:"tools"` // the agent may use
}

// Install writes the agent's own configuration and the browser's.
func Install() error {
	p, err := loadPolicy()
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if err := installFiles(home, os.Getenv("IAA_FILES")); err != nil {
		return err
	}
	b := browserSetup{Tools: p.BrowserTools}
	if err := json.Unmarshal([]byte(os.Getenv("IAA_MCP_ARGS")), &b.Args); err != nil {
		return fmt.Errorf("IAA_MCP_ARGS: %w", err)
	}
	out, err := json.Marshal(b)
	if err != nil {
		return err
	}
	return os.WriteFile(browserFile, out, 0o600)
}

// installFiles writes files given as a JSON object of contents by path.
func installFiles(home, list string) error {
	var files map[string]string
	if err := json.Unmarshal([]byte(list), &files); err != nil {
		return fmt.Errorf("IAA_FILES: %w", err)
	}
	for name, content := range files {
		if !filepath.IsLocal(name) {
			return fmt.Errorf("IAA_FILES: %q is outside of the home directory", name)
		}
		p := filepath.Join(home, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func loadBrowser() (b browserSetup, err error) {
	s, err := os.ReadFile(browserFile)
	if err != nil {
		return b, err
	}
	return b, json.Unmarshal(s, &b)
}

// Browser is the MCP server that agents start.
func Browser() error {
	b, err := loadBrowser()
	if err != nil {
		return err
	}
	cmd := exec.Command(mcpServer, b.Args...)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	if err := browser.Filter(b.Tools, os.Stdin, os.Stdout, in, out); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		return err
	}
	return cmd.Wait()
}
