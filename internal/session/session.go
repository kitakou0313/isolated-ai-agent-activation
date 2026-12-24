// Package session creates the containers and networks for one run and removes
// them again.
package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"iaa"
	"iaa/internal/config"
	"iaa/internal/guard"
)

const (
	label    = "dev.iaa.session"
	pidLabel = "dev.iaa.pid" // the iaa process that owns the session
)

type Options struct {
	Config *config.Config
	// Command replaces the agent in its container, for tests.
	Command        []string
	TTY            bool
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	// Ready is called just before the agent starts.
	Ready func(Info)
}

// Info is what the user needs to know about a running session.
type Info struct {
	ID            string
	ViewerURL     string
	LogPath       string
	ContextLength int
}

// Run starts a session, waits for the agent to exit, and cleans up. The
// cleanup also happens when ctx is cancelled.
func Run(ctx context.Context, o Options) (err error) {
	tag, err := EnsureImages(ctx, o.Stderr, o.Config.Agent.Name)
	if err != nil {
		return err
	}
	id := randomText(8, "abcdefghijklmnopqrstuvwxyz0123456789")
	name := "iaa-" + id
	defer func() {
		if cerr := remove(id); cerr != nil {
			err = errors.Join(err, fmt.Errorf("cleanup: %w", cerr))
		}
	}()

	logPath, err := createLog(id)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "iaa-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	seccomp := filepath.Join(tmp, "seccomp.json")
	if err := os.WriteFile(seccomp, iaa.Seccomp, 0o600); err != nil {
		return err
	}

	lab, pid := label+"="+id, pidLabel+"="+strconv.Itoa(os.Getpid())
	if _, err := docker(ctx, "network", "create", "--label", lab, "--label", pid, "--internal",
		"-o", "com.docker.network.bridge.inhibit_ipv4=true", name+"-internal"); err != nil {
		return err
	}
	if _, err := docker(ctx, "network", "create", "--label", lab, "--label", pid, name+"-external"); err != nil {
		return err
	}

	pol, _ := json.Marshal(o.Config.Policy())
	hardening := []string{"--label", lab, "--label", pid, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges"}
	args := append([]string{"create", "--name", name + "-gateway", "--network", name + "-external",
		"--add-host=host.docker.internal:host-gateway", "-p", "127.0.0.1::6080",
		"--pids-limit=256", "--memory=512m",
		"--mount", "type=bind,src=" + logPath + ",dst=/log/audit.jsonl",
		"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"-e", "IAA_POLICY"}, hardening...)
	if _, err := dockerEnv(ctx, []string{"IAA_POLICY=" + string(pol)}, append(args, "iaa-gateway:"+tag, "gateway")...); err != nil {
		return err
	}
	if _, err := docker(ctx, "network", "connect", "--alias", "gateway", name+"-internal", name+"-gateway"); err != nil {
		return err
	}
	if _, err := docker(ctx, "start", name+"-gateway"); err != nil {
		return err
	}
	status, err := docker(ctx, "exec", name+"-gateway", "/iaa-guard", "status")
	if err != nil {
		logs, _ := docker(ctx, "logs", name+"-gateway")
		return fmt.Errorf("the gateway did not start: %w\n%s", err, logs)
	}
	var st guard.Status
	if err := json.Unmarshal([]byte(status), &st); err != nil {
		return err
	}
	if st.Error != "" {
		return errors.New(st.Error)
	}
	port, err := docker(ctx, "port", name+"-gateway", "6080/tcp")
	if err != nil {
		return err
	}
	if o.Config.LLM.ContextWindow > 0 {
		st.ContextLength = o.Config.LLM.ContextWindow
	}

	launch, err := o.Config.Launch(st.ContextLength)
	if err != nil {
		return err
	}
	if o.Command != nil {
		launch.Command = o.Command
	}
	files, _ := json.Marshal(launch.Files)
	mcpArgs, _ := json.Marshal(o.Config.MCPArgs())
	password := randomText(8, "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789")
	args = append([]string{"run", "--rm", "-i", "--init", "--name", name + "-agent",
		"--network", name + "-internal", "--network-alias", "agent",
		"--security-opt", "seccomp=" + seccomp,
		"--pids-limit=2048", "--memory=4g", "--shm-size=1g",
		"--tmpfs", "/tmp:rw,nosuid,nodev,size=2g,mode=1777",
		"--tmpfs", "/home/agent:rw,nosuid,nodev,size=1g,uid=1000,gid=1000,mode=700",
		"-e", "IAA_POLICY", "-e", "IAA_MCP_ARGS", "-e", "IAA_FILES", "-e", "IAA_VNC_PASSWORD",
		"-e", "TERM", "-e", "COLORTERM", "-e", "LANG=C.UTF-8"}, hardening...)
	if o.TTY {
		args = append(args, "-t")
	}
	for k, v := range launch.Env {
		args = append(args, "-e", k+"="+v)
	}
	args = append(append(args, agentImage(o.Config.Agent.Name)+":"+tag), launch.Command...)

	if o.Ready != nil {
		o.Ready(Info{ID: id, LogPath: logPath, ContextLength: st.ContextLength,
			ViewerURL: viewerURL(port, password)})
	}
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Env = append(os.Environ(), "IAA_POLICY="+string(pol), "IAA_MCP_ARGS="+string(mcpArgs),
		"IAA_FILES="+string(files), "IAA_VNC_PASSWORD="+password)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = o.Stdin, o.Stdout, o.Stderr
	return cmd.Run()
}

// viewerURL takes the output of "docker port".
func viewerURL(port, password string) string {
	addr, _, _ := strings.Cut(port, "\n")
	// The part after "#" is not sent over the network.
	return fmt.Sprintf("http://%s/vnc.html#autoconnect=true&resize=scale&password=%s", addr, password)
}

// View is the browser view of a running session.
type View struct{ ID, URL string }

// Views finds the browser views of all running sessions, newest first.
func Views(ctx context.Context) ([]View, error) {
	out, err := docker(ctx, "ps", "--filter", "label="+label, "--format", fmt.Sprintf("{{.Names}} {{.Label %q}}", label))
	if err != nil {
		return nil, err
	}
	var views []View
	for _, line := range strings.Split(out, "\n") {
		name, id, _ := strings.Cut(line, " ")
		if name != "iaa-"+id+"-agent" {
			continue
		}
		env, err := docker(ctx, "inspect", "--format", "{{range .Config.Env}}{{println .}}{{end}}", name)
		if err != nil {
			continue // it has just ended
		}
		port, err := docker(ctx, "port", "iaa-"+id+"-gateway", "6080/tcp")
		if err != nil {
			continue
		}
		for _, v := range strings.Split(env, "\n") {
			if password, ok := strings.CutPrefix(v, "IAA_VNC_PASSWORD="); ok {
				views = append(views, View{ID: id, URL: viewerURL(port, password)})
			}
		}
	}
	return views, nil
}

func createLog(id string) (string, error) {
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".local", "state")
	}
	dir := filepath.Join(base, "iaa", "logs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	p := filepath.Join(dir, time.Now().Format("20060102-150405")+"-"+id+".jsonl")
	return p, os.WriteFile(p, nil, 0o600)
}

// remove deletes everything belonging to a session. It uses its own context,
// so it still works after the caller's was cancelled.
func remove(id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	filter := "label=" + label + "=" + id
	var errs []error
	if ids, err := docker(ctx, "ps", "-aq", "--filter", filter); err != nil {
		errs = append(errs, err)
	} else if ids != "" {
		if _, err := docker(ctx, append([]string{"rm", "-f"}, strings.Fields(ids)...)...); err != nil && !strings.Contains(err.Error(), "already in progress") {
			errs = append(errs, err)
		}
	}
	if ids, err := docker(ctx, "network", "ls", "-q", "--filter", filter); err != nil {
		errs = append(errs, err)
	} else if ids != "" {
		for _, n := range strings.Fields(ids) {
			// A container that is just being removed still holds its network.
			_, err := docker(ctx, "network", "rm", n)
			for try := 0; err != nil && try < 20 && !strings.Contains(err.Error(), "not found"); try++ {
				time.Sleep(250 * time.Millisecond)
				_, err = docker(ctx, "network", "rm", n)
			}
			if err != nil && !strings.Contains(err.Error(), "not found") {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// Clean removes what crashed sessions left behind. A session belongs to a
// crashed one when the iaa process that created it is gone.
func Clean(ctx context.Context) ([]string, error) {
	format := fmt.Sprintf(`{{.Label %q}} {{.Label %q}}`, label, pidLabel)
	dead := map[string]bool{}
	for _, args := range [][]string{{"ps", "-a"}, {"network", "ls"}} {
		out, err := docker(ctx, append(args, "--filter", "label="+label, "--format", format)...)
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(out, "\n") {
			if f := strings.Fields(line); len(f) == 2 && !alive(f[1]) {
				dead[f[0]] = true
			}
		}
	}
	var removed []string
	for id := range dead {
		if err := remove(id); err != nil {
			return removed, err
		}
		removed = append(removed, id)
	}
	return removed, nil
}

func alive(pid string) bool {
	n, err := strconv.Atoi(pid)
	return err != nil || n <= 0 || !errors.Is(syscall.Kill(n, 0), syscall.ESRCH)
}

func agentImage(agent string) string { return "iaa-agent-" + agent }

// EnsureImages builds the gateway's image and those of the given agents, unless
// this exact version already exists. It returns their common tag.
func EnsureImages(ctx context.Context, progress io.Writer, agents ...string) (string, error) {
	h := sha256.New()
	err := fs.WalkDir(iaa.BuildContext, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := iaa.BuildContext.ReadFile(p)
		fmt.Fprintf(h, "%s %d\n", p, len(b))
		h.Write(b)
		return err
	})
	if err != nil {
		return "", err
	}
	tag := hex.EncodeToString(h.Sum(nil))[:12]
	dir := ""
	targets := []string{"gateway"}
	for _, a := range agents {
		targets = append(targets, "agent-"+a)
	}
	for _, target := range targets {
		ref := "iaa-" + target + ":" + tag
		if _, err := docker(ctx, "image", "inspect", "--format", "{{.Id}}", ref); err == nil {
			continue
		}
		if dir == "" {
			if dir, err = os.MkdirTemp("", "iaa-build-"); err != nil {
				return "", err
			}
			defer os.RemoveAll(dir)
			if err := os.CopyFS(dir, iaa.BuildContext); err != nil {
				return "", err
			}
		}
		fmt.Fprintf(progress, "iaa: building the %s image (first run only)...\n", target)
		var out bytes.Buffer
		cmd := exec.CommandContext(ctx, "docker", "build", "-f", filepath.Join(dir, "image", "Dockerfile"), "--target", target, "-t", ref, dir)
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Run(); err != nil {
			return "", fmt.Errorf("building %s: %w\n%s", ref, err, out.String())
		}
	}
	return tag, nil
}

func docker(ctx context.Context, args ...string) (string, error) { return dockerEnv(ctx, nil, args...) }

func dockerEnv(ctx context.Context, env []string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Env = append(os.Environ(), env...)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("docker %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

func randomText(n int, alphabet string) string {
	b := make([]byte, 0, n)
	limit := 256 - 256%len(alphabet)
	for len(b) < n {
		var r [1]byte
		rand.Read(r[:])
		if int(r[0]) < limit {
			b = append(b, alphabet[int(r[0])%len(alphabet)])
		}
	}
	return string(b)
}
