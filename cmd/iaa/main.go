// Command iaa starts an AI agent in an isolated container.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"sort"
	"strings"
	"syscall"

	"iaa/internal/config"
	"iaa/internal/policy"
	"iaa/internal/session"
)

const usage = `usage:
  iaa run <config.toml>     start the agent in an isolated environment
  iaa check <config.toml>   validate a config and show what it allows
  iaa view [session]        open the browser view of a running session
  iaa clean                 remove leftovers of crashed sessions
`

// Below this, the tool list and one page snapshot barely fit.
const minContext = 16384

func main() {
	err := run(os.Args[1:])
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() > 0 {
		os.Exit(exit.ExitCode())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "iaa:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	// Ctrl-C belongs to the agent, which receives it through the terminal.
	signal.Ignore(os.Interrupt)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	switch {
	case len(args) == 1 && args[0] == "clean":
		ids, err := session.Clean(ctx)
		fmt.Printf("removed %d session(s)\n", len(ids))
		return err
	case (len(args) == 1 || len(args) == 2) && args[0] == "view":
		views, err := session.Views(ctx)
		if err != nil {
			return err
		}
		v, err := pickView(views, strings.Join(args[1:], ""))
		if err != nil {
			return err
		}
		fmt.Println(v.URL)
		if err := exec.CommandContext(ctx, "open", v.URL).Run(); err != nil {
			fmt.Fprintln(os.Stderr, "iaa: could not start a browser; open the address above yourself")
		}
		return nil
	case len(args) == 2 && args[0] == "check":
		c, err := config.Load(args[1])
		if err != nil {
			return err
		}
		describe(c)
		return nil
	case len(args) == 2 && args[0] == "run":
		c, err := config.Load(args[1])
		if err != nil {
			return err
		}
		if fi, err := os.Stdin.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
			return errors.New("run needs a terminal")
		}
		return session.Run(ctx, session.Options{
			Config: c, TTY: true,
			Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
			Ready: func(i session.Info) {
				fmt.Printf("Browser view: %s\n              (or run \"iaa view\" in another terminal)\nSession:      %s\nLog:          %s\n", i.ViewerURL, i.ID, i.LogPath)
				switch {
				case i.ContextLength == 0:
					fmt.Println("Note: the model's context length is unknown; set context_window in [llm] if long sessions fail.")
				case i.ContextLength < minContext:
					fmt.Printf("Warning: the model is loaded with a context of only %d tokens. Load it with %d or more, or pages may not fit.\n", i.ContextLength, 2*minContext)
				}
				fmt.Println("Checking the isolation...")
			},
		})
	}
	fmt.Fprint(os.Stderr, usage)
	os.Exit(2)
	return nil
}

// pickView chooses the session to show; without an ID there must be only one.
func pickView(views []session.View, id string) (session.View, error) {
	var ids []string
	for _, v := range views {
		if v.ID == id || id == "" && len(views) == 1 {
			return v, nil
		}
		ids = append(ids, v.ID)
	}
	switch {
	case len(views) == 0:
		return session.View{}, errors.New("no session is running")
	case id != "":
		return session.View{}, fmt.Errorf("no running session %q; there are: %s", id, strings.Join(ids, ", "))
	}
	return session.View{}, fmt.Errorf("several sessions are running; choose one with \"iaa view <session>\": %s", strings.Join(ids, ", "))
}

func describe(c *config.Config) {
	title := policy.Agents[c.Agent.Name].Title
	fmt.Printf("Agent: %s\nLLM: %s at %s\nURLs:\n", title, c.LLM.Model, c.LLM.BaseURL)
	for _, u := range c.Browser.AllowedURLs {
		fmt.Println("  " + u)
	}
	modes := c.ToolModes()
	names := make([]string, 0, len(modes))
	for n := range modes {
		names = append(names, n)
	}
	sort.Strings(names)
	fmt.Println("Browser tools:")
	for _, n := range names {
		fmt.Printf("  %-34s %s\n", n, modes[n])
	}
	fmt.Printf("%s built-in tools:\n", title)
	if len(c.Tools.Builtin.Allow) == 0 {
		fmt.Println("  none")
	}
	for _, n := range c.Tools.Builtin.Allow {
		fmt.Println("  " + n)
	}
}
