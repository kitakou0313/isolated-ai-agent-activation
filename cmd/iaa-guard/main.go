// Command iaa-guard runs inside the containers. See package guard.
package main

import (
	"fmt"
	"os"

	"iaa/internal/guard"
)

func main() {
	cmds := map[string]func() error{
		"gateway": guard.Gateway, "status": guard.PrintStatus, // gateway container
		"install": guard.Install, "selfcheck": guard.SelfCheck, "netlog": guard.Netlog, "browser": guard.Browser, // agent container
	}
	if len(os.Args) != 2 || cmds[os.Args[1]] == nil {
		fmt.Fprintln(os.Stderr, "usage: iaa-guard gateway|status|install|selfcheck|netlog|browser")
		os.Exit(2)
	}
	if err := cmds[os.Args[1]](); err != nil {
		fmt.Fprintln(os.Stderr, "iaa:", err)
		os.Exit(1)
	}
}
