// Command iaa-guard runs inside the containers. See package guard.
package main

import (
	"fmt"
	"os"

	"iaa/internal/guard"
)

func main() {
	cmds := map[string]func() error{"gateway": guard.Gateway, "status": guard.PrintStatus, "selfcheck": guard.SelfCheck, "netlog": guard.Netlog}
	if len(os.Args) != 2 || cmds[os.Args[1]] == nil {
		fmt.Fprintln(os.Stderr, "usage: iaa-guard gateway|status|selfcheck|netlog")
		os.Exit(2)
	}
	if err := cmds[os.Args[1]](); err != nil {
		fmt.Fprintln(os.Stderr, "iaa:", err)
		os.Exit(1)
	}
}
