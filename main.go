// Command keyhole audits what credentials and secrets a local AI coding agent
// (Claude Code, Cursor, Codex, ...) inherits from your machine. It is
// read-only: it never writes files, calls the network, or prints raw secrets.
package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/arnavghai07/keyhole/internal/audit"
)

const usage = `Usage: keyhole audit [--json] [workspace-dir]

Read-only audit of credentials and secrets exposed to local AI coding agents.

Flags:
  --json    emit a machine-readable JSON report (version ` + audit.Version + `)
  -h        show this help
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "audit" {
		if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
			fmt.Fprint(stdout, usage)
			return 0
		}
		fmt.Fprint(stderr, usage)
		return 2
	}

	jsonOut := false
	workspace := "."
	positional := 0
	for _, a := range args[1:] {
		switch {
		case a == "--json" || a == "-json":
			jsonOut = true
		case a == "-h" || a == "--help":
			fmt.Fprint(stdout, usage)
			return 0
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(stderr, "keyhole: unknown flag %q\n\n%s", a, usage)
			return 2
		default:
			positional++
			if positional > 1 {
				fmt.Fprintf(stderr, "keyhole: unexpected argument %q\n\n%s", a, usage)
				return 2
			}
			workspace = a
		}
	}

	report := audit.NewReport(audit.Run(audit.DefaultEnv(workspace)))
	if jsonOut {
		if err := audit.WriteJSON(stdout, report); err != nil {
			fmt.Fprintf(stderr, "keyhole: %v\n", err)
			return 1
		}
		return 0
	}
	audit.WriteText(stdout, report)
	return 0
}
