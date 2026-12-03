// Command vxt is the Vuln Exposure Tracker CLI.
package main

import (
	"fmt"
	"os"

	"github.com/shammykr/vuln-exposure-tracker/internal/store"
)

const usage = `vxt - vulnerability exposure tracker

Usage:
  vxt [--db PATH] <command> [args]

Commands:
  deployment add    --name NAME [--env ENV]        register a deployment (no SBOM yet = unknown coverage)
  deployment list   [--max-age DUR]                list deployments and their SBOM coverage
  import sbom       --deployment NAME [--env ENV] FILE
  import advisory   FILE [FILE...]                 import OSV advisory JSON files
  query cve         ID [--max-age DUR]             exposure of every deployment to an advisory/CVE
  query component   --name PKG [--version V] [--ecosystem E] [--max-age DUR]
  remediate         --advisory ID --deployment NAME [--status patched|open] [--note TEXT]
  fixlist           [--max-age DUR]                everything still open or unverified

The database path defaults to $VXT_DB or ./vxt.db.
SBOMs older than --max-age (default 720h = 30 days) are treated as stale.
`

func main() {
	args := os.Args[1:]
	dbPath := os.Getenv("VXT_DB")
	if dbPath == "" {
		dbPath = "vxt.db"
	}
	if len(args) >= 2 && args[0] == "--db" {
		dbPath, args = args[1], args[2:]
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Print(usage)
		return
	}

	st, err := store.Open(dbPath)
	if err != nil {
		fatal(err)
	}
	defer st.Close()

	if err := run(st, args); err != nil {
		fatal(err)
	}
}

func run(st *store.Store, args []string) error {
	cmd, rest := args[0], args[1:]
	sub := ""
	if len(rest) > 0 {
		sub = rest[0]
	}
	switch {
	case cmd == "deployment" && sub == "add":
		return cmdDeploymentAdd(st, rest[1:])
	case cmd == "deployment" && sub == "list":
		return cmdDeploymentList(st, rest[1:])
	case cmd == "import" && sub == "sbom":
		return cmdImportSBOM(st, rest[1:])
	case cmd == "import" && sub == "advisory":
		return cmdImportAdvisory(st, rest[1:])
	case cmd == "query" && sub == "cve":
		return cmdQueryCVE(st, rest[1:])
	case cmd == "query" && sub == "component":
		return cmdQueryComponent(st, rest[1:])
	case cmd == "remediate":
		return cmdRemediate(st, rest)
	case cmd == "fixlist":
		return cmdFixlist(st, rest)
	default:
		return fmt.Errorf("unknown command %q (see vxt --help)", joinCmd(cmd, sub))
	}
}

func joinCmd(cmd, sub string) string {
	if sub == "" {
		return cmd
	}
	return cmd + " " + sub
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
