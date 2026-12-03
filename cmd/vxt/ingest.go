package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/shammykr/vuln-exposure-tracker/internal/sbom"
	"github.com/shammykr/vuln-exposure-tracker/internal/store"
)

const defaultMaxAge = 30 * 24 * time.Hour

func cmdDeploymentAdd(st *store.Store, args []string) error {
	fs := flag.NewFlagSet("deployment add", flag.ContinueOnError)
	name := fs.String("name", "", "deployment name")
	env := fs.String("env", "", "environment (e.g. prod, staging)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := st.AddDeployment(*name, *env); err != nil {
		return err
	}
	fmt.Printf("registered deployment %s (no SBOM yet: exposure is UNKNOWN until one is imported)\n", *name)
	return nil
}

func cmdDeploymentList(st *store.Store, args []string) error {
	fs := flag.NewFlagSet("deployment list", flag.ContinueOnError)
	maxAge := fs.Duration("max-age", defaultMaxAge, "SBOMs older than this are stale")
	if err := fs.Parse(args); err != nil {
		return err
	}
	deps, err := st.Deployments()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "DEPLOYMENT\tENV\tCOMPONENTS\tSBOM GENERATED\tCOVERAGE")
	for _, d := range deps {
		gen, cov := "-", "UNKNOWN (no SBOM)"
		if d.HasSBOM() {
			gen = d.GeneratedAt.Format(time.RFC3339)
			cov = "fresh"
			if d.Stale(now, *maxAge) {
				cov = fmt.Sprintf("STALE (%s old)", age(now.Sub(d.GeneratedAt)))
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\n", d.Name, dash(d.Environment), d.Components, gen, cov)
	}
	return tw.Flush()
}

func cmdImportSBOM(st *store.Store, args []string) error {
	fs := flag.NewFlagSet("import sbom", flag.ContinueOnError)
	dep := fs.String("deployment", "", "deployment this SBOM describes")
	env := fs.String("env", "", "environment of the deployment")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dep == "" || fs.NArg() != 1 {
		return errors.New("usage: vxt import sbom --deployment NAME [--env ENV] FILE")
	}
	doc, err := sbom.ParseFile(fs.Arg(0))
	if err != nil {
		return err
	}
	if _, err := st.ImportSBOM(*dep, *env, fs.Arg(0), doc); err != nil {
		return err
	}
	unresolved := 0
	for _, c := range doc.Components {
		if c.Ecosystem == "" || c.Version == "" {
			unresolved++
		}
	}
	fmt.Printf("imported %d components for %s from %s\n", len(doc.Components), *dep, fs.Arg(0))
	if doc.GeneratedAt.IsZero() {
		fmt.Println("note: SBOM has no metadata.timestamp; using import time for staleness")
	}
	if unresolved > 0 {
		fmt.Printf("warning: %d components lack a purl ecosystem or version; matches against them will be reported as UNKNOWN\n", unresolved)
	}
	return nil
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func age(d time.Duration) string {
	days := int(d.Hours() / 24)
	if days >= 1 {
		return fmt.Sprintf("%dd", days)
	}
	return d.Round(time.Hour).String()
}
