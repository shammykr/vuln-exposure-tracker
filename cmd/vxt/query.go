package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/shammykr/vuln-exposure-tracker/internal/exposure"
	"github.com/shammykr/vuln-exposure-tracker/internal/store"
	"github.com/shammykr/vuln-exposure-tracker/internal/version"
)

// splitPositional lets a positional argument appear before or after flags.
func splitPositional(fs *flag.FlagSet, args []string) (string, error) {
	var pos string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		pos, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if pos == "" && fs.NArg() > 0 {
		pos = fs.Arg(0)
	}
	return pos, nil
}

func cmdQueryCVE(st *store.Store, args []string) error {
	fs := flag.NewFlagSet("query cve", flag.ContinueOnError)
	maxAge := fs.Duration("max-age", defaultMaxAge, "SBOMs older than this are stale")
	id, err := splitPositional(fs, args)
	if err != nil {
		return err
	}
	if id == "" {
		return errors.New("usage: vxt query cve ID [--max-age DUR]")
	}
	ids, err := st.ResolveAdvisories(id)
	if err != nil {
		return err
	}
	ev, err := exposure.NewEvaluator(st, time.Now().UTC(), *maxAge)
	if err != nil {
		return err
	}
	for i, aid := range ids {
		adv, err := st.GetAdvisory(aid)
		if err != nil {
			return err
		}
		if i > 0 {
			fmt.Println()
		}
		fmt.Printf("%s %v: %s\n", adv.ID, adv.Aliases, adv.Summary)
		for _, p := range adv.Affected {
			fmt.Printf("  affects %s:%s\n", p.Ecosystem, p.Name)
		}
		fmt.Println()

		findings := ev.Evaluate(adv)
		counts := map[string]int{}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "DEPLOYMENT\tENV\tEXPOSURE\tREMEDIATION\tCOMPONENTS\tDETAIL")
		for _, f := range findings {
			remStatus := "-"
			if f.Status != version.NotAffected {
				remStatus = "open"
			}
			counts[f.Label()]++
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", f.Deployment.Name, dash(f.Deployment.Environment),
				f.Label(), remStatus, dash(strings.Join(f.Components, ", ")), f.Reason)
		}
		tw.Flush()
		fmt.Printf("\nsummary: %d affected, %d affected on stale SBOM, %d unknown, %d not affected (of %d deployments)\n",
			counts["AFFECTED"], counts["AFFECTED (stale SBOM)"], counts["UNKNOWN"], counts["not affected"], len(findings))
		if counts["UNKNOWN"] > 0 {
			fmt.Println("UNKNOWN means missing, stale or unresolvable SBOM data: these deployments are NOT confirmed safe.")
		}
	}
	return nil
}

func cmdQueryComponent(st *store.Store, args []string) error {
	fs := flag.NewFlagSet("query component", flag.ContinueOnError)
	name := fs.String("name", "", "package name (full OSV name or last segment)")
	ver := fs.String("version", "", "exact version (optional)")
	eco := fs.String("ecosystem", "", "OSV ecosystem, e.g. npm, Maven, PyPI (optional)")
	maxAge := fs.Duration("max-age", defaultMaxAge, "SBOMs older than this are stale")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		return errors.New("usage: vxt query component --name PKG [--version V] [--ecosystem E]")
	}
	hits, err := st.FindComponent(*name, *ver, *eco)
	if err != nil {
		return err
	}
	deps, err := st.Deployments()
	if err != nil {
		return err
	}
	byDep := map[int64][]store.Component{}
	for _, h := range hits {
		byDep[h.DeploymentID] = append(byDep[h.DeploymentID], h.Component)
	}

	now := time.Now().UTC()
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "DEPLOYMENT\tENV\tCONTAINS\tCOMPONENTS\tSBOM")
	found, unknown := 0, 0
	for _, d := range deps {
		cs := byDep[d.ID]
		cov := "fresh"
		switch {
		case !d.HasSBOM():
			cov = "none"
		case d.Stale(now, *maxAge):
			cov = fmt.Sprintf("STALE (%s old)", age(now.Sub(d.GeneratedAt)))
		}
		var contains string
		var names []string
		for _, c := range cs {
			names = append(names, c.String())
		}
		switch {
		case !d.HasSBOM():
			contains = "UNKNOWN"
		case len(cs) > 0 && d.Stale(now, *maxAge):
			contains = "yes (stale SBOM)"
		case len(cs) > 0 && unresolved(cs, *ver, *eco):
			contains = "UNKNOWN"
		case len(cs) > 0:
			contains = "yes"
		case d.Stale(now, *maxAge):
			contains = "UNKNOWN"
		default:
			continue // fresh SBOM, component absent
		}
		if contains == "UNKNOWN" {
			unknown++
		} else {
			found++
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", d.Name, dash(d.Environment), contains, dash(strings.Join(names, ", ")), cov)
	}
	tw.Flush()
	fmt.Printf("\n%d deployments contain %s, %d UNKNOWN (no SBOM, stale SBOM, or unversioned/unresolved component)\n", found, *name, unknown)
	return nil
}

// unresolved reports whether every hit only matched because it lacks the
// version or ecosystem the user filtered on.
func unresolved(cs []store.Component, ver, eco string) bool {
	for _, c := range cs {
		if (ver == "" || c.Version != "") && (eco == "" || c.Ecosystem != "") {
			return false
		}
	}
	return true
}
