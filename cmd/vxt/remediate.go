package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/shammykr/vuln-exposure-tracker/internal/exposure"
	"github.com/shammykr/vuln-exposure-tracker/internal/store"
	"github.com/shammykr/vuln-exposure-tracker/internal/version"
)

func cmdRemediate(st *store.Store, args []string) error {
	fs := flag.NewFlagSet("remediate", flag.ContinueOnError)
	adv := fs.String("advisory", "", "OSV id or alias (e.g. CVE id)")
	dep := fs.String("deployment", "", "deployment name")
	status := fs.String("status", store.StatusPatched, "patched or open")
	note := fs.String("note", "", "free-text note (ticket, change id, ...)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *adv == "" || *dep == "" {
		return errors.New("usage: vxt remediate --advisory ID --deployment NAME [--status patched|open] [--note TEXT]")
	}
	ids, err := st.ResolveAdvisories(*adv)
	if err != nil {
		return err
	}
	depID, err := st.DeploymentID(*dep)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := st.SetRemediation(id, depID, *status, *note); err != nil {
			return err
		}
		fmt.Printf("%s on %s marked %s\n", id, *dep, *status)
	}
	if *status == store.StatusPatched {
		fmt.Println("note: import a fresh SBOM for this deployment to confirm the fix; until then it shows as awaiting SBOM.")
	}
	return nil
}

func cmdFixlist(st *store.Store, args []string) error {
	fs := flag.NewFlagSet("fixlist", flag.ContinueOnError)
	maxAge := fs.Duration("max-age", defaultMaxAge, "SBOMs older than this are stale")
	if err := fs.Parse(args); err != nil {
		return err
	}
	now := time.Now().UTC()
	ev, err := exposure.NewEvaluator(st, now, *maxAge)
	if err != nil {
		return err
	}
	ids, err := st.AdvisoryIDs()
	if err != nil {
		return err
	}
	rems, err := st.Remediations()
	if err != nil {
		return err
	}

	type row struct {
		f     exposure.Finding
		state exposure.RemediationState
	}
	var fix, verify []row
	gapAdvisories := map[int64]int{}
	for _, id := range ids {
		adv, err := st.GetAdvisory(id)
		if err != nil {
			return err
		}
		for _, f := range ev.Evaluate(adv) {
			s := exposure.Remediation(f, rems[id][f.Deployment.ID])
			switch {
			case s.NeedsFix():
				fix = append(fix, row{f, s})
			case f.Status == version.Unknown && len(f.Components) == 0 && s == exposure.Verify:
				// no/stale SBOM: summarized once per deployment below
				gapAdvisories[f.Deployment.ID]++
			case s == exposure.Verify || s == exposure.PatchedPending || s == exposure.PatchedUnverified:
				verify = append(verify, row{f, s})
			}
		}
	}
	sort.SliceStable(fix, func(i, j int) bool { return fix[i].f.Deployment.Name < fix[j].f.Deployment.Name })

	fmt.Printf("NEEDS FIXING (%d)\n", len(fix))
	if len(fix) > 0 {
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "  DEPLOYMENT\tADVISORY\tEXPOSURE\tSTATE\tCOMPONENTS")
		for _, r := range fix {
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", r.f.Deployment.Name, r.f.AdvisoryID, r.f.Label(), r.state, strings.Join(r.f.Components, ", "))
		}
		tw.Flush()
	}

	fmt.Printf("\nNEEDS VERIFICATION (%d)\n", len(verify))
	if len(verify) > 0 {
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "  DEPLOYMENT\tADVISORY\tSTATE\tDETAIL")
		for _, r := range verify {
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", r.f.Deployment.Name, r.f.AdvisoryID, r.state, r.f.Reason)
		}
		tw.Flush()
	}

	fmt.Printf("\nCOVERAGE GAPS (%d)\n", len(gapAdvisories))
	if len(gapAdvisories) > 0 {
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		for _, d := range ev.Deployments() {
			n, ok := gapAdvisories[d.ID]
			if !ok {
				continue
			}
			why := "no SBOM"
			if d.HasSBOM() {
				why = fmt.Sprintf("SBOM stale (%s old)", age(now.Sub(d.GeneratedAt)))
			}
			noun := "advisories"
			if n == 1 {
				noun = "advisory"
			}
			fmt.Fprintf(tw, "  %s\t%s\texposure to %d %s UNKNOWN\n", d.Name, why, n, noun)
		}
		tw.Flush()
	}
	return nil
}
