// Package exposure answers "which deployments are exposed to this advisory"
// by matching OSV affected ranges against each deployment's latest SBOM.
//
// Missing or stale SBOM coverage is never reported as safe: a deployment
// with no SBOM, or whose SBOM is older than the staleness window and shows
// no match, is reported as Unknown.
package exposure

import (
	"fmt"
	"strings"
	"time"

	"github.com/shammykr/vuln-exposure-tracker/internal/store"
	"github.com/shammykr/vuln-exposure-tracker/internal/version"
)

// Finding is the exposure verdict for one (advisory, deployment) pair.
type Finding struct {
	AdvisoryID string
	Deployment store.Deployment
	Status     version.Result // Affected, Unknown or NotAffected
	Stale      bool           // the SBOM behind this verdict is older than the window
	Components []string       // matched (or possibly matched) components
	Reason     string
}

// Label is a short human-readable status.
func (f Finding) Label() string {
	switch {
	case f.Status == version.Affected && f.Stale:
		return "AFFECTED (stale SBOM)"
	case f.Status == version.Affected:
		return "AFFECTED"
	case f.Status == version.Unknown:
		return "UNKNOWN"
	}
	return "not affected"
}

// Evaluator caches deployments and their components across advisories.
type Evaluator struct {
	st     *store.Store
	now    time.Time
	maxAge time.Duration
	deps   []store.Deployment
	comps  map[int64][]store.Component
}

// NewEvaluator loads current deployment coverage.
func NewEvaluator(st *store.Store, now time.Time, maxAge time.Duration) (*Evaluator, error) {
	deps, err := st.Deployments()
	if err != nil {
		return nil, err
	}
	e := &Evaluator{st: st, now: now, maxAge: maxAge, deps: deps, comps: map[int64][]store.Component{}}
	for _, d := range deps {
		if d.HasSBOM() {
			cs, err := st.SBOMComponents(d.SBOMID)
			if err != nil {
				return nil, err
			}
			e.comps[d.ID] = cs
		}
	}
	return e, nil
}

// Deployments returns the loaded deployments.
func (e *Evaluator) Deployments() []store.Deployment { return e.deps }

// Evaluate returns one finding per deployment for the advisory.
func (e *Evaluator) Evaluate(adv *store.Advisory) []Finding {
	out := make([]Finding, 0, len(e.deps))
	for _, d := range e.deps {
		f := Finding{AdvisoryID: adv.ID, Deployment: d}
		if !d.HasSBOM() {
			f.Status, f.Reason = version.Unknown, "no SBOM imported for this deployment"
			out = append(out, f)
			continue
		}
		f.Stale = d.Stale(e.now, e.maxAge)

		var affected, unknown []string
		for _, c := range e.comps[d.ID] {
			for _, p := range adv.Affected {
				switch r := matchComponent(c, p); r {
				case version.Affected:
					affected = append(affected, c.String())
				case version.Unknown:
					unknown = append(unknown, c.String())
				}
			}
		}
		ageNote := fmt.Sprintf("SBOM is %dd old", int(e.now.Sub(d.GeneratedAt).Hours()/24))
		switch {
		case len(affected) > 0:
			f.Status, f.Components = version.Affected, affected
			f.Reason = "vulnerable version in SBOM"
			if f.Stale {
				f.Reason += "; " + ageNote + ", current state unverified"
			}
		case len(unknown) > 0:
			f.Status, f.Components = version.Unknown, unknown
			f.Reason = "component present but version/ecosystem cannot be evaluated"
		case f.Stale:
			f.Status = version.Unknown
			f.Reason = ageNote + "; no match in last snapshot, current state unverified"
		default:
			f.Status, f.Reason = version.NotAffected, "fresh SBOM, no matching component"
		}
		out = append(out, f)
	}
	return out
}

// matchComponent compares one SBOM component with one affected package.
func matchComponent(c store.Component, p store.AffectedPkg) version.Result {
	if c.Ecosystem == "" {
		// No purl: we only have a name, so a name hit is a possible match
		// that cannot be confirmed or ruled out.
		if looseNameMatch(c.Name, p.Name) {
			return version.Unknown
		}
		return version.NotAffected
	}
	if c.Ecosystem != p.Ecosystem || !strings.EqualFold(c.Name, p.Name) {
		return version.NotAffected
	}
	return version.Match(c.Version, p.Versions, p.Ranges)
}

func looseNameMatch(component, pkg string) bool {
	component, pkg = strings.ToLower(component), strings.ToLower(pkg)
	return component == pkg ||
		strings.HasSuffix(pkg, ":"+component) || strings.HasSuffix(pkg, "/"+component) ||
		strings.HasSuffix(component, ":"+pkg) || strings.HasSuffix(component, "/"+pkg)
}

// RemediationState combines a finding with any recorded remediation.
// SBOM evidence wins over manual status: a deployment marked patched whose
// SBOM generated after that mark still contains the vulnerable version is
// reopened.
type RemediationState int

const (
	NoAction          RemediationState = iota // not affected, nothing recorded
	Open                                      // affected, not patched
	Verify                                    // exposure unknown, nothing recorded
	PatchedPending                            // marked patched, no newer SBOM yet
	PatchedVerified                           // marked patched and current fresh SBOM shows no match
	PatchedUnverified                         // marked patched, exposure unknown
	Reopened                                  // marked patched, newer SBOM still vulnerable
)

func (s RemediationState) String() string {
	return [...]string{"-", "open", "verify", "patched (awaiting new SBOM)", "patched (SBOM confirms)",
		"patched (unverified)", "REOPENED (newer SBOM still vulnerable)"}[s]
}

// NeedsFix reports whether the pair still requires remediation work.
func (s RemediationState) NeedsFix() bool { return s == Open || s == Reopened }

// Remediation derives the remediation state of a finding.
func Remediation(f Finding, r *store.Remediation) RemediationState {
	patched := r != nil && r.Status == store.StatusPatched
	switch f.Status {
	case version.Affected:
		if !patched {
			return Open
		}
		if f.Deployment.GeneratedAt.After(r.UpdatedAt) {
			return Reopened
		}
		return PatchedPending
	case version.Unknown:
		if patched {
			return PatchedUnverified
		}
		return Verify
	}
	if patched {
		return PatchedVerified
	}
	return NoAction
}
