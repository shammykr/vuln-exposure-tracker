// Package sbom parses CycloneDX JSON SBOMs into normalized components.
package sbom

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

// Component is a normalized SBOM component, named the way OSV names packages.
type Component struct {
	Ecosystem string // OSV ecosystem ("npm", "Maven", ...); empty if unknown
	Name      string // OSV package name (e.g. "org.apache.logging.log4j:log4j-core")
	Version   string // may be empty if the SBOM did not record it
	PURL      string
}

// Document is the subset of an SBOM the tracker needs.
type Document struct {
	Serial      string
	GeneratedAt time.Time // zero if metadata.timestamp is absent
	Components  []Component
}

type cdxComponent struct {
	Group      string         `json:"group"`
	Name       string         `json:"name"`
	Version    string         `json:"version"`
	PURL       string         `json:"purl"`
	Components []cdxComponent `json:"components"`
}

type cdxBOM struct {
	BOMFormat    string `json:"bomFormat"`
	SpecVersion  string `json:"specVersion"`
	SerialNumber string `json:"serialNumber"`
	Metadata     struct {
		Timestamp string `json:"timestamp"`
	} `json:"metadata"`
	Components []cdxComponent `json:"components"`
}

// ParseFile reads a CycloneDX JSON file.
func ParseFile(path string) (*Document, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var bom cdxBOM
	if err := json.Unmarshal(data, &bom); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if bom.BOMFormat != "CycloneDX" {
		return nil, fmt.Errorf("%s: bomFormat is %q, expected CycloneDX", path, bom.BOMFormat)
	}

	doc := &Document{Serial: bom.SerialNumber}
	if bom.Metadata.Timestamp != "" {
		ts, err := time.Parse(time.RFC3339, bom.Metadata.Timestamp)
		if err != nil {
			return nil, fmt.Errorf("%s: bad metadata.timestamp: %w", path, err)
		}
		doc.GeneratedAt = ts.UTC()
	}

	seen := map[string]bool{}
	var walk func([]cdxComponent)
	walk = func(cs []cdxComponent) {
		for _, c := range cs {
			nc := normalize(c)
			key := nc.Ecosystem + "|" + nc.Name + "|" + nc.Version
			if nc.Name != "" && !seen[key] {
				seen[key] = true
				doc.Components = append(doc.Components, nc)
			}
			walk(c.Components)
		}
	}
	walk(bom.Components)
	return doc, nil
}

// purl type -> OSV ecosystem name.
var purlEcosystems = map[string]string{
	"npm":      "npm",
	"pypi":     "PyPI",
	"maven":    "Maven",
	"golang":   "Go",
	"cargo":    "crates.io",
	"gem":      "RubyGems",
	"nuget":    "NuGet",
	"composer": "Packagist",
	"hex":      "Hex",
	"pub":      "Pub",
	"deb":      "Debian",
	"apk":      "Alpine",
}

func normalize(c cdxComponent) Component {
	out := Component{Version: c.Version, PURL: c.PURL}
	if typ, ns, name, ver, ok := parsePURL(c.PURL); ok {
		out.Ecosystem = purlEcosystems[typ]
		if out.Version == "" {
			out.Version = ver
		}
		out.Name = osvName(out.Ecosystem, ns, name)
		if out.Ecosystem != "" {
			return out
		}
	}
	// No usable purl: keep the bare name so it can still be flagged as a
	// possible (unknown) match, but leave the ecosystem empty.
	out.Ecosystem = ""
	out.Name = c.Name
	if c.Group != "" {
		out.Name = c.Group + ":" + c.Name
	}
	return out
}

func osvName(eco, ns, name string) string {
	switch eco {
	case "Maven":
		return ns + ":" + name
	case "PyPI":
		return NormalizeName(eco, name)
	case "Debian", "Alpine":
		return name // namespace is the distro, not part of the package name
	}
	if ns != "" {
		return ns + "/" + name
	}
	return name
}

// NormalizeName applies ecosystem-specific canonicalization so SBOM and
// advisory names compare equal.
func NormalizeName(eco, name string) string {
	if eco == "PyPI" {
		return strings.ReplaceAll(strings.ToLower(name), "_", "-")
	}
	return name
}

// parsePURL splits pkg:type/namespace/name@version?qualifiers#subpath.
func parsePURL(p string) (typ, ns, name, version string, ok bool) {
	if !strings.HasPrefix(p, "pkg:") {
		return
	}
	p = strings.TrimPrefix(p, "pkg:")
	if i := strings.IndexByte(p, '#'); i >= 0 {
		p = p[:i]
	}
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	if i := strings.LastIndexByte(p, '@'); i > strings.IndexByte(p, '/') {
		version, _ = url.PathUnescape(p[i+1:])
		p = p[:i]
	}
	parts := strings.Split(strings.Trim(p, "/"), "/")
	if len(parts) < 2 {
		return
	}
	typ = strings.ToLower(parts[0])
	for i := range parts {
		parts[i], _ = url.PathUnescape(parts[i])
	}
	name = parts[len(parts)-1]
	ns = strings.Join(parts[1:len(parts)-1], "/")
	return typ, ns, name, version, true
}
