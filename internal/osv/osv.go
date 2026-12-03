// Package osv parses OSV-format vulnerability advisories.
package osv

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"github.com/shammykr/vuln-exposure-tracker/internal/version"
)

// Advisory is the subset of the OSV schema the tracker uses.
type Advisory struct {
	ID       string     `json:"id"`
	Summary  string     `json:"summary"`
	Modified string     `json:"modified"`
	Aliases  []string   `json:"aliases"`
	Affected []Affected `json:"affected"`
	Raw      []byte     `json:"-"`
}

// Affected is one affected package entry.
type Affected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
		PURL      string `json:"purl"`
	} `json:"package"`
	Versions []string        `json:"versions"`
	Ranges   []version.Range `json:"ranges"`
}

// ParseFile reads an OSV JSON file containing one advisory or an array.
func ParseFile(path string) ([]Advisory, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raws []json.RawMessage
	if t := bytes.TrimSpace(data); len(t) > 0 && t[0] == '[' {
		if err := json.Unmarshal(t, &raws); err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
	} else {
		raws = []json.RawMessage{data}
	}
	out := make([]Advisory, 0, len(raws))
	for _, r := range raws {
		var a Advisory
		if err := json.Unmarshal(r, &a); err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		if a.ID == "" {
			return nil, fmt.Errorf("%s: advisory without id", path)
		}
		a.Raw = r
		out = append(out, a)
	}
	return out, nil
}
