package store

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/shammykr/vuln-exposure-tracker/internal/osv"
	"github.com/shammykr/vuln-exposure-tracker/internal/sbom"
	"github.com/shammykr/vuln-exposure-tracker/internal/version"
)

// AffectedPkg is a stored affected-package entry of an advisory.
type AffectedPkg struct {
	Ecosystem string
	Name      string
	Versions  []string
	Ranges    []version.Range
}

// Advisory is a stored advisory with its affected packages.
type Advisory struct {
	ID       string
	Summary  string
	Aliases  []string
	Affected []AffectedPkg
}

// ImportAdvisory upserts an OSV advisory, replacing its affected entries.
func (s *Store) ImportAdvisory(a osv.Advisory) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`INSERT INTO advisories(id, summary, modified, raw) VALUES(?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET summary = excluded.summary, modified = excluded.modified, raw = excluded.raw`,
		a.ID, a.Summary, a.Modified, string(a.Raw)); err != nil {
		return err
	}
	for _, q := range []string{`DELETE FROM advisory_aliases WHERE advisory_id = ?`, `DELETE FROM affected WHERE advisory_id = ?`} {
		if _, err := tx.Exec(q, a.ID); err != nil {
			return err
		}
	}
	for _, al := range append([]string{a.ID}, a.Aliases...) {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO advisory_aliases(alias, advisory_id) VALUES(?, ?)`,
			strings.ToUpper(al), a.ID); err != nil {
			return err
		}
	}
	for _, af := range a.Affected {
		eco := af.Package.Ecosystem
		if i := strings.IndexByte(eco, ':'); i >= 0 {
			eco = eco[:i] // "Debian:12" -> "Debian"
		}
		vers, _ := json.Marshal(af.Versions)
		rngs, _ := json.Marshal(af.Ranges)
		if _, err := tx.Exec(`INSERT INTO affected(advisory_id, ecosystem, pkg_name, versions, ranges) VALUES(?, ?, ?, ?, ?)`,
			a.ID, eco, sbom.NormalizeName(eco, af.Package.Name), string(vers), string(rngs)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ResolveAdvisories returns advisory ids matching an OSV id or alias (e.g. a CVE).
func (s *Store) ResolveAdvisories(idOrAlias string) ([]string, error) {
	rows, err := s.DB.Query(`SELECT DISTINCT advisory_id FROM advisory_aliases WHERE alias = ? ORDER BY advisory_id`,
		strings.ToUpper(idOrAlias))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("no advisory imported for %q", idOrAlias)
	}
	return ids, nil
}

// AdvisoryIDs lists all stored advisory ids.
func (s *Store) AdvisoryIDs() ([]string, error) {
	rows, err := s.DB.Query(`SELECT id FROM advisories ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// GetAdvisory loads an advisory with aliases and affected packages.
func (s *Store) GetAdvisory(id string) (*Advisory, error) {
	a := &Advisory{ID: id}
	if err := s.DB.QueryRow(`SELECT summary FROM advisories WHERE id = ?`, id).Scan(&a.Summary); err != nil {
		return nil, fmt.Errorf("advisory %s: %w", id, err)
	}
	rows, err := s.DB.Query(`SELECT alias FROM advisory_aliases WHERE advisory_id = ? AND alias != ? ORDER BY alias`, id, strings.ToUpper(id))
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var al string
		rows.Scan(&al)
		a.Aliases = append(a.Aliases, al)
	}
	rows.Close()

	rows, err = s.DB.Query(`SELECT ecosystem, pkg_name, versions, ranges FROM affected WHERE advisory_id = ?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p AffectedPkg
		var vers, rngs string
		if err := rows.Scan(&p.Ecosystem, &p.Name, &vers, &rngs); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(vers), &p.Versions); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(rngs), &p.Ranges); err != nil {
			return nil, err
		}
		a.Affected = append(a.Affected, p)
	}
	return a, rows.Err()
}
