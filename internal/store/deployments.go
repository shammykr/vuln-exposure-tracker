package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/shammykr/vuln-exposure-tracker/internal/sbom"
)

// Deployment is a deployment plus its current (latest) SBOM snapshot, if any.
type Deployment struct {
	ID          int64
	Name        string
	Environment string
	SBOMID      int64     // 0 if no SBOM has been imported
	GeneratedAt time.Time // generation time of the latest SBOM
	Components  int
}

// HasSBOM reports whether any SBOM covers this deployment.
func (d Deployment) HasSBOM() bool { return d.SBOMID != 0 }

// Stale reports whether the deployment's latest SBOM is older than maxAge.
func (d Deployment) Stale(now time.Time, maxAge time.Duration) bool {
	return d.HasSBOM() && now.Sub(d.GeneratedAt) > maxAge
}

// EnsureDeployment returns the id of the named deployment, creating it if needed.
// A non-empty env updates the stored environment.
func EnsureDeployment(q interface {
	Exec(string, ...any) (sql.Result, error)
	QueryRow(string, ...any) *sql.Row
}, name, env string) (int64, error) {
	if name == "" {
		return 0, errors.New("deployment name is required")
	}
	if _, err := q.Exec(`INSERT INTO deployments(name, environment) VALUES(?, ?)
		ON CONFLICT(name) DO UPDATE SET environment = CASE WHEN excluded.environment != '' THEN excluded.environment ELSE environment END`,
		name, env); err != nil {
		return 0, err
	}
	var id int64
	err := q.QueryRow(`SELECT id FROM deployments WHERE name = ?`, name).Scan(&id)
	return id, err
}

// AddDeployment registers a deployment without any SBOM.
func (s *Store) AddDeployment(name, env string) error {
	_, err := EnsureDeployment(s.DB, name, env)
	return err
}

// DeploymentID looks up a deployment by name.
func (s *Store) DeploymentID(name string) (int64, error) {
	var id int64
	err := s.DB.QueryRow(`SELECT id FROM deployments WHERE name = ?`, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("unknown deployment %q", name)
	}
	return id, err
}

// Deployments lists all deployments with their latest SBOM snapshot.
func (s *Store) Deployments() ([]Deployment, error) {
	rows, err := s.DB.Query(`
		SELECT d.id, d.name, d.environment,
		       COALESCE(sb.id, 0), sb.generated_at,
		       (SELECT COUNT(*) FROM sbom_components sc WHERE sc.sbom_id = sb.id)
		FROM deployments d
		LEFT JOIN sboms sb ON sb.id = (
			SELECT id FROM sboms WHERE deployment_id = d.id
			ORDER BY imported_at DESC, id DESC LIMIT 1)
		ORDER BY d.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Deployment
	for rows.Next() {
		var d Deployment
		var gen sql.NullTime
		if err := rows.Scan(&d.ID, &d.Name, &d.Environment, &d.SBOMID, &gen, &d.Components); err != nil {
			return nil, err
		}
		d.GeneratedAt = gen.Time
		out = append(out, d)
	}
	return out, rows.Err()
}

// ImportSBOM stores an SBOM snapshot for a deployment and links its
// components. It becomes the deployment's current coverage.
func (s *Store) ImportSBOM(deployment, env, sourceFile string, doc *sbom.Document) (int64, error) {
	tx, err := s.DB.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	depID, err := EnsureDeployment(tx, deployment, env)
	if err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	gen := doc.GeneratedAt
	if gen.IsZero() {
		gen = now // no timestamp in the SBOM: treat it as generated at import
	}
	res, err := tx.Exec(`INSERT INTO sboms(deployment_id, serial, source_file, generated_at, imported_at)
		VALUES(?, ?, ?, ?, ?)`, depID, doc.Serial, sourceFile, gen, now)
	if err != nil {
		return 0, err
	}
	sbomID, _ := res.LastInsertId()

	for _, c := range doc.Components {
		if _, err := tx.Exec(`INSERT INTO components(ecosystem, pkg_name, version, purl) VALUES(?, ?, ?, ?)
			ON CONFLICT(ecosystem, pkg_name, version) DO UPDATE SET purl = CASE WHEN purl = '' THEN excluded.purl ELSE purl END`,
			c.Ecosystem, c.Name, c.Version, c.PURL); err != nil {
			return 0, err
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO sbom_components(sbom_id, component_id)
			SELECT ?, id FROM components WHERE ecosystem = ? AND pkg_name = ? AND version = ?`,
			sbomID, c.Ecosystem, c.Name, c.Version); err != nil {
			return 0, err
		}
	}
	return sbomID, tx.Commit()
}

// Component is a stored component as linked from an SBOM snapshot.
type Component struct {
	Ecosystem string
	Name      string
	Version   string
}

func (c Component) String() string {
	s := c.Name
	if c.Ecosystem != "" {
		s = c.Ecosystem + ":" + s
	}
	if c.Version != "" {
		s += "@" + c.Version
	}
	return s
}

// SBOMComponents returns all components linked to an SBOM snapshot.
func (s *Store) SBOMComponents(sbomID int64) ([]Component, error) {
	rows, err := s.DB.Query(`SELECT c.ecosystem, c.pkg_name, c.version
		FROM sbom_components sc JOIN components c ON c.id = sc.component_id
		WHERE sc.sbom_id = ? ORDER BY c.pkg_name, c.version`, sbomID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Component
	for rows.Next() {
		var c Component
		if err := rows.Scan(&c.Ecosystem, &c.Name, &c.Version); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ComponentHit is a deployment whose latest SBOM contains a component.
type ComponentHit struct {
	DeploymentID int64
	Component    Component
}

// FindComponent searches the latest SBOM of every deployment for a package.
// name matches the full OSV name or its last segment (so "log4j-core"
// finds "org.apache.logging.log4j:log4j-core"). version and ecosystem are
// optional filters.
func (s *Store) FindComponent(name, ver, eco string) ([]ComponentHit, error) {
	rows, err := s.DB.Query(`
		SELECT sb.deployment_id, c.ecosystem, c.pkg_name, c.version
		FROM sboms sb
		JOIN sbom_components sc ON sc.sbom_id = sb.id
		JOIN components c ON c.id = sc.component_id
		WHERE sb.id = (SELECT id FROM sboms WHERE deployment_id = sb.deployment_id
		               ORDER BY imported_at DESC, id DESC LIMIT 1)
		  AND (lower(c.pkg_name) = lower(?1)
		       OR lower(c.pkg_name) LIKE '%:' || lower(?1)
		       OR lower(c.pkg_name) LIKE '%/' || lower(?1))
		  AND (?2 = '' OR c.version = ?2 OR c.version = '')
		  AND (?3 = '' OR lower(c.ecosystem) = lower(?3) OR c.ecosystem = '')
		ORDER BY sb.deployment_id, c.pkg_name`, name, ver, eco)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ComponentHit
	for rows.Next() {
		var h ComponentHit
		if err := rows.Scan(&h.DeploymentID, &h.Component.Ecosystem, &h.Component.Name, &h.Component.Version); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}
