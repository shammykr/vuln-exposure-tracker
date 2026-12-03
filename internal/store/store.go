// Package store holds the SQLite-backed exposure graph:
// deployments -> SBOM snapshots -> components, plus OSV advisories
// and per-deployment remediation state.
package store

import (
	"database/sql"
	"fmt"

	_ "modernc.org/sqlite"
)

const schema = `
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS deployments (
	id          INTEGER PRIMARY KEY,
	name        TEXT NOT NULL UNIQUE,
	environment TEXT NOT NULL DEFAULT ''
);

-- One row per imported SBOM. The newest snapshot per deployment is its
-- current coverage; generated_at drives staleness.
CREATE TABLE IF NOT EXISTS sboms (
	id            INTEGER PRIMARY KEY,
	deployment_id INTEGER NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
	serial        TEXT NOT NULL DEFAULT '',
	source_file   TEXT NOT NULL DEFAULT '',
	generated_at  TIMESTAMP NOT NULL,
	imported_at   TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sboms_deployment ON sboms(deployment_id, imported_at);

-- Unique component identities (ecosystem + package name + version).
-- pkg_name is the OSV-style name used for advisory matching.
CREATE TABLE IF NOT EXISTS components (
	id        INTEGER PRIMARY KEY,
	ecosystem TEXT NOT NULL DEFAULT '',
	pkg_name  TEXT NOT NULL,
	version   TEXT NOT NULL DEFAULT '',
	purl      TEXT NOT NULL DEFAULT '',
	UNIQUE (ecosystem, pkg_name, version)
);
CREATE INDEX IF NOT EXISTS idx_components_name ON components(pkg_name);

-- Graph edges: which SBOM snapshot contains which component.
CREATE TABLE IF NOT EXISTS sbom_components (
	sbom_id      INTEGER NOT NULL REFERENCES sboms(id) ON DELETE CASCADE,
	component_id INTEGER NOT NULL REFERENCES components(id),
	PRIMARY KEY (sbom_id, component_id)
);

CREATE TABLE IF NOT EXISTS advisories (
	id        TEXT PRIMARY KEY,
	summary   TEXT NOT NULL DEFAULT '',
	modified  TEXT NOT NULL DEFAULT '',
	raw       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS advisory_aliases (
	alias       TEXT NOT NULL,
	advisory_id TEXT NOT NULL REFERENCES advisories(id) ON DELETE CASCADE,
	PRIMARY KEY (alias, advisory_id)
);

-- Affected packages from OSV; versions/ranges stored as JSON and
-- evaluated at query time.
CREATE TABLE IF NOT EXISTS affected (
	advisory_id TEXT NOT NULL REFERENCES advisories(id) ON DELETE CASCADE,
	ecosystem   TEXT NOT NULL,
	pkg_name    TEXT NOT NULL,
	versions    TEXT NOT NULL DEFAULT '[]',
	ranges      TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_affected_pkg ON affected(pkg_name);

CREATE TABLE IF NOT EXISTS remediations (
	advisory_id   TEXT NOT NULL REFERENCES advisories(id) ON DELETE CASCADE,
	deployment_id INTEGER NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
	status        TEXT NOT NULL,
	note          TEXT NOT NULL DEFAULT '',
	updated_at    TIMESTAMP NOT NULL,
	PRIMARY KEY (advisory_id, deployment_id)
);
`

// Store wraps the SQLite connection.
type Store struct {
	DB *sql.DB
}

// Open opens (and creates if needed) the database at path.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}
	return &Store{DB: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.DB.Close() }
