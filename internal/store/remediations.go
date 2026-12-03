package store

import (
	"fmt"
	"time"
)

// Remediation statuses.
const (
	StatusOpen    = "open"
	StatusPatched = "patched"
)

// Remediation is the recorded remediation state of one deployment for one advisory.
type Remediation struct {
	Status    string
	Note      string
	UpdatedAt time.Time
}

// SetRemediation records the remediation status of a deployment for an advisory.
func (s *Store) SetRemediation(advisoryID string, deploymentID int64, status, note string) error {
	if status != StatusOpen && status != StatusPatched {
		return fmt.Errorf("status must be %q or %q", StatusPatched, StatusOpen)
	}
	_, err := s.DB.Exec(`INSERT INTO remediations(advisory_id, deployment_id, status, note, updated_at)
		VALUES(?, ?, ?, ?, ?)
		ON CONFLICT(advisory_id, deployment_id) DO UPDATE
		SET status = excluded.status, note = excluded.note, updated_at = excluded.updated_at`,
		advisoryID, deploymentID, status, note, time.Now().UTC())
	return err
}

// Remediations returns remediation records keyed by advisory id, then deployment id.
func (s *Store) Remediations() (map[string]map[int64]*Remediation, error) {
	rows, err := s.DB.Query(`SELECT advisory_id, deployment_id, status, note, updated_at FROM remediations`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[int64]*Remediation{}
	for rows.Next() {
		var adv string
		var dep int64
		r := &Remediation{}
		if err := rows.Scan(&adv, &dep, &r.Status, &r.Note, &r.UpdatedAt); err != nil {
			return nil, err
		}
		if out[adv] == nil {
			out[adv] = map[int64]*Remediation{}
		}
		out[adv][dep] = r
	}
	return out, rows.Err()
}
