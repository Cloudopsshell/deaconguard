package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"deaconguard/internal/admission"
)

// Admission decisions are kept for admissionKept, and at most
// maxAdmissionDecisions for each cluster, newest first.
const (
	admissionKept         = 90 * 24 * time.Hour
	maxAdmissionDecisions = 5000
)

// AdmissionDecision is one deploy the admission webhook warned about or
// refused, as the cluster's Admission tab shows it.
type AdmissionDecision struct {
	ID int64 `json:"id"`
	admission.Decision
}

// AdmissionStatus is a cluster's admission mode, as its webhook last
// reported it, and counts of its decisions over the last day and week.
type AdmissionStatus struct {
	Mode       string    `json:"mode"`
	ReportedAt time.Time `json:"reported_at"`
	Denied24h  int       `json:"denied_24h"`
	Warned24h  int       `json:"warned_24h"`
	Denied7d   int       `json:"denied_7d"`
	Warned7d   int       `json:"warned_7d"`
}

// SaveAdmissionReport keeps a cluster's admission mode and its webhook's
// new decisions, and drops those past the limits.
func SaveAdmissionReport(hostID, mode string, decisions []admission.Decision, now time.Time) error {
	db, err := database()
	if err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO admission_status (host_id, mode, reported_at) VALUES (?, ?, ?)
		ON CONFLICT (host_id) DO UPDATE SET mode = excluded.mode, reported_at = excluded.reported_at`,
		hostID, limit(mode, 16), now.UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	for _, d := range decisions {
		images, _ := json.Marshal(limitAll(d.Images, 20, 300))
		reasons, _ := json.Marshal(limitAll(d.Reasons, 20, 600))
		at := d.At
		if at.IsZero() || at.After(now.Add(time.Minute)) {
			at = now
		}
		dryRun := 0
		if d.DryRun {
			dryRun = 1
		}
		if _, err := tx.Exec(`INSERT INTO admission_decisions (host_id, at, mode, outcome, operation, kind, namespace, name, user, dry_run, images, reasons, repeats)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			hostID, at.UTC().Format(time.RFC3339), limit(d.Mode, 16), limit(d.Outcome, 16), limit(d.Operation, 16), limit(d.Kind, 100),
			limit(d.Namespace, 253), limit(d.Name, 253), limit(d.User, 300), dryRun, string(images), string(reasons), max(d.Repeats, 0)); err != nil {
			return err
		}
	}
	if len(decisions) > 0 {
		if _, err := tx.Exec(`DELETE FROM admission_decisions WHERE host_id = ? AND (at < ? OR id <= (SELECT id FROM admission_decisions WHERE host_id = ? ORDER BY id DESC LIMIT 1 OFFSET ?))`,
			hostID, now.Add(-admissionKept).UTC().Format(time.RFC3339), hostID, maxAdmissionDecisions); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func limitAll(values []string, count, length int) []string {
	out := []string{}
	for index, value := range values {
		if index == count {
			break
		}
		out = append(out, limit(value, length))
	}
	return out
}

// Admission returns a cluster's admission status and its latest decisions,
// newest first, at most limit of them; found is false when its webhook has
// never reported.
func Admission(hostID string, count int, now time.Time) (status AdmissionStatus, decisions []AdmissionDecision, found bool, err error) {
	db, err := database()
	if err != nil {
		return status, nil, false, err
	}
	var reported string
	err = db.QueryRow("SELECT mode, reported_at FROM admission_status WHERE host_id = ?", hostID).Scan(&status.Mode, &reported)
	if errors.Is(err, sql.ErrNoRows) {
		return status, []AdmissionDecision{}, false, nil
	}
	if err != nil {
		return status, nil, false, err
	}
	status.ReportedAt, _ = time.Parse(time.RFC3339, reported)
	day, week := now.Add(-24*time.Hour).UTC().Format(time.RFC3339), now.Add(-7*24*time.Hour).UTC().Format(time.RFC3339)
	if err := db.QueryRow(`SELECT
			coalesce(sum(CASE WHEN outcome = 'denied' AND at >= ? THEN 1 + repeats ELSE 0 END), 0),
			coalesce(sum(CASE WHEN outcome = 'warned' AND at >= ? THEN 1 + repeats ELSE 0 END), 0),
			coalesce(sum(CASE WHEN outcome = 'denied' THEN 1 + repeats ELSE 0 END), 0),
			coalesce(sum(CASE WHEN outcome = 'warned' THEN 1 + repeats ELSE 0 END), 0)
		FROM admission_decisions WHERE host_id = ? AND at >= ? AND dry_run = 0`, day, day, hostID, week).
		Scan(&status.Denied24h, &status.Warned24h, &status.Denied7d, &status.Warned7d); err != nil {
		return status, nil, false, err
	}
	rows, err := db.Query(`SELECT id, at, mode, outcome, operation, kind, namespace, name, user, dry_run, images, reasons, repeats
		FROM admission_decisions WHERE host_id = ? ORDER BY id DESC LIMIT ?`, hostID, count)
	if err != nil {
		return status, nil, false, err
	}
	defer rows.Close()
	decisions = []AdmissionDecision{}
	for rows.Next() {
		var d AdmissionDecision
		var at, images, reasons string
		var dryRun int
		if err := rows.Scan(&d.ID, &at, &d.Mode, &d.Outcome, &d.Operation, &d.Kind, &d.Namespace, &d.Name, &d.User, &dryRun, &images, &reasons, &d.Repeats); err != nil {
			return status, nil, false, err
		}
		d.At, _ = time.Parse(time.RFC3339, at)
		d.DryRun = dryRun == 1
		json.Unmarshal([]byte(images), &d.Images)
		json.Unmarshal([]byte(reasons), &d.Reasons)
		if d.Reasons == nil {
			d.Reasons = []string{}
		}
		decisions = append(decisions, d)
	}
	return status, decisions, true, rows.Err()
}
