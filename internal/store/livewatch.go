package store

import (
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"deaconguard/internal/live"
)

// MaxLiveWatches bounds the watched paths kept, and MaxLiveWatchesPerHost
// those that apply to one machine: about what the watchers' filter takes
// on Linux 5.8 and later.
const (
	MaxLiveWatches        = 500
	MaxLiveWatchesPerHost = 32
)

// LiveWatch is a file or folder chosen for live detection to watch, as
// Settings shows it.
type LiveWatch struct {
	live.Watch
	// HostID is the host or cluster it applies to, or "" for every host;
	// Scope names it.
	HostID    string    `json:"host_id"`
	Scope     string    `json:"scope"`
	Note      string    `json:"note"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ErrLiveWatchNotFound is returned for a watched path that doesn't exist.
var ErrLiveWatchNotFound = errors.New("no such watched path")

// Folders whose files aren't files: their contents change all the time,
// or aren't on disk at all.
var unwatchable = []string{"/proc", "/sys", "/dev", "/run", "/tmp", "/var/tmp"}

// Validate checks a watched path before it's saved, and tidies it: a full
// path, without wildcards, not the whole disk and not a folder whose files
// change all the time. A trailing slash is dropped; the path watches a
// file, or a folder and everything under it, whichever it turns out to be.
func (w *LiveWatch) Validate() error {
	w.Path = strings.TrimSpace(w.Path)
	if !strings.HasPrefix(w.Path, "/") {
		return errors.New("the path must be a full path, starting with /")
	}
	if len(w.Path) > 255 || strings.ContainsAny(w.Path, "\x00\n\r") {
		return errors.New("the path is longer than 255 characters or has line breaks")
	}
	if strings.ContainsAny(w.Path, "*?[") {
		return errors.New("name a file or folder without wildcards: a folder covers everything under it")
	}
	w.Path = path.Clean(w.Path)
	if w.Path == "/" {
		return errors.New("watching the whole disk would alert on every file written; name a folder")
	}
	for _, folder := range unwatchable {
		if w.Path == folder || strings.HasPrefix(w.Path, folder+"/") {
			return fmt.Errorf("files under %s change all the time or aren't on disk, so they can't be watched", folder)
		}
	}
	w.Severity = strings.ToUpper(strings.TrimSpace(w.Severity))
	if w.Severity == "" {
		w.Severity = "MEDIUM"
	}
	switch w.Severity {
	case "LOW", "MEDIUM", "HIGH", "CRITICAL":
	default:
		return errors.New("severity must be low, medium, high or critical")
	}
	if len(w.Note) > 500 {
		return errors.New("the note is longer than 500 characters")
	}
	if w.HostID != "" {
		if _, err := GetHost(w.HostID); err != nil {
			return fmt.Errorf("unknown host ID: %s", w.HostID)
		}
	}
	return nil
}

// ListLiveWatches lists the watched paths, by path. Paths for hosts that
// were removed go with them.
func ListLiveWatches() ([]LiveWatch, error) {
	db, err := database()
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec("DELETE FROM live_watch WHERE host_id != '' AND NOT EXISTS (SELECT 1 FROM hosts h WHERE h.id = live_watch.host_id)"); err != nil {
		return nil, err
	}
	rows, err := db.Query(`SELECT w.id, w.host_id, COALESCE(CASE WHEN h.display_name != '' THEN h.display_name ELSE h.address END, ''),
			w.path, w.severity, w.note, w.created_by, w.created_at, w.updated_at
		FROM live_watch w LEFT JOIN hosts h ON h.id = w.host_id ORDER BY w.path, w.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	watches := []LiveWatch{}
	for rows.Next() {
		var watch LiveWatch
		var created, updated string
		if err := rows.Scan(&watch.ID, &watch.HostID, &watch.Scope, &watch.Path, &watch.Severity, &watch.Note, &watch.CreatedBy, &created, &updated); err != nil {
			return nil, err
		}
		watch.CreatedAt, _ = time.Parse(time.RFC3339, created)
		watch.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
		if watch.HostID == "" {
			watch.Scope = "All hosts"
		}
		watches = append(watches, watch)
	}
	return watches, rows.Err()
}

// GetLiveWatch returns one watched path.
func GetLiveWatch(id int64) (LiveWatch, error) {
	watches, err := ListLiveWatches()
	if err != nil {
		return LiveWatch{}, err
	}
	for _, watch := range watches {
		if watch.ID == id {
			return watch, nil
		}
	}
	return LiveWatch{}, ErrLiveWatchNotFound
}

// checkRoom refuses a path that would give some machine more than
// MaxLiveWatchesPerHost, or the same path twice where it applies.
func checkRoom(watch LiveWatch, except int64) error {
	db, err := database()
	if err != nil {
		return err
	}
	var total int
	if err := db.QueryRow("SELECT COUNT(*) FROM live_watch WHERE id != ?", except).Scan(&total); err != nil {
		return err
	}
	if total >= MaxLiveWatches {
		return fmt.Errorf("at most %d paths can be watched; remove some first", MaxLiveWatches)
	}
	// The machines it reaches: all, the host, or the cluster's nodes and
	// the cluster itself.
	where, args := "1 = 1", []any{}
	if watch.HostID != "" {
		where, args = "(id = ? OR cluster_id = ?)", []any{watch.HostID, watch.HostID}
	}
	rows, err := db.Query("SELECT id FROM hosts WHERE kind != 'cluster' AND "+where, args...)
	if err != nil {
		return err
	}
	var hosts []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		hosts = append(hosts, id)
	}
	rows.Close()
	if watch.HostID != "" && len(hosts) == 0 {
		hosts = []string{watch.HostID}
	}
	for _, host := range hosts {
		current, err := liveWatchesFor(host, except)
		if err != nil {
			return err
		}
		for _, other := range current {
			if other.Path == watch.Path {
				return fmt.Errorf("%s is already watched there", watch.Path)
			}
		}
		if len(current) >= MaxLiveWatchesPerHost {
			return fmt.Errorf("a machine can have at most %d watched paths, and this one would get more; watch a folder above them instead", MaxLiveWatchesPerHost)
		}
	}
	return nil
}

// CreateLiveWatch saves a new watched path and returns its ID.
func CreateLiveWatch(watch LiveWatch, by string, now time.Time) (int64, error) {
	if err := watch.Validate(); err != nil {
		return 0, err
	}
	if err := checkRoom(watch, 0); err != nil {
		return 0, err
	}
	db, err := database()
	if err != nil {
		return 0, err
	}
	at := now.UTC().Format(time.RFC3339)
	result, err := db.Exec(`INSERT INTO live_watch (host_id, path, severity, note, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		watch.HostID, watch.Path, watch.Severity, watch.Note, by, at, at)
	if err != nil {
		return 0, err
	}
	return result.LastInsertId()
}

// UpdateLiveWatch changes a watched path.
func UpdateLiveWatch(watch LiveWatch, now time.Time) error {
	if err := watch.Validate(); err != nil {
		return err
	}
	if _, err := GetLiveWatch(watch.ID); err != nil {
		return err
	}
	if err := checkRoom(watch, watch.ID); err != nil {
		return err
	}
	db, err := database()
	if err != nil {
		return err
	}
	_, err = db.Exec(`UPDATE live_watch SET host_id = ?, path = ?, severity = ?, note = ?, updated_at = ? WHERE id = ?`,
		watch.HostID, watch.Path, watch.Severity, watch.Note, now.UTC().Format(time.RFC3339), watch.ID)
	return err
}

// DeleteLiveWatch removes a watched path.
func DeleteLiveWatch(id int64) error {
	db, err := database()
	if err != nil {
		return err
	}
	result, err := db.Exec("DELETE FROM live_watch WHERE id = ?", id)
	if err != nil {
		return err
	}
	if changed, _ := result.RowsAffected(); changed == 0 {
		return ErrLiveWatchNotFound
	}
	return nil
}

// LiveWatchesFor returns the paths watched on a host: those for every
// host, for the host itself, and for its cluster, oldest first.
func LiveWatchesFor(hostID string) ([]live.Watch, error) {
	return liveWatchesFor(hostID, 0)
}

func liveWatchesFor(hostID string, except int64) ([]live.Watch, error) {
	db, err := database()
	if err != nil {
		return nil, err
	}
	rows, err := db.Query(`SELECT id, path, severity FROM live_watch
		WHERE id != ? AND (host_id = '' OR host_id = ? OR host_id = (SELECT cluster_id FROM hosts WHERE id = ? AND cluster_id != ''))
		ORDER BY id LIMIT ?`, except, hostID, hostID, MaxLiveWatchesPerHost)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	watches := []live.Watch{}
	for rows.Next() {
		var watch live.Watch
		if err := rows.Scan(&watch.ID, &watch.Path, &watch.Severity); err != nil {
			return nil, err
		}
		watches = append(watches, watch)
	}
	return watches, rows.Err()
}
